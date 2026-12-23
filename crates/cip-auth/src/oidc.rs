//! OIDC / OAuth2 SSO with PKCE (S256), OpenID Connect Discovery, and JWKS
//! asymmetric ID-token verification.

use std::sync::Arc;
use std::time::{Duration, Instant};

use argon2::password_hash::rand_core::OsRng;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::TimeDelta;
use jsonwebtoken::jwk::{Jwk, JwkSet, PublicKeyUse};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use url::Url;
use uuid::Uuid;

use crate::ticket::{Ticket, TicketIssuer};
use crate::{AuthError, JwtSigningKey};
use cip_storage::{Role, TwinStore};

const STATE_TTL: TimeDelta = TimeDelta::seconds(600);
const DEFAULT_JWKS_TTL: Duration = Duration::from_secs(300);
const STATE_PURPOSE: &str = "OIDC state";

/// Asymmetric algorithms accepted for OIDC ID tokens. Symmetric HMAC
/// algorithms are explicitly rejected to prevent key-confusion attacks.
const ALLOWED_ID_TOKEN_ALGS: &[Algorithm] = &[
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

#[derive(Debug, Clone)]
pub struct OidcConfig {
    /// As configured. A trailing slash is part of an issuer's name.
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_uri: String,
    pub scopes: String,
    /// Role of users who join `auto_join_tenant`.
    pub default_role: Role,
    /// Slug of the tenant that SSO users without any membership join. If unset,
    /// SSO never grants a membership.
    pub auto_join_tenant: Option<String>,
    pub allowed_domains: Vec<String>,
}

impl OidcConfig {
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let Some(issuer_url) = get("CIP_OIDC_ISSUER_URL").filter(|s| !s.trim().is_empty()) else {
            return Ok(None);
        };
        let client_id = get("CIP_OIDC_CLIENT_ID")
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                "CIP_OIDC_CLIENT_ID is required when CIP_OIDC_ISSUER_URL is set".to_string()
            })?;
        let redirect_uri = get("CIP_OIDC_REDIRECT_URI")
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                "CIP_OIDC_REDIRECT_URI is required when CIP_OIDC_ISSUER_URL is set".to_string()
            })?;
        let default_role = match get("CIP_OIDC_DEFAULT_ROLE").filter(|s| !s.trim().is_empty()) {
            Some(raw) => Role::parse(&raw).ok_or_else(|| {
                format!("invalid CIP_OIDC_DEFAULT_ROLE '{raw}'; use viewer, operator or admin")
            })?,
            None => Role::Viewer,
        };
        let auto_join_tenant = get("CIP_OIDC_AUTO_JOIN_TENANT")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let allowed_domains = get("CIP_OIDC_ALLOWED_DOMAINS")
            .unwrap_or_default()
            .split(',')
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        Ok(Some(Self {
            issuer_url: issuer_url.trim().to_string(),
            client_id: client_id.trim().to_string(),
            client_secret: get("CIP_OIDC_CLIENT_SECRET").filter(|s| !s.trim().is_empty()),
            redirect_uri: redirect_uri.trim().to_string(),
            scopes: get("CIP_OIDC_SCOPES")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "openid email profile".to_string()),
            default_role,
            auto_join_tenant,
            allowed_domains,
        }))
    }
}

/// RFC 7636 PKCE verifier and S256 challenge pair.
#[derive(Debug, Clone)]
pub struct PkceChallenge {
    pub code_verifier: String,
    pub code_challenge: String,
}

impl PkceChallenge {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        let code_verifier = URL_SAFE_NO_PAD.encode(bytes);
        Self::from_verifier(code_verifier)
    }

    pub fn from_verifier(code_verifier: String) -> Self {
        let digest = Sha256::digest(code_verifier.as_bytes());
        let code_challenge = URL_SAFE_NO_PAD.encode(digest);
        Self {
            code_verifier,
            code_challenge,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct OidcDiscoveryDocument {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcAuthStart {
    pub authorization_url: String,
    pub state: String,
}

#[derive(Debug, Clone)]
pub struct OidcIdentityClaims {
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    /// Whether the provider vouches for `email`. Without this, anyone may have
    /// typed in the address.
    pub email_verified: bool,
    pub name: Option<String>,
    pub tenant_slug: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    id_token: String,
}

#[derive(Debug, Deserialize)]
struct RawIdTokenClaims {
    iss: String,
    sub: String,
    nonce: Option<String>,
    email: Option<String>,
    name: Option<String>,
    /// Some providers send a string instead of a boolean.
    #[serde(default)]
    email_verified: serde_json::Value,
}

/// What the `state` parameter carries. Everyone who sees the URL can read it.
#[derive(Debug, Default, Serialize, Deserialize)]
struct OidcStateData {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tenant_slug: Option<String>,
    /// Keyed hash of the user who wants to link an identity; absent for logins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    link_user: Option<[u8; 32]>,
    /// Keyed hash of the cookie of the browser that started; absent for scripts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    browser: Option<[u8; 32]>,
}

/// Who starts or finishes a login. A browser must finish what it started itself:
/// otherwise a page could make it finish the login of an attacker's account.
#[derive(Debug, Clone, Copy)]
pub enum OidcCaller<'a> {
    /// With the value of its login cookie, if it sent one.
    Browser(Option<&'a str>),
    Script,
}

/// A key set whose keys are not parsed yet, because providers may also list keys
/// of kinds that this server does not know.
#[derive(Debug, Deserialize)]
struct RawJwks {
    keys: Vec<serde_json::Value>,
}

impl RawJwks {
    fn usable_keys(self) -> JwkSet {
        let keys = self
            .keys
            .into_iter()
            .filter_map(|key| serde_json::from_value::<Jwk>(key).ok())
            .filter(|key| key.common.public_key_use != Some(PublicKeyUse::Encryption))
            .collect();
        JwkSet { keys }
    }
}

struct CachedJwks {
    jwks: JwkSet,
    fetched_at: Instant,
}

#[derive(Clone)]
pub struct OidcClient {
    config: OidcConfig,
    http: reqwest::Client,
    discovery: Arc<RwLock<Option<OidcDiscoveryDocument>>>,
    jwks_cache: Arc<RwLock<Option<CachedJwks>>>,
    states: TicketIssuer,
}

impl OidcClient {
    /// Logins started by another client with the same `key` can be finished here.
    pub fn new(config: OidcConfig, key: &JwtSigningKey) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| format!("failed to build OIDC HTTP client: {e}"))?;
        Ok(Self {
            config,
            http,
            discovery: Arc::new(RwLock::new(None)),
            jwks_cache: Arc::new(RwLock::new(None)),
            states: TicketIssuer::new(key, STATE_TTL),
        })
    }

    pub fn config(&self) -> &OidcConfig {
        &self.config
    }

    /// Starts an Authorization Code + PKCE (S256) flow. The signed `state` is
    /// valid once; `nonce` and `code_verifier` are derived from it on return.
    pub async fn start_login(
        &self,
        tenant_slug: Option<String>,
        caller: OidcCaller<'_>,
    ) -> Result<OidcAuthStart, AuthError> {
        self.start(OidcStateData {
            tenant_slug: tenant_slug.filter(|s| !s.trim().is_empty()),
            link_user: None,
            browser: self.browser_tag(caller)?,
        })
        .await
    }

    /// Starts a flow that links an SSO identity to `user_id`. Only the same user
    /// can finish it.
    pub async fn start_link(
        &self,
        user_id: Uuid,
        caller: OidcCaller<'_>,
    ) -> Result<OidcAuthStart, AuthError> {
        self.start(OidcStateData {
            tenant_slug: None,
            link_user: Some(self.link_tag(user_id)?),
            browser: self.browser_tag(caller)?,
        })
        .await
    }

    /// Whether `state` came from [`Self::start_link`].
    pub fn is_link_state(&self, state: &str) -> Result<bool, AuthError> {
        Ok(self.open_state(state)?.1.link_user.is_some())
    }

    async fn start(&self, data: OidcStateData) -> Result<OidcAuthStart, AuthError> {
        let doc = self.fetch_discovery().await?;
        let data = serde_json::to_vec(&data)
            .map_err(|e| AuthError::Internal(format!("OIDC state: {e}")))?;
        let (state, ticket) = self.states.issue(STATE_PURPOSE, &data)?;
        let pkce = self.pkce(&ticket)?;
        let nonce = self.nonce(&ticket)?;

        let mut url = Url::parse(&doc.authorization_endpoint).map_err(|e| {
            AuthError::Internal(format!("invalid OIDC authorization_endpoint: {e}"))
        })?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", &self.config.redirect_uri)
            .append_pair("scope", &self.config.scopes)
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &pkce.code_challenge)
            .append_pair("code_challenge_method", "S256");

        Ok(OidcAuthStart {
            authorization_url: url.to_string(),
            state,
        })
    }

    /// Exchanges `code` with the PKCE `code_verifier`, cryptographically validates
    /// the returned `id_token`, and uses up the single-use `state` in `store`. A state from
    /// [`Self::start_link`] is refused unless `signed_in` is the user who started,
    /// and any state unless `caller` is the browser, or a script, that started.
    pub async fn exchange_code(
        &self,
        store: &dyn TwinStore,
        code: &str,
        state: &str,
        signed_in: Option<Uuid>,
        caller: OidcCaller<'_>,
    ) -> Result<OidcIdentityClaims, AuthError> {
        if code.trim().is_empty() || state.trim().is_empty() {
            return Err(AuthError::Unauthorized(
                "missing OIDC code or state".to_string(),
            ));
        }
        let (ticket, data) = self.open_state(state)?;
        let same_browser = match (&data.browser, self.browser_tag(caller)?) {
            (Some(started), Some(finishing)) => constant_time_eq(started, &finishing),
            (None, None) => matches!(caller, OidcCaller::Script),
            _ => false,
        };
        if !same_browser {
            return Err(AuthError::Forbidden(
                "this login was started in another browser; start it again".to_string(),
            ));
        }
        if let Some(expected) = data.link_user {
            let caller = signed_in.map(|id| self.link_tag(id)).transpose()?;
            if !caller.is_some_and(|tag| constant_time_eq(&tag, &expected)) {
                return Err(AuthError::Forbidden(
                    "this SSO link was started by another user".to_string(),
                ));
            }
        }
        let doc = self.fetch_discovery().await?;

        let mut form = vec![
            ("grant_type", "authorization_code".to_string()),
            ("code", code.to_string()),
            ("redirect_uri", self.config.redirect_uri.clone()),
            ("client_id", self.config.client_id.clone()),
            ("code_verifier", self.pkce(&ticket)?.code_verifier),
        ];
        if let Some(secret) = &self.config.client_secret {
            form.push(("client_secret", secret.clone()));
        }

        let resp = self
            .http
            .post(&doc.token_endpoint)
            .form(&form)
            .send()
            .await
            .map_err(|e| AuthError::Unauthorized(format!("OIDC token exchange failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(AuthError::Unauthorized(format!(
                "OIDC token endpoint returned HTTP {}",
                resp.status()
            )));
        }
        let token_body: TokenResponse = resp
            .json()
            .await
            .map_err(|e| AuthError::Unauthorized(format!("invalid OIDC token response: {e}")))?;

        let jwks = self
            .get_jwks_for_token(&doc.jwks_uri, &token_body.id_token)
            .await?;
        // The document's spelling of the issuer is the one that tokens carry.
        let config = OidcConfig {
            issuer_url: doc.issuer,
            ..self.config.clone()
        };
        let mut claims =
            verify_id_token_with_jwks(&token_body.id_token, &jwks, &config, &self.nonce(&ticket)?)?;
        self.states.redeem(store, &ticket).await?;
        claims.tenant_slug = data.tenant_slug;
        Ok(claims)
    }

    async fn fetch_discovery(&self) -> Result<OidcDiscoveryDocument, AuthError> {
        if let Some(doc) = self.discovery.read().await.as_ref() {
            return Ok(doc.clone());
        }
        let configured = self.config.issuer_url.trim_end_matches('/');
        let discovery_url = format!("{configured}/.well-known/openid-configuration");
        let doc: OidcDiscoveryDocument = self
            .http
            .get(&discovery_url)
            .send()
            .await
            .map_err(|e| AuthError::Internal(format!("OIDC discovery fetch failed: {e}")))?
            .error_for_status()
            .map_err(|e| AuthError::Internal(format!("OIDC discovery error: {e}")))?
            .json()
            .await
            .map_err(|e| AuthError::Internal(format!("invalid OIDC discovery JSON: {e}")))?;
        if doc.issuer.trim_end_matches('/') != configured {
            return Err(AuthError::Internal(format!(
                "OIDC discovery names the issuer '{}', but CIP_OIDC_ISSUER_URL is '{}'",
                doc.issuer, self.config.issuer_url
            )));
        }
        *self.discovery.write().await = Some(doc.clone());
        Ok(doc)
    }

    async fn get_jwks_for_token(&self, jwks_uri: &str, token: &str) -> Result<JwkSet, AuthError> {
        let header = decode_header(token)
            .map_err(|e| AuthError::Unauthorized(format!("invalid ID token header: {e}")))?;
        let needs_refresh = match self.jwks_cache.read().await.as_ref() {
            None => true,
            Some(cached) if cached.fetched_at.elapsed() >= DEFAULT_JWKS_TTL => true,
            Some(cached) => match header.kid.as_deref() {
                Some(kid) => cached.jwks.find(kid).is_none(),
                None => false,
            },
        };
        if !needs_refresh {
            if let Some(cached) = self.jwks_cache.read().await.as_ref() {
                return Ok(cached.jwks.clone());
            }
        }
        let raw: RawJwks = self
            .http
            .get(jwks_uri)
            .send()
            .await
            .map_err(|e| AuthError::Internal(format!("OIDC JWKS fetch failed: {e}")))?
            .error_for_status()
            .map_err(|e| AuthError::Internal(format!("OIDC JWKS HTTP error: {e}")))?
            .json()
            .await
            .map_err(|e| AuthError::Internal(format!("invalid OIDC JWKS JSON: {e}")))?;
        let jwks = raw.usable_keys();
        *self.jwks_cache.write().await = Some(CachedJwks {
            jwks: jwks.clone(),
            fetched_at: Instant::now(),
        });
        Ok(jwks)
    }

    fn open_state(&self, state: &str) -> Result<(Ticket, OidcStateData), AuthError> {
        let ticket = self.states.open(STATE_PURPOSE, state)?;
        let data = serde_json::from_slice(&ticket.data)
            .map_err(|e| AuthError::Internal(format!("OIDC state: {e}")))?;
        Ok((ticket, data))
    }

    fn pkce(&self, ticket: &Ticket) -> Result<PkceChallenge, AuthError> {
        let verifier = self.states.secret("code_verifier", ticket)?;
        Ok(PkceChallenge::from_verifier(
            URL_SAFE_NO_PAD.encode(verifier),
        ))
    }

    fn nonce(&self, ticket: &Ticket) -> Result<String, AuthError> {
        Ok(URL_SAFE_NO_PAD.encode(self.states.secret("nonce", ticket)?))
    }

    fn browser_tag(&self, caller: OidcCaller<'_>) -> Result<Option<[u8; 32]>, AuthError> {
        match caller {
            OidcCaller::Browser(Some(cookie)) => self
                .states
                .fingerprint("browser", cookie.as_bytes())
                .map(Some),
            OidcCaller::Browser(None) | OidcCaller::Script => Ok(None),
        }
    }

    fn link_tag(&self, user_id: Uuid) -> Result<[u8; 32], AuthError> {
        self.states.fingerprint("link_user", user_id.as_bytes())
    }
}

/// Validates an OIDC ID token against a provided `JwkSet`. Rejects symmetric
/// algorithms, verifies `iss`, `aud`, `exp`, constant-time `nonce`, and
/// optional `allowed_domains` (which need a verified email).
pub fn verify_id_token_with_jwks(
    id_token: &str,
    jwks: &JwkSet,
    config: &OidcConfig,
    expected_nonce: &str,
) -> Result<OidcIdentityClaims, AuthError> {
    let header = decode_header(id_token)
        .map_err(|e| AuthError::Unauthorized(format!("invalid ID token header: {e}")))?;
    if !ALLOWED_ID_TOKEN_ALGS.contains(&header.alg) {
        return Err(AuthError::Unauthorized(format!(
            "unsupported ID token algorithm: {:?}",
            header.alg
        )));
    }
    let jwk = match header.kid.as_deref() {
        Some(kid) => jwks.find(kid),
        None => jwks.keys.first(),
    }
    .ok_or_else(|| AuthError::Unauthorized("matching JWK not found for ID token".to_string()))?;

    let decoding_key = DecodingKey::from_jwk(jwk)
        .map_err(|e| AuthError::Unauthorized(format!("invalid JWK material: {e}")))?;
    let mut validation = Validation::new(header.alg);
    validation.set_audience(&[&config.client_id]);
    validation.set_issuer(&[&config.issuer_url]);
    validation.validate_exp = true;
    // Otherwise a token without one of these claims would skip its check.
    validation.set_required_spec_claims(&["exp", "aud", "iss"]);

    let data = decode::<RawIdTokenClaims>(id_token, &decoding_key, &validation)
        .map_err(|e| AuthError::Unauthorized(format!("ID token verification failed: {e}")))?;

    let nonce = data.claims.nonce.as_deref().unwrap_or_default();
    if !constant_time_eq(nonce.as_bytes(), expected_nonce.as_bytes()) {
        return Err(AuthError::Unauthorized("OIDC nonce mismatch".to_string()));
    }

    let email_verified = match &data.claims.email_verified {
        serde_json::Value::Bool(verified) => *verified,
        serde_json::Value::String(verified) => verified.eq_ignore_ascii_case("true"),
        _ => false,
    };
    if !config.allowed_domains.is_empty() {
        let email = data.claims.email.as_deref().filter(|_| email_verified);
        let email = email.ok_or_else(|| {
            AuthError::Forbidden(
                "SSO is limited to certain email domains, and the login provider did not \
                 confirm an email address"
                    .to_string(),
            )
        })?;
        enforce_allowed_domains(email, &config.allowed_domains)?;
    }

    Ok(OidcIdentityClaims {
        issuer: data.claims.iss,
        subject: data.claims.sub,
        email: data.claims.email.map(|e| e.trim().to_ascii_lowercase()),
        email_verified,
        name: data.claims.name,
        tenant_slug: None,
    })
}

fn enforce_allowed_domains(email: &str, allowed: &[String]) -> Result<(), AuthError> {
    if allowed.is_empty() {
        return Ok(());
    }
    let domain = email
        .rsplit_once('@')
        .map(|(_, d)| d.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if allowed.iter().any(|a| a == &domain) {
        return Ok(());
    }
    Err(AuthError::Forbidden(format!(
        "email domain '{domain}' is not allowed for SSO"
    )))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AuthConfig, AuthService};
    use axum::routing::{get, post};
    use axum::Json;
    use cip_storage::MemoryStore;
    use serde_json::{json, Value};
    use std::sync::Mutex;

    /// A login provider that signs whatever `claims` hold.
    async fn provider(claims: Arc<Mutex<Value>>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let discovery = json!({
            "issuer": base,
            "authorization_endpoint": format!("{base}/auth"),
            "token_endpoint": format!("{base}/token"),
            "jwks_uri": format!("{base}/jwks"),
        });
        let key = JwtSigningKey::generate_ed25519().unwrap();
        let JwtSigningKey::EdDsa { encoding, kid, .. } = key.clone() else {
            panic!("not an Ed25519 key");
        };
        let app = axum::Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || async move { Json(discovery) }),
            )
            .route("/jwks", get(move || async move { Json(key.jwks()) }))
            .route(
                "/token",
                post(move || async move {
                    let mut header = jsonwebtoken::Header::new(Algorithm::EdDSA);
                    header.kid = Some(kid);
                    let claims = claims.lock().unwrap().clone();
                    let token = jsonwebtoken::encode(&header, &claims, &encoding).unwrap();
                    Json(json!({ "id_token": token }))
                }),
            );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        base
    }

    #[tokio::test]
    async fn a_login_starts_at_one_process_and_finishes_at_another() {
        let claims = Arc::new(Mutex::new(Value::Null));
        let issuer = provider(claims.clone()).await;
        let process = |secret: &str| {
            let mut config = AuthConfig::with_ed25519(3600, false, false).unwrap();
            config.jwt_key = Some(JwtSigningKey::from_hs256_secret(secret.to_string()));
            config.oidc = Some(OidcConfig {
                issuer_url: issuer.clone(),
                client_id: "cip".to_string(),
                client_secret: None,
                redirect_uri: "http://localhost/cb".to_string(),
                scopes: "openid".to_string(),
                default_role: Role::Viewer,
                auto_join_tenant: None,
                allowed_domains: Vec::new(),
            });
            AuthService::new(config)
        };
        let (a, b, other) = (process("k"), process("k"), process("other"));
        let (a, b, other) = (a.oidc().unwrap(), b.oidc().unwrap(), other.oidc().unwrap());
        let store = MemoryStore::new();
        let approve = |start: &OidcAuthStart| {
            let url = Url::parse(&start.authorization_url).unwrap();
            let (_, nonce) = url.query_pairs().find(|(k, _)| k == "nonce").unwrap();
            *claims.lock().unwrap() = json!({
                "iss": issuer, "aud": "cip", "sub": "bob", "nonce": nonce,
                "exp": chrono::Utc::now().timestamp() + 300,
            });
        };
        let finish = |at, start: &OidcAuthStart, user, caller| {
            let (at, store, state): (&OidcClient, _, _) = (at, &store, start.state.clone());
            async move { at.exchange_code(store, "code", &state, user, caller).await }
        };

        // The cookie ties the login to the browser at every process.
        let browser = OidcCaller::Browser(Some("cookie"));
        let start = a.start_login(None, browser).await.unwrap();
        approve(&start);
        let stranger = OidcCaller::Browser(Some("other"));
        assert!(finish(b, &start, None, stranger).await.is_err());
        assert!(finish(other, &start, None, browser).await.is_err());
        let done = finish(b, &start, None, browser).await.unwrap();
        assert_eq!(done.subject, "bob");
        assert!(finish(a, &start, None, browser).await.is_err());
        assert!(finish(b, &start, None, browser).await.is_err());

        // So does the user who links an identity.
        let user = Uuid::new_v4();
        let start = b.start_link(user, OidcCaller::Script).await.unwrap();
        approve(&start);
        assert!(a.is_link_state(&start.state).unwrap());
        let someone = Some(Uuid::new_v4());
        assert!(finish(a, &start, someone, OidcCaller::Script)
            .await
            .is_err());
        // Of two attempts at once, one succeeds.
        let (one, two) = tokio::join!(
            finish(a, &start, Some(user), OidcCaller::Script),
            finish(b, &start, Some(user), OidcCaller::Script),
        );
        assert_ne!(one.is_ok(), two.is_ok());
    }
}
