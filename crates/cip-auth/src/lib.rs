#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Multi-tenant authentication (`EdDSA`/`RS256` asymmetric JWTs with JWKS,
//! `OIDC`/`OAuth2` SSO with PKCE S256 and JWKS verification, `WebAuthn` Passkeys,
//! legacy `HS256` + `Argon2id` passwords, and `SHA-256` hashed API keys) and
//! authorization by Cedar policies ([`authz`]): roles (`Viewer`, `Operator`,
//! `Admin`), a read-only public demo mode, and recent passkey logins.

pub mod authz;
pub mod jwt;
pub mod oidc;
pub mod passkey;
pub mod recovery;
mod ticket;

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use cip_storage::{AuthMethod, CreateSessionInput, Role, TwinStore, UserSession};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub use authz::{authorize, Action, Resource};
pub use jwt::{JwtAlgorithm, JwtSigningKey};
pub use oidc::{
    verify_id_token_with_jwks, OidcAuthStart, OidcCaller, OidcClient, OidcConfig,
    OidcDiscoveryDocument, OidcIdentityClaims, PkceChallenge,
};
pub use passkey::{
    decode_b64url, PasskeyAuthChallenge, PasskeyAuthResponse, PasskeyConfig,
    PasskeyCredentialDescriptor, PasskeyRegistrationChallenge, PasskeyRegistrationResponse,
    PasskeyService, COSE_ALG_EDDSA, COSE_ALG_ES256,
};
pub use recovery::{generate_recovery_codes, hash_recovery_code, RECOVERY_CODE_COUNT};

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("missing or invalid credentials")]
    Unauthorized(String),
    #[error("insufficient permissions: {0}")]
    Forbidden(String),
    #[error("public demo mode is read-only; sign in to a tenant to perform mutations")]
    DemoReadOnly,
    #[error("sign in with your passkey again to do this")]
    StepUpRequired,
    #[error("internal authentication error: {0}")]
    Internal(String),
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let status = match &self {
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) | Self::DemoReadOnly | Self::StepUpRequired => StatusCode::FORBIDDEN,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let error = self.to_string();
        let body = match self {
            Self::StepUpRequired => {
                serde_json::json!({ "error": error, "code": "step_up_required" })
            }
            _ => serde_json::json!({ "error": error }),
        };
        (status, Json(body)).into_response()
    }
}

#[derive(Debug, Clone)]
pub struct AuthConfig {
    pub jwt_secret: String,
    pub jwt_ttl_secs: i64,
    pub public_demo_mode: bool,
    pub dev_auth_disabled: bool,
    pub jwt_key: Option<JwtSigningKey>,
    pub oidc: Option<OidcConfig>,
    pub passkey: Option<PasskeyConfig>,
    /// Lets browsers send the session cookie over plain HTTP.
    pub insecure_cookies: bool,
}

/// Secrets that were once committed to this repository, so anyone can sign tokens with them.
const PUBLISHED_JWT_SECRETS: &[&str] = &[
    "dev-insecure-vanta-cip-jwt-secret-change-me",
    "dev-local-jwt-secret-change-in-prod",
];

impl AuthConfig {
    /// Creates an `AuthConfig` backed by a fresh ephemeral Ed25519 key pair.
    pub fn with_ed25519(
        jwt_ttl_secs: i64,
        public_demo_mode: bool,
        dev_auth_disabled: bool,
    ) -> Result<Self, String> {
        Ok(Self {
            jwt_secret: String::new(),
            jwt_ttl_secs,
            public_demo_mode,
            dev_auth_disabled,
            jwt_key: Some(JwtSigningKey::generate_ed25519()?),
            oidc: None,
            passkey: None,
            insecure_cookies: false,
        })
    }

    /// Reads the configuration from the environment.
    ///
    /// Signing key precedence:
    /// 1. `CIP_JWT_PRIVATE_KEY_PEM` or `CIP_JWT_PRIVATE_KEY_PATH` (`CIP_JWT_ALGORITHM`: `EdDSA` default, or `RS256`)
    /// 2. Legacy `CIP_JWT_SECRET` (`HS256`, rejects published example values)
    /// 3. `CIP_DEV_MODE=true` -> ephemeral Ed25519 key pair (sessions end on restart)
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let flag = |key: &str| {
            get(key).is_some_and(|v| {
                matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
            })
        };
        let (jwt_key, jwt_secret) = resolve_signing_key(&get, &flag)?;
        let jwt_ttl_secs = get("CIP_JWT_TTL_SECS")
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(24 * 60 * 60);
        let oidc = OidcConfig::from_lookup(&get)?;
        let passkey = PasskeyConfig::from_lookup(&get);
        Ok(Self {
            jwt_secret,
            jwt_ttl_secs,
            public_demo_mode: flag("CIP_PUBLIC_DEMO_MODE"),
            dev_auth_disabled: flag("CIP_DEV_AUTH_DISABLED"),
            jwt_key: Some(jwt_key),
            oidc,
            passkey,
            insecure_cookies: flag("CIP_DEV_MODE"),
        })
    }
}

fn resolve_signing_key(
    get: &impl Fn(&str) -> Option<String>,
    flag: &impl Fn(&str) -> bool,
) -> Result<(JwtSigningKey, String), String> {
    let kid = get("CIP_JWT_KEY_ID");
    let alg = match get("CIP_JWT_ALGORITHM").filter(|s| !s.trim().is_empty()) {
        Some(raw) => JwtAlgorithm::parse(&raw).ok_or_else(|| {
            format!("unsupported CIP_JWT_ALGORITHM '{raw}'; use EdDSA, RS256, or HS256")
        })?,
        None => JwtAlgorithm::EdDsa,
    };

    let pem = match get("CIP_JWT_PRIVATE_KEY_PEM").filter(|s| !s.trim().is_empty()) {
        Some(inline) => Some(inline.replace("\\n", "\n")),
        None => match get("CIP_JWT_PRIVATE_KEY_PATH").filter(|s| !s.trim().is_empty()) {
            Some(path) => Some(
                std::fs::read_to_string(path.trim())
                    .map_err(|e| format!("failed to read CIP_JWT_PRIVATE_KEY_PATH: {e}"))?,
            ),
            None => None,
        },
    };

    if let Some(private_pem) = pem {
        let key = match alg {
            JwtAlgorithm::EdDsa => JwtSigningKey::from_ed25519_pem(&private_pem, kid)?,
            JwtAlgorithm::Rs256 => JwtSigningKey::from_rsa_pem(&private_pem, kid)?,
            JwtAlgorithm::Hs256 => {
                return Err(
                    "CIP_JWT_ALGORITHM=HS256 cannot be used with a PEM private key".to_string(),
                )
            }
        };
        return Ok((key, String::new()));
    }

    match get("CIP_JWT_SECRET").filter(|s| !s.trim().is_empty()) {
        Some(s) if PUBLISHED_JWT_SECRETS.contains(&s.trim()) => {
            Err("CIP_JWT_SECRET is a published example value; set a private random one".to_string())
        }
        Some(s) => Ok((JwtSigningKey::from_hs256_secret(s.clone()), s)),
        None if flag("CIP_DEV_MODE") => Ok((JwtSigningKey::generate_ed25519()?, String::new())),
        None => Err(
            "no JWT signing key configured; set CIP_JWT_PRIVATE_KEY_PEM/CIP_JWT_PRIVATE_KEY_PATH \
             (EdDSA/RS256), CIP_JWT_SECRET (legacy HS256), or CIP_DEV_MODE=true for an ephemeral \
             Ed25519 key (sessions end on restart)"
                .to_string(),
        ),
    }
}

/// What a request was authenticated with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Credential {
    Session(SessionInfo),
    ApiKey {
        id: Uuid,
    },
    /// Nothing: the public demo, or `CIP_DEV_AUTH_DISABLED`.
    Anonymous,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub id: Uuid,
    pub method: AuthMethod,
    /// When the user last proved who they are.
    pub authenticated_at: DateTime<Utc>,
}

impl From<&UserSession> for SessionInfo {
    fn from(session: &UserSession) -> Self {
        Self {
            id: session.id,
            method: session.auth_method,
            authenticated_at: session.authenticated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthContext {
    pub tenant_id: Uuid,
    pub tenant_slug: String,
    pub user_id: Option<Uuid>,
    pub email: Option<String>,
    pub role: Role,
    pub is_demo_readonly: bool,
    pub credential: Credential,
}

impl AuthContext {
    pub fn session(&self) -> Option<&SessionInfo> {
        match &self.credential {
            Credential::Session(session) => Some(session),
            Credential::ApiKey { .. } | Credential::Anonymous => None,
        }
    }
}

#[derive(Clone)]
pub struct AuthService {
    config: AuthConfig,
    signing_key: JwtSigningKey,
    oidc: Option<OidcClient>,
    passkeys: Option<PasskeyService>,
    clock: fn() -> DateTime<Utc>,
}

impl AuthService {
    pub fn new(config: AuthConfig) -> Self {
        let signing_key = config
            .jwt_key
            .clone()
            .unwrap_or_else(|| JwtSigningKey::from_hs256_secret(config.jwt_secret.clone()));
        let oidc = config
            .oidc
            .clone()
            .and_then(|c| OidcClient::new(c, &signing_key).ok());
        let passkeys = config
            .passkey
            .clone()
            .map(|c| PasskeyService::new(c, &signing_key));
        Self {
            config,
            signing_key,
            oidc,
            passkeys,
            clock: Utc::now,
        }
    }

    /// Fails if the configuration or an authorization policy is invalid.
    pub fn from_env() -> Result<Self, String> {
        authz::check_policies()?;
        let config = AuthConfig::from_env()?;
        let signing_key = config
            .jwt_key
            .clone()
            .unwrap_or_else(|| JwtSigningKey::from_hs256_secret(config.jwt_secret.clone()));
        let oidc = config
            .oidc
            .clone()
            .map(|c| OidcClient::new(c, &signing_key))
            .transpose()?;
        let passkeys = config
            .passkey
            .clone()
            .map(|c| PasskeyService::new(c, &signing_key));
        Ok(Self {
            config,
            signing_key,
            oidc,
            passkeys,
            clock: Utc::now,
        })
    }

    /// Replaces the clock that decides whether a login is recent. For tests.
    pub fn with_clock(self, clock: fn() -> DateTime<Utc>) -> Self {
        Self { clock, ..self }
    }

    pub fn config(&self) -> &AuthConfig {
        &self.config
    }

    pub fn jwt_algorithm(&self) -> JwtAlgorithm {
        self.signing_key.algorithm()
    }

    pub fn jwks(&self) -> serde_json::Value {
        self.signing_key.jwks()
    }

    pub fn oidc(&self) -> Option<&OidcClient> {
        self.oidc.as_ref()
    }

    pub fn passkeys(&self) -> Option<&PasskeyService> {
        self.passkeys.as_ref()
    }

    pub fn hash_password(&self, password: &str) -> Result<String, AuthError> {
        let salt = SaltString::generate(&mut OsRng);
        Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|e| AuthError::Internal(format!("password hash failed: {e}")))
    }

    pub fn verify_password(&self, password: &str, hash: &str) -> Result<bool, AuthError> {
        if hash.is_empty() {
            return Ok(false);
        }
        let parsed = PasswordHash::new(hash)
            .map_err(|e| AuthError::Internal(format!("invalid password hash: {e}")))?;
        Ok(Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok())
    }

    pub fn issue_jwt(&self, ctx: &AuthContext) -> Result<String, AuthError> {
        self.signing_key.issue_token(ctx, self.config.jwt_ttl_secs)
    }

    /// Starts a session for a user who just signed in to `tenant_id`. Returns it
    /// with the secret for the session cookie, which is not stored.
    pub async fn start_session(
        &self,
        store: &dyn TwinStore,
        user_id: Uuid,
        tenant_id: Uuid,
        method: AuthMethod,
    ) -> Result<(SessionInfo, String), AuthError> {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        let secret = URL_SAFE_NO_PAD.encode(bytes);
        let session = store
            .create_session(CreateSessionInput {
                secret_hash: hash_api_key(&secret),
                user_id,
                tenant_id,
                auth_method: method,
                ttl_secs: self.config.jwt_ttl_secs,
            })
            .await
            .map_err(|e| AuthError::Internal(e.to_string()))?;
        Ok((SessionInfo::from(&session), secret))
    }

    /// Finds the session that a cookie's secret belongs to. `None` if it ended or
    /// its user is no longer a member of the tenant.
    pub async fn authenticate_session(
        &self,
        store: &dyn TwinStore,
        secret: &str,
    ) -> Result<Option<AuthContext>, AuthError> {
        let internal = |e: cip_storage::StorageError| AuthError::Internal(e.to_string());
        let Some(session) = store
            .find_session_by_secret_hash(&hash_api_key(secret))
            .await
            .map_err(internal)?
        else {
            return Ok(None);
        };
        let Some(user) = store
            .find_user_by_id(session.user_id)
            .await
            .map_err(internal)?
        else {
            return Ok(None);
        };
        let membership = store
            .list_memberships_for_user(user.id)
            .await
            .map_err(internal)?
            .into_iter()
            .find(|m| m.tenant_id == session.tenant_id);
        Ok(membership.map(|m| AuthContext {
            tenant_id: m.tenant_id,
            tenant_slug: m.tenant_slug,
            user_id: Some(user.id),
            email: Some(user.email),
            role: m.role,
            is_demo_readonly: false,
            credential: Credential::Session(SessionInfo::from(&session)),
        }))
    }

    /// Checks the signature and expiry only. The role is the one the token was
    /// issued with, and its session may have ended; [`Self::authenticate_headers`]
    /// checks both.
    pub fn verify_jwt(&self, token: &str) -> Result<AuthContext, AuthError> {
        self.signing_key.verify_token(token)
    }

    /// Generates `(plaintext_key, key_prefix, sha256_hex_hash)`.
    pub fn generate_api_key() -> (String, String, String) {
        let mut bytes = [0u8; 20];
        OsRng.fill_bytes(&mut bytes);
        let raw_hex = hex::encode(bytes);
        let prefix: String = raw_hex.chars().take(8).collect();
        let plaintext = format!("cip_{prefix}_{raw_hex}");
        let hash = hash_api_key(&plaintext);
        (plaintext, format!("cip_{prefix}"), hash)
    }

    pub async fn authenticate_headers(
        &self,
        store: &dyn TwinStore,
        authorization: Option<&str>,
        api_key: Option<&str>,
        allow_demo_fallback: bool,
    ) -> Result<AuthContext, AuthError> {
        let effective_api_key =
            if let Some(auth_val) = authorization.map(str::trim).filter(|s| !s.is_empty()) {
                let token = auth_val
                    .strip_prefix("Bearer ")
                    .or_else(|| auth_val.strip_prefix("bearer "))
                    .ok_or_else(|| {
                        AuthError::Unauthorized("expected Bearer authorization header".to_string())
                    })?
                    .trim();
                if token.starts_with("cip_") {
                    Some(token)
                } else {
                    let claimed = self.verify_jwt(token)?;
                    check_session(store, &claimed).await?;
                    return current_membership(store, claimed).await;
                }
            } else {
                api_key.map(str::trim).filter(|s| !s.is_empty())
            };

        if let Some(raw_key) = effective_api_key {
            let key_hash = hash_api_key(raw_key);
            let record = store
                .find_api_key_by_hash(&key_hash)
                .await
                .map_err(|e| AuthError::Internal(e.to_string()))?
                .ok_or_else(|| AuthError::Unauthorized("invalid or revoked API key".to_string()))?;
            let tenant = store
                .get_tenant_by_id(record.tenant_id)
                .await
                .map_err(|e| AuthError::Internal(e.to_string()))?
                .ok_or_else(|| AuthError::Unauthorized("tenant not found".to_string()))?;
            let _ = store.touch_api_key_last_used(record.id).await;
            return Ok(AuthContext {
                tenant_id: tenant.id,
                tenant_slug: tenant.slug,
                user_id: None,
                email: None,
                role: record.role,
                is_demo_readonly: false,
                credential: Credential::ApiKey { id: record.id },
            });
        }

        if self.config.dev_auth_disabled {
            let demo = store
                .ensure_demo_tenant()
                .await
                .map_err(|e| AuthError::Internal(e.to_string()))?;
            return Ok(AuthContext {
                tenant_id: demo.id,
                tenant_slug: demo.slug,
                user_id: None,
                email: Some("dev-admin@localhost".to_string()),
                role: Role::Admin,
                is_demo_readonly: false,
                credential: Credential::Anonymous,
            });
        }

        if allow_demo_fallback && self.config.public_demo_mode {
            let demo = store
                .ensure_demo_tenant()
                .await
                .map_err(|e| AuthError::Internal(e.to_string()))?;
            return Ok(AuthContext {
                tenant_id: demo.id,
                tenant_slug: demo.slug,
                user_id: None,
                email: None,
                role: Role::Viewer,
                is_demo_readonly: true,
                credential: Credential::Anonymous,
            });
        }

        Err(AuthError::Unauthorized(
            "authentication required (provide Bearer JWT or X-API-Key)".to_string(),
        ))
    }
}

/// Refuses a token whose session ended, for example because the user signed out.
async fn check_session(store: &dyn TwinStore, claimed: &AuthContext) -> Result<(), AuthError> {
    let ended = || AuthError::Unauthorized("the session has ended; sign in again".to_string());
    let claimed_session = claimed.session().ok_or_else(ended)?;
    let session = store
        .find_session(claimed_session.id)
        .await
        .map_err(|e| AuthError::Internal(e.to_string()))?
        .ok_or_else(ended)?;
    if Some(session.user_id) != claimed.user_id || session.tenant_id != claimed.tenant_id {
        return Err(ended());
    }
    Ok(())
}

/// Replaces a token's tenant and role claims with the user's current membership,
/// so removals and role changes apply before the token expires.
async fn current_membership(
    store: &dyn TwinStore,
    claimed: AuthContext,
) -> Result<AuthContext, AuthError> {
    let user_id = claimed
        .user_id
        .ok_or_else(|| AuthError::Unauthorized("token has no user".to_string()))?;
    let membership = store
        .list_memberships_for_user(user_id)
        .await
        .map_err(|e| AuthError::Internal(e.to_string()))?
        .into_iter()
        .find(|m| m.tenant_id == claimed.tenant_id)
        .ok_or_else(|| {
            AuthError::Unauthorized("user is no longer a member of this tenant".to_string())
        })?;
    Ok(AuthContext {
        tenant_slug: membership.tenant_slug,
        role: membership.role,
        ..claimed
    })
}

pub fn hash_api_key(plaintext: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(plaintext.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use cip_storage::MemoryStore;
    use jsonwebtoken::jwk::JwkSet;

    fn service(public_demo_mode: bool, dev_auth_disabled: bool) -> AuthService {
        AuthService::new(AuthConfig {
            jwt_secret: "test-secret".to_string(),
            jwt_ttl_secs: 3600,
            public_demo_mode,
            dev_auth_disabled,
            jwt_key: None,
            oidc: None,
            passkey: None,
            insecure_cookies: false,
        })
    }

    fn ed25519_service() -> AuthService {
        let mut cfg = AuthConfig::with_ed25519(3600, false, false).unwrap();
        cfg.passkey = Some(PasskeyConfig {
            rp_id: "cip.example.com".to_string(),
            rp_name: "Vanta CIP".to_string(),
            rp_origin: "https://cip.example.com".to_string(),
            require_user_verification: false,
        });
        AuthService::new(cfg)
    }

    #[test]
    fn password_hash_and_verify_round_trip() {
        let auth = service(false, false);
        let hash = auth.hash_password("correct-horse-battery-staple").unwrap();
        assert!(auth
            .verify_password("correct-horse-battery-staple", &hash)
            .unwrap());
        assert!(!auth.verify_password("wrong-password", &hash).unwrap());
        assert!(!auth.verify_password("anything", "").unwrap());
    }

    #[test]
    fn eddsa_jwt_jwks_and_algorithm_confusion_protection() {
        let auth = ed25519_service();
        assert_eq!(auth.jwt_algorithm(), JwtAlgorithm::EdDsa);
        let jwks = auth.jwks();
        let keys = jwks["keys"].as_array().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0]["kty"], "OKP");
        assert_eq!(keys[0]["crv"], "Ed25519");
        assert_eq!(keys[0]["alg"], "EdDSA");

        let ctx = AuthContext {
            tenant_id: Uuid::new_v4(),
            tenant_slug: "acme".to_string(),
            user_id: Some(Uuid::new_v4()),
            email: Some("sso@acme.test".to_string()),
            role: Role::Admin,
            is_demo_readonly: false,
            credential: Credential::Anonymous,
        };
        let token = auth.issue_jwt(&ctx).unwrap();
        let decoded = auth.verify_jwt(&token).unwrap();
        assert_eq!(decoded.tenant_id, ctx.tenant_id);
        assert_eq!(decoded.role, Role::Admin);

        // An HS256 token must be rejected by an EdDSA verifier.
        let hs_token = service(false, false).issue_jwt(&ctx).unwrap();
        assert!(auth.verify_jwt(&hs_token).is_err());
    }

    #[test]
    fn rs256_jwt_and_jwks_round_trip() {
        use pkcs8::{EncodePrivateKey, LineEnding};
        let rsa_key = rsa::PrivateKey::new(&mut rand_010::rng(), 2048).unwrap();
        let pem = rsa_key.to_pkcs8_pem(LineEnding::LF).unwrap();
        let key = JwtSigningKey::from_rsa_pem(&pem, Some("rsa-test-1".to_string())).unwrap();
        let jwks = key.jwks();
        assert_eq!(jwks["keys"][0]["kty"], "RSA");
        assert_eq!(jwks["keys"][0]["alg"], "RS256");
        assert_eq!(jwks["keys"][0]["kid"], "rsa-test-1");

        let ctx = AuthContext {
            tenant_id: Uuid::new_v4(),
            tenant_slug: "rsa-org".to_string(),
            user_id: Some(Uuid::new_v4()),
            email: None,
            role: Role::Operator,
            is_demo_readonly: false,
            credential: Credential::Anonymous,
        };
        let token = key.issue_token(&ctx, 3600).unwrap();
        let decoded = key.verify_token(&token).unwrap();
        assert_eq!(decoded.tenant_slug, "rsa-org");
    }

    /// Published key ids and JWK values must not change between `rsa` versions.
    /// The expected values were computed with OpenSSL.
    #[test]
    fn rsa_jwk_and_derived_kid_are_stable() {
        let pem = std::fs::read_to_string("../../testdata/weak.key").unwrap();
        let jwks = JwtSigningKey::from_rsa_pem(&pem, None).unwrap().jwks();
        assert_eq!(jwks["keys"][0]["kid"], "ebd63bcc4d8b7d74");
        assert_eq!(jwks["keys"][0]["e"], "AQAB");
        assert_eq!(
            jwks["keys"][0]["n"],
            concat!(
                "v2sDixKLgyHuXyA-8itKb4G-8oud20yJjhRyUvFWwD9pCORG_vIasyeAgObmS1cmCpBGaQ9H",
                "I5Wqj6jEGUsQJjVdzuXsT6N3aEMCmh8TmZmNxLDoHVcQDoReIJlSndWWQVjgP8IOqVz2dt8f",
                "dk9TxJkLgi-2q4rrEAXK5WGG6OE"
            )
        );
    }

    #[test]
    fn pkce_s256_matches_rfc7636_vector() {
        let pkce =
            PkceChallenge::from_verifier("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".to_string());
        assert_eq!(
            pkce.code_challenge,
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn oidc_id_token_verification_enforces_issuer_nonce_and_asymmetric_alg() {
        use ed25519_dalek::SigningKey;
        use pkcs8::{EncodePrivateKey, LineEnding};
        let signing = SigningKey::generate(&mut rand_010::rng());
        let pem = signing.to_pkcs8_pem(LineEnding::LF).unwrap();
        let key = JwtSigningKey::from_ed25519_pem(&pem, Some("idp-1".to_string())).unwrap();
        let jwks: JwkSet = serde_json::from_value(key.jwks()).unwrap();

        let cfg = OidcConfig {
            issuer_url: "https://idp.example.com".to_string(),
            client_id: "vanta-cip".to_string(),
            client_secret: None,
            redirect_uri: "https://cip.example.com/callback".to_string(),
            scopes: "openid email profile".to_string(),
            default_role: Role::Viewer,
            auto_join_tenant: None,
            allowed_domains: vec!["example.com".to_string()],
        };

        let now = chrono::Utc::now().timestamp() as usize;
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
        header.kid = Some("idp-1".to_string());
        let claims = serde_json::json!({
            "iss": "https://idp.example.com",
            "aud": "vanta-cip",
            "sub": "user-123",
            "nonce": "nonce-abc",
            "email": "Alice@Example.com",
            "email_verified": true,
            "name": "Alice",
            "exp": now + 300,
        });
        let id_token = jsonwebtoken::encode(
            &header,
            &claims,
            &jsonwebtoken::EncodingKey::from_ed_pem(pem.as_bytes()).unwrap(),
        )
        .unwrap();

        let verified = verify_id_token_with_jwks(&id_token, &jwks, &cfg, "nonce-abc").unwrap();
        assert_eq!(verified.subject, "user-123");
        assert_eq!(verified.email.as_deref(), Some("alice@example.com"));

        // A token without one of these claims must not skip its check, and an
        // allowed domain counts only if the provider verified the address.
        let sign = |claims: &serde_json::Value| {
            let key = jsonwebtoken::EncodingKey::from_ed_pem(pem.as_bytes()).unwrap();
            jsonwebtoken::encode(&header, claims, &key).unwrap()
        };
        for claim in ["aud", "iss", "exp", "email_verified", "email"] {
            let mut without = claims.clone();
            without.as_object_mut().unwrap().remove(claim);
            let token = sign(&without);
            let result = verify_id_token_with_jwks(&token, &jwks, &cfg, "nonce-abc");
            assert!(result.is_err(), "{claim}");
        }
        let any_domain = OidcConfig {
            allowed_domains: Vec::new(),
            ..cfg.clone()
        };
        for (sent, verified) in [
            (serde_json::json!(true), true),
            (serde_json::json!("true"), true),
            (serde_json::json!(false), false),
            (serde_json::json!("false"), false),
            (serde_json::json!(1), false),
            (serde_json::Value::Null, false),
        ] {
            let mut claims = claims.clone();
            claims["email_verified"] = sent.clone();
            let token = sign(&claims);
            let result = verify_id_token_with_jwks(&token, &jwks, &any_domain, "nonce-abc");
            assert_eq!(result.unwrap().email_verified, verified, "{sent}");
            let result = verify_id_token_with_jwks(&token, &jwks, &cfg, "nonce-abc");
            assert_eq!(result.is_ok(), verified, "{sent}");
        }

        // Wrong nonce rejected.
        assert!(verify_id_token_with_jwks(&id_token, &jwks, &cfg, "wrong").is_err());

        // Symmetric HS256 token rejected even if signed with something.
        let hs_token = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            &claims,
            &jsonwebtoken::EncodingKey::from_secret(b"secret"),
        )
        .unwrap();
        assert!(verify_id_token_with_jwks(&hs_token, &jwks, &cfg, "nonce-abc").is_err());
    }

    #[tokio::test]
    async fn passkey_es256_and_eddsa_round_trip_and_clone_detection() {
        use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
        use p256::ecdsa::{Signature as P256Sig, SigningKey as P256SigningKey};
        use p256::elliptic_curve::Generate;

        let config = PasskeyConfig {
            rp_id: "cip.example.com".to_string(),
            rp_name: "Vanta CIP".to_string(),
            rp_origin: "https://cip.example.com".to_string(),
            require_user_verification: true,
        };
        let svc = PasskeyService::new(config, &JwtSigningKey::generate_ed25519().unwrap());
        let store = MemoryStore::new();
        let user_id = Uuid::new_v4();

        // Build attestation + assertion helper.
        let build_attestation = |cred_id: &[u8], cose_bytes: &[u8], sign_count: u32| {
            let mut auth_data = Vec::new();
            auth_data.extend_from_slice(&Sha256::digest(b"cip.example.com"));
            auth_data.push(0x01 | 0x04 | 0x40); // UP | UV | AT
            auth_data.extend_from_slice(&sign_count.to_be_bytes());
            auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
            auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
            auth_data.extend_from_slice(cred_id);
            auth_data.extend_from_slice(cose_bytes);
            let att_obj = ciborium::Value::Map(vec![(
                ciborium::Value::Text("authData".to_string()),
                ciborium::Value::Bytes(auth_data),
            )]);
            let mut att_bytes = Vec::new();
            ciborium::into_writer(&att_obj, &mut att_bytes).unwrap();
            URL_SAFE_NO_PAD.encode(att_bytes)
        };

        // --- ES256 (P-256) ---
        let p256_sk = P256SigningKey::generate_from_rng(&mut rand_010::rng());
        let point = p256_sk.verifying_key().to_sec1_point(false);
        let mut es256_cose = Vec::new();
        let es256_map = ciborium::Value::Map(vec![
            (1.into(), 2.into()),
            (3.into(), (COSE_ALG_ES256).into()),
            ((-1).into(), 1.into()),
            (
                (-2).into(),
                ciborium::Value::Bytes(point.x().unwrap().to_vec()),
            ),
            (
                (-3).into(),
                ciborium::Value::Bytes(point.y().unwrap().to_vec()),
            ),
        ]);
        ciborium::into_writer(&es256_map, &mut es256_cose).unwrap();

        let reg = svc
            .begin_registration(user_id, "a@example.com", "Alice", &[])
            .unwrap();
        let cdj_reg = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "type": "webauthn.create",
                "challenge": reg.challenge,
                "origin": "https://cip.example.com"
            }))
            .unwrap(),
        );
        let cred_id = b"es256-cred-1".to_vec();
        let stored_input = svc
            .finish_registration(
                &store,
                user_id,
                &PasskeyRegistrationResponse {
                    challenge_id: reg.challenge_id,
                    client_data_json: cdj_reg,
                    attestation_object: build_attestation(&cred_id, &es256_cose, 1),
                    label: Some("YubiKey".to_string()),
                    transports: vec!["usb".to_string()],
                },
            )
            .await
            .unwrap();
        let stored = store.create_passkey(stored_input).await.unwrap();

        let auth_ch = svc
            .begin_authentication(std::slice::from_ref(&cred_id))
            .unwrap();
        let cdj_bytes = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.get",
            "challenge": auth_ch.challenge,
            "origin": "https://cip.example.com"
        }))
        .unwrap();
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(b"cip.example.com"));
        auth_data.push(0x01 | 0x04);
        auth_data.extend_from_slice(&2u32.to_be_bytes());
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&cdj_bytes));
        let sig: P256Sig = p256_sk.sign(&signed);
        let new_count = svc
            .finish_authentication(
                &store,
                &PasskeyAuthResponse {
                    challenge_id: auth_ch.challenge_id,
                    credential_id: URL_SAFE_NO_PAD.encode(&cred_id),
                    client_data_json: URL_SAFE_NO_PAD.encode(&cdj_bytes),
                    authenticator_data: URL_SAFE_NO_PAD.encode(&auth_data),
                    signature: URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()),
                    tenant_slug: None,
                },
                &stored,
            )
            .await
            .unwrap();
        assert_eq!(new_count, 2);

        // Cloned sign count (<= stored.sign_count == 1) must be rejected.
        let auth_ch2 = svc
            .begin_authentication(std::slice::from_ref(&cred_id))
            .unwrap();
        let cdj_bytes2 = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.get",
            "challenge": auth_ch2.challenge,
            "origin": "https://cip.example.com"
        }))
        .unwrap();
        let mut auth_data2 = Vec::new();
        auth_data2.extend_from_slice(&Sha256::digest(b"cip.example.com"));
        auth_data2.push(0x01 | 0x04);
        auth_data2.extend_from_slice(&1u32.to_be_bytes());
        let mut signed2 = auth_data2.clone();
        signed2.extend_from_slice(&Sha256::digest(&cdj_bytes2));
        let sig2: P256Sig = p256_sk.sign(&signed2);
        assert!(svc
            .finish_authentication(
                &store,
                &PasskeyAuthResponse {
                    challenge_id: auth_ch2.challenge_id,
                    credential_id: URL_SAFE_NO_PAD.encode(&cred_id),
                    client_data_json: URL_SAFE_NO_PAD.encode(&cdj_bytes2),
                    authenticator_data: URL_SAFE_NO_PAD.encode(&auth_data2),
                    signature: URL_SAFE_NO_PAD.encode(sig2.to_der().as_bytes()),
                    tenant_slug: None,
                },
                &stored,
            )
            .await
            .is_err());

        // --- EdDSA (Ed25519) ---
        let ed_sk = EdSigningKey::generate(&mut rand_010::rng());
        let mut ed_cose = Vec::new();
        let ed_map = ciborium::Value::Map(vec![
            (1.into(), 1.into()),
            (3.into(), (COSE_ALG_EDDSA).into()),
            ((-1).into(), 6.into()),
            (
                (-2).into(),
                ciborium::Value::Bytes(ed_sk.verifying_key().to_bytes().to_vec()),
            ),
        ]);
        ciborium::into_writer(&ed_map, &mut ed_cose).unwrap();

        let reg_ed = svc
            .begin_registration(user_id, "a@example.com", "Alice", &[])
            .unwrap();
        let cdj_ed = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "type": "webauthn.create",
                "challenge": reg_ed.challenge,
                "origin": "https://cip.example.com"
            }))
            .unwrap(),
        );
        let ed_cred_id = b"ed25519-cred-1".to_vec();
        let ed_in = svc
            .finish_registration(
                &store,
                user_id,
                &PasskeyRegistrationResponse {
                    challenge_id: reg_ed.challenge_id,
                    client_data_json: cdj_ed,
                    attestation_object: build_attestation(&ed_cred_id, &ed_cose, 0),
                    label: Some("Platform Key".to_string()),
                    transports: vec![],
                },
            )
            .await
            .unwrap();
        let ed_stored = store.create_passkey(ed_in).await.unwrap();
        let auth_ed = svc
            .begin_authentication(std::slice::from_ref(&ed_cred_id))
            .unwrap();
        // Logins that others start and abandon do not get in the way.
        for _ in 0..10_000 {
            svc.begin_authentication(&[]).unwrap();
        }
        let cdj_ed_auth = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.get",
            "challenge": auth_ed.challenge,
            "origin": "https://cip.example.com"
        }))
        .unwrap();
        let mut ad_ed = Vec::new();
        ad_ed.extend_from_slice(&Sha256::digest(b"cip.example.com"));
        ad_ed.push(0x01 | 0x04);
        ad_ed.extend_from_slice(&0u32.to_be_bytes());
        let mut signed_ed = ad_ed.clone();
        signed_ed.extend_from_slice(&Sha256::digest(&cdj_ed_auth));
        let sig_ed = ed_sk.sign(&signed_ed);
        let mut response = PasskeyAuthResponse {
            challenge_id: auth_ed.challenge_id,
            credential_id: URL_SAFE_NO_PAD.encode(&ed_cred_id),
            client_data_json: URL_SAFE_NO_PAD.encode(&cdj_ed_auth),
            authenticator_data: URL_SAFE_NO_PAD.encode(&ad_ed),
            signature: URL_SAFE_NO_PAD.encode(sig_ed.to_bytes()),
            tenant_slug: None,
        };
        assert_eq!(
            svc.finish_authentication(&store, &response, &ed_stored)
                .await
                .unwrap(),
            0
        );
        // This authenticator does not count, so only the challenge stops a replay.
        assert!(svc
            .finish_authentication(&store, &response, &ed_stored)
            .await
            .is_err());
        // The signature is for that challenge, not for another valid one.
        response.challenge_id = svc.begin_authentication(&[]).unwrap().challenge_id;
        assert!(svc
            .finish_authentication(&store, &response, &ed_stored)
            .await
            .is_err());
    }

    #[test]
    fn jwt_round_trip_and_role_checks() {
        let auth = service(false, false);
        let ctx = AuthContext {
            tenant_id: Uuid::new_v4(),
            tenant_slug: "acme".to_string(),
            user_id: Some(Uuid::new_v4()),
            email: Some("ops@acme.test".to_string()),
            role: Role::Operator,
            is_demo_readonly: false,
            credential: Credential::Anonymous,
        };
        let token = auth.issue_jwt(&ctx).unwrap();
        let decoded = auth.verify_jwt(&token).unwrap();
        assert_eq!(decoded.tenant_id, ctx.tenant_id);
        assert_eq!(decoded.role, Role::Operator);
        let may = |action| authorize(&decoded, action, &Resource::own(&decoded, action));
        assert!(may(Action::ReadInventory).is_ok());
        assert!(may(Action::RunScan).is_ok());
        assert!(matches!(
            may(Action::ListWebhooks),
            Err(AuthError::Forbidden(_))
        ));
    }

    #[test]
    fn config_requires_a_private_jwt_secret() {
        let config = |vars: &[(&str, &str)]| {
            AuthConfig::from_lookup(|key| {
                vars.iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| v.to_string())
            })
        };
        assert!(config(&[]).is_err());
        assert!(config(&[("CIP_JWT_SECRET", "  ")]).is_err());
        assert!(config(&[("CIP_DEV_AUTH_DISABLED", "true")]).is_err());
        for published in PUBLISHED_JWT_SECRETS {
            assert!(
                config(&[("CIP_JWT_SECRET", published), ("CIP_DEV_MODE", "true")]).is_err(),
                "{published}"
            );
        }

        let set = config(&[("CIP_JWT_SECRET", "private-value")]).unwrap();
        assert_eq!(set.jwt_secret, "private-value");

        // Dev mode yields a fresh ephemeral Ed25519 key pair (no shared secret).
        let dev = config(&[("CIP_DEV_MODE", "true")]).unwrap();
        assert_eq!(dev.jwt_key.unwrap().algorithm(), JwtAlgorithm::EdDsa);
    }

    #[test]
    fn oidc_config_is_checked_at_startup() {
        let config = |role: &'static str, tenant: &'static str| {
            OidcConfig::from_lookup(|key| {
                let value = match key {
                    "CIP_OIDC_ISSUER_URL" => "https://idp.example.com/",
                    "CIP_OIDC_CLIENT_ID" => "cip",
                    "CIP_OIDC_REDIRECT_URI" => "https://cip.example.com/callback",
                    "CIP_OIDC_DEFAULT_ROLE" => role,
                    "CIP_OIDC_AUTO_JOIN_TENANT" => tenant,
                    _ => return None,
                };
                Some(value.to_string())
            })
            .map(Option::unwrap)
        };
        let set = config("Operator", " Corp ").unwrap();
        assert_eq!(set.issuer_url, "https://idp.example.com/");
        assert_eq!(set.default_role, Role::Operator);
        assert_eq!(set.auto_join_tenant.as_deref(), Some("corp"));
        // Docker Compose passes unset variables as empty ones.
        let unset = config("", "").unwrap();
        assert_eq!(unset.default_role, Role::Viewer);
        assert_eq!(unset.auto_join_tenant, None);
        let err = config("operators", "").unwrap_err();
        assert!(err.contains("CIP_OIDC_DEFAULT_ROLE"), "{err}");
    }

    #[tokio::test]
    async fn jwt_uses_current_membership_instead_of_claims() {
        let store = MemoryStore::new();
        let auth = ed25519_service();
        let tenant = store.create_tenant("acme", "Acme", false).await.unwrap();
        let user = store
            .create_user("ops@acme.test", "hash", "Ops")
            .await
            .unwrap();
        let (session, _) = auth
            .start_session(&store, user.id, tenant.id, AuthMethod::Password)
            .await
            .unwrap();
        let token = auth
            .issue_jwt(&AuthContext {
                tenant_id: tenant.id,
                tenant_slug: tenant.slug.clone(),
                user_id: Some(user.id),
                email: Some(user.email.clone()),
                role: Role::Admin,
                is_demo_readonly: false,
                credential: Credential::Session(session),
            })
            .unwrap();
        let bearer = format!("Bearer {token}");

        // A valid signature is not enough once the membership is gone.
        assert!(matches!(
            auth.authenticate_headers(&store, Some(&bearer), None, true)
                .await,
            Err(AuthError::Unauthorized(_))
        ));

        store
            .upsert_membership(tenant.id, user.id, Role::Viewer)
            .await
            .unwrap();
        let ctx = auth
            .authenticate_headers(&store, Some(&bearer), None, true)
            .await
            .unwrap();
        assert_eq!(ctx.role, Role::Viewer);
        assert_eq!(ctx.session().unwrap().method, AuthMethod::Password);

        // Nor once the session has ended.
        assert!(store.delete_session(session.id).await.unwrap());
        assert!(matches!(
            auth.authenticate_headers(&store, Some(&bearer), None, true)
                .await,
            Err(AuthError::Unauthorized(_))
        ));
    }

    #[tokio::test]
    async fn a_token_without_a_session_is_refused() {
        let store = MemoryStore::new();
        let auth = ed25519_service();
        let tenant = store.create_tenant("acme", "A", false).await.unwrap();
        let user = store.create_user("a@acme.test", "h", "A").await.unwrap();
        store
            .upsert_membership(tenant.id, user.id, Role::Admin)
            .await
            .unwrap();
        // What earlier versions issued.
        let old = AuthContext {
            tenant_id: tenant.id,
            tenant_slug: tenant.slug,
            user_id: Some(user.id),
            email: None,
            role: Role::Admin,
            is_demo_readonly: false,
            credential: Credential::Anonymous,
        };
        let bearer = format!("Bearer {}", auth.issue_jwt(&old).unwrap());
        assert!(matches!(
            auth.authenticate_headers(&store, Some(&bearer), None, true)
                .await,
            Err(AuthError::Unauthorized(_))
        ));
    }

    #[tokio::test]
    async fn a_session_cookie_follows_the_membership() {
        let store = MemoryStore::new();
        let auth = ed25519_service();
        let tenant = store.create_tenant("acme", "A", false).await.unwrap();
        let user = store.create_user("a@acme.test", "h", "A").await.unwrap();
        let (session, secret) = auth
            .start_session(&store, user.id, tenant.id, AuthMethod::Passkey)
            .await
            .unwrap();
        let context = || async { auth.authenticate_session(&store, &secret).await.unwrap() };
        assert!(context().await.is_none(), "not a member");
        for role in [Role::Admin, Role::Viewer] {
            store
                .upsert_membership(tenant.id, user.id, role)
                .await
                .unwrap();
            let ctx = context().await.unwrap();
            assert_eq!((ctx.role, ctx.user_id), (role, Some(user.id)));
            assert_eq!(ctx.credential, Credential::Session(session));
        }
        assert!(auth
            .authenticate_session(&store, "guess")
            .await
            .unwrap()
            .is_none());
        store.delete_session(session.id).await.unwrap();
        assert!(context().await.is_none(), "signed out");
    }

    #[tokio::test]
    async fn api_key_auth_and_public_demo_readonly_work() {
        let store = MemoryStore::new();
        let demo = store.ensure_demo_tenant().await.unwrap();
        let auth = service(true, false);

        // Unauthenticated in public_demo_mode -> Viewer + demo readonly
        let demo_ctx = auth
            .authenticate_headers(&store, None, None, true)
            .await
            .unwrap();
        assert_eq!(demo_ctx.tenant_id, demo.id);
        assert_eq!(demo_ctx.role, Role::Viewer);
        assert!(matches!(
            authorize(
                &demo_ctx,
                Action::RunScan,
                &Resource::own(&demo_ctx, Action::RunScan)
            ),
            Err(AuthError::DemoReadOnly)
        ));

        // API key auth -> scoped tenant + role + write allowed
        let tenant = store.create_tenant("sec", "Sec", false).await.unwrap();
        let (plaintext, prefix, key_hash) = AuthService::generate_api_key();
        store
            .create_api_key(tenant.id, "ci", &prefix, &key_hash, Role::Admin)
            .await
            .unwrap();
        let key_ctx = auth
            .authenticate_headers(&store, None, Some(&plaintext), true)
            .await
            .unwrap();
        assert_eq!(key_ctx.tenant_id, tenant.id);
        assert_eq!(key_ctx.role, Role::Admin);
        assert!(!key_ctx.is_demo_readonly);
    }
}
