//! Handlers for JWKS publication, auth provider discovery, OIDC/OAuth2 SSO
//! (PKCE S256 + JWKS), and WebAuthn/FIDO2 Passkey registration & sign-in.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use cip_auth::{
    decode_b64url, Action, AuthContext, AuthError, OidcAuthStart, OidcCaller, PasskeyAuthResponse,
    PasskeyRegistrationResponse,
};
use cip_storage::{AuthMethod, StorageError, Tenant, User};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::session::{
    read_cookie, select_membership, set_cookie, sign_in, wants_cookie, LOGIN_COOKIE,
    LOGIN_COOKIE_SECS,
};
use crate::{authorize, map_storage_error, AppState};

pub async fn jwks_handler(State(state): State<AppState>) -> Response {
    (StatusCode::OK, Json(state.auth.jwks())).into_response()
}

pub async fn auth_providers_handler(State(state): State<AppState>) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "jwt_algorithm": state.auth.jwt_algorithm().as_str(),
            "password_enabled": true,
            "oidc_enabled": state.auth.oidc().is_some(),
            "passkey_enabled": state.auth.passkeys().is_some(),
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct OidcStartQuery {
    #[serde(default)]
    pub tenant_slug: Option<String>,
}

pub async fn oidc_start_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<OidcStartQuery>,
) -> Response {
    let Some(oidc) = state.auth.oidc() else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({ "error": "OIDC SSO is not configured" })),
        )
            .into_response();
    };
    let cookie = login_cookie(&state, &headers);
    let start = oidc.start_login(query.tenant_slug, caller(&headers, cookie.as_deref()));
    answer_start(&state, start.await, cookie.as_deref())
}

/// The value that ties an SSO login to this browser: the one it already has, so
/// that logins in several tabs do not disturb each other, or a new one.
fn login_cookie(state: &AppState, headers: &HeaderMap) -> Option<String> {
    wants_cookie(headers).then(|| {
        read_cookie(state, headers, LOGIN_COOKIE)
            .unwrap_or_else(|| format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()))
    })
}

fn caller<'a>(headers: &HeaderMap, cookie: Option<&'a str>) -> OidcCaller<'a> {
    if wants_cookie(headers) {
        OidcCaller::Browser(cookie)
    } else {
        OidcCaller::Script
    }
}

fn answer_start(
    state: &AppState,
    start: Result<OidcAuthStart, AuthError>,
    cookie: Option<&str>,
) -> Response {
    let start = match start {
        Ok(start) => start,
        Err(e) => return e.into_response(),
    };
    let mut response = (StatusCode::OK, Json(start)).into_response();
    if let Some(cookie) = cookie {
        set_cookie(
            state,
            &mut response,
            LOGIN_COOKIE,
            cookie,
            LOGIN_COOKIE_SECS,
        );
    }
    response
}

/// Starts linking an SSO identity to the signed-in user, who must also send the
/// callback.
pub async fn oidc_link_start_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let Some(oidc) = state.auth.oidc() else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({ "error": "OIDC SSO is not configured" })),
        )
            .into_response();
    };
    let user_id = match account_owner(&state, &headers, Action::LinkSsoIdentity).await {
        Ok((id, _)) => id,
        Err(e) => return e.into_response(),
    };
    let cookie = login_cookie(&state, &headers);
    let start = oidc.start_link(user_id, caller(&headers, cookie.as_deref()));
    answer_start(&state, start.await, cookie.as_deref())
}

/// The user who wants to change how they sign in, if the policies let them.
async fn account_owner(
    state: &AppState,
    headers: &HeaderMap,
    action: Action,
) -> Result<(Uuid, AuthContext), AuthError> {
    let ctx = authorize(state, headers, action).await?;
    let user_id = ctx
        .user_id
        .ok_or_else(|| AuthError::Forbidden("user session required".to_string()))?;
    Ok((user_id, ctx))
}

#[derive(Deserialize)]
pub struct OidcCallbackRequest {
    pub code: String,
    pub state: String,
}

pub async fn oidc_callback_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<OidcCallbackRequest>,
) -> Response {
    let Some(oidc) = state.auth.oidc() else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({ "error": "OIDC SSO is not configured" })),
        )
            .into_response();
    };
    let link_to = match oidc.is_link_state(&req.state) {
        Ok(false) => None,
        // Asked again: the login may have become too old since the start.
        Ok(true) => match account_owner(&state, &headers, Action::LinkSsoIdentity).await {
            Ok((id, _)) => Some(id),
            Err(e) => return e.into_response(),
        },
        Err(e) => return e.into_response(),
    };
    let cookie = read_cookie(&state, &headers, LOGIN_COOKIE);
    let caller = caller(&headers, cookie.as_deref());
    let claims = match oidc
        .exchange_code(state.store.as_ref(), &req.code, &req.state, link_to, caller)
        .await
    {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Some(user_id) = link_to {
        return link_identity(&state, user_id, &claims).await;
    }
    let user = match resolve_oidc_user(&state, &claims).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    if let Err(e) = ensure_membership(&state, &user).await {
        return e;
    }
    let tenant = claims.tenant_slug.as_deref();
    sign_in(
        &state,
        &headers,
        StatusCode::OK,
        &user,
        tenant,
        AuthMethod::Oidc,
    )
    .await
}

fn refuse(status: StatusCode, error: &str) -> Response {
    (status, Json(json!({ "error": error }))).into_response()
}

async fn link_identity(
    state: &AppState,
    user_id: Uuid,
    claims: &cip_auth::OidcIdentityClaims,
) -> Response {
    let linked = match find_linked_user(state, claims).await {
        Ok(Some(user)) => Ok(user.id),
        Ok(None) => state
            .store
            .link_oidc_identity(
                user_id,
                &claims.issuer,
                &claims.subject,
                claims.email.as_deref(),
            )
            .await
            .map(|identity| identity.user_id),
        Err(e) => return e,
    };
    match linked {
        Ok(id) if id == user_id => (
            StatusCode::OK,
            Json(json!({ "linked": true, "issuer": claims.issuer, "email": claims.email })),
        )
            .into_response(),
        Ok(_) | Err(StorageError::Conflict(_)) => refuse(
            StatusCode::CONFLICT,
            "this SSO identity is already linked to an account",
        ),
        Err(e) => map_storage_error(e),
    }
}

async fn find_linked_user(
    state: &AppState,
    claims: &cip_auth::OidcIdentityClaims,
) -> Result<Option<User>, Response> {
    let identity = state
        .store
        .find_oidc_identity(&claims.issuer, &claims.subject)
        .await
        .map_err(map_storage_error)?;
    match identity {
        Some(identity) => state
            .store
            .find_user_by_id(identity.user_id)
            .await
            .map_err(map_storage_error),
        None => Ok(None),
    }
}

/// The user a login belongs to. An unknown identity gets a new account, but never
/// one that somebody can already sign in to: registration does not verify email
/// addresses, so that may be someone who only typed in this one.
async fn resolve_oidc_user(
    state: &AppState,
    claims: &cip_auth::OidcIdentityClaims,
) -> Result<User, Response> {
    if let Some(user) = find_linked_user(state, claims).await? {
        return Ok(user);
    }
    let email = claims
        .email
        .as_deref()
        .filter(|_| claims.email_verified)
        .ok_or_else(|| {
            refuse(
                StatusCode::FORBIDDEN,
                "the login provider did not confirm your email address (email_verified), which \
                 the first SSO login needs; if you already have an account, sign in to it and \
                 link your SSO identity there",
            )
        })?;
    let email_taken = || {
        refuse(
            StatusCode::CONFLICT,
            "an account with this email address already exists; sign in to it the way you did \
             before and link your SSO identity there, or ask an administrator if it is not yours",
        )
    };

    // Without a tenant to join, an account would be useless, and would keep its
    // owner from registering with the same address.
    let existing = state
        .store
        .find_user_by_email(email)
        .await
        .map_err(map_storage_error)?;
    if let Some(user) = &existing {
        if !user.password_hash.is_empty() {
            return Err(email_taken());
        }
        tenant_to_join(state, Some(user)).await?;
    } else {
        tenant_to_join(state, None).await?;
    }

    let display = claims.name.as_deref().unwrap_or(email);
    match state
        .store
        .create_or_claim_sso_user(&claims.issuer, &claims.subject, email, display)
        .await
    {
        Ok(user) => Ok(user),
        // Perhaps a login of the same user at the same time was faster.
        Err(StorageError::Conflict(_)) => find_linked_user(state, claims)
            .await?
            .ok_or_else(email_taken),
        Err(e) => Err(map_storage_error(e)),
    }
}

/// The tenant that `user` joins, if they have none yet. `tenant_slug` in a request
/// has no part in this: it only chooses among existing memberships.
async fn tenant_to_join(state: &AppState, user: Option<&User>) -> Result<Option<Tenant>, Response> {
    if let Some(user) = user {
        let memberships = state
            .store
            .list_memberships_for_user(user.id)
            .await
            .map_err(map_storage_error)?;
        if !memberships.is_empty() {
            return Ok(None);
        }
    }
    let no_tenant = || {
        refuse(
            StatusCode::FORBIDDEN,
            "you are not a member of any tenant, and SSO does not add you to one here; ask an \
             administrator (CIP_OIDC_AUTO_JOIN_TENANT)",
        )
    };
    let slug = state
        .auth
        .oidc()
        .and_then(|o| o.config().auto_join_tenant.as_deref())
        .ok_or_else(no_tenant)?;
    let tenant = state
        .store
        .get_tenant_by_slug(slug)
        .await
        .map_err(map_storage_error)?;
    if tenant.is_none() {
        tracing::error!(
            "CIP_OIDC_AUTO_JOIN_TENANT names the tenant '{slug}', which does not exist"
        );
    }
    tenant.map(Some).ok_or_else(no_tenant)
}

async fn ensure_membership(state: &AppState, user: &User) -> Result<(), Response> {
    let Some(tenant) = tenant_to_join(state, Some(user)).await? else {
        return Ok(());
    };
    let Some(oidc) = state.auth.oidc() else {
        return Ok(());
    };
    state
        .store
        .upsert_membership(tenant.id, user.id, oidc.config().default_role)
        .await
        .map_err(map_storage_error)
}

pub async fn passkey_register_start_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let Some(passkeys) = state.auth.passkeys() else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({ "error": "Passkeys are not configured" })),
        )
            .into_response();
    };
    let (user_id, ctx) = match account_owner(&state, &headers, Action::RegisterPasskey).await {
        Ok(owner) => owner,
        Err(e) => return e.into_response(),
    };
    let existing = match state.store.list_passkeys_for_user(user_id).await {
        Ok(list) => list,
        Err(e) => return map_storage_error(e),
    };
    let exclude_ids: Vec<Vec<u8>> = existing.into_iter().map(|p| p.credential_id).collect();
    let email = ctx.email.as_deref().unwrap_or("user");
    match passkeys.begin_registration(user_id, email, email, &exclude_ids) {
        Ok(ch) => (StatusCode::OK, Json(ch)).into_response(),
        Err(e) => e.into_response(),
    }
}

pub async fn passkey_register_finish_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PasskeyRegistrationResponse>,
) -> Response {
    let Some(passkeys) = state.auth.passkeys() else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({ "error": "Passkeys are not configured" })),
        )
            .into_response();
    };
    let user_id = match account_owner(&state, &headers, Action::RegisterPasskey).await {
        Ok((id, _)) => id,
        Err(e) => return e.into_response(),
    };
    let input = match passkeys
        .finish_registration(state.store.as_ref(), user_id, &req)
        .await
    {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    match state.store.create_passkey(input).await {
        Ok(pk) => (
            StatusCode::CREATED,
            Json(json!({
                "id": pk.id,
                "label": pk.label,
                "algorithm": pk.algorithm,
                "created_at": pk.created_at,
            })),
        )
            .into_response(),
        Err(e) => map_storage_error(e),
    }
}

#[derive(Deserialize, Default)]
pub struct PasskeyLoginStartRequest {
    #[serde(default)]
    pub email: Option<String>,
}

pub async fn passkey_login_start_handler(
    State(state): State<AppState>,
    body: Option<Json<PasskeyLoginStartRequest>>,
) -> Response {
    let Some(passkeys) = state.auth.passkeys() else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({ "error": "Passkeys are not configured" })),
        )
            .into_response();
    };
    let mut allowed_ids = Vec::new();
    if let Some(email) = body
        .and_then(|Json(r)| r.email)
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty())
    {
        if let Ok(Some(user)) = state.store.find_user_by_email(&email).await {
            if let Ok(list) = state.store.list_passkeys_for_user(user.id).await {
                allowed_ids = list.into_iter().map(|p| p.credential_id).collect();
            }
        }
    }
    match passkeys.begin_authentication(&allowed_ids) {
        Ok(ch) => (StatusCode::OK, Json(ch)).into_response(),
        Err(e) => e.into_response(),
    }
}

pub async fn passkey_login_finish_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PasskeyAuthResponse>,
) -> Response {
    let Some(passkeys) = state.auth.passkeys() else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({ "error": "Passkeys are not configured" })),
        )
            .into_response();
    };
    let cred_id = match decode_b64url(&req.credential_id, "credential_id") {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    let stored = match state.store.find_passkey_by_credential_id(&cred_id).await {
        Ok(Some(p)) => p,
        Ok(None) => {
            return AuthError::Unauthorized("unknown passkey credential".to_string())
                .into_response()
        }
        Err(e) => return map_storage_error(e),
    };
    let store = state.store.as_ref();
    if let Err(e) = passkeys.finish_authentication(store, &req, &stored).await {
        return e.into_response();
    }
    let user = match state.store.find_user_by_id(stored.user_id).await {
        Ok(Some(u)) => u,
        Ok(None) => return AuthError::Unauthorized("user not found".to_string()).into_response(),
        Err(e) => return map_storage_error(e),
    };
    let tenant = req.tenant_slug.as_deref();
    sign_in(
        &state,
        &headers,
        StatusCode::OK,
        &user,
        tenant,
        AuthMethod::Passkey,
    )
    .await
}

pub async fn list_passkeys_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user_id = match account_owner(&state, &headers, Action::ListPasskeys).await {
        Ok((id, _)) => id,
        Err(e) => return e.into_response(),
    };
    match state.store.list_passkeys_for_user(user_id).await {
        Ok(list) => {
            let items: Vec<Value> = list
                .into_iter()
                .map(|p| {
                    json!({
                        "id": p.id,
                        "label": p.label,
                        "algorithm": p.algorithm,
                        "sign_count": p.sign_count,
                        "transports": p.transports,
                        "created_at": p.created_at,
                        "last_used_at": p.last_used_at,
                    })
                })
                .collect();
            (StatusCode::OK, Json(json!({ "passkeys": items }))).into_response()
        }
        Err(e) => map_storage_error(e),
    }
}

pub async fn delete_passkey_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(passkey_id): Path<Uuid>,
) -> Response {
    let user_id = match account_owner(&state, &headers, Action::DeletePasskey).await {
        Ok((id, _)) => id,
        Err(e) => return e.into_response(),
    };
    match state.store.delete_passkey(user_id, passkey_id).await {
        Ok(true) => (StatusCode::OK, Json(json!({ "deleted": true }))).into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "passkey not found" })),
        )
            .into_response(),
        Err(e) => map_storage_error(e),
    }
}

pub async fn recovery_codes_status_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let user_id = match account_owner(&state, &headers, Action::ListRecoveryCodes).await {
        Ok((id, _)) => id,
        Err(e) => return e.into_response(),
    };
    match state.store.recovery_code_status(user_id).await {
        Ok(status) => (StatusCode::OK, Json(status)).into_response(),
        Err(e) => map_storage_error(e),
    }
}

pub async fn generate_recovery_codes_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let user_id = match account_owner(&state, &headers, Action::GenerateRecoveryCodes).await {
        Ok((id, _)) => id,
        Err(e) => return e.into_response(),
    };
    let (codes, hashes) = cip_auth::generate_recovery_codes(user_id);
    match state.store.replace_recovery_codes(user_id, &hashes).await {
        Ok(status) => (
            StatusCode::CREATED,
            Json(json!({
                "codes": codes,
                "total": status.total,
                "remaining": status.remaining,
                "created_at": status.created_at,
            })),
        )
            .into_response(),
        Err(e) => map_storage_error(e),
    }
}

#[derive(Deserialize)]
pub struct RecoveryLoginRequest {
    pub email: String,
    pub code: String,
    #[serde(default)]
    pub tenant_slug: Option<String>,
}

pub async fn recovery_login_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RecoveryLoginRequest>,
) -> Response {
    let invalid = || {
        AuthError::Unauthorized("invalid recovery code or organization".to_string()).into_response()
    };
    let user = match state.store.find_user_by_email(req.email.trim()).await {
        Ok(Some(u)) => u,
        Ok(None) => return invalid(),
        Err(e) => return map_storage_error(e),
    };
    let Some(code_hash) = cip_auth::hash_recovery_code(user.id, &req.code) else {
        return invalid();
    };
    // Before the code is used up. The answer does not say which of the two was wrong, as
    // only the holder of a code may learn who is in a tenant.
    match state.store.list_memberships_for_user(user.id).await {
        Ok(m) if select_membership(&m, req.tenant_slug.as_deref()).is_some() => {}
        Ok(_) => return invalid(),
        Err(e) => return map_storage_error(e),
    }
    match state.store.consume_recovery_code(user.id, &code_hash).await {
        Ok(true) => {}
        Ok(false) => return invalid(),
        Err(e) => return map_storage_error(e),
    }
    sign_in(
        &state,
        &headers,
        StatusCode::OK,
        &user,
        req.tenant_slug.as_deref(),
        AuthMethod::RecoveryCode,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_router;
    use crate::tests::test_state;
    use cip_auth::{AuthConfig, AuthService, JwtSigningKey, OidcConfig};
    use cip_storage::Role;
    use std::sync::{Arc, Mutex};

    // The example key of RFC 8410.
    const PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n-----END PRIVATE KEY-----\n";

    async fn serve(listener: tokio::net::TcpListener, app: axum::Router) {
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    }

    async fn listen() -> (tokio::net::TcpListener, String) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        (listener, url)
    }

    /// `cip-api` with a login provider that signs whatever `claims` hold.
    struct Sso {
        api: String,
        issuer: String,
        claims: Arc<Mutex<Value>>,
        jwks: Arc<Mutex<Value>>,
        state: AppState,
    }

    struct Setup {
        /// Added to the issuer by the provider and in `CIP_OIDC_ISSUER_URL`.
        issuer_slash: (&'static str, &'static str),
        auto_join: Option<&'static str>,
    }

    impl Default for Setup {
        fn default() -> Self {
            Self {
                issuer_slash: ("", ""),
                auto_join: Some("corp"),
            }
        }
    }

    async fn sso(setup: Setup) -> Sso {
        use axum::routing::{get, post};
        let (listener, base) = listen().await;
        let issuer = format!("{base}{}", setup.issuer_slash.0);
        let claims = Arc::new(Mutex::new(Value::Null));
        let key = JwtSigningKey::from_ed25519_pem(PEM, Some("k".into())).unwrap();
        let jwks = Arc::new(Mutex::new(key.jwks()));
        let discovery = json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{base}/auth"),
            "token_endpoint": format!("{base}/token"),
            "jwks_uri": format!("{base}/jwks"),
        });
        let (keys, signed) = (jwks.clone(), claims.clone());
        let provider = axum::Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || async move { Json(discovery) }),
            )
            .route(
                "/jwks",
                get(move || async move { Json(keys.lock().unwrap().clone()) }),
            )
            .route(
                "/token",
                post(move || async move {
                    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
                    header.kid = Some("k".into());
                    let key = jsonwebtoken::EncodingKey::from_ed_pem(PEM.as_bytes()).unwrap();
                    let claims = signed.lock().unwrap().clone();
                    let token = jsonwebtoken::encode(&header, &claims, &key).unwrap();
                    Json(json!({ "id_token": token, "access_token": "x" }))
                }),
            );
        serve(listener, provider).await;

        let mut config = AuthConfig::with_ed25519(3600, false, false).unwrap();
        config.oidc = Some(OidcConfig {
            issuer_url: format!("{base}{}", setup.issuer_slash.1),
            client_id: "cip".into(),
            client_secret: None,
            redirect_uri: "http://localhost/cb".into(),
            scopes: "openid email".into(),
            default_role: Role::Operator,
            auto_join_tenant: setup.auto_join.map(str::to_string),
            allowed_domains: Vec::new(),
        });
        config.passkey = Some(cip_auth::PasskeyConfig {
            rp_id: "localhost".into(),
            rp_name: "x".into(),
            rp_origin: "http://localhost".into(),
            require_user_verification: false,
        });
        let mut state = test_state(false, false).await;
        state.auth = Arc::new(AuthService::new(config));
        let (listener, api) = listen().await;
        serve(listener, build_router(state.clone())).await;
        let sso = Sso {
            api,
            issuer,
            claims,
            jwks,
            state,
        };
        let (status, _) = sso.register("corp", "admin@corp.test").await;
        assert_eq!(status, 201);
        sso
    }

    impl Sso {
        async fn send(
            &self,
            method: &str,
            path: &str,
            session: Option<&str>,
            body: Value,
        ) -> (u16, Value) {
            let method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
            let mut request = reqwest::Client::new()
                .request(method, format!("{}/api/v1/auth{path}", self.api))
                .json(&body);
            if let Some(token) = session {
                request = request.bearer_auth(token);
            }
            let response = request.send().await.unwrap();
            (response.status().as_u16(), response.json().await.unwrap())
        }

        async fn register(&self, slug: &str, email: &str) -> (u16, Value) {
            let body = json!({
                "tenant_name": slug, "tenant_slug": slug, "email": email, "password": "password1",
            });
            self.send("POST", "/register", None, body).await
        }

        /// Signs in at the provider as `subject`, for the flow in `start`.
        fn approve(&self, start: &Value, subject: &str, email: &str, verified: Value) -> Value {
            let url = reqwest::Url::parse(start["authorization_url"].as_str().unwrap()).unwrap();
            let (_, nonce) = url.query_pairs().find(|(k, _)| k == "nonce").unwrap();
            *self.claims.lock().unwrap() = json!({
                "iss": self.issuer, "aud": "cip", "sub": subject, "nonce": nonce, "email": email,
                "exp": chrono::Utc::now().timestamp() + 300, "email_verified": verified,
            });
            json!({ "code": "c", "state": start["state"] })
        }

        async fn login(&self, email: &str, verified: Value, query: &str) -> (u16, Value) {
            let path = format!("/oidc/start{query}");
            let (status, start) = self.send("GET", &path, None, Value::Null).await;
            assert_eq!(status, 200, "{start}");
            // The subject is the address, so each address is one identity.
            let callback = self.approve(&start, email, email, verified);
            self.send("POST", "/oidc/callback", None, callback).await
        }

        async fn user_exists(&self, email: &str) -> bool {
            let user = self.state.store.find_user_by_email(email).await.unwrap();
            user.is_some()
        }
    }

    fn token(body: &Value) -> &str {
        body["token"].as_str().unwrap()
    }

    #[tokio::test]
    async fn tenant_slug_never_grants_a_membership() {
        let sso = sso(Setup {
            auto_join: None,
            ..Setup::default()
        })
        .await;
        for query in ["?tenant_slug=corp", ""] {
            let (status, body) = sso.login("stranger@x.test", json!(true), query).await;
            assert_eq!(status, 403, "{body}");
            let error = body["error"].as_str().unwrap();
            assert!(error.contains("not a member of any tenant"), "{error}");
        }
        // Nothing is left behind that would block the address.
        assert!(!sso.user_exists("stranger@x.test").await);
        assert_eq!(sso.register("own", "stranger@x.test").await.0, 201);
    }

    #[tokio::test]
    async fn sso_users_without_a_tenant_join_the_configured_one() {
        let sso = sso(Setup::default()).await;
        sso.register("other", "admin@other.test").await;

        let (status, body) = sso.login("bob@corp.test", json!("true"), "").await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(
            (&body["tenant_slug"], &body["role"]),
            (&json!("corp"), &json!("operator"))
        );
        let (status, _) = sso
            .login("bob@corp.test", json!(true), "?tenant_slug=other")
            .await;
        assert_eq!(status, 403);

        // Also someone whose identity was linked before there was a tenant to join.
        let store = &sso.state.store;
        let early = store
            .create_user("early@corp.test", "", "Early")
            .await
            .unwrap();
        store
            .link_oidc_identity(early.id, &sso.issuer, "early@corp.test", None)
            .await
            .unwrap();
        let (status, body) = sso.login("early@corp.test", json!(null), "").await;
        assert_eq!(
            (status, &body["tenant_slug"]),
            (200, &json!("corp")),
            "{body}"
        );

        // Members of another tenant stay out of this one.
        let other = store.get_tenant_by_slug("other").await.unwrap().unwrap();
        let guest = store
            .create_user("guest@x.test", "", "Guest")
            .await
            .unwrap();
        store
            .upsert_membership(other.id, guest.id, Role::Viewer)
            .await
            .unwrap();
        let (status, body) = sso.login("guest@x.test", json!(true), "").await;
        assert_eq!(
            (status, &body["tenant_slug"]),
            (200, &json!("other")),
            "{body}"
        );
        assert_eq!(body["tenants"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_missing_auto_join_tenant_refuses_the_login_without_locking_out() {
        let sso = sso(Setup {
            auto_join: Some("late"),
            ..Setup::default()
        })
        .await;
        assert_eq!(sso.login("bob@corp.test", json!(true), "").await.0, 403);
        sso.register("late", "admin@late.test").await;
        assert_eq!(sso.login("bob@corp.test", json!(true), "").await.0, 200);
    }

    #[tokio::test]
    async fn a_first_login_needs_a_verified_email() {
        let sso = sso(Setup::default()).await;
        for unverified in [json!(null), json!(false), json!("false")] {
            for email in ["admin@corp.test", "new@corp.test"] {
                let (status, body) = sso.login(email, unverified.clone(), "").await;
                assert_eq!(status, 403, "{body}");
            }
        }
        assert!(!sso.user_exists("new@corp.test").await);
    }

    #[tokio::test]
    async fn accounts_with_a_password_or_passkey_are_not_linked_by_email() {
        let sso = sso(Setup::default()).await;
        // Registration does not check that the address is the attacker's.
        assert_eq!(sso.register("evil", "alice@corp.test").await.0, 201);
        let store = &sso.state.store;
        let keyed = store.create_user("keyed@corp.test", "", "K").await.unwrap();
        store
            .create_passkey(cip_storage::CreatePasskeyInput {
                user_id: keyed.id,
                credential_id: vec![1],
                public_key_cose: vec![1],
                algorithm: -8,
                sign_count: 0,
                label: "Key".into(),
                transports: Vec::new(),
            })
            .await
            .unwrap();
        for email in ["alice@corp.test", "keyed@corp.test"] {
            let (status, body) = sso.login(email, json!(true), "").await;
            assert_eq!(status, 409, "{body}");
            assert!(body["error"].as_str().unwrap().contains("already exists"));
            let identity = store.find_oidc_identity(&sso.issuer, email).await.unwrap();
            assert!(identity.is_none());
        }
    }

    #[tokio::test]
    async fn only_the_user_who_started_a_link_can_finish_it() {
        let sso = sso(Setup::default()).await;
        let (_, alice) = sso.register("a", "alice@a.test").await;
        let (_, mallory) = sso.register("m", "mallory@m.test").await;
        let start = |session: Option<String>| {
            let sso = &sso;
            async move {
                sso.send("POST", "/oidc/link/start", session.as_deref(), Value::Null)
                    .await
            }
        };
        assert_eq!(start(None).await.0, 401);

        // Mallory starts, and gets Alice to sign in at the provider.
        let (status, started) = start(Some(token(&mallory).to_string())).await;
        assert_eq!(status, 200, "{started}");
        let callback = sso.approve(&started, "alice-sub", "alice@corp.test", json!(true));
        let finish = |session: Option<String>, callback: Value| {
            let sso = &sso;
            async move {
                sso.send("POST", "/oidc/callback", session.as_deref(), callback)
                    .await
            }
        };
        assert_eq!(finish(None, callback.clone()).await.0, 401);
        let alice_token = Some(token(&alice).to_string());
        assert_eq!(finish(alice_token.clone(), callback).await.0, 403);
        let store = &sso.state.store;
        let identity = store
            .find_oidc_identity(&sso.issuer, "alice-sub")
            .await
            .unwrap();
        assert!(identity.is_none());

        // Alice links it herself. Her session vouches for her, not the address.
        let (_, started) = start(alice_token.clone()).await;
        let callback = sso.approve(&started, "alice-sub", "alice@corp.test", json!(null));
        let (status, body) = finish(alice_token.clone(), callback.clone()).await;
        assert_eq!((status, &body["linked"]), (200, &json!(true)), "{body}");
        // The state worked once.
        assert_eq!(finish(alice_token, callback).await.0, 401);

        let (_, login) = sso.send("GET", "/oidc/start", None, Value::Null).await;
        let callback = sso.approve(&login, "alice-sub", "alice@corp.test", json!(null));
        let (status, body) = finish(None, callback).await;
        assert_eq!(
            (status, &body["email"]),
            (200, &json!("alice@a.test")),
            "{body}"
        );

        // Nobody else can take the identity over.
        let session = Some(token(&mallory).to_string());
        let (_, started) = start(session.clone()).await;
        let callback = sso.approve(&started, "alice-sub", "alice@corp.test", json!(true));
        assert_eq!(finish(session, callback).await.0, 409);
    }

    #[tokio::test]
    async fn finishing_a_link_needs_a_recent_passkey_login_too() {
        let sso = sso(Setup::default()).await;
        let (_, alice) = sso.register("a", "alice@a.test").await;
        let password = token(&alice).to_string();
        let start = "/oidc/link/start";
        let (status, started) = sso.send("POST", start, Some(&password), Value::Null).await;
        assert_eq!(status, 200, "{started}");

        // She registers a passkey while the login provider asks for her password.
        let store = sso.state.store.as_ref();
        let user = store.find_user_by_email("alice@a.test").await;
        let user = user.unwrap().unwrap();
        store
            .create_passkey(cip_storage::CreatePasskeyInput {
                user_id: user.id,
                credential_id: vec![1],
                public_key_cose: vec![1],
                algorithm: -8,
                sign_count: 0,
                label: "Key".into(),
                transports: Vec::new(),
            })
            .await
            .unwrap();
        let callback = sso.approve(&started, "alice-sub", "alice@corp.test", json!(true));
        let finish = "/oidc/callback";
        let (status, body) = sso
            .send("POST", finish, Some(&password), callback.clone())
            .await;
        assert_eq!((status, &body["code"]), (403, &json!("step_up_required")));
        let identity = store.find_oidc_identity(&sso.issuer, "alice-sub").await;
        assert!(identity.unwrap().is_none());

        // The link can still be finished after the passkey login.
        let ctx = sso.state.auth.verify_jwt(&password).unwrap();
        let (session, _) = sso
            .state
            .auth
            .start_session(store, user.id, ctx.tenant_id, AuthMethod::Passkey)
            .await
            .unwrap();
        let ctx = AuthContext {
            credential: cip_auth::Credential::Session(session),
            ..ctx
        };
        let passkey = sso.state.auth.issue_jwt(&ctx).unwrap();
        let (status, body) = sso.send("POST", finish, Some(&passkey), callback).await;
        assert_eq!((status, &body["linked"]), (200, &json!(true)), "{body}");
    }

    #[tokio::test]
    async fn the_issuer_may_end_in_a_slash() {
        for issuer_slash in [("/", "/"), ("/", ""), ("", "/")] {
            let sso = sso(Setup {
                issuer_slash,
                ..Setup::default()
            })
            .await;
            let (status, body) = sso.login("bob@corp.test", json!(true), "").await;
            assert_eq!(status, 200, "{issuer_slash:?} {body}");
            let store = &sso.state.store;
            let identity = store.find_oidc_identity(&sso.issuer, "bob@corp.test").await;
            assert!(identity.unwrap().is_some(), "{issuer_slash:?}");
        }
        let sso = sso(Setup {
            issuer_slash: ("/other", ""),
            ..Setup::default()
        })
        .await;
        let (status, _) = sso.send("GET", "/oidc/start", None, Value::Null).await;
        assert_eq!(status, 500);
    }

    #[tokio::test]
    async fn unusable_provider_keys_are_skipped() {
        let sso = sso(Setup::default()).await;
        let x = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
        let y = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";
        for key in [
            json!({"kty": "EC", "crv": "P-256", "use": "enc", "alg": "ECDH-ES", "kid": "e", "x": x, "y": y}),
            json!({"kty": "AKP", "alg": "ML-DSA-65", "kid": "pq", "pub": "AAAA"}),
        ] {
            let mut jwks = sso.jwks.lock().unwrap();
            jwks["keys"].as_array_mut().unwrap().insert(0, key);
        }
        let (status, body) = sso.login("bob@corp.test", json!(true), "").await;
        assert_eq!(status, 200, "{body}");
    }

    #[tokio::test]
    async fn a_browser_only_finishes_a_login_it_started() {
        let sso = sso(Setup::default()).await;
        let http = reqwest::Client::new();
        let start = |browser: bool| {
            let request = http.get(format!("{}/api/v1/auth/oidc/start", sso.api));
            if browser {
                request.header("X-CIP-Session", "cookie")
            } else {
                request
            }
        };
        let finish = |start: &Value, cookie: Option<&str>, browser: bool| {
            let mut request = http
                .post(format!("{}/api/v1/auth/oidc/callback", sso.api))
                .json(&sso.approve(start, "bob", "bob@corp.test", json!(true)));
            if browser {
                request = request.header("X-CIP-Session", "cookie");
            }
            if let Some(cookie) = cookie {
                request = request.header("Cookie", cookie);
            }
            request
        };

        let response = start(true).send().await.unwrap();
        let cookie = response.headers()["set-cookie"].to_str().unwrap();
        let cookie = cookie.split(';').next().unwrap().to_string();
        assert!(cookie.starts_with("__Host-cip_login="), "{cookie}");
        let mine: Value = response.json().await.unwrap();
        let script: Value = start(false).send().await.unwrap().json().await.unwrap();

        // An attacker's login, however they started it, in the victim's browser.
        for (flow, cookie, browser) in [
            (&mine, None, true),
            (&mine, Some("__Host-cip_login=other"), true),
            (&mine, None, false),
            (&script, Some(cookie.as_str()), true),
            (&script, None, true),
        ] {
            let response = finish(flow, cookie, browser).send().await.unwrap();
            assert_eq!(response.status(), 403, "{cookie:?} {browser}");
        }
        let response = finish(&mine, Some(&cookie), true).send().await.unwrap();
        assert_eq!(response.status(), 200);
        let session = response.headers()["set-cookie"].to_str().unwrap();
        assert!(session.starts_with("__Host-cip_session="), "{session}");
    }

    #[tokio::test]
    async fn a_login_may_finish_at_another_process() {
        let mut sso = sso(Setup::default()).await;
        let (_, start) = sso.send("GET", "/oidc/start", None, Value::Null).await;
        let callback = sso.approve(&start, "bob", "bob@corp.test", json!(true));
        let first = sso.api.clone();

        // Another process with the same key and database.
        let config = sso.state.auth.config().clone();
        sso.state.auth = Arc::new(AuthService::new(config));
        let (listener, api) = listen().await;
        serve(listener, build_router(sso.state.clone())).await;
        sso.api = api;
        let finish = |callback: &Value| sso.send("POST", "/oidc/callback", None, callback.clone());
        let (status, body) = finish(&callback).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(finish(&callback).await.0, 401);
        sso.api = first;
        let (status, _) = sso.send("POST", "/oidc/callback", None, callback).await;
        assert_eq!(status, 401);
    }

    #[tokio::test]
    async fn abandoned_logins_do_not_block_others() {
        let sso = sso(Setup::default()).await;
        let (_, mine) = sso.send("GET", "/oidc/start", None, Value::Null).await;
        let (oidc, passkeys) = (
            sso.state.auth.oidc().unwrap(),
            sso.state.auth.passkeys().unwrap(),
        );
        for _ in 0..5_000 {
            oidc.start_login(None, OidcCaller::Script).await.unwrap();
            passkeys.begin_authentication(&[]).unwrap();
        }
        let callback = sso.approve(&mine, "bob", "bob@corp.test", json!(true));
        let (status, body) = sso.send("POST", "/oidc/callback", None, callback).await;
        assert_eq!(status, 200, "{body}");
        let (status, _) = sso
            .send("POST", "/passkey/login/start", None, json!({}))
            .await;
        assert_eq!(status, 200);
    }

    #[tokio::test]
    async fn recovery_codes_login_single_use_regeneration_and_step_up() {
        let sso = sso(Setup::default()).await;
        let (_, reg) = sso.register("rec", "alice@rec.test").await;
        let session = token(&reg);

        let (status, empty) = sso
            .send("GET", "/recovery-codes", Some(session), Value::Null)
            .await;
        assert_eq!(status, 200);
        assert_eq!((&empty["total"], &empty["remaining"]), (&json!(0), &json!(0)));

        let (status, generated) = sso
            .send("POST", "/recovery-codes", Some(session), Value::Null)
            .await;
        assert_eq!(status, 201, "{generated}");
        let codes: Vec<String> = generated["codes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_string())
            .collect();
        assert_eq!(codes.len(), cip_auth::RECOVERY_CODE_COUNT);

        // Status never exposes codes or hashes.
        let (status, info) = sso
            .send("GET", "/recovery-codes", Some(session), Value::Null)
            .await;
        assert_eq!(status, 200);
        assert_eq!((&info["total"], &info["remaining"]), (&json!(10), &json!(10)));
        assert!(info.get("codes").is_none());

        // Simulate a passkey on Alice's account so step-up is enforced.
        let alice = sso
            .state
            .store
            .find_user_by_email("alice@rec.test")
            .await
            .unwrap()
            .unwrap();
        let lost_pk = sso
            .state
            .store
            .create_passkey(cip_storage::CreatePasskeyInput {
                user_id: alice.id,
                credential_id: Uuid::new_v4().as_bytes().to_vec(),
                public_key_cose: vec![1],
                algorithm: -8,
                sign_count: 0,
                label: "Lost key".into(),
                transports: Vec::new(),
            })
            .await
            .unwrap();

        // A mistyped organization does not use up the code.
        let (status, _) = sso
            .send(
                "POST",
                "/recovery/login",
                None,
                json!({ "email": "alice@rec.test", "code": codes[0], "tenant_slug": "reck" }),
            )
            .await;
        assert_eq!(status, 401);

        // Recovery login accepts lowercase/spaced/no-hyphen input and is single-use.
        let first_code = codes[0].to_lowercase().replace('-', " ");
        let (status, login_body) = sso
            .send(
                "POST",
                "/recovery/login",
                None,
                json!({ "email": "alice@rec.test", "code": first_code }),
            )
            .await;
        assert_eq!(status, 200, "{login_body}");
        let recovery_token = token(&login_body);

        let (status, me) = sso.send("GET", "/me", Some(recovery_token), Value::Null).await;
        assert_eq!(status, 200);
        assert_eq!(me["session"]["method"], "recovery_code");

        // Reusing the same code fails.
        let (status, _) = sso
            .send(
                "POST",
                "/recovery/login",
                None,
                json!({ "email": "alice@rec.test", "code": codes[0] }),
            )
            .await;
        assert_eq!(status, 401);

        let (_, after_use) = sso
            .send("GET", "/recovery-codes", Some(recovery_token), Value::Null)
            .await;
        assert_eq!(after_use["remaining"], 9);

        // Recovery session satisfies step-up to delete the lost passkey and regenerate codes.
        let (status, _) = sso
            .send(
                "DELETE",
                &format!("/passkeys/{}", lost_pk.id),
                Some(recovery_token),
                Value::Null,
            )
            .await;
        assert_eq!(status, 200);

        let (status, _) = sso
            .send("POST", "/recovery-codes", Some(recovery_token), Value::Null)
            .await;
        assert_eq!(status, 201);

        // Previously unused code is now invalid.
        let (status, _) = sso
            .send(
                "POST",
                "/recovery/login",
                None,
                json!({ "email": "alice@rec.test", "code": codes[1] }),
            )
            .await;
        assert_eq!(status, 401);
    }
}
