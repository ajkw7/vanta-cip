//! Sign-in and sign-out, and the cookies that keep a browser signed in.
//!
//! A client that sends `X-CIP-Session: cookie` gets its session as an `HttpOnly`
//! cookie, which scripts on the page cannot read, and no token. Other clients get
//! a token and no cookie. Both end when the session does.

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use cip_auth::{AuthContext, AuthError, Credential};
use cip_storage::{AuthMethod, TenantMembership, User};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{authenticate, map_storage_error, AppState};

const SESSION_COOKIE: &str = "cip_session";
/// Ties an SSO login to the browser that started it.
pub(crate) const LOGIN_COOKIE: &str = "cip_login";
pub(crate) const LOGIN_COOKIE_SECS: i64 = 600;

/// Whether the client wants cookies. Other sites cannot send this header without
/// being allowed by CORS.
pub(crate) fn wants_cookie(headers: &HeaderMap) -> bool {
    headers
        .get("x-cip-session")
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"cookie"))
}

/// `__Host-` makes browsers refuse the cookie unless it came over HTTPS from
/// exactly this host, so a neighbouring subdomain cannot plant one.
fn full_name(state: &AppState, name: &str) -> String {
    if state.auth.config().insecure_cookies {
        name.to_string()
    } else {
        format!("__Host-{name}")
    }
}

pub(crate) fn read_cookie(state: &AppState, headers: &HeaderMap, name: &str) -> Option<String> {
    let name = full_name(state, name);
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, value)| *key == name && !value.is_empty())
        .map(|(_, value)| value.to_string())
}

pub(crate) fn session_cookie(state: &AppState, headers: &HeaderMap) -> Option<String> {
    read_cookie(state, headers, SESSION_COOKIE)
}

/// Adds a cookie to `response`; with `max_age_secs` 0, the browser deletes it.
pub(crate) fn set_cookie(
    state: &AppState,
    response: &mut Response,
    name: &str,
    value: &str,
    max_age_secs: i64,
) {
    let secure = if state.auth.config().insecure_cookies {
        ""
    } else {
        "; Secure"
    };
    let cookie = format!(
        "{}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}{secure}",
        full_name(state, name)
    );
    if let Ok(cookie) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
}

/// The membership to sign in with: in the requested tenant, or else the first one.
pub(crate) fn select_membership<'a>(
    memberships: &'a [TenantMembership],
    requested_tenant: Option<&str>,
) -> Option<&'a TenantMembership> {
    match requested_tenant.map(str::trim).filter(|s| !s.is_empty()) {
        Some(slug) => memberships
            .iter()
            .find(|m| m.tenant_slug.eq_ignore_ascii_case(slug)),
        None => memberships.first(),
    }
}

/// Answers a successful sign-in: starts a session in the requested tenant, or in
/// the user's first one, and ends the one that the browser had before.
pub(crate) async fn sign_in(
    state: &AppState,
    headers: &HeaderMap,
    status: StatusCode,
    user: &User,
    requested_tenant: Option<&str>,
    method: AuthMethod,
) -> Response {
    let memberships = match state.store.list_memberships_for_user(user.id).await {
        Ok(m) => m,
        Err(e) => return map_storage_error(e),
    };
    let Some(selected) = select_membership(&memberships, requested_tenant) else {
        let requested = requested_tenant.map(str::trim).filter(|s| !s.is_empty());
        return AuthError::Forbidden(match requested {
            Some(slug) => format!("user is not a member of tenant '{slug}'"),
            None => "user has no tenant memberships".to_string(),
        })
        .into_response();
    };
    let (session, secret) = match state
        .auth
        .start_session(state.store.as_ref(), user.id, selected.tenant_id, method)
        .await
    {
        Ok(started) => started,
        Err(e) => return e.into_response(),
    };

    let tenants: Vec<Value> = memberships
        .iter()
        .map(|m| {
            json!({
                "tenant_id": m.tenant_id,
                "tenant_slug": m.tenant_slug,
                "role": m.role.as_str(),
            })
        })
        .collect();
    let mut body = json!({
        "tenant_id": selected.tenant_id,
        "tenant_slug": selected.tenant_slug,
        "role": selected.role.as_str(),
        "email": user.email,
        "tenants": tenants,
    });

    if wants_cookie(headers) {
        if let Some(previous) = session_cookie(state, headers) {
            if let Err(e) = end_session(state, &previous).await {
                return e.into_response();
            }
        }
        let mut response = (status, Json(body)).into_response();
        let max_age = state.auth.config().jwt_ttl_secs;
        set_cookie(state, &mut response, SESSION_COOKIE, &secret, max_age);
        return response;
    }

    let token = state.auth.issue_jwt(&AuthContext {
        tenant_id: selected.tenant_id,
        tenant_slug: selected.tenant_slug.clone(),
        user_id: Some(user.id),
        email: Some(user.email.clone()),
        role: selected.role,
        is_demo_readonly: false,
        credential: Credential::Session(session),
    });
    match token {
        Ok(token) => {
            if let Some(fields) = body.as_object_mut() {
                fields.insert("token".to_string(), token.into());
            }
            (status, Json(body)).into_response()
        }
        Err(e) => e.into_response(),
    }
}

async fn end_session(state: &AppState, secret: &str) -> Result<(), AuthError> {
    let store = state.store.as_ref();
    let internal = |e: cip_storage::StorageError| AuthError::Internal(e.to_string());
    let hash = cip_auth::hash_api_key(secret);
    if let Some(session) = store
        .find_session_by_secret_hash(&hash)
        .await
        .map_err(internal)?
    {
        store.delete_session(session.id).await.map_err(internal)?;
    }
    Ok(())
}

#[derive(Deserialize)]
pub(crate) struct LogoutQuery {
    /// Also ends the user's other sessions, on all devices and in all tenants.
    #[serde(default)]
    everywhere: bool,
}

/// Ends the caller's session. Succeeds without one, so that a browser can always
/// get rid of its cookie.
pub(crate) async fn logout_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<LogoutQuery>,
) -> Response {
    let ended = match authenticate(&state, &headers).await {
        Ok(ctx) => match (ctx.session(), ctx.user_id) {
            (Some(_), Some(user_id)) if query.everywhere => state
                .store
                .delete_sessions_for_user(user_id)
                .await
                .map(|_| ()),
            (Some(session), _) => state.store.delete_session(session.id).await.map(|_| ()),
            (None, _) => Ok(()),
        },
        Err(AuthError::Internal(e)) => return AuthError::Internal(e).into_response(),
        Err(_) => Ok(()),
    };
    if let Err(e) = ended {
        return map_storage_error(e);
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    set_cookie(&state, &mut response, SESSION_COOKIE, "", 0);
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_router, tests::test_state};

    struct Client {
        base: String,
        http: reqwest::Client,
    }

    impl Client {
        async fn start(public_demo_mode: bool) -> Self {
            let app = build_router(test_state(public_demo_mode, false).await);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let http = reqwest::Client::new();
            Self { base, http }
        }

        /// A request as the dashboard sends it.
        fn browser(
            &self,
            method: &str,
            path: &str,
            cookie: Option<&str>,
        ) -> reqwest::RequestBuilder {
            let method = method.parse::<reqwest::Method>().unwrap();
            let request = self
                .http
                .request(method, format!("{}/api/v1{path}", self.base))
                .header("X-CIP-Session", "cookie")
                .header("Origin", &self.base);
            match cookie {
                Some(cookie) => request.header("Cookie", cookie),
                None => request,
            }
        }

        async fn register(&self) -> reqwest::Response {
            self.browser("POST", "/auth/register", None)
                .json(&json!({
                    "tenant_name": "A", "tenant_slug": "acme", "email": "a@acme.test",
                    "password": "password1",
                }))
                .send()
                .await
                .unwrap()
        }

        async fn login(&self, cookie: Option<&str>) -> String {
            let response = self
                .browser("POST", "/auth/login", cookie)
                .json(&json!({ "email": "a@acme.test", "password": "password1" }))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
            cookie_of(&response)
        }

        async fn me(&self, cookie: &str) -> u16 {
            let request = self.browser("GET", "/auth/me", Some(cookie));
            request.send().await.unwrap().status().as_u16()
        }
    }

    fn set_cookie_line(response: &reqwest::Response) -> String {
        let line = response.headers().get("set-cookie").unwrap();
        line.to_str().unwrap().to_string()
    }

    fn cookie_of(response: &reqwest::Response) -> String {
        let line = set_cookie_line(response);
        line.split(';').next().unwrap().to_string()
    }

    #[tokio::test]
    async fn a_browser_gets_a_protected_cookie_and_no_token() {
        let client = Client::start(false).await;
        let response = client.register().await;
        assert_eq!(response.status(), 201);
        let line = set_cookie_line(&response);
        assert!(line.starts_with("__Host-cip_session="), "{line}");
        for attribute in [
            "HttpOnly",
            "Secure",
            "SameSite=Lax",
            "Path=/",
            "Max-Age=3600",
        ] {
            assert!(line.contains(attribute), "{line}");
        }
        assert!(!line.contains("Domain"), "{line}");
        let cookie = cookie_of(&response);
        let body: Value = response.json().await.unwrap();
        assert!(body.get("token").is_none(), "{body}");

        let me = client.browser("GET", "/auth/me", Some(&cookie));
        let me: Value = me.send().await.unwrap().json().await.unwrap();
        assert_eq!(me["email"], "a@acme.test");
        assert_eq!(me["session"]["method"], "password");
    }

    #[tokio::test]
    async fn signing_out_ends_the_session_and_not_only_the_cookie() {
        let client = Client::start(false).await;
        let first = cookie_of(&client.register().await);
        let second = client.login(None).await;

        let out = client.browser("POST", "/auth/logout", Some(&first));
        let out = out.send().await.unwrap();
        assert_eq!(out.status(), 204);
        assert!(set_cookie_line(&out).contains("Max-Age=0"));
        assert_eq!(client.me(&first).await, 401);
        assert_eq!(client.me(&second).await, 200);

        let third = client.login(None).await;
        let out = client.browser("POST", "/auth/logout?everywhere=true", Some(&second));
        assert_eq!(out.send().await.unwrap().status(), 204);
        assert_eq!(client.me(&second).await, 401);
        assert_eq!(client.me(&third).await, 401);

        // Nothing left to end, but the browser can still clear its cookie.
        let again = client.browser("POST", "/auth/logout", Some(&second));
        assert_eq!(again.send().await.unwrap().status(), 204);
    }

    #[tokio::test]
    async fn signing_out_ends_a_token_too() {
        let client = Client::start(false).await;
        client.register().await;
        let url = |path: &str| format!("{}/api/v1/auth{path}", client.base);
        let response = client
            .http
            .post(url("/login"))
            .json(&json!({ "email": "a@acme.test", "password": "password1" }))
            .send()
            .await
            .unwrap();
        assert!(response.headers().get("set-cookie").is_none());
        let body: Value = response.json().await.unwrap();
        let token = body["token"].as_str().unwrap();
        let me = || client.http.get(url("/me")).bearer_auth(token).send();
        assert_eq!(me().await.unwrap().status(), 200);
        let out = client.http.post(url("/logout")).bearer_auth(token);
        assert_eq!(out.send().await.unwrap().status(), 204);
        assert_eq!(me().await.unwrap().status(), 401);
    }

    #[tokio::test]
    async fn signing_in_again_replaces_the_browsers_session() {
        let client = Client::start(false).await;
        let first = cookie_of(&client.register().await);
        let second = client.login(Some(&first)).await;
        assert_ne!(first, second);
        assert_eq!(client.me(&first).await, 401);
        assert_eq!(client.me(&second).await, 200);
    }

    #[tokio::test]
    async fn a_cookie_changes_nothing_without_a_matching_origin() {
        let client = Client::start(false).await;
        let cookie = cookie_of(&client.register().await);
        let id = uuid::Uuid::new_v4();
        let url = format!("{}/api/v1/schedules/{id}", client.base);
        for (origin, status) in [
            (Some(client.base.as_str()), 404),
            (Some("https://evil.example.com"), 403),
            (None, 403),
        ] {
            let mut request = client.http.delete(&url).header("Cookie", &cookie);
            if let Some(origin) = origin {
                request = request.header("Origin", origin);
            }
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), status, "{origin:?}");
        }
    }

    #[tokio::test]
    async fn an_ended_session_falls_back_to_the_public_demo() {
        let client = Client::start(true).await;
        let cookie = cookie_of(&client.register().await);
        let out = client.browser("POST", "/auth/logout", Some(&cookie));
        out.send().await.unwrap();
        let me = client.browser("GET", "/auth/me", Some(&cookie));
        let me: Value = me.send().await.unwrap().json().await.unwrap();
        assert_eq!(me["is_demo_readonly"], true);
        assert_eq!(me["session"], Value::Null);
    }
}
