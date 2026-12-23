//! Which caller may use which route, over HTTP.

use std::sync::Arc;

use axum::http::HeaderMap;
use chrono::{TimeDelta, Utc};
use cip_auth::{AuthConfig, AuthContext, AuthService, Credential, OidcConfig, PasskeyConfig};
use cip_storage::{AuthMethod, CreatePasskeyInput, Role, Tenant};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{build_router, tests::test_state, AppState};

fn auth(public_demo_mode: bool, dev_auth_disabled: bool, passkeys: bool) -> AuthService {
    let mut config = AuthConfig::with_ed25519(3600, public_demo_mode, dev_auth_disabled).unwrap();
    config.passkey = passkeys.then(|| PasskeyConfig {
        rp_id: "localhost".into(),
        rp_name: "x".into(),
        rp_origin: "http://localhost".into(),
        require_user_verification: false,
    });
    // Nothing answers there. Only whether the caller gets that far matters.
    config.oidc = Some(OidcConfig {
        issuer_url: "http://127.0.0.1:1".into(),
        client_id: "cip".into(),
        client_secret: None,
        redirect_uri: "http://localhost/cb".into(),
        scopes: "openid".into(),
        default_role: Role::Viewer,
        auto_join_tenant: None,
        allowed_domains: Vec::new(),
    });
    AuthService::new(config)
}

async fn serve(state: AppState) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, build_router(state)).await.unwrap() });
    url
}

/// The status, and the error if there is one.
async fn send(
    base: &str,
    headers: &HeaderMap,
    (method, path, body): (&str, &str, Value),
) -> (u16, Value) {
    let response = reqwest::Client::new()
        .request(method.parse().unwrap(), format!("{base}{path}"))
        .headers(headers.clone())
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    if path.ends_with("/stream") && status == 200 {
        return (status, Value::Null);
    }
    let body: Value = response.json().await.unwrap_or_default();
    (status, body)
}

fn bearer(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
    headers
}

/// A new user of `tenant` who just signed in with `method`, and their token.
async fn user(state: &AppState, tenant: &Tenant, role: Role, method: AuthMethod) -> (Uuid, String) {
    let store = &state.store;
    let email = format!("{}@acme.test", Uuid::new_v4());
    let user = store.create_user(&email, "h", "U").await.unwrap();
    store
        .upsert_membership(tenant.id, user.id, role)
        .await
        .unwrap();
    (user.id, token(state, tenant, user.id, role, method).await)
}

async fn token(
    state: &AppState,
    tenant: &Tenant,
    user_id: Uuid,
    role: Role,
    method: AuthMethod,
) -> String {
    let (session, _) = state
        .auth
        .start_session(state.store.as_ref(), user_id, tenant.id, method)
        .await
        .unwrap();
    let ctx = AuthContext {
        tenant_id: tenant.id,
        tenant_slug: tenant.slug.clone(),
        user_id: Some(user_id),
        email: None,
        role,
        is_demo_readonly: false,
        credential: Credential::Session(session),
    };
    state.auth.issue_jwt(&ctx).unwrap()
}

async fn api_key(state: &AppState, tenant: &Tenant, role: Role) -> (Uuid, String) {
    let (key, prefix, hash) = AuthService::generate_api_key();
    let record = state
        .store
        .create_api_key(tenant.id, "k", &prefix, &hash, role)
        .await
        .unwrap();
    (record.id, key)
}

async fn passkey(state: &AppState, user_id: Uuid) -> Uuid {
    let passkey = state
        .store
        .create_passkey(CreatePasskeyInput {
            user_id,
            credential_id: Uuid::new_v4().as_bytes().to_vec(),
            public_key_cose: vec![1],
            algorithm: -8,
            sign_count: 0,
            label: "Key".into(),
            transports: Vec::new(),
        })
        .await
        .unwrap();
    passkey.id
}

fn registration() -> Value {
    json!({
        "challenge_id": Uuid::new_v4(), "client_data_json": "e30", "attestation_object": "e30",
        "label": null, "transports": [],
    })
}

/// What a route asks of its callers.
#[derive(Clone, Copy)]
enum Needs {
    Nothing,
    Role(Role),
    Write(Role),
    User(&'static str),
}

#[tokio::test]
async fn every_route_asks_for_the_right_permission() {
    let id = Uuid::new_v4();
    let graphql = |query: &str| json!({ "query": query });
    let operator = Needs::Write(Role::Operator);
    let admin = Needs::Write(Role::Admin);
    let mut routes = vec![
        ("POST", "/scan".into(), json!({"paths": []}), operator),
        (
            "POST",
            format!("/api/v1/alerts/{id}/acknowledge"),
            Value::Null,
            operator,
        ),
        (
            "POST",
            "/api/v1/scans/tls".into(),
            json!({"targets": []}),
            operator,
        ),
        (
            "POST",
            "/api/v1/scans/paths".into(),
            json!({"paths": []}),
            operator,
        ),
        (
            "POST",
            "/api/v1/schedules".into(),
            json!({
                "name": "n", "target_host": "h", "target_port": -1, "interval_secs": 60,
            }),
            operator,
        ),
        (
            "DELETE",
            format!("/api/v1/schedules/{id}"),
            Value::Null,
            operator,
        ),
        (
            "GET",
            "/api/v1/webhooks".into(),
            Value::Null,
            Needs::Role(Role::Admin),
        ),
        (
            "POST",
            "/api/v1/webhooks".into(),
            json!({
                "name": "n", "url": "no", "min_severity": "Critical", "secret_hmac": "s",
            }),
            admin,
        ),
        (
            "DELETE",
            format!("/api/v1/webhooks/{id}"),
            Value::Null,
            admin,
        ),
        (
            "GET",
            "/api/v1/api-keys".into(),
            Value::Null,
            Needs::Role(Role::Admin),
        ),
        (
            "POST",
            "/api/v1/api-keys".into(),
            json!({"name": "n", "role": "viewer"}),
            admin,
        ),
        (
            "DELETE",
            format!("/api/v1/api-keys/{id}"),
            Value::Null,
            admin,
        ),
        (
            "GET",
            "/api/v1/auth/passkeys".into(),
            Value::Null,
            Needs::User("user session required"),
        ),
        (
            "DELETE",
            format!("/api/v1/auth/passkeys/{id}"),
            Value::Null,
            Needs::User("user session required"),
        ),
        (
            "POST",
            "/api/v1/auth/passkey/register/start".into(),
            Value::Null,
            Needs::User("passkey registration requires a user session"),
        ),
        (
            "POST",
            "/api/v1/auth/passkey/register/finish".into(),
            registration(),
            Needs::User("passkey registration requires a user session"),
        ),
        (
            "POST",
            "/api/v1/auth/oidc/link/start".into(),
            Value::Null,
            Needs::User("linking an SSO identity requires a user session"),
        ),
        (
            "GET",
            "/api/v1/auth/recovery-codes".into(),
            Value::Null,
            Needs::User("user session required"),
        ),
        (
            "POST",
            "/api/v1/auth/recovery-codes".into(),
            Value::Null,
            Needs::User("user session required"),
        ),
        (
            "POST",
            "/graphql".into(),
            graphql("mutation { scan(paths: []) { scanned } }"),
            operator,
        ),
        (
            "POST",
            "/graphql".into(),
            graphql("mutation { enqueueTlsScan(targets: []) { id } }"),
            operator,
        ),
    ];
    for path in [
        "/certificates",
        "/risk",
        "/alerts",
        "/api/v1/auth/me",
        "/api/v1/overview",
        "/api/v1/certificates",
        "/api/v1/services",
        "/api/v1/trust-graph",
        "/api/v1/risk",
        "/api/v1/alerts",
        "/api/v1/alerts/stream",
        "/api/v1/events",
        "/api/v1/blast-radius?algorithm=rsa",
        "/api/v1/observatory",
        "/api/v1/export",
        "/api/v1/scans/jobs",
        "/api/v1/schedules",
    ] {
        routes.push(("GET", path.into(), Value::Null, Needs::Nothing));
    }
    let job = format!("/api/v1/scans/jobs/{id}");
    routes.push(("GET", job, Value::Null, Needs::Nothing));
    for field in [
        "certificates { subject }",
        "services { label }",
        "alerts { message }",
        "schedules { id }",
        "scanJobs { id }",
        "riskSummary { maxScore }",
    ] {
        let query = graphql(&format!("{{ {field} }}"));
        routes.push(("POST", "/graphql".into(), query, Needs::Nothing));
    }

    let mut demo = test_state(true, false).await;
    demo.auth = Arc::new(auth(true, false, true));
    let mut dev = test_state(false, true).await;
    dev.auth = Arc::new(auth(false, true, true));
    let tenant = demo.store.create_tenant("a", "A", false).await.unwrap();
    let demo_url = serve(demo.clone()).await;
    // (server, headers, role, demo, user, is_api_key)
    let mut callers = vec![
        (
            demo_url.clone(),
            HeaderMap::new(),
            Role::Viewer,
            true,
            false,
            false,
        ),
        (
            serve(dev).await,
            HeaderMap::new(),
            Role::Admin,
            false,
            false,
            false,
        ),
    ];
    for role in [Role::Viewer, Role::Operator, Role::Admin] {
        let (_, token) = user(&demo, &tenant, role, AuthMethod::Password).await;
        let (_, key) = api_key(&demo, &tenant, role).await;
        callers.push((demo_url.clone(), bearer(&token), role, false, true, false));
        callers.push((demo_url.clone(), bearer(&key), role, false, false, true));
    }

    for (base, headers, role, is_demo, is_user, is_api_key) in &callers {
        for (method, path, body, needs) in &routes {
            let missing_role = |min: Role| {
                (*role < min).then(|| {
                    format!(
                        "insufficient permissions: role '{}' required (current: '{}')",
                        min.as_str(),
                        role.as_str()
                    )
                })
            };
            let is_api_key_management = matches!(*method, "POST" | "DELETE")
                && (*path == "/api/v1/api-keys" || path.starts_with("/api/v1/api-keys/"));
            let expected = match needs {
                _ if *is_api_key && is_api_key_management => Some(
                    "insufficient permissions: API keys cannot create or revoke API keys; sign in as an admin user"
                        .to_string(),
                ),
                Needs::Nothing => None,
                Needs::Write(_) if *is_demo => Some(
                    "public demo mode is read-only; sign in to a tenant to perform mutations"
                        .to_string(),
                ),
                Needs::Role(min) | Needs::Write(min) => missing_role(*min),
                Needs::User(_) if *is_user => None,
                Needs::User(message) => Some(format!("insufficient permissions: {message}")),
            };
            let (status, answer) = send(base, headers, (method, path, body.clone())).await;
            let error = answer["error"]
                .as_str()
                .or(answer["errors"][0]["message"].as_str());
            let what = format!("{method} {path} {body} as {role:?} user={is_user}: {answer}");
            match expected {
                Some(expected) => {
                    assert_eq!(error, Some(expected.as_str()), "{what}");
                    let denied = if path == "/graphql" { 200 } else { 403 };
                    assert_eq!(status, denied, "{what}");
                    assert!(answer.get("code").is_none(), "{what}");
                }
                None => {
                    let error = error.unwrap_or_default();
                    assert!(!error.contains("insufficient permissions"), "{what}");
                    assert!(!error.contains("read-only"), "{what}");
                }
            }
        }
    }
}

/// Everything that needs a recent passkey login, with the status it answers to
/// those who have one.
fn protected(key_id: Uuid, passkey_id: Uuid) -> Vec<(&'static str, String, Value, u16)> {
    vec![
        (
            "POST",
            "/api/v1/api-keys".into(),
            json!({"name": "n", "role": "viewer"}),
            201,
        ),
        (
            "DELETE",
            format!("/api/v1/api-keys/{key_id}"),
            Value::Null,
            200,
        ),
        (
            "POST",
            "/api/v1/auth/passkey/register/start".into(),
            Value::Null,
            200,
        ),
        // The caller got as far as the unknown challenge.
        (
            "POST",
            "/api/v1/auth/passkey/register/finish".into(),
            registration(),
            401,
        ),
        // The login provider does not answer.
        (
            "POST",
            "/api/v1/auth/oidc/link/start".into(),
            Value::Null,
            500,
        ),
        (
            "DELETE",
            format!("/api/v1/auth/passkeys/{passkey_id}"),
            Value::Null,
            200,
        ),
        (
            "POST",
            "/api/v1/auth/recovery-codes".into(),
            Value::Null,
            201,
        ),
    ]
}

struct Protected {
    state: AppState,
    tenant: Tenant,
}

impl Protected {
    async fn new(service: AuthService) -> Self {
        let mut state = test_state(false, false).await;
        state.auth = Arc::new(service);
        let tenant = state.store.create_tenant("a", "A", false).await.unwrap();
        Self { state, tenant }
    }

    /// Tries everything as an administrator who just signed in with `method`.
    async fn check(&self, method: AuthMethod, has_passkey: bool, allowed: bool) {
        let state = &self.state;
        let (user_id, token) = user(state, &self.tenant, Role::Admin, method).await;
        let (key_id, _) = api_key(state, &self.tenant, Role::Viewer).await;
        let passkey_id = if has_passkey {
            passkey(state, user_id).await
        } else {
            Uuid::new_v4()
        };
        let base = serve(state.clone()).await;
        for (verb, path, body, success) in protected(key_id, passkey_id) {
            let (status, answer) = send(&base, &bearer(&token), (verb, &path, body)).await;
            if allowed {
                let missing = !has_passkey && path.contains("/passkeys/");
                let expected = if missing { 404 } else { success };
                assert_eq!(status, expected, "{verb} {path} {answer}");
                assert!(answer.get("code").is_none(), "{verb} {path} {answer}");
            } else {
                assert_eq!(status, 403, "{verb} {path} {answer}");
                assert_eq!(answer["code"], "step_up_required", "{verb} {path}");
                assert!(answer["error"].is_string(), "{verb} {path}");
            }
        }
        let left = state.store.list_passkeys_for_user(user_id).await.unwrap();
        assert_eq!(left.len(), usize::from(has_passkey && !allowed));
    }
}

#[tokio::test]
async fn a_user_with_a_passkey_must_have_used_it_recently() {
    let server = Protected::new(auth(false, false, true)).await;
    server.check(AuthMethod::Password, true, false).await;
    server.check(AuthMethod::Oidc, true, false).await;
    server.check(AuthMethod::Passkey, true, true).await;
    server.check(AuthMethod::RecoveryCode, true, true).await;

    // The same login 4 and 6 minutes later, and one that is a minute ahead.
    let at = |clock| Protected::new(auth(false, false, true).with_clock(clock));
    let later = at(|| Utc::now() + TimeDelta::minutes(4)).await;
    later.check(AuthMethod::Passkey, true, true).await;
    later.check(AuthMethod::RecoveryCode, true, true).await;
    let too_late = at(|| Utc::now() + TimeDelta::minutes(6)).await;
    too_late.check(AuthMethod::Passkey, true, false).await;
    too_late.check(AuthMethod::RecoveryCode, true, false).await;
    let ahead = at(|| Utc::now() - TimeDelta::minutes(1)).await;
    ahead.check(AuthMethod::Passkey, true, false).await;
    ahead.check(AuthMethod::RecoveryCode, true, false).await;
}

#[tokio::test]
async fn nobody_is_locked_out_for_lack_of_a_passkey() {
    let server = Protected::new(auth(false, false, true)).await;
    server.check(AuthMethod::Password, false, true).await;
}

#[tokio::test]
async fn a_server_without_passkeys_does_not_ask_for_one() {
    let server = Protected::new(auth(false, false, false)).await;
    let (user_id, token) = user(
        &server.state,
        &server.tenant,
        Role::Admin,
        AuthMethod::Password,
    )
    .await;
    passkey(&server.state, user_id).await;
    let base = serve(server.state).await;
    let create = json!({"name": "n", "role": "viewer"});
    let request = ("POST", "/api/v1/api-keys", create);
    assert_eq!(send(&base, &bearer(&token), request).await.0, 201);
}

#[tokio::test]
async fn api_keys_cannot_create_or_revoke_api_keys() {
    let server = Protected::new(auth(false, false, true)).await;
    let (_, key) = api_key(&server.state, &server.tenant, Role::Admin).await;
    let (other, _) = api_key(&server.state, &server.tenant, Role::Viewer).await;
    let base = serve(server.state).await;

    let create = json!({"name": "n", "role": "viewer"});
    let (status, answer) = send(&base, &bearer(&key), ("POST", "/api/v1/api-keys", create)).await;
    assert_eq!(status, 403, "{answer}");
    assert!(answer.get("code").is_none(), "{answer}");

    let path = format!("/api/v1/api-keys/{other}");
    let (status, answer) = send(&base, &bearer(&key), ("DELETE", path.as_str(), Value::Null)).await;
    assert_eq!(status, 403, "{answer}");
    assert!(answer.get("code").is_none(), "{answer}");

    // Admin API keys can still list API keys and webhooks.
    for path in ["/api/v1/api-keys", "/api/v1/webhooks"] {
        let (status, answer) = send(&base, &bearer(&key), ("GET", path, Value::Null)).await;
        assert_eq!(status, 200, "{path}: {answer}");
    }
}
