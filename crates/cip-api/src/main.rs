#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Production REST, GraphQL, WebSocket, and optional gRPC API server
//! backed by PostgreSQL (`cip-storage`), dual NATS/Valkey queue (`cip-queue`),
//! multi-tenant RBAC (`cip-auth`), and OpenTelemetry + Prometheus (`cip-telemetry`).

mod alert_feed;
mod auth_routes;
#[cfg(test)]
mod authz_tests;
mod graphql;
mod origin;
mod session;
mod ws;

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use cip_auth::{Action, AuthConfig, AuthContext, AuthError, AuthService};
use cip_dependency::blast_radius_of_algorithm;
use cip_observatory::snapshot_from_twin;
use cip_queue::{connect_queue_or_database, AlertBroker, QueueHandle, ScanJobMessage, ScanQueue};
use cip_storage::{
    open_store, AuthMethod, CertFilter, CreateScheduleInput, CreateWebhookInput, Page, Role,
    ScanJobKind, StorageError, TwinStore,
};
use cip_telemetry::{
    current_traceparent, init_telemetry, track_http_metrics, CipMetrics, TelemetryConfig,
};
use cip_worker::{
    concurrency_from_env, execute_scan_job, is_loopback_bind, run_worker, ScanPolicy, WorkerContext,
};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{json, Value};
use tower_http::cors::{AllowHeaders, AllowOrigin, CorsLayer};
use tower_http::services::{ServeDir, ServeFile};
use uuid::Uuid;

use crate::alert_feed::{Credentials, FeedError};

const DEFAULT_PORT: u16 = 8080;
const MAX_SCAN_BODY_BYTES: usize = 1024 * 1024;

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<dyn TwinStore>,
    pub queue: Arc<dyn ScanQueue>,
    pub alerts: Arc<dyn AlertBroker>,
    pub auth: Arc<AuthService>,
    pub metrics: Arc<CipMetrics>,
    pub http: reqwest::Client,
    pub policy: Arc<ScanPolicy>,
    pub static_dir: Option<PathBuf>,
    /// Other sites whose pages may call this API.
    pub cors_origins: Vec<HeaderValue>,
    pub graphql_schema: graphql::CipSchema,
}

fn format_host_port(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        format!("{trimmed}:{port}")
    } else if trimmed.contains(':') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

#[cfg_attr(not(feature = "grpc"), allow(dead_code))]
fn resolve_bind_socket_addr(bind_addr: &str, port: u16) -> Result<std::net::SocketAddr, String> {
    use std::net::ToSocketAddrs;
    let formatted = format_host_port(bind_addr, port);
    if let Ok(addr) = formatted.parse::<std::net::SocketAddr>() {
        return Ok(addr);
    }
    formatted
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve bind address '{formatted}': {e}"))?
        .next()
        .ok_or_else(|| format!("bind address '{formatted}' resolved to no socket addresses"))
}

fn dummy_password_hash(auth: &AuthService) -> &str {
    static DUMMY_HASH: OnceLock<String> = OnceLock::new();
    DUMMY_HASH.get_or_init(|| {
        auth.hash_password("cip-dummy-timing-equalizer-password")
            .unwrap_or_default()
    })
}

fn bind_address() -> String {
    std::env::var("CIP_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1".to_string())
}

/// Without authentication every caller is an administrator, so only callers on
/// this machine may reach the server.
fn check_dev_auth(config: &AuthConfig, bind_addr: &str) -> Result<(), String> {
    if config.dev_auth_disabled && !is_loopback_bind(bind_addr) {
        return Err(format!(
            "CIP_DEV_AUTH_DISABLED gives every caller the Admin role, so it needs a loopback \
             CIP_BIND_ADDR such as 127.0.0.1 (now: {bind_addr}); unset one of them"
        ));
    }
    Ok(())
}

/// Parses `CIP_CORS_ORIGINS`: origins such as `https://app.example.com`,
/// separated by commas. A wildcard is refused.
fn parse_cors_origins(raw: &str) -> Result<Vec<HeaderValue>, String> {
    raw.split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            let invalid = || {
                format!("CIP_CORS_ORIGINS: '{entry}' is not an origin like https://app.example.com")
            };
            let url = reqwest::Url::parse(entry).map_err(|_| invalid())?;
            let origin = url.origin().ascii_serialization();
            // A path, query or user name would never match what browsers send.
            let only_origin = url.as_str().trim_end_matches('/') == origin;
            if !matches!(url.scheme(), "http" | "https") || !only_origin {
                return Err(invalid());
            }
            HeaderValue::from_str(&origin).map_err(|_| invalid())
        })
        .collect()
}

fn cors_layer(origins: Vec<HeaderValue>) -> CorsLayer {
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([Method::GET, Method::POST, Method::DELETE])
        .allow_headers(AllowHeaders::mirror_request())
}

fn parse_nonzero_port(raw: Option<&str>) -> Option<u16> {
    raw.map(str::trim)
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&port| port > 0)
}

fn resolve_listen_port(cli_arg: Option<&str>, env_port: Option<&str>) -> u16 {
    parse_nonzero_port(cli_arg)
        .or_else(|| parse_nonzero_port(env_port))
        .unwrap_or(DEFAULT_PORT)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _telemetry = init_telemetry(TelemetryConfig::from_env("cip-api"))?;
    let metrics = Arc::new(CipMetrics::new("cip-api")?);

    let cli_port = std::env::args().nth(1);
    let env_port = std::env::var("PORT").ok();
    let port = resolve_listen_port(cli_port.as_deref(), env_port.as_deref());
    let bind_addr = bind_address();

    let db_url = std::env::var("DATABASE_URL").ok();
    let queue_url = std::env::var("CIP_QUEUE_URL").ok();
    let static_dir = std::env::var("CIP_STATIC_DIR")
        .ok()
        .map(PathBuf::from)
        .filter(|p| p.exists());

    let auth = Arc::new(AuthService::from_env()?);
    check_dev_auth(auth.config(), &bind_addr)?;
    let cors_origins = parse_cors_origins(&std::env::var("CIP_CORS_ORIGINS").unwrap_or_default())?;

    let store = open_store(db_url.as_deref()).await?;
    let queue_handle = connect_queue_or_database(queue_url.as_deref(), db_url.as_deref()).await?;

    let policy = Arc::new(ScanPolicy::from_env(&bind_addr)?);

    if auth.config().public_demo_mode {
        let demo = store.ensure_demo_tenant().await?;
        store.seed_demo_data(demo.id).await?;
    }

    let graphql_schema = graphql::build_schema(
        Arc::clone(&store),
        queue_handle.clone(),
        Arc::clone(&metrics),
        Arc::clone(&policy),
    );

    #[cfg(feature = "grpc")]
    {
        let grpc_port: u16 = std::env::var("CIP_GRPC_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(50051);
        if grpc_port > 0 {
            let grpc_addr = resolve_bind_socket_addr(&bind_addr, grpc_port)?;
            let grpc_store = Arc::clone(&store);
            let grpc_auth = Arc::clone(&auth);
            let grpc_policy = Arc::clone(&policy);
            let grpc_alerts = Arc::clone(&queue_handle.alerts);
            let grpc_metrics = Arc::clone(&metrics);
            tokio::spawn(async move {
                let service = cip_grpc::build_service(
                    grpc_store,
                    grpc_auth,
                    grpc_policy,
                    grpc_alerts,
                    grpc_metrics,
                );
                if let Err(err) = cip_grpc::serve(grpc_addr, service).await {
                    tracing::error!("gRPC server stopped: {err}");
                }
            });
        }
    }

    let state = AppState {
        store,
        queue: queue_handle.scans,
        alerts: queue_handle.alerts,
        auth,
        metrics,
        http: policy.http_client()?,
        policy,
        static_dir,
        cors_origins,
        graphql_schema,
    };

    spawn_local_worker(&state);
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind((bind_addr.as_str(), port)).await?;
    tracing::info!(
        "cip-api listening on http://{} (REST, /graphql, /ws)",
        format_host_port(&bind_addr, port)
    );
    axum::serve(listener, app).await?;
    Ok(())
}

/// Without a broker nobody has to run a separate `cip-worker`, and one could not
/// see a queue in memory. Run the jobs and the scan schedules here instead.
fn spawn_local_worker(state: &AppState) {
    if !matches!(state.queue.backend_name(), "memory" | "postgres") {
        return;
    }
    let ctx = WorkerContext {
        store: Arc::clone(&state.store),
        queue: QueueHandle {
            scans: Arc::clone(&state.queue),
            alerts: Arc::clone(&state.alerts),
        },
        metrics: Arc::clone(&state.metrics),
        http: state.http.clone(),
        policy: Arc::clone(&state.policy),
    };
    tokio::spawn(async move {
        if let Err(err) = run_worker(ctx, concurrency_from_env()).await {
            tracing::error!("in-process scan worker stopped: {err}");
        }
    });
}

pub fn build_router(state: AppState) -> Router {
    let metrics = Arc::clone(&state.metrics);
    let static_dir = state.static_dir.clone();
    let cors = cors_layer(state.cors_origins.clone());
    let guard = middleware::from_fn_with_state(state.clone(), origin::guard);

    let api = Router::new()
        // Health & metrics
        .route("/health", get(health_handler))
        .route("/healthz", get(health_handler))
        .route("/readyz", get(readyz_handler))
        .route("/metrics", get(metrics_handler))
        // Legacy routes (backward compatible)
        .route("/certificates", get(legacy_certificates_handler))
        .route("/risk", get(legacy_risk_handler))
        .route("/alerts", get(legacy_alerts_handler))
        .route(
            "/scan",
            post(legacy_scan_handler).layer(DefaultBodyLimit::max(MAX_SCAN_BODY_BYTES)),
        )
        // GraphQL & WebSocket
        .route("/graphql", post(graphql::graphql_handler))
        .route("/ws", get(ws::ws_handler))
        // Auth v1 + JWKS / OIDC / Passkeys
        .route("/.well-known/jwks.json", get(auth_routes::jwks_handler))
        .route(
            "/api/v1/auth/providers",
            get(auth_routes::auth_providers_handler),
        )
        .route("/api/v1/auth/register", post(register_handler))
        .route("/api/v1/auth/login", post(login_handler))
        .route("/api/v1/auth/logout", post(session::logout_handler))
        .route("/api/v1/auth/me", get(me_handler))
        .route(
            "/api/v1/auth/oidc/start",
            get(auth_routes::oidc_start_handler),
        )
        .route(
            "/api/v1/auth/oidc/link/start",
            post(auth_routes::oidc_link_start_handler),
        )
        .route(
            "/api/v1/auth/oidc/callback",
            post(auth_routes::oidc_callback_handler),
        )
        .route(
            "/api/v1/auth/passkey/register/start",
            post(auth_routes::passkey_register_start_handler),
        )
        .route(
            "/api/v1/auth/passkey/register/finish",
            post(auth_routes::passkey_register_finish_handler),
        )
        .route(
            "/api/v1/auth/passkey/login/start",
            post(auth_routes::passkey_login_start_handler),
        )
        .route(
            "/api/v1/auth/passkey/login/finish",
            post(auth_routes::passkey_login_finish_handler),
        )
        .route(
            "/api/v1/auth/passkeys",
            get(auth_routes::list_passkeys_handler),
        )
        .route(
            "/api/v1/auth/passkeys/{id}",
            delete(auth_routes::delete_passkey_handler),
        )
        .route(
            "/api/v1/auth/recovery-codes",
            get(auth_routes::recovery_codes_status_handler)
                .post(auth_routes::generate_recovery_codes_handler),
        )
        .route(
            "/api/v1/auth/recovery/login",
            post(auth_routes::recovery_login_handler),
        )
        // Read / posture v1
        .route("/api/v1/overview", get(overview_handler))
        .route("/api/v1/certificates", get(v1_certificates_handler))
        .route("/api/v1/services", get(v1_services_handler))
        .route("/api/v1/trust-graph", get(v1_trust_graph_handler))
        .route("/api/v1/risk", get(legacy_risk_handler))
        .route("/api/v1/alerts", get(v1_alerts_handler))
        .route("/api/v1/alerts/stream", get(v1_alerts_stream_handler))
        .route(
            "/api/v1/alerts/{id}/acknowledge",
            post(v1_ack_alert_handler),
        )
        .route("/api/v1/events", get(v1_events_handler))
        .route("/api/v1/blast-radius", get(v1_blast_radius_handler))
        .route("/api/v1/observatory", get(v1_observatory_handler))
        .route("/api/v1/export", get(v1_export_handler))
        // Scans & Schedules v1
        .route("/api/v1/scans/tls", post(v1_scan_tls_handler))
        .route("/api/v1/scans/paths", post(v1_scan_paths_handler))
        .route("/api/v1/scans/jobs", get(v1_list_jobs_handler))
        .route("/api/v1/scans/jobs/{id}", get(v1_get_job_handler))
        .route(
            "/api/v1/schedules",
            get(v1_list_schedules_handler).post(v1_create_schedule_handler),
        )
        .route("/api/v1/schedules/{id}", delete(v1_delete_schedule_handler))
        // Admin v1 (Webhooks & API Keys)
        .route(
            "/api/v1/webhooks",
            get(v1_list_webhooks_handler).post(v1_create_webhook_handler),
        )
        .route("/api/v1/webhooks/{id}", delete(v1_delete_webhook_handler))
        .route(
            "/api/v1/api-keys",
            get(v1_list_api_keys_handler).post(v1_create_api_key_handler),
        )
        .route("/api/v1/api-keys/{id}", delete(v1_revoke_api_key_handler))
        .layer(middleware::from_fn_with_state(metrics, track_http_metrics))
        .layer(cors)
        .with_state(state);

    let app = if let Some(dir) = static_dir {
        let index = dir.join("index.html");
        api.fallback_service(ServeDir::new(dir).fallback(ServeFile::new(index)))
    } else {
        api.fallback(not_found_handler)
    };
    app.layer(guard)
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

pub(crate) async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AuthContext, AuthError> {
    Credentials::from_headers(state, headers)
        .authenticate(state)
        .await
}

/// Authenticates the caller and asks the policies whether they may do `action`
/// with what belongs to them or their tenant.
pub(crate) async fn authorize(
    state: &AppState,
    headers: &HeaderMap,
    action: Action,
) -> Result<AuthContext, AuthError> {
    Credentials::from_headers(state, headers)
        .authorize(state, action)
        .await
}

fn map_storage_error(err: StorageError) -> Response {
    let status = match &err {
        StorageError::NotFound(_) => StatusCode::NOT_FOUND,
        StorageError::Conflict(_) => StatusCode::CONFLICT,
        StorageError::InvalidInput(_) => StatusCode::BAD_REQUEST,
        StorageError::Database(_) | StorageError::Migration(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({ "error": err.to_string() }))).into_response()
}

fn bad_request(error: String) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response()
}

async fn health_handler() -> (StatusCode, Json<Value>) {
    (StatusCode::OK, Json(json!({"status": "ok"})))
}

async fn readyz_handler(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    if let Err(e) = state.store.health_check().await {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status": "degraded", "storage": e.to_string()})),
        );
    }
    if let Err(e) = state.queue.health_check().await {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status": "degraded", "queue": e.to_string()})),
        );
    }
    (
        StatusCode::OK,
        Json(json!({"status": "ready", "queue_backend": state.queue.backend_name()})),
    )
}

async fn metrics_handler(State(state): State<AppState>) -> Response {
    match state.metrics.render_text() {
        Ok(text) => (StatusCode::OK, text).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn not_found_handler() -> (StatusCode, Json<Value>) {
    (StatusCode::NOT_FOUND, Json(json!({"error": "not found"})))
}

// --- Auth Handlers --------------------------------------------------------------

#[derive(Deserialize)]
struct RegisterRequest {
    tenant_name: String,
    tenant_slug: String,
    email: String,
    password: String,
    display_name: Option<String>,
}

async fn register_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> Response {
    let slug = req.tenant_slug.trim().to_ascii_lowercase();
    let email = req.email.trim();
    if slug.is_empty() || email.is_empty() || req.password.len() < 8 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "tenant_slug, email, and password (min 8 chars) are required"})),
        )
            .into_response();
    }

    // Answer the usual conflicts before the expensive password hash.
    match state.store.get_tenant_by_slug(&slug).await {
        Ok(Some(_)) => {
            return (
                StatusCode::CONFLICT,
                Json(json!({"error": format!("tenant '{slug}' already exists")})),
            )
                .into_response();
        }
        Ok(None) => {}
        Err(e) => return map_storage_error(e),
    }
    match state.store.find_user_by_email(email).await {
        Ok(Some(_)) => {
            return (
                StatusCode::CONFLICT,
                Json(json!({"error": format!("user '{email}' already exists")})),
            )
                .into_response();
        }
        Ok(None) => {}
        Err(e) => return map_storage_error(e),
    }

    let password_hash = match state.auth.hash_password(&req.password) {
        Ok(h) => h,
        Err(e) => return e.into_response(),
    };

    let display = req
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(email);

    // All or nothing: someone else may take the name or the email at this moment.
    let (tenant, user) = match state
        .store
        .register_tenant(
            &slug,
            req.tenant_name.trim(),
            email,
            &password_hash,
            display,
        )
        .await
    {
        Ok(created) => created,
        Err(e) => return map_storage_error(e),
    };
    session::sign_in(
        &state,
        &headers,
        StatusCode::CREATED,
        &user,
        Some(&tenant.slug),
        AuthMethod::Password,
    )
    .await
}

#[derive(Deserialize)]
struct LoginRequest {
    email: String,
    password: String,
    #[serde(default)]
    tenant_slug: Option<String>,
}

async fn login_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Response {
    let user = match state.store.find_user_by_email(&req.email).await {
        Ok(Some(u)) => u,
        Ok(None) => {
            // Equalize Argon2id work so unknown emails do not answer faster than known ones.
            let _ = state
                .auth
                .verify_password(&req.password, dummy_password_hash(&state.auth));
            return AuthError::Unauthorized("invalid credentials".to_string()).into_response();
        }
        Err(e) => return map_storage_error(e),
    };

    if user.password_hash.is_empty() {
        let _ = state
            .auth
            .verify_password(&req.password, dummy_password_hash(&state.auth));
        return AuthError::Unauthorized("invalid credentials".to_string()).into_response();
    }

    match state
        .auth
        .verify_password(&req.password, &user.password_hash)
    {
        Ok(true) => {}
        Ok(false) => {
            return AuthError::Unauthorized("invalid credentials".to_string()).into_response()
        }
        Err(e) => return e.into_response(),
    }

    session::sign_in(
        &state,
        &headers,
        StatusCode::OK,
        &user,
        req.tenant_slug.as_deref(),
        AuthMethod::Password,
    )
    .await
}

async fn me_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match authorize(&state, &headers, Action::ReadProfile).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    (
        StatusCode::OK,
        Json(json!({
            "tenant_id": ctx.tenant_id,
            "tenant_slug": ctx.tenant_slug,
            "email": ctx.email,
            "role": ctx.role.as_str(),
            "is_demo_readonly": ctx.is_demo_readonly,
            "public_demo_mode": state.auth.config().public_demo_mode,
            // How and when the user signed in; null without a user session.
            "session": ctx.session().map(|s| json!({
                "method": s.method,
                "authenticated_at": s.authenticated_at,
            })),
        })),
    )
        .into_response()
}

// --- Overview & Inventory v1 --------------------------------------------------

async fn overview_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match authorize(&state, &headers, Action::ReadOverview).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };

    let certs = match state
        .store
        .list_certificates(ctx.tenant_id, &CertFilter::default())
        .await
    {
        Ok(c) => c,
        Err(e) => return map_storage_error(e),
    };
    let services = match state.store.list_services(ctx.tenant_id).await {
        Ok(s) => s,
        Err(e) => return map_storage_error(e),
    };
    let alerts = match state.store.list_alerts(ctx.tenant_id, Some("open")).await {
        Ok(a) => a,
        Err(e) => return map_storage_error(e),
    };
    let schedules = match state.store.list_schedules(ctx.tenant_id).await {
        Ok(s) => s,
        Err(e) => return map_storage_error(e),
    };
    let recent_events = match state.store.list_change_events(ctx.tenant_id, 15).await {
        Ok(ev) => ev,
        Err(e) => return map_storage_error(e),
    };
    let risk = cip_storage::helpers::summarize_risk(&certs);

    let policy_compliant = certs.iter().filter(|c| c.compliant).count();
    let policy_violations = certs.iter().filter(|c| !c.compliant).count()
        + services.iter().filter(|s| !s.compliant).count();
    let pq_ready = certs.iter().filter(|c| c.post_quantum).count();
    let active_schedules = schedules.iter().filter(|s| s.enabled).count();

    let mut buckets = [0usize; 4];
    let mut key_algos: BTreeMap<String, usize> = BTreeMap::new();
    let mut sig_algos: BTreeMap<String, usize> = BTreeMap::new();

    for c in &certs {
        let score = c.risk_score.unwrap_or(0.0);
        if score < 20.0 {
            buckets[0] += 1;
        } else if score < 50.0 {
            buckets[1] += 1;
        } else if score < 70.0 {
            buckets[2] += 1;
        } else {
            buckets[3] += 1;
        }
        *key_algos
            .entry(c.key_algorithm.clone().unwrap_or_else(|| "unknown".into()))
            .or_default() += 1;
        *sig_algos
            .entry(
                c.signature_algorithm
                    .clone()
                    .unwrap_or_else(|| "unknown".into()),
            )
            .or_default() += 1;
    }

    (
        StatusCode::OK,
        Json(json!({
            "tenant_slug": ctx.tenant_slug,
            "is_demo_readonly": ctx.is_demo_readonly,
            "queue_backend": state.queue.backend_name(),
            "summary": {
                "certificates": certs.len(),
                "services": services.len(),
                "average_risk": risk.average_score,
                "max_score": risk.max_score,
                "high_risk": risk.high_risk_count,
                "policy_compliant": policy_compliant,
                "policy_violations": policy_violations,
                "post_quantum_ready": pq_ready,
                "open_alerts": alerts.len(),
                "active_schedules": active_schedules,
            },
            "risk_buckets": [
                {"bucket": "0-19 (Low)", "count": buckets[0]},
                {"bucket": "20-49 (Moderate)", "count": buckets[1]},
                {"bucket": "50-69 (Elevated)", "count": buckets[2]},
                {"bucket": "70-100 (High)", "count": buckets[3]},
            ],
            "key_algorithms": key_algos.into_iter().map(|(name, count)| json!({"name": name, "count": count})).collect::<Vec<_>>(),
            "signature_algorithms": sig_algos.into_iter().map(|(name, count)| json!({"name": name, "count": count})).collect::<Vec<_>>(),
            "recent_events": recent_events,
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct CertQueryParams {
    query: Option<String>,
    high_risk: Option<bool>,
    violations: Option<bool>,
    expired: Option<bool>,
}

/// `limit` and `offset` of a list request. Without them the lists are returned
/// as before: in full, or the newest 50 events or jobs.
#[derive(Deserialize)]
struct PageQuery {
    limit: Option<usize>,
    offset: Option<usize>,
}

fn paged_response<T: serde::Serialize>(
    name: &str,
    page: Page,
    paged: cip_storage::Paged<T>,
) -> Response {
    let body = json!({
        name: paged.items,
        "page": {"limit": page.limit, "offset": page.offset, "total": paged.total},
    });
    (StatusCode::OK, Json(body)).into_response()
}

async fn v1_certificates_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<CertQueryParams>,
    Query(paging): Query<PageQuery>,
) -> Response {
    let ctx = match authorize(&state, &headers, Action::ReadInventory).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let filter = CertFilter {
        query: q.query,
        high_risk_only: q.high_risk.unwrap_or(false),
        violations_only: q.violations.unwrap_or(false),
        expired_only: q.expired.unwrap_or(false),
    };
    let page = match Page::request(paging.limit, paging.offset, None) {
        Ok(page) => page,
        Err(e) => return bad_request(e),
    };
    match state
        .store
        .page_certificates(ctx.tenant_id, &filter, page)
        .await
    {
        Ok(certs) => paged_response("certificates", page, certs),
        Err(e) => map_storage_error(e),
    }
}

async fn v1_services_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(paging): Query<PageQuery>,
) -> Response {
    let ctx = match authorize(&state, &headers, Action::ReadInventory).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let page = match Page::request(paging.limit, paging.offset, None) {
        Ok(page) => page,
        Err(e) => return bad_request(e),
    };
    match state.store.page_services(ctx.tenant_id, page).await {
        Ok(services) => paged_response("services", page, services),
        Err(e) => map_storage_error(e),
    }
}

async fn v1_trust_graph_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match authorize(&state, &headers, Action::ReadInventory).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let certs = match state
        .store
        .list_certificates(ctx.tenant_id, &CertFilter::default())
        .await
    {
        Ok(c) => c,
        Err(e) => return map_storage_error(e),
    };
    let services = match state.store.list_services(ctx.tenant_id).await {
        Ok(s) => s,
        Err(e) => return map_storage_error(e),
    };
    let edges = match state.store.list_trust_edges(ctx.tenant_id).await {
        Ok(e) => e,
        Err(e) => return map_storage_error(e),
    };
    (
        StatusCode::OK,
        Json(json!({
            "certificates": certs,
            "services": services,
            "edges": edges,
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct AlertQueryParams {
    status: Option<String>,
}

async fn v1_alerts_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AlertQueryParams>,
    Query(paging): Query<PageQuery>,
) -> Response {
    let ctx = match authorize(&state, &headers, Action::ReadAlerts).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let page = match Page::request(paging.limit, paging.offset, None) {
        Ok(page) => page,
        Err(e) => return bad_request(e),
    };
    match state
        .store
        .page_alerts(ctx.tenant_id, q.status.as_deref(), page)
        .await
    {
        Ok(alerts) => paged_response("alerts", page, alerts),
        Err(e) => map_storage_error(e),
    }
}

async fn v1_ack_alert_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let ctx = match authorize(&state, &headers, Action::AcknowledgeAlert).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match state.store.acknowledge_alert(ctx.tenant_id, id).await {
        Ok(true) => (StatusCode::OK, Json(json!({"acknowledged": true}))).into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "alert not found"})),
        )
            .into_response(),
        Err(e) => map_storage_error(e),
    }
}

#[derive(Deserialize)]
struct StreamQuery {
    token: Option<String>,
}

async fn v1_alerts_stream_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StreamQuery>,
) -> Response {
    let credentials = if let Some(tok) = q.token.as_deref().filter(|s| !s.trim().is_empty()) {
        Credentials {
            authorization: Some(format!("Bearer {}", tok.trim())),
            api_key: None,
            session: None,
            demo_fallback: false,
        }
    } else {
        Credentials::from_headers(&state, &headers)
    };
    let ctx = match credentials.authorize(&state, Action::ReadAlerts).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };

    let feed = match alert_feed::subscribe(state, credentials, ctx.tenant_id).await {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            )
                .into_response()
        }
    };

    let stream = feed.map(|res| match res {
        Ok(ev) => {
            let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
            Ok::<Event, Infallible>(Event::default().event("alert").data(data))
        }
        Err(FeedError::Broker) => Ok(Event::default().comment("broker-error")),
        Err(FeedError::Access(_)) => Ok(Event::default().comment("access-ended")),
    });

    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response()
}

async fn v1_events_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(paging): Query<PageQuery>,
) -> Response {
    let ctx = match authorize(&state, &headers, Action::ReadEvents).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let page = match Page::request(paging.limit, paging.offset, Some(50)) {
        Ok(page) => page,
        Err(e) => return bad_request(e),
    };
    match state.store.page_change_events(ctx.tenant_id, page).await {
        Ok(events) => paged_response("events", page, events),
        Err(e) => map_storage_error(e),
    }
}

#[derive(Deserialize)]
struct BlastRadiusQuery {
    algorithm: String,
}

async fn v1_blast_radius_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<BlastRadiusQuery>,
) -> Response {
    let ctx = match authorize(&state, &headers, Action::ReadInventory).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let twin = match state.store.load_twin(ctx.tenant_id).await {
        Ok(t) => t,
        Err(e) => return map_storage_error(e),
    };
    let needle = q.algorithm.trim().to_ascii_lowercase();
    let mut impacts = Vec::new();
    for algo in twin.algorithms.values() {
        if algo.meta.label.to_ascii_lowercase().contains(&needle) {
            for item in blast_radius_of_algorithm(&twin, algo.meta.id) {
                impacts.push(json!({
                    "kind": item.kind,
                    "id": item.id.to_string(),
                    "label": item.label,
                }));
            }
        }
    }
    (
        StatusCode::OK,
        Json(json!({
            "algorithm": q.algorithm,
            "impacts": impacts,
        })),
    )
        .into_response()
}

async fn v1_observatory_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match authorize(&state, &headers, Action::ReadInventory).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let twin = match state.store.load_twin(ctx.tenant_id).await {
        Ok(t) => t,
        Err(e) => return map_storage_error(e),
    };
    let snap = snapshot_from_twin(&twin);
    (StatusCode::OK, Json(json!({ "counts": snap.counts }))).into_response()
}

async fn v1_export_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match authorize(&state, &headers, Action::ExportInventory).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let certs = match state
        .store
        .list_certificates(ctx.tenant_id, &CertFilter::default())
        .await
    {
        Ok(c) => c,
        Err(e) => return map_storage_error(e),
    };
    let services = match state.store.list_services(ctx.tenant_id).await {
        Ok(s) => s,
        Err(e) => return map_storage_error(e),
    };
    let alerts = match state.store.list_alerts(ctx.tenant_id, None).await {
        Ok(a) => a,
        Err(e) => return map_storage_error(e),
    };
    let risk = cip_storage::helpers::summarize_risk(&certs);
    let pq_ready = certs.iter().filter(|c| c.post_quantum).count();
    let compliant = certs.iter().filter(|c| c.compliant).count();
    let violations = certs.iter().filter(|c| !c.compliant).count()
        + services.iter().filter(|s| !s.compliant).count();

    let certs_json: Vec<Value> = certs
        .iter()
        .map(|c| {
            json!({
                "id": c.id.to_string(),
                "subject": c.subject,
                "issuer": c.issuer,
                "fingerprint_sha256": c.fingerprint_sha256,
                "serial": c.serial,
                "subject_alt_names": c.subject_alt_names,
                "issuer_signature": c.issuer_signature,
                "revocation_status": c.revocation_status,
                "revocation_checked_at": c.revocation_checked_at,
                "key_algorithm": c.key_algorithm,
                "key_bits": c.key_bits,
                "signature_algorithm": c.signature_algorithm,
                "not_before": c.not_before.timestamp(),
                "not_after": c.not_after.timestamp(),
                "risk_score": c.risk_score,
                "compliant": c.compliant,
                "post_quantum": c.post_quantum,
                "violations": c.violations,
            })
        })
        .collect();

    let services_json: Vec<Value> = services
        .iter()
        .map(|s| {
            json!({
                "label": s.label,
                "protocol_version": s.protocol_version,
                "cipher_suite": s.cipher_suite,
                "certificate_validation": s.certificate_validation,
                "risk_score": s.risk_score,
                "compliant": s.compliant,
                "violations": s.violations,
            })
        })
        .collect();

    let alerts_json: Vec<Value> = alerts
        .iter()
        .map(|a| {
            json!({
                "severity": a.severity,
                "source": a.source,
                "message": a.message,
            })
        })
        .collect();

    (
        StatusCode::OK,
        Json(json!({
            "generated_at": chrono::Utc::now().timestamp(),
            "policy": "baseline",
            "summary": {
                "certificates": certs.len(),
                "services": services.len(),
                "average_risk": risk.average_score,
                "high_risk": risk.high_risk_count,
                "policy_compliant": compliant,
                "policy_violations": violations,
                "post_quantum_ready": pq_ready,
            },
            "certificates": certs_json,
            "services": services_json,
            "alerts": alerts_json,
        })),
    )
        .into_response()
}

// --- Scans & Schedules v1 -----------------------------------------------------

#[derive(Deserialize)]
struct TlsScanRequest {
    targets: Vec<String>,
    #[serde(default = "default_true")]
    r#async: bool,
}

#[derive(Deserialize)]
struct PathsScanRequest {
    paths: Vec<String>,
    #[serde(default)]
    r#async: bool,
}

fn default_true() -> bool {
    true
}

async fn v1_scan_tls_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<TlsScanRequest>,
) -> Response {
    let ctx = match authorize(&state, &headers, Action::RunScan).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if req.targets.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "expected at least one target"})),
        )
            .into_response();
    }
    if let Err(e) = state.policy.check_targets(&req.targets) {
        return bad_request(e);
    }
    enqueue_or_run_scan(
        &state,
        ctx.tenant_id,
        ScanJobKind::TlsTargets,
        req.targets,
        req.r#async,
    )
    .await
}

async fn v1_scan_paths_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PathsScanRequest>,
) -> Response {
    let ctx = match authorize(&state, &headers, Action::RunScan).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if req.paths.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "expected at least one path"})),
        )
            .into_response();
    }
    if let Err(e) = state.policy.check_paths(&req.paths) {
        return bad_request(e);
    }
    enqueue_or_run_scan(
        &state,
        ctx.tenant_id,
        ScanJobKind::X509Paths,
        req.paths,
        req.r#async,
    )
    .await
}

async fn enqueue_or_run_scan(
    state: &AppState,
    tenant_id: Uuid,
    kind: ScanJobKind,
    items: Vec<String>,
    run_async: bool,
) -> Response {
    let tp = current_traceparent();
    let job = match state
        .store
        .create_scan_job(tenant_id, None, kind, items.clone(), tp.clone())
        .await
    {
        Ok(j) => j,
        Err(e) => return map_storage_error(e),
    };

    let (targets, paths) = match kind {
        ScanJobKind::TlsTargets => (items, Vec::new()),
        ScanJobKind::X509Paths => (Vec::new(), items),
    };

    let msg = ScanJobMessage {
        job_id: job.id,
        tenant_id,
        schedule_id: None,
        kind: kind.as_str().to_string(),
        targets,
        paths,
        traceparent: tp,
        attempt: 0,
    };

    if run_async {
        if let Err(e) = state.queue.enqueue(&msg).await {
            let err_msg = format!("enqueue failed: {e}");
            if let Err(mark_err) = state.store.mark_job_failed(job.id, &err_msg).await {
                tracing::error!(
                    job_id = %job.id,
                    "failed to mark unqueued scan job as failed: {mark_err}"
                );
            }
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"job_id": job.id, "status": "failed", "error": err_msg})),
            )
                .into_response();
        }
        (
            StatusCode::ACCEPTED,
            Json(json!({
                "job_id": job.id,
                "status": "queued",
                "scanned": 0,
            })),
        )
            .into_response()
    } else {
        match execute_scan_job(
            &state.store,
            &state.alerts,
            &state.metrics,
            &state.http,
            &state.policy,
            &msg,
        )
        .await
        {
            Ok(scanned) => (
                StatusCode::OK,
                Json(json!({
                    "job_id": job.id,
                    "status": "succeeded",
                    "scanned": scanned,
                })),
            )
                .into_response(),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"job_id": job.id, "status": "failed", "error": e.to_string()})),
            )
                .into_response(),
        }
    }
}

async fn v1_list_jobs_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(paging): Query<PageQuery>,
) -> Response {
    let ctx = match authorize(&state, &headers, Action::ReadScans).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let page = match Page::request(paging.limit, paging.offset, Some(50)) {
        Ok(page) => page,
        Err(e) => return bad_request(e),
    };
    match state.store.page_scan_jobs(ctx.tenant_id, page).await {
        Ok(jobs) => paged_response("jobs", page, jobs),
        Err(e) => map_storage_error(e),
    }
}

async fn v1_get_job_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let ctx = match authorize(&state, &headers, Action::ReadScans).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match state.store.get_scan_job(ctx.tenant_id, id).await {
        Ok(Some(job)) => (StatusCode::OK, Json(json!({"job": job}))).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "job not found"})),
        )
            .into_response(),
        Err(e) => map_storage_error(e),
    }
}

async fn v1_list_schedules_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match authorize(&state, &headers, Action::ReadSchedules).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match state.store.list_schedules(ctx.tenant_id).await {
        Ok(schedules) => (StatusCode::OK, Json(json!({"schedules": schedules}))).into_response(),
        Err(e) => map_storage_error(e),
    }
}

async fn v1_create_schedule_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut input): Json<CreateScheduleInput>,
) -> Response {
    let ctx = match authorize(&state, &headers, Action::CreateSchedule).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let Ok(port) = u16::try_from(input.target_port) else {
        return bad_request("target_port must be between 0 and 65535".to_string());
    };
    let target = format_host_port(&input.target_host, port);
    let parsed_targets = match state.policy.check_targets(&[target]) {
        Ok(targets) => targets,
        Err(e) => return bad_request(e),
    };
    if let Some(parsed) = parsed_targets.first() {
        input.target_host = parsed.host.clone();
        input.target_port = i32::from(parsed.port);
    }
    match state.store.create_schedule(ctx.tenant_id, input).await {
        Ok(schedule) => (StatusCode::CREATED, Json(schedule)).into_response(),
        Err(e) => map_storage_error(e),
    }
}

async fn v1_delete_schedule_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let ctx = match authorize(&state, &headers, Action::DeleteSchedule).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match state.store.delete_schedule(ctx.tenant_id, id).await {
        Ok(true) => (StatusCode::OK, Json(json!({"deleted": true}))).into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "schedule not found"})),
        )
            .into_response(),
        Err(e) => map_storage_error(e),
    }
}

// --- Admin: Webhooks & API Keys -----------------------------------------------

async fn v1_list_webhooks_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match authorize(&state, &headers, Action::ListWebhooks).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match state.store.list_webhooks(ctx.tenant_id).await {
        Ok(webhooks) => (StatusCode::OK, Json(json!({"webhooks": webhooks}))).into_response(),
        Err(e) => map_storage_error(e),
    }
}

async fn v1_create_webhook_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreateWebhookInput>,
) -> Response {
    let ctx = match authorize(&state, &headers, Action::CreateWebhook).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = state.policy.check_webhook_url(&input.url) {
        return bad_request(e);
    }
    match state.store.create_webhook(ctx.tenant_id, input).await {
        Ok(webhook) => (StatusCode::CREATED, Json(webhook)).into_response(),
        Err(e) => map_storage_error(e),
    }
}

async fn v1_delete_webhook_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let ctx = match authorize(&state, &headers, Action::DeleteWebhook).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match state.store.delete_webhook(ctx.tenant_id, id).await {
        Ok(true) => (StatusCode::OK, Json(json!({"deleted": true}))).into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "webhook not found"})),
        )
            .into_response(),
        Err(e) => map_storage_error(e),
    }
}

async fn v1_list_api_keys_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match authorize(&state, &headers, Action::ListApiKeys).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match state.store.list_api_keys(ctx.tenant_id).await {
        Ok(keys) => (StatusCode::OK, Json(json!({"api_keys": keys}))).into_response(),
        Err(e) => map_storage_error(e),
    }
}

#[derive(Deserialize)]
struct CreateApiKeyRequest {
    name: String,
    role: Role,
}

async fn v1_create_api_key_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateApiKeyRequest>,
) -> Response {
    let ctx = match authorize(&state, &headers, Action::CreateApiKey).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let (plaintext, prefix, key_hash) = AuthService::generate_api_key();
    match state
        .store
        .create_api_key(ctx.tenant_id, req.name.trim(), &prefix, &key_hash, req.role)
        .await
    {
        Ok(record) => (
            StatusCode::CREATED,
            Json(json!({
                "api_key": record,
                "key": plaintext,
                "plaintext_key": plaintext,
            })),
        )
            .into_response(),
        Err(e) => map_storage_error(e),
    }
}

async fn v1_revoke_api_key_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let ctx = match authorize(&state, &headers, Action::RevokeApiKey).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match state.store.revoke_api_key(ctx.tenant_id, id).await {
        Ok(true) => (StatusCode::OK, Json(json!({"revoked": true}))).into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "api key not found"})),
        )
            .into_response(),
        Err(e) => map_storage_error(e),
    }
}

// --- Legacy Compatibility Handlers --------------------------------------------

async fn legacy_certificates_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let ctx = match authorize(&state, &headers, Action::ReadInventory).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match state
        .store
        .list_certificates(ctx.tenant_id, &CertFilter::default())
        .await
    {
        Ok(certs) => {
            let serialized: Vec<_> = certs
                .into_iter()
                .map(|c| {
                    json!({
                        "subject": c.subject,
                        "issuer": c.issuer,
                        "not_before": c.not_before.timestamp(),
                        "not_after": c.not_after.timestamp(),
                        "risk_score": c.risk_score,
                    })
                })
                .collect();
            (StatusCode::OK, Json(json!({ "certificates": serialized }))).into_response()
        }
        Err(e) => map_storage_error(e),
    }
}

async fn legacy_risk_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match authorize(&state, &headers, Action::ReadInventory).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match state.store.risk_summary(ctx.tenant_id).await {
        Ok(summary) => (StatusCode::OK, Json(summary)).into_response(),
        Err(e) => map_storage_error(e),
    }
}

async fn legacy_alerts_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match authorize(&state, &headers, Action::ReadAlerts).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match state.store.list_alerts(ctx.tenant_id, None).await {
        Ok(alerts) => {
            let out: Vec<_> = alerts
                .into_iter()
                .map(|a| {
                    json!({
                        "severity": a.severity,
                        "source": a.source,
                        "message": a.message,
                    })
                })
                .collect();
            (StatusCode::OK, Json(json!({ "alerts": out }))).into_response()
        }
        Err(e) => map_storage_error(e),
    }
}

#[derive(Deserialize)]
struct LegacyScanRequest {
    paths: Vec<String>,
}

async fn legacy_scan_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let ctx = match authorize(&state, &headers, Action::RunScan).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let req: LegacyScanRequest = match serde_json::from_str(&body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("invalid request body: {e}")})),
            )
                .into_response()
        }
    };
    if req.paths.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "expected at least one path"})),
        )
            .into_response();
    }

    if let Err(e) = state.policy.check_paths(&req.paths) {
        return bad_request(e);
    }

    let paths: Vec<PathBuf> = req.paths.into_iter().map(PathBuf::from).collect();
    let twin = match cip_worker::run_discovery_and_analysis(
        &state.store,
        &state.policy,
        paths,
        Vec::new(),
    )
    .await
    {
        Ok(t) => t,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": format!("discovery failed: {e}")})),
            )
                .into_response()
        }
    };

    let stored = cip_worker::store_scan_and_publish(
        &state.store,
        &state.alerts,
        &state.metrics,
        ctx.tenant_id,
        &twin,
    )
    .await;
    if let Err(e) = stored {
        return map_storage_error(e);
    }

    let mut certs: Vec<_> = twin.certificates.values().collect();
    certs.sort_by(|a, b| a.subject.cmp(&b.subject));
    let results: Vec<Value> = certs
        .into_iter()
        .map(|c| {
            let warnings = match &c.meta.compliance {
                cip_core::ComplianceStatus::NonCompliant(v) => v.clone(),
                _ => Vec::new(),
            };
            json!({
                "subject": c.subject,
                "issuer": c.issuer,
                "risk_score": c.meta.risk_score.map(|s| s.0),
                "findings": Vec::<String>::new(),
                "warnings": warnings,
            })
        })
        .collect();

    (
        StatusCode::OK,
        Json(json!({
            "scanned": results.len(),
            "certificates": results,
        })),
    )
        .into_response()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use cip_queue::{connect_queue, AlertEvent};
    use cip_storage::MemoryStore;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    pub(crate) fn testdata_policy() -> Arc<ScanPolicy> {
        Arc::new(ScanPolicy {
            allow_private_targets: false,
            scan_roots: cip_discovery_x509::ScanRoots::new(&["../../testdata"]).unwrap(),
            ..ScanPolicy::default()
        })
    }

    pub(crate) fn alert_for(tenant_id: Uuid) -> AlertEvent {
        AlertEvent {
            id: Uuid::new_v4(),
            tenant_id,
            severity: "Critical".to_string(),
            source: "risk".to_string(),
            subject_label: "CN=example.com".to_string(),
            message: "test alert".to_string(),
            observed_at: 0,
            traceparent: None,
        }
    }

    pub(crate) async fn test_state(public_demo_mode: bool, dev_auth_disabled: bool) -> AppState {
        let store: Arc<dyn TwinStore> = Arc::new(MemoryStore::new());
        let q = connect_queue(Some("memory://")).await.unwrap();
        let mut auth_cfg =
            AuthConfig::with_ed25519(3600, public_demo_mode, dev_auth_disabled).unwrap();
        auth_cfg.passkey = Some(cip_auth::PasskeyConfig {
            rp_id: "localhost".to_string(),
            rp_name: "Vanta CIP".to_string(),
            rp_origin: "http://localhost".to_string(),
            require_user_verification: false,
        });
        let auth = Arc::new(AuthService::new(auth_cfg));
        if public_demo_mode {
            let demo = store.ensure_demo_tenant().await.unwrap();
            store.seed_demo_data(demo.id).await.unwrap();
        }
        let metrics = Arc::new(CipMetrics::new("cip-api-test").unwrap());
        let graphql_schema = graphql::build_schema(
            Arc::clone(&store),
            q.clone(),
            Arc::clone(&metrics),
            testdata_policy(),
        );
        AppState {
            store,
            queue: q.scans,
            alerts: q.alerts,
            auth,
            metrics,
            http: reqwest::Client::new(),
            policy: testdata_policy(),
            static_dir: None,
            cors_origins: parse_cors_origins("https://app.example.com").unwrap(),
            graphql_schema,
        }
    }

    #[tokio::test]
    async fn jwks_and_auth_providers_endpoints_expose_eddsa_public_key() {
        let state = test_state(false, false).await;
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        let jwks: Value = client
            .get(format!("http://{addr}/.well-known/jwks.json"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(jwks["keys"][0]["kty"], "OKP");
        assert_eq!(jwks["keys"][0]["alg"], "EdDSA");

        let providers: Value = client
            .get(format!("http://{addr}/api/v1/auth/providers"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(providers["jwt_algorithm"], "EdDSA");
        assert_eq!(providers["passkey_enabled"], true);
        assert_eq!(providers["oidc_enabled"], false);
    }

    #[test]
    fn disabled_auth_needs_a_loopback_address() {
        let config = |dev_auth_disabled| AuthConfig {
            jwt_secret: "test-secret".to_string(),
            jwt_ttl_secs: 3600,
            public_demo_mode: false,
            dev_auth_disabled,
            jwt_key: None,
            oidc: None,
            passkey: None,
            insecure_cookies: false,
        };
        for local in ["127.0.0.1", "::1", "localhost"] {
            assert!(check_dev_auth(&config(true), local).is_ok(), "{local}");
        }
        for open in ["0.0.0.0", "::", "192.168.1.10", "cip.example.com"] {
            let err = check_dev_auth(&config(true), open).unwrap_err();
            assert!(err.contains("CIP_DEV_AUTH_DISABLED"), "{err}");
            assert!(check_dev_auth(&config(false), open).is_ok(), "{open}");
        }
    }

    #[test]
    fn cors_origins_are_parsed_strictly() {
        assert!(parse_cors_origins(" , ").unwrap().is_empty());
        assert_eq!(
            parse_cors_origins("https://App.example.com:443/, http://localhost:5173").unwrap(),
            ["https://app.example.com", "http://localhost:5173"]
        );
        for bad in [
            "*",
            "null",
            "app.example.com",
            "https://a.test/x",
            "ftp://a.test",
        ] {
            assert!(parse_cors_origins(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn only_listed_origins_get_cors_headers() {
        let app = build_router(test_state(true, false).await);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = reqwest::Client::new();
        for (origin, allowed) in [
            ("https://app.example.com", true),
            ("https://evil.example.com", false),
        ] {
            let url = format!("http://{addr}/api/v1/overview");
            let read = client.get(&url).header("Origin", origin).send();
            let preflight = client
                .request(Method::OPTIONS, &url)
                .header("Origin", origin)
                .header("Access-Control-Request-Method", "DELETE")
                .header("Access-Control-Request-Headers", "authorization")
                .send();
            for resp in [read.await.unwrap(), preflight.await.unwrap()] {
                assert_eq!(resp.status(), 200);
                let header = resp.headers().get("access-control-allow-origin");
                assert_eq!(header.map(|v| v == origin), allowed.then_some(true));
            }
        }
    }

    #[tokio::test]
    async fn alert_stream_ends_when_the_key_is_revoked() {
        let state = test_state(false, false).await;
        let tenant = state.store.create_tenant("sse", "S", false).await.unwrap();
        let (key, prefix, hash) = AuthService::generate_api_key();
        let record = state
            .store
            .create_api_key(tenant.id, "sse", &prefix, &hash, Role::Viewer)
            .await
            .unwrap();
        let app = build_router(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let resp = reqwest::Client::new()
            .get(format!("http://{addr}/api/v1/alerts/stream?token={key}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        state
            .store
            .revoke_api_key(tenant.id, record.id)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        state.alerts.publish(&alert_for(tenant.id)).await.unwrap();
        let body = tokio::time::timeout(Duration::from_secs(10), resp.text())
            .await
            .expect("the stream stayed open")
            .unwrap();
        assert!(!body.contains("test alert"), "{body}");
    }

    #[tokio::test]
    async fn public_demo_allows_reads_and_blocks_writes() {
        let app = build_router(test_state(true, false).await);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = reqwest::Client::new();
        let overview = client
            .get(format!("http://{addr}/api/v1/overview"))
            .send()
            .await
            .unwrap();
        assert_eq!(overview.status(), 200);
        let body: Value = overview.json().await.unwrap();
        assert_eq!(body["summary"]["certificates"], 7);

        let write_attempt = client
            .post(format!("http://{addr}/api/v1/schedules"))
            .json(&json!({"name": "x", "target_host": "example.com", "target_port": 443, "interval_secs": 120}))
            .send()
            .await
            .unwrap();
        assert_eq!(write_attempt.status(), 403);
    }

    #[tokio::test]
    async fn lists_can_be_read_in_pages() {
        let app = build_router(test_state(true, false).await);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let get = |path: String| async move {
            let resp = reqwest::get(format!("http://{addr}/api/v1/{path}"))
                .await
                .unwrap();
            let status = resp.status().as_u16();
            (status, resp.json::<Value>().await.unwrap())
        };
        let count = |body: &Value, name: &str| body[name].as_array().unwrap().len();

        // Without paging parameters the whole list is still returned.
        let (_, all) = get("certificates".to_string()).await;
        assert_eq!(count(&all, "certificates"), 7);
        let mut seen = Vec::new();
        for offset in [0, 3, 6] {
            let (status, body) = get(format!("certificates?limit=3&offset={offset}")).await;
            assert_eq!(status, 200);
            assert_eq!(
                body["page"],
                json!({"limit": 3, "offset": offset, "total": 7})
            );
            seen.extend(body["certificates"].as_array().unwrap().clone());
        }
        assert_eq!(Value::from(seen), all["certificates"]);

        for (name, path) in [
            ("services", "services"),
            ("alerts", "alerts"),
            ("events", "events"),
        ] {
            let (_, body) = get(format!("{path}?limit=1&offset=1")).await;
            assert_eq!(count(&body, name), 1, "{name}");
            assert!(body["page"]["total"].as_u64().unwrap() > 1, "{name}");
        }
        for bad in ["limit=0", "limit=501"] {
            assert_eq!(get(format!("certificates?{bad}")).await.0, 400, "{bad}");
        }
    }

    #[tokio::test]
    async fn register_login_scan_and_prometheus_metrics_work_end_to_end() {
        let state = test_state(false, false).await;
        let mut alerts = state.alerts.subscribe(None).await.unwrap();
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = reqwest::Client::new();
        let reg = client
            .post(format!("http://{addr}/api/v1/auth/register"))
            .json(&json!({
                "tenant_name": "Acme Security",
                "tenant_slug": "acme-sec",
                "email": "admin@acme.test",
                "password": "super-secret-password"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(reg.status(), 201);
        let reg_json: Value = reg.json().await.unwrap();
        let token = reg_json["token"].as_str().unwrap().to_string();

        let scan_resp = client
            .post(format!("http://{addr}/scan"))
            .bearer_auth(&token)
            .json(&json!({"paths": ["../../testdata/weak.pem", "../../testdata/strong.pem"]}))
            .send()
            .await
            .unwrap();
        assert_eq!(scan_resp.status(), 200);
        let scan_json: Value = scan_resp.json().await.unwrap();
        assert_eq!(scan_json["scanned"], 2);
        // No worker runs here, so the request itself has published them.
        let alert = tokio::time::timeout(Duration::from_secs(5), alerts.next()).await;
        assert!(alert.unwrap().is_some());

        let blast = client
            .get(format!("http://{addr}/api/v1/blast-radius?algorithm=rsa"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(blast.status(), 200);
        let blast_json: Value = blast.json().await.unwrap();
        assert!(!blast_json["impacts"].as_array().unwrap().is_empty());

        let metrics_text = client
            .get(format!("http://{addr}/metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(metrics_text.contains("cip_http_requests_total"));
    }

    #[tokio::test]
    async fn internal_targets_and_outside_paths_are_rejected() {
        let app = build_router(test_state(false, true).await);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = reqwest::Client::new();
        let too_many = vec!["example.com"; cip_worker::MAX_SCAN_ITEMS + 1];
        for (route, body) in [
            ("scan", json!({"paths": ["Cargo.toml"]})),
            (
                "api/v1/scans/paths",
                json!({"paths": ["Cargo.toml"], "async": true}),
            ),
            (
                "api/v1/scans/tls",
                json!({"targets": ["169.254.169.254:80"]}),
            ),
            ("api/v1/scans/tls", json!({"targets": too_many})),
            (
                "api/v1/schedules",
                json!({"name": "x", "target_host": "10.0.0.1", "target_port": 443, "interval_secs": 60}),
            ),
            (
                "api/v1/webhooks",
                json!({"name": "x", "url": "http://127.0.0.1:4222/", "min_severity": "Info", "secret_hmac": "s"}),
            ),
        ] {
            let resp = client
                .post(format!("http://{addr}/{route}"))
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 400, "{route}");
        }
    }

    #[tokio::test]
    async fn webhook_severity_must_be_one_the_database_accepts() {
        let app = build_router(test_state(false, true).await);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = reqwest::Client::new();
        for (severity, expected) in [
            ("Info", 201),
            ("Warning", 201),
            ("Critical", 201),
            ("high", 400),
            ("critical", 400),
        ] {
            let resp = client
                .post(format!("http://{addr}/api/v1/webhooks"))
                .json(&json!({
                    "name": "x",
                    "url": "https://hooks.example.com/x",
                    "min_severity": severity,
                    "secret_hmac": "s",
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), expected, "{severity}");
        }
    }

    #[tokio::test]
    async fn webhook_secrets_and_api_key_hashes_are_never_returned() {
        let app = build_router(test_state(false, true).await);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = reqwest::Client::new();
        let secret = "super-secret-webhook-hmac-value";
        let created_wh_resp = client
            .post(format!("http://{addr}/api/v1/webhooks"))
            .json(&json!({
                "name": "alerts",
                "url": "https://hooks.example.com/alerts",
                "min_severity": "Critical",
                "secret_hmac": secret,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(created_wh_resp.status(), 201);
        let created_wh_text = created_wh_resp.text().await.unwrap();
        assert!(!created_wh_text.contains(secret), "{created_wh_text}");
        let created_wh: Value = serde_json::from_str(&created_wh_text).unwrap();
        assert!(created_wh.get("secret_hmac").is_none(), "{created_wh}");

        let list_wh_resp = client
            .get(format!("http://{addr}/api/v1/webhooks"))
            .send()
            .await
            .unwrap();
        assert_eq!(list_wh_resp.status(), 200);
        let list_wh_text = list_wh_resp.text().await.unwrap();
        assert!(!list_wh_text.contains(secret), "{list_wh_text}");
        let list_wh: Value = serde_json::from_str(&list_wh_text).unwrap();
        assert!(
            list_wh["webhooks"][0].get("secret_hmac").is_none(),
            "{list_wh}"
        );

        let created_key_resp = client
            .post(format!("http://{addr}/api/v1/api-keys"))
            .json(&json!({"name": "ci", "role": "viewer"}))
            .send()
            .await
            .unwrap();
        assert_eq!(created_key_resp.status(), 201);
        let created_key: Value = created_key_resp.json().await.unwrap();
        assert!(created_key["key"].is_string(), "{created_key}");
        assert!(created_key["plaintext_key"].is_string(), "{created_key}");
        assert!(
            created_key["api_key"]["key_prefix"].is_string(),
            "{created_key}"
        );
        assert!(
            created_key["api_key"].get("key_hash").is_none(),
            "{created_key}"
        );

        let list_keys_resp = client
            .get(format!("http://{addr}/api/v1/api-keys"))
            .send()
            .await
            .unwrap();
        assert_eq!(list_keys_resp.status(), 200);
        let list_keys: Value = list_keys_resp.json().await.unwrap();
        assert!(
            list_keys["api_keys"][0].get("key_hash").is_none(),
            "{list_keys}"
        );
    }

    #[tokio::test]
    async fn queued_scans_run_without_a_broker() {
        let state = test_state(false, true).await;
        spawn_local_worker(&state);
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = reqwest::Client::new();
        let queued: Value = client
            .post(format!("http://{addr}/api/v1/scans/paths"))
            .json(&json!({"paths": ["../../testdata/weak.pem"], "async": true}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let url = format!(
            "http://{addr}/api/v1/scans/jobs/{}",
            queued["job_id"].as_str().unwrap()
        );
        let mut status = String::new();
        for _ in 0..100 {
            let body: Value = client.get(&url).send().await.unwrap().json().await.unwrap();
            status = body["job"]["status"].as_str().unwrap().to_string();
            if status == "succeeded" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(status, "succeeded");
    }

    #[tokio::test]
    async fn health_endpoint_serves_over_loopback_socket() {
        let app = build_router(test_state(false, true).await);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        assert!(resp.contains("200 OK"));
        assert!(resp.contains(r#""status":"ok""#));
    }

    pub(crate) struct FailingScanQueue;

    impl ScanQueue for FailingScanQueue {
        fn backend_name(&self) -> &'static str {
            "failing-test"
        }

        fn enqueue<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _job: &'life1 ScanJobMessage,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<(), cip_queue::QueueError>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Err(cip_queue::QueueError::Publish("queue down".to_string())) })
        }

        fn subscribe<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _group: &'life1 str,
            _consumer: &'life2 str,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<cip_queue::DeliveryStream, cip_queue::QueueError>,
                    > + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Err(cip_queue::QueueError::Subscribe("unused".to_string())) })
        }

        fn health_check<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<(), cip_queue::QueueError>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }
    }

    #[test]
    fn format_and_resolve_bind_addresses_support_ipv6_and_localhost() {
        assert_eq!(format_host_port("127.0.0.1", 8080), "127.0.0.1:8080");
        assert_eq!(format_host_port("::1", 50051), "[::1]:50051");
        assert_eq!(format_host_port("::", 50051), "[::]:50051");
        assert_eq!(format_host_port("[::1]", 50051), "[::1]:50051");
        assert_eq!(format_host_port("2001:db8::1", 8443), "[2001:db8::1]:8443");
        assert_eq!(format_host_port("localhost", 50051), "localhost:50051");

        assert_eq!(
            resolve_bind_socket_addr("::1", 50051).unwrap(),
            "[::1]:50051".parse().unwrap()
        );
        assert_eq!(
            resolve_bind_socket_addr("::", 50051).unwrap(),
            "[::]:50051".parse().unwrap()
        );
        assert_eq!(
            resolve_bind_socket_addr("127.0.0.1", 50051).unwrap(),
            "127.0.0.1:50051".parse().unwrap()
        );
        let local = resolve_bind_socket_addr("localhost", 50051).unwrap();
        assert_eq!(local.port(), 50051);
        assert!(local.ip().is_loopback());
    }

    #[tokio::test]
    async fn register_with_duplicate_email_does_not_orphan_tenant() {
        let state = test_state(false, false).await;
        let app = build_router(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = reqwest::Client::new();
        let first = client
            .post(format!("http://{addr}/api/v1/auth/register"))
            .json(&json!({
                "tenant_name": "First",
                "tenant_slug": "first-org",
                "email": "shared@example.test",
                "password": "strong-password-1"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(first.status(), 201);

        let dup_email = client
            .post(format!("http://{addr}/api/v1/auth/register"))
            .json(&json!({
                "tenant_name": "Second",
                "tenant_slug": "second-org",
                "email": "shared@example.test",
                "password": "strong-password-2"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(dup_email.status(), 409);
        assert!(state
            .store
            .get_tenant_by_slug("second-org")
            .await
            .unwrap()
            .is_none());

        let second_ok = client
            .post(format!("http://{addr}/api/v1/auth/register"))
            .json(&json!({
                "tenant_name": "Second",
                "tenant_slug": "second-org",
                "email": "other@example.test",
                "password": "strong-password-2"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(second_ok.status(), 201);
    }

    #[tokio::test]
    async fn login_supports_multiple_tenants_and_unknown_email_fails_uniformly() {
        let state = test_state(false, false).await;
        let t1 = state
            .store
            .create_tenant("alpha", "Alpha", false)
            .await
            .unwrap();
        let t2 = state
            .store
            .create_tenant("beta", "Beta", false)
            .await
            .unwrap();
        let hash = state.auth.hash_password("correct-horse-battery").unwrap();
        let user = state
            .store
            .create_user("multi@example.test", &hash, "Multi User")
            .await
            .unwrap();
        state
            .store
            .upsert_membership(t1.id, user.id, Role::Viewer)
            .await
            .unwrap();
        state
            .store
            .upsert_membership(t2.id, user.id, Role::Admin)
            .await
            .unwrap();

        let app = build_router(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = reqwest::Client::new();
        let unknown = client
            .post(format!("http://{addr}/api/v1/auth/login"))
            .json(&json!({"email": "missing@example.test", "password": "wrong-password"}))
            .send()
            .await
            .unwrap();
        assert_eq!(unknown.status(), 401);
        assert!(!dummy_password_hash(&state.auth).is_empty());

        let default_login: Value = client
            .post(format!("http://{addr}/api/v1/auth/login"))
            .json(&json!({"email": "multi@example.test", "password": "correct-horse-battery"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(default_login["tenant_slug"], "alpha");
        assert_eq!(default_login["role"], "viewer");
        assert_eq!(default_login["tenants"].as_array().unwrap().len(), 2);

        let beta_login: Value = client
            .post(format!("http://{addr}/api/v1/auth/login"))
            .json(&json!({
                "email": "multi@example.test",
                "password": "correct-horse-battery",
                "tenant_slug": "beta"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(beta_login["tenant_slug"], "beta");
        assert_eq!(beta_login["role"], "admin");

        let denied = client
            .post(format!("http://{addr}/api/v1/auth/login"))
            .json(&json!({
                "email": "multi@example.test",
                "password": "correct-horse-battery",
                "tenant_slug": "gamma"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), 403);
    }

    #[tokio::test]
    async fn schedule_accepts_ipv6_host_and_stores_it_cleanly() {
        let mut state = test_state(false, true).await;
        state.policy = Arc::new(ScanPolicy {
            allow_private_targets: true,
            ..(*state.policy).clone()
        });
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = reqwest::Client::new();
        for (input_host, expected_host) in [
            ("2001:db8::1", "2001:db8::1"),
            ("[2001:db8::2]", "2001:db8::2"),
        ] {
            let resp = client
                .post(format!("http://{addr}/api/v1/schedules"))
                .json(&json!({
                    "name": "ipv6-scan",
                    "target_host": input_host,
                    "target_port": 8443,
                    "interval_secs": 300
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 201, "{input_host}");
            let body: Value = resp.json().await.unwrap();
            assert_eq!(body["target_host"], expected_host);
            assert_eq!(body["target_port"], 8443);
        }
    }

    #[tokio::test]
    async fn enqueue_scan_marks_job_failed_when_queue_errors() {
        let mut state = test_state(false, true).await;
        state.queue = Arc::new(FailingScanQueue);
        let app = build_router(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = reqwest::Client::new();
        let resp = client
            .post(format!("http://{addr}/api/v1/scans/tls"))
            .json(&json!({"targets": ["example.com:443"], "async": true}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 500);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["status"], "failed");
        let job_id = body["job_id"].as_str().unwrap();
        let job_resp: Value = client
            .get(format!("http://{addr}/api/v1/scans/jobs/{job_id}"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(job_resp["job"]["status"], "failed");
        assert!(
            job_resp["job"]["error"]
                .as_str()
                .is_some_and(|m| m.contains("enqueue failed")),
            "{job_resp}"
        );
    }

    #[test]
    fn resolve_listen_port_prefers_cli_over_env_and_default() {
        assert_eq!(resolve_listen_port(Some("9090"), Some("10000")), 9090);
        assert_eq!(resolve_listen_port(Some(" 9091 "), Some("10000")), 9091);
    }

    #[test]
    fn resolve_listen_port_falls_back_to_env_and_default() {
        assert_eq!(resolve_listen_port(None, Some("10000")), 10000);
        assert_eq!(resolve_listen_port(None, None), DEFAULT_PORT);
    }

    #[test]
    fn resolve_listen_port_ignores_invalid_and_zero_values() {
        assert_eq!(resolve_listen_port(Some("0"), Some("10000")), 10000);
        assert_eq!(resolve_listen_port(Some("invalid"), Some("10000")), 10000);
        assert_eq!(resolve_listen_port(Some("99999"), Some("10000")), 10000);
        assert_eq!(resolve_listen_port(Some("0"), Some("0")), DEFAULT_PORT);
        assert_eq!(
            resolve_listen_port(Some("bad"), Some("also-bad")),
            DEFAULT_PORT
        );
        assert_eq!(resolve_listen_port(None, Some("0")), DEFAULT_PORT);
        assert_eq!(resolve_listen_port(None, Some("not-a-port")), DEFAULT_PORT);
    }
}
