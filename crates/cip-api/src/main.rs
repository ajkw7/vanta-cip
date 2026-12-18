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

mod graphql;
mod ws;

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use cip_auth::{AuthContext, AuthError, AuthService};
use cip_dependency::blast_radius_of_algorithm;
use cip_observatory::snapshot_from_twin;
use cip_queue::{connect_queue, AlertBroker, ScanJobMessage, ScanQueue};
use cip_storage::{
    open_store, CertFilter, CreateScheduleInput, CreateWebhookInput, Role, ScanJobKind,
    StorageError, TwinStore,
};
use cip_telemetry::{
    current_traceparent, init_telemetry, track_http_metrics, CipMetrics, TelemetryConfig,
};
use cip_worker::execute_scan_job;
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{json, Value};
use tower_http::cors::CorsLayer;
use tower_http::services::{ServeDir, ServeFile};
use uuid::Uuid;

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
    pub static_dir: Option<PathBuf>,
    pub graphql_schema: graphql::CipSchema,
}

fn bind_address() -> String {
    std::env::var("CIP_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1".to_string())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _telemetry = init_telemetry(TelemetryConfig::from_env("cip-api"))?;
    let metrics = Arc::new(CipMetrics::new("cip-api")?);

    let port: u16 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_PORT);
    let bind_addr = bind_address();

    let db_url = std::env::var("DATABASE_URL").ok();
    let queue_url = std::env::var("CIP_QUEUE_URL").ok();
    let static_dir = std::env::var("CIP_STATIC_DIR")
        .ok()
        .map(PathBuf::from)
        .filter(|p| p.exists());

    let store = open_store(db_url.as_deref()).await?;
    let queue_handle = connect_queue(queue_url.as_deref()).await?;
    let auth = Arc::new(AuthService::from_env());

    if auth.config().public_demo_mode {
        let demo = store.ensure_demo_tenant().await?;
        store.seed_demo_data(demo.id).await?;
    }

    let graphql_schema = graphql::build_schema(Arc::clone(&store), Arc::clone(&queue_handle.scans));

    #[cfg(feature = "grpc")]
    {
        let grpc_port: u16 = std::env::var("CIP_GRPC_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(50051);
        if grpc_port > 0 {
            let grpc_addr: std::net::SocketAddr = format!("{bind_addr}:{grpc_port}").parse()?;
            let grpc_store = Arc::clone(&store);
            let grpc_auth = Arc::clone(&auth);
            tokio::spawn(async move {
                if let Err(err) = cip_grpc::serve(grpc_addr, grpc_store, grpc_auth).await {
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
        http: reqwest::Client::new(),
        static_dir,
        graphql_schema,
    };

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind((bind_addr.as_str(), port)).await?;
    tracing::info!("cip-api listening on http://{bind_addr}:{port} (REST, /graphql, /ws)");
    axum::serve(listener, app).await?;
    Ok(())
}

pub fn build_router(state: AppState) -> Router {
    let metrics = Arc::clone(&state.metrics);
    let static_dir = state.static_dir.clone();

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
        // Auth v1
        .route("/api/v1/auth/register", post(register_handler))
        .route("/api/v1/auth/login", post(login_handler))
        .route("/api/v1/auth/me", get(me_handler))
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
        .layer(CorsLayer::permissive())
        .with_state(state);

    if let Some(dir) = static_dir {
        let index = dir.join("index.html");
        api.fallback_service(ServeDir::new(dir).fallback(ServeFile::new(index)))
    } else {
        api.fallback(not_found_handler)
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

pub(crate) async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AuthContext, AuthError> {
    state
        .auth
        .authenticate_headers(
            state.store.as_ref(),
            header_str(headers, "authorization"),
            header_str(headers, "x-api-key"),
            true,
        )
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
    Json(req): Json<RegisterRequest>,
) -> Response {
    let slug = req.tenant_slug.trim().to_ascii_lowercase();
    if slug.is_empty() || req.email.trim().is_empty() || req.password.len() < 8 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "tenant_slug, email, and password (min 8 chars) are required"})),
        )
            .into_response();
    }

    let password_hash = match state.auth.hash_password(&req.password) {
        Ok(h) => h,
        Err(e) => return e.into_response(),
    };

    let tenant = match state
        .store
        .create_tenant(&slug, req.tenant_name.trim(), false)
        .await
    {
        Ok(t) => t,
        Err(e) => return map_storage_error(e),
    };

    let display = req
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&req.email);

    let user = match state
        .store
        .create_user(req.email.trim(), &password_hash, display)
        .await
    {
        Ok(u) => u,
        Err(e) => return map_storage_error(e),
    };

    if let Err(e) = state
        .store
        .upsert_membership(tenant.id, user.id, Role::Admin)
        .await
    {
        return map_storage_error(e);
    }

    let ctx = AuthContext {
        tenant_id: tenant.id,
        tenant_slug: tenant.slug.clone(),
        user_id: Some(user.id),
        email: Some(user.email.clone()),
        role: Role::Admin,
        is_demo_readonly: false,
    };

    let token = match state.auth.issue_jwt(&ctx) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    (
        StatusCode::CREATED,
        Json(json!({
            "token": token,
            "tenant_id": tenant.id,
            "tenant_slug": tenant.slug,
            "role": "admin",
            "email": user.email,
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct LoginRequest {
    email: String,
    password: String,
}

async fn login_handler(State(state): State<AppState>, Json(req): Json<LoginRequest>) -> Response {
    let user = match state.store.find_user_by_email(&req.email).await {
        Ok(Some(u)) => u,
        Ok(None) => {
            return AuthError::Unauthorized("invalid credentials".to_string()).into_response()
        }
        Err(e) => return map_storage_error(e),
    };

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

    let memberships = match state.store.list_memberships_for_user(user.id).await {
        Ok(m) => m,
        Err(e) => return map_storage_error(e),
    };
    let Some(first) = memberships.first() else {
        return AuthError::Forbidden("user has no tenant memberships".to_string()).into_response();
    };

    let ctx = AuthContext {
        tenant_id: first.tenant_id,
        tenant_slug: first.tenant_slug.clone(),
        user_id: Some(user.id),
        email: Some(user.email.clone()),
        role: first.role,
        is_demo_readonly: false,
    };
    let token = match state.auth.issue_jwt(&ctx) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    (
        StatusCode::OK,
        Json(json!({
            "token": token,
            "tenant_id": first.tenant_id,
            "tenant_slug": first.tenant_slug,
            "role": first.role.as_str(),
            "email": user.email,
        })),
    )
        .into_response()
}

async fn me_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match authenticate(&state, &headers).await {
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
        })),
    )
        .into_response()
}

// --- Overview & Inventory v1 --------------------------------------------------

async fn overview_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match authenticate(&state, &headers).await {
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

async fn v1_certificates_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<CertQueryParams>,
) -> Response {
    let ctx = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let filter = CertFilter {
        query: q.query,
        high_risk_only: q.high_risk.unwrap_or(false),
        violations_only: q.violations.unwrap_or(false),
        expired_only: q.expired.unwrap_or(false),
    };
    match state.store.list_certificates(ctx.tenant_id, &filter).await {
        Ok(certs) => (StatusCode::OK, Json(json!({"certificates": certs}))).into_response(),
        Err(e) => map_storage_error(e),
    }
}

async fn v1_services_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match state.store.list_services(ctx.tenant_id).await {
        Ok(services) => (StatusCode::OK, Json(json!({"services": services}))).into_response(),
        Err(e) => map_storage_error(e),
    }
}

async fn v1_trust_graph_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match authenticate(&state, &headers).await {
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
) -> Response {
    let ctx = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match state
        .store
        .list_alerts(ctx.tenant_id, q.status.as_deref())
        .await
    {
        Ok(alerts) => (StatusCode::OK, Json(json!({"alerts": alerts}))).into_response(),
        Err(e) => map_storage_error(e),
    }
}

async fn v1_ack_alert_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let ctx = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = ctx.require_write(Role::Operator) {
        return e.into_response();
    }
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
    let ctx = if let Some(tok) = q.token.as_deref().filter(|s| !s.trim().is_empty()) {
        let bearer = format!("Bearer {}", tok.trim());
        match state
            .auth
            .authenticate_headers(state.store.as_ref(), Some(&bearer), None, false)
            .await
        {
            Ok(c) => c,
            Err(e) => return e.into_response(),
        }
    } else {
        match authenticate(&state, &headers).await {
            Ok(c) => c,
            Err(e) => return e.into_response(),
        }
    };

    let sub = match state.alerts.subscribe(Some(ctx.tenant_id)).await {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            )
                .into_response()
        }
    };

    let stream = sub.map(|res| match res {
        Ok(ev) => {
            let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
            Ok::<Event, Infallible>(Event::default().event("alert").data(data))
        }
        Err(_) => Ok::<Event, Infallible>(Event::default().comment("broker-error")),
    });

    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response()
}

async fn v1_events_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match state.store.list_change_events(ctx.tenant_id, 50).await {
        Ok(events) => (StatusCode::OK, Json(json!({"events": events}))).into_response(),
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
    let ctx = match authenticate(&state, &headers).await {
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
    let ctx = match authenticate(&state, &headers).await {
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
    let ctx = match authenticate(&state, &headers).await {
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
    let ctx = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = ctx.require_write(Role::Operator) {
        return e.into_response();
    }
    if req.targets.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "expected at least one target"})),
        )
            .into_response();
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
    let ctx = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = ctx.require_write(Role::Operator) {
        return e.into_response();
    }
    if req.paths.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "expected at least one path"})),
        )
            .into_response();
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
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": format!("enqueue failed: {e}")})),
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
                Json(json!({"job_id": job.id, "status": "failed", "error": e})),
            )
                .into_response(),
        }
    }
}

async fn v1_list_jobs_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match state.store.list_scan_jobs(ctx.tenant_id, 50).await {
        Ok(jobs) => (StatusCode::OK, Json(json!({"jobs": jobs}))).into_response(),
        Err(e) => map_storage_error(e),
    }
}

async fn v1_get_job_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let ctx = match authenticate(&state, &headers).await {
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
    let ctx = match authenticate(&state, &headers).await {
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
    Json(input): Json<CreateScheduleInput>,
) -> Response {
    let ctx = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = ctx.require_write(Role::Operator) {
        return e.into_response();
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
    let ctx = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = ctx.require_write(Role::Operator) {
        return e.into_response();
    }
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
    let ctx = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = ctx.require_role(Role::Admin) {
        return e.into_response();
    }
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
    let ctx = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = ctx.require_write(Role::Admin) {
        return e.into_response();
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
    let ctx = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = ctx.require_write(Role::Admin) {
        return e.into_response();
    }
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
    let ctx = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = ctx.require_role(Role::Admin) {
        return e.into_response();
    }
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
    let ctx = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = ctx.require_write(Role::Admin) {
        return e.into_response();
    }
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
    let ctx = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = ctx.require_write(Role::Admin) {
        return e.into_response();
    }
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
    let ctx = match authenticate(&state, &headers).await {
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
    let ctx = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match state.store.risk_summary(ctx.tenant_id).await {
        Ok(summary) => (StatusCode::OK, Json(summary)).into_response(),
        Err(e) => map_storage_error(e),
    }
}

async fn legacy_alerts_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match authenticate(&state, &headers).await {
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
    let ctx = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = ctx.require_write(Role::Operator) {
        return e.into_response();
    }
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

    let paths: Vec<PathBuf> = req.paths.into_iter().map(PathBuf::from).collect();
    let twin = match tokio::task::spawn_blocking(move || {
        cip_worker::run_discovery_and_analysis(paths, Vec::new())
    })
    .await
    {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": format!("discovery failed: {e}")})),
            )
                .into_response()
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": format!("scan task failed: {e}")})),
            )
                .into_response()
        }
    };

    if let Err(e) = state.store.upsert_twin_snapshot(ctx.tenant_id, &twin).await {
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
    use cip_auth::AuthConfig;
    use cip_queue::connect_queue;
    use cip_storage::MemoryStore;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    pub(crate) async fn test_state(public_demo_mode: bool, dev_auth_disabled: bool) -> AppState {
        let store: Arc<dyn TwinStore> = Arc::new(MemoryStore::new());
        let q = connect_queue(Some("memory://")).await.unwrap();
        let auth = Arc::new(AuthService::new(AuthConfig {
            jwt_secret: "test-secret".to_string(),
            jwt_ttl_secs: 3600,
            public_demo_mode,
            dev_auth_disabled,
        }));
        if public_demo_mode {
            let demo = store.ensure_demo_tenant().await.unwrap();
            store.seed_demo_data(demo.id).await.unwrap();
        }
        let graphql_schema = graphql::build_schema(Arc::clone(&store), Arc::clone(&q.scans));
        AppState {
            store,
            queue: q.scans,
            alerts: q.alerts,
            auth,
            metrics: Arc::new(CipMetrics::new("cip-api-test").unwrap()),
            http: reqwest::Client::new(),
            static_dir: None,
            graphql_schema,
        }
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
    async fn register_login_scan_and_prometheus_metrics_work_end_to_end() {
        let app = build_router(test_state(false, false).await);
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
}
