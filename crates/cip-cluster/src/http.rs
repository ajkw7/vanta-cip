#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Per-node HTTP ops & Prometheus metrics server (`axum 0.8`).

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::error::ClusterError;
use crate::raft::RaftHandle;
use crate::state_machine::{ClientRequest, ClusterCommand};

pub fn build_ops_router(handle: RaftHandle) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/metrics", get(metrics_handler))
        .route("/cluster/status", get(status_handler))
        .route("/twin", get(twin_handler))
        .route("/jobs", get(list_jobs_handler).post(submit_job_handler))
        .with_state(handle)
}

async fn health_handler() -> (StatusCode, Json<Value>) {
    (StatusCode::OK, Json(json!({ "status": "ok" })))
}

async fn metrics_handler(State(handle): State<RaftHandle>) -> impl IntoResponse {
    match handle.status().await {
        Ok(status) => {
            let body = handle.metrics.render_prometheus(&status);
            (
                StatusCode::OK,
                [(
                    header::CONTENT_TYPE,
                    "text/plain; version=0.0.4; charset=utf-8",
                )],
                body,
            )
        }
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            format!("# error: {err}\n"),
        ),
    }
}

async fn status_handler(State(handle): State<RaftHandle>) -> (StatusCode, Json<Value>) {
    match handle.status().await {
        Ok(status) => (StatusCode::OK, Json(json!(status))),
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": err.to_string() })),
        ),
    }
}

async fn twin_handler(State(handle): State<RaftHandle>) -> (StatusCode, Json<Value>) {
    match handle.read_state_machine().await {
        Ok(sm) => (
            StatusCode::OK,
            Json(json!({
                "certificates": sm.twin.certificates.len(),
                "services": sm.twin.services.len(),
                "keys": sm.twin.keys.len(),
                "algorithms": sm.twin.algorithms.len(),
                "monitoring_events": sm.monitor.events().len(),
                "observatory_snapshots": sm.observatory.history().len(),
                "jobs": sm.jobs.len(),
            })),
        ),
        Err(ClusterError::NotLeader { leader_hint }) => (
            StatusCode::MISDIRECTED_REQUEST,
            Json(json!({ "error": "not leader", "leader_hint": leader_hint })),
        ),
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": err.to_string() })),
        ),
    }
}

async fn list_jobs_handler(State(handle): State<RaftHandle>) -> (StatusCode, Json<Value>) {
    match handle.read_jobs().await {
        Ok(jobs) => (StatusCode::OK, Json(json!({ "jobs": jobs }))),
        Err(ClusterError::NotLeader { leader_hint }) => (
            StatusCode::MISDIRECTED_REQUEST,
            Json(json!({ "error": "not leader", "leader_hint": leader_hint })),
        ),
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": err.to_string() })),
        ),
    }
}

#[derive(Deserialize)]
struct SubmitJobBody {
    paths: Vec<String>,
    #[serde(default = "default_max_attempts")]
    max_attempts: u32,
    /// With both IDs a request can be repeated without submitting the job twice. The
    /// numbers of a client must increase.
    client_id: Option<String>,
    request_id: Option<u64>,
}

fn default_max_attempts() -> u32 {
    3
}

async fn submit_job_handler(
    State(handle): State<RaftHandle>,
    Json(body): Json<SubmitJobBody>,
) -> (StatusCode, Json<Value>) {
    if body.paths.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "expected at least one path" })),
        );
    }
    let (client_id, request_id) = match (body.client_id, body.request_id) {
        (None, None) => (String::new(), 0),
        (Some(client), Some(request)) if !client.is_empty() && request > 0 => (client, request),
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "client_id must not be empty, request_id must be at least 1, \
                              and neither can be used without the other"
                })),
            );
        }
    };
    let can_repeat = request_id > 0;
    let req = ClientRequest {
        client_id,
        request_id,
        command: ClusterCommand::SubmitScanJob {
            paths: body.paths,
            max_attempts: body.max_attempts,
        },
    };
    match handle.propose(req).await {
        Ok(outcome) => (StatusCode::ACCEPTED, Json(json!({ "outcome": outcome }))),
        Err(err @ ClusterError::OutcomeUnknown(_)) => {
            let hint = if can_repeat {
                "repeat the request with the same client_id and request_id"
            } else {
                "the job may have been submitted; look at /jobs before you submit it again, \
                 and send client_id and request_id to be able to repeat a request"
            };
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({
                    "error": err.to_string(),
                    "outcome_unknown": true,
                    "hint": hint,
                })),
            )
        }
        Err(ClusterError::NotLeader { leader_hint }) => (
            StatusCode::MISDIRECTED_REQUEST,
            Json(json!({ "error": "not leader", "leader_hint": leader_hint })),
        ),
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": err.to_string() })),
        ),
    }
}
