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
    let req = ClientRequest {
        client_id: String::new(),
        request_id: 0,
        command: ClusterCommand::SubmitScanJob {
            paths: body.paths,
            max_attempts: body.max_attempts,
        },
    };
    match handle.propose(req).await {
        Ok(outcome) => (StatusCode::ACCEPTED, Json(json!({ "outcome": outcome }))),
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
