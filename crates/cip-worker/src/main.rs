#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use cip_queue::connect_queue_or_database;
use cip_storage::open_store;
use cip_telemetry::{init_telemetry, CipMetrics, TelemetryConfig};
use cip_worker::{concurrency_from_env, run_worker_until, ScanPolicy, WorkerContext};
use serde_json::json;

#[derive(Clone)]
struct WorkerHealthState {
    metrics: Arc<CipMetrics>,
}

/// Where the metrics server listens, and the address that decides whether path
/// scans may read the working directory. Jobs can come from other machines
/// through the queue, so only an address set on purpose marks this as local.
fn bind_addresses(configured: Option<String>) -> (String, String) {
    match configured.filter(|addr| !addr.trim().is_empty()) {
        Some(addr) => (addr.clone(), addr),
        None => ("127.0.0.1".to_string(), "0.0.0.0".to_string()),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _telemetry = init_telemetry(TelemetryConfig::from_env("cip-worker"))?;
    let metrics = Arc::new(CipMetrics::new("cip-worker")?);

    let db_url = std::env::var("DATABASE_URL").ok();
    let queue_url = std::env::var("CIP_QUEUE_URL").ok();
    let metrics_port: u16 = std::env::var("CIP_WORKER_METRICS_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(9091);
    let (bind_addr, policy_addr) = bind_addresses(std::env::var("CIP_BIND_ADDR").ok());

    let store = open_store(db_url.as_deref()).await?;
    let queue_handle = connect_queue_or_database(queue_url.as_deref(), db_url.as_deref()).await?;
    let policy = Arc::new(ScanPolicy::from_env(&policy_addr)?);
    let http = policy.http_client()?;

    if std::env::var("CIP_PUBLIC_DEMO_MODE")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
    {
        let demo = store.ensure_demo_tenant().await?;
        store.seed_demo_data(demo.id).await?;
    }

    // Health & Prometheus metrics server.
    let health_state = WorkerHealthState {
        metrics: Arc::clone(&metrics),
    };
    let app = Router::new()
        .route(
            "/healthz",
            get(|| async { (StatusCode::OK, Json(json!({"status": "ok"}))) }),
        )
        .route(
            "/readyz",
            get(|| async { (StatusCode::OK, Json(json!({"status": "ready"}))) }),
        )
        .route(
            "/metrics",
            get(|State(st): State<WorkerHealthState>| async move {
                match st.metrics.render_text() {
                    Ok(body) => (StatusCode::OK, body),
                    Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
                }
            }),
        )
        .with_state(health_state);

    let listener = tokio::net::TcpListener::bind((bind_addr.as_str(), metrics_port)).await?;
    tracing::info!("cip-worker metrics listening on http://{bind_addr}:{metrics_port}");
    tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, app).await {
            tracing::error!("worker health server stopped: {err}");
        }
    });

    let ctx = WorkerContext {
        store,
        queue: queue_handle,
        metrics,
        http,
        policy,
    };
    let shutdown = async {
        wait_for_signal().await;
        tracing::info!("cip-worker shutting down");
    };
    run_worker_until(ctx, concurrency_from_env(), shutdown).await?;

    Ok(())
}

/// Waits for Ctrl-C, or what container runtimes send to stop a process.
async fn wait_for_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_default_to_loopback_without_opening_path_scans() {
        for unset in [None, Some(String::new())] {
            let (bind, policy) = bind_addresses(unset);
            assert_eq!(bind, "127.0.0.1");
            assert!(!cip_worker::is_loopback_bind(&policy));
        }
        let (bind, policy) = bind_addresses(Some("0.0.0.0".to_string()));
        assert_eq!((bind.as_str(), policy.as_str()), ("0.0.0.0", "0.0.0.0"));
        let (bind, policy) = bind_addresses(Some("127.0.0.1".to_string()));
        assert_eq!((bind.as_str(), policy.as_str()), ("127.0.0.1", "127.0.0.1"));
    }
}
