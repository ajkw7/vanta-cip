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
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use cip_queue::connect_queue;
use cip_storage::open_store;
use cip_telemetry::{init_telemetry, CipMetrics, TelemetryConfig};
use cip_worker::{execute_scan_job, run_scheduler_tick};
use futures_util::StreamExt;
use serde_json::json;
use tokio::sync::Semaphore;

#[derive(Clone)]
struct WorkerHealthState {
    metrics: Arc<CipMetrics>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _telemetry = init_telemetry(TelemetryConfig::from_env("cip-worker"))?;
    let metrics = Arc::new(CipMetrics::new("cip-worker")?);

    let db_url = std::env::var("DATABASE_URL").ok();
    let queue_url = std::env::var("CIP_QUEUE_URL").ok();
    let concurrency: usize = std::env::var("CIP_WORKER_CONCURRENCY")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4);
    let metrics_port: u16 = std::env::var("CIP_WORKER_METRICS_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(9091);
    let bind_addr = std::env::var("CIP_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0".to_string());

    let store = open_store(db_url.as_deref()).await?;
    let queue_handle = connect_queue(queue_url.as_deref()).await?;
    let http = reqwest::Client::new();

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

    // Scheduler loop (every 10s checks due schedules).
    let sched_store = Arc::clone(&store);
    let sched_queue = Arc::clone(&queue_handle.scans);
    let sched_metrics = Arc::clone(&metrics);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(10));
        loop {
            interval.tick().await;
            let count = run_scheduler_tick(&sched_store, &sched_queue, &sched_metrics).await;
            if count > 0 {
                tracing::info!(enqueued = count, "scheduled scan jobs enqueued");
            }
        }
    });

    let backend = queue_handle.scans.backend_name();
    tracing::info!(backend, concurrency, "cip-worker started");

    let mut stream = queue_handle
        .scans
        .subscribe("cip-workers", &format!("worker-{}", std::process::id()))
        .await?;
    let sem = Arc::new(Semaphore::new(concurrency));

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("cip-worker shutting down");
                break;
            }
            maybe_item = stream.next() => {
                let Some(item) = maybe_item else {
                    break;
                };
                match item {
                    Ok(delivery) => {
                        let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                            break;
                        };
                        let store_c = Arc::clone(&store);
                        let alerts_c = Arc::clone(&queue_handle.alerts);
                        let metrics_c = Arc::clone(&metrics);
                        let http_c = http.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let job = delivery.job.clone();
                            match execute_scan_job(&store_c, &alerts_c, &metrics_c, &http_c, &job).await {
                                Ok(_) => {
                                    metrics_c.queue_jobs_total.with_label_values(&[backend, "ack"]).inc();
                                    let _ = delivery.ack().await;
                                }
                                Err(err) => {
                                    tracing::warn!(job_id = %job.job_id, "scan job failed: {err}");
                                    metrics_c.queue_jobs_total.with_label_values(&[backend, "nack"]).inc();
                                    let _ = delivery.nack(Some(Duration::from_secs(5))).await;
                                }
                            }
                        });
                    }
                    Err(err) => {
                        tracing::error!("queue delivery error: {err}");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        }
    }

    Ok(())
}
