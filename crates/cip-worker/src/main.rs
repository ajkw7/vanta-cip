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

    /// A real SIGTERM, as from a container runtime, while a webhook receiver has yet to answer.
    #[cfg(unix)]
    #[tokio::test]
    async fn sigterm_ends_the_worker_after_the_webhook_in_flight() {
        use axum::routing::post;
        use cip_storage::{CreateWebhookInput, MemoryStore, TwinStore};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        let store: Arc<dyn TwinStore> = Arc::new(MemoryStore::new());
        let tenant = store.create_tenant("acme", "Acme", false).await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        let (arrived, mut arrivals) = tokio::sync::mpsc::unbounded_channel();
        let answered = Arc::new(AtomicUsize::new(0));
        let answers = Arc::clone(&answered);
        let app = Router::new().route(
            "/hook",
            post(move || async move {
                arrived.send(()).unwrap();
                tokio::time::sleep(Duration::from_secs(1)).await;
                answers.fetch_add(1, Ordering::SeqCst);
            }),
        );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let webhook = CreateWebhookInput {
            name: "hook".to_string(),
            url,
            min_severity: "Info".to_string(),
            secret_hmac: "s".to_string(),
        };
        store.create_webhook(tenant.id, webhook).await.unwrap();

        let policy = ScanPolicy {
            allow_private_targets: true,
            scan_roots: cip_discovery_x509::ScanRoots::new(&["../../testdata"]).unwrap(),
            ..ScanPolicy::default()
        };
        let queue = cip_queue::connect_queue(None).await.unwrap();
        let ctx = WorkerContext {
            store,
            queue: queue.clone(),
            metrics: Arc::new(CipMetrics::new("cip-worker-sigterm-test").unwrap()),
            http: policy.http_client().unwrap(),
            policy: Arc::new(policy),
        };
        let worker = tokio::spawn(run_worker_until(ctx, 1, wait_for_signal()));
        let message = cip_queue::ScanJobMessage {
            job_id: uuid::Uuid::new_v4(),
            tenant_id: tenant.id,
            schedule_id: None,
            kind: cip_storage::ScanJobKind::X509Paths.as_str().to_string(),
            targets: Vec::new(),
            paths: vec!["../../testdata/weak.pem".to_string()],
            traceparent: None,
            attempt: 0,
        };
        queue.scans.enqueue(&message).await.unwrap();
        let first = tokio::time::timeout(Duration::from_secs(30), arrivals.recv());
        assert!(first.await.unwrap().is_some());
        assert_eq!(answered.load(Ordering::SeqCst), 0);

        let kill = std::process::Command::new("kill")
            .args(["-TERM", &std::process::id().to_string()])
            .status();
        assert!(kill.unwrap().success());
        let ended = tokio::time::timeout(Duration::from_secs(30), worker);
        ended.await.unwrap().unwrap().unwrap();
        assert_eq!(answered.load(Ordering::SeqCst), 1);
        assert!(arrivals.try_recv().is_err(), "delivered twice");
    }
}
