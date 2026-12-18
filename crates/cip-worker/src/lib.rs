#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Background scan execution, scheduled TLS target polling, alert
//! publishing over [`cip_queue::AlertBroker`], and HMAC-SHA256 webhook
//! delivery.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cip_analysis::AnalysisEngine;
use cip_analysis_tls::{TlsPostureAnalyzer, TlsRiskModel};
use cip_analysis_trust::{TrustChainAnalyzer, TrustChainRiskModel};
use cip_analysis_x509::{CertPostureAnalyzer, CertRiskModel};
use cip_core::DigitalTwin;
use cip_discovery::DiscoveryEngine;
use cip_discovery_tls::{TlsHandshakeDiscovery, TlsTarget};
use cip_discovery_x509::X509PathDiscovery;
use cip_policy::{Policy, PolicyEngine};
use cip_queue::{AlertBroker, AlertEvent, ScanJobMessage, ScanQueue};
use cip_risk::RiskEngine;
use cip_storage::{ScanJobKind, StoredAlert, TwinStore};
use cip_telemetry::{current_traceparent, parent_context_from_traceparent, CipMetrics};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use tracing_opentelemetry::OpenTelemetrySpanExt;

type HmacSha256 = Hmac<Sha256>;

/// Parses `[ipv6]:port`, `host:port`, or bare `host` (default port 443).
pub fn parse_tls_target(spec: &str) -> Result<TlsTarget, String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("empty TLS target".to_string());
    }
    if let Some(rest) = spec.strip_prefix('[') {
        let (host, port_part) = rest
            .split_once(']')
            .ok_or_else(|| format!("unclosed '[' in '{spec}'"))?;
        if host.is_empty() {
            return Err(format!("empty host in '{spec}'"));
        }
        let port = match port_part.strip_prefix(':') {
            Some(p) => p
                .parse::<u16>()
                .map_err(|_| format!("invalid port in '{spec}'"))?,
            None if port_part.is_empty() => 443,
            None => return Err(format!("expected [host]:port, got '{spec}'")),
        };
        return Ok(TlsTarget::new(host, port));
    }
    if spec.parse::<std::net::IpAddr>().is_ok() {
        return Ok(TlsTarget::new(spec, 443));
    }
    if let Some((host, port)) = spec.rsplit_once(':') {
        if host.is_empty() {
            return Err(format!("empty host in '{spec}'"));
        }
        let port: u16 = port
            .parse()
            .map_err(|_| format!("invalid port in '{spec}'"))?;
        return Ok(TlsTarget::new(host, port));
    }
    Ok(TlsTarget::new(spec, 443))
}

/// Runs discovery, analysis, risk scoring, and baseline policy evaluation for
/// either X.509 paths or live TLS targets.
pub fn run_discovery_and_analysis(
    paths: Vec<PathBuf>,
    tls_targets: Vec<TlsTarget>,
) -> Result<DigitalTwin, String> {
    let mut twin = DigitalTwin::new();
    let mut discovery = DiscoveryEngine::new();
    if !paths.is_empty() {
        discovery.register(Box::new(X509PathDiscovery::new(paths)));
    }
    if !tls_targets.is_empty() {
        discovery.register(Box::new(TlsHandshakeDiscovery::new(tls_targets)));
    }
    discovery.run_all(&mut twin).map_err(|e| e.0)?;
    cip_monitor::dedupe_certificates_by_identity(&mut twin);

    let mut cert_analysis = AnalysisEngine::new();
    cert_analysis.register(Box::new(CertPostureAnalyzer));
    let mut cert_risk = RiskEngine::new();
    cert_risk.register(Box::new(CertRiskModel));

    let mut trust_analysis = AnalysisEngine::new();
    trust_analysis.register(Box::new(TrustChainAnalyzer));
    let mut trust_risk = RiskEngine::new();
    trust_risk.register(Box::new(TrustChainRiskModel));

    let cert_ids: Vec<_> = twin.certificates.keys().copied().collect();
    for id in cert_ids {
        let _ = cert_analysis.analyze(&twin, id);
        let _ = trust_analysis.analyze(&twin, id);
        let cert_score = cert_risk
            .assess(&twin, id)
            .map(|a| a.score.0)
            .unwrap_or(0.0);
        let trust_score = trust_risk
            .assess(&twin, id)
            .map(|a| a.score.0)
            .unwrap_or(0.0);
        let combined = cert_score.max(trust_score);
        if let Some(cert) = twin.certificates.get_mut(&id) {
            cert.meta.risk_score = Some(cip_core::RiskScore(combined));
        }
    }

    let mut tls_analysis = AnalysisEngine::new();
    tls_analysis.register(Box::new(TlsPostureAnalyzer));
    let mut tls_risk = RiskEngine::new();
    tls_risk.register(Box::new(TlsRiskModel));
    let svc_ids: Vec<_> = twin.services.keys().copied().collect();
    for id in svc_ids {
        let _ = tls_analysis.analyze(&twin, id);
        if let Ok(assessment) = tls_risk.assess(&twin, id) {
            if let Some(svc) = twin.services.get_mut(&id) {
                svc.meta.risk_score = Some(assessment.score);
            }
        }
    }

    let _ = PolicyEngine::new(Policy::baseline()).evaluate(&mut twin);
    Ok(twin)
}

/// Executes one [`ScanJobMessage`] end-to-end: discovery, analysis, DB upsert,
/// metrics update, [`AlertBroker`] fan-out, and HMAC webhook delivery.
pub async fn execute_scan_job(
    store: &Arc<dyn TwinStore>,
    alerts_broker: &Arc<dyn AlertBroker>,
    metrics: &Arc<CipMetrics>,
    http: &reqwest::Client,
    job: &ScanJobMessage,
) -> Result<usize, String> {
    let span = tracing::info_span!(
        "worker.execute_scan_job",
        job_id = %job.job_id,
        tenant_id = %job.tenant_id,
        kind = %job.kind
    );
    let parent_ctx = parent_context_from_traceparent(job.traceparent.as_deref());
    span.set_parent(parent_ctx);
    let _entered = span.enter();

    let start = Instant::now();
    let _ = store.mark_job_running(job.job_id).await;

    let paths: Vec<PathBuf> = job.paths.iter().map(PathBuf::from).collect();
    let mut tls_targets = Vec::with_capacity(job.targets.len());
    for spec in &job.targets {
        match parse_tls_target(spec) {
            Ok(t) => tls_targets.push(t),
            Err(e) => {
                let _ = store.mark_job_failed(job.job_id, &e).await;
                if let Some(sid) = job.schedule_id {
                    let _ = store.record_schedule_result(sid, "failed", Some(&e)).await;
                }
                return Err(e);
            }
        }
    }

    let scan_res =
        tokio::task::spawn_blocking(move || run_discovery_and_analysis(paths, tls_targets))
            .await
            .map_err(|e| format!("scan worker task panicked: {e}"))?;

    let twin = match scan_res {
        Ok(t) => t,
        Err(e) => {
            metrics
                .scans_total
                .with_label_values(&[&job.kind, "failed", &job.tenant_id.to_string()])
                .inc();
            let _ = store.mark_job_failed(job.job_id, &e).await;
            if let Some(sid) = job.schedule_id {
                let _ = store.record_schedule_result(sid, "failed", Some(&e)).await;
            }
            return Err(e);
        }
    };

    let upsert = store
        .upsert_twin_snapshot(job.tenant_id, &twin)
        .await
        .map_err(|e| e.to_string())?;

    let scanned = upsert.certificates_upserted + upsert.services_upserted;
    let _ = store
        .mark_job_succeeded(job.job_id, i32::try_from(scanned).unwrap_or(i32::MAX))
        .await;
    if let Some(sid) = job.schedule_id {
        let _ = store.record_schedule_result(sid, "succeeded", None).await;
    }

    metrics
        .scans_total
        .with_label_values(&[&job.kind, "succeeded", &job.tenant_id.to_string()])
        .inc();
    metrics
        .scan_duration_seconds
        .with_label_values(&[&job.kind])
        .observe(start.elapsed().as_secs_f64());

    let traceparent = current_traceparent().or_else(|| job.traceparent.clone());
    for alert in &upsert.alerts {
        metrics
            .alerts_emitted_total
            .with_label_values(&[&alert.severity, &alert.source])
            .inc();
        let ev = AlertEvent {
            id: alert.id,
            tenant_id: alert.tenant_id,
            severity: alert.severity.clone(),
            source: alert.source.clone(),
            subject_label: alert.subject_label.clone(),
            message: alert.message.clone(),
            observed_at: alert.last_seen_at.timestamp(),
            traceparent: traceparent.clone(),
        };
        let _ = alerts_broker.publish(&ev).await;
    }

    dispatch_webhooks(store, http, job.tenant_id, &upsert.alerts).await;

    Ok(scanned)
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "Critical" => 3,
        "Warning" => 2,
        _ => 1,
    }
}

pub fn sign_webhook_payload(secret: &str, payload: &[u8]) -> String {
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return String::new();
    };
    mac.update(payload);
    let result = mac.finalize().into_bytes();
    format!("sha256={}", hex::encode(result))
}

async fn dispatch_webhooks(
    store: &Arc<dyn TwinStore>,
    http: &reqwest::Client,
    tenant_id: uuid::Uuid,
    alerts: &[StoredAlert],
) {
    if alerts.is_empty() {
        return;
    }
    let Ok(hooks) = store.list_enabled_webhooks(tenant_id).await else {
        return;
    };
    for hook in hooks {
        let min_rank = severity_rank(&hook.min_severity);
        let matching: Vec<_> = alerts
            .iter()
            .filter(|a| severity_rank(&a.severity) >= min_rank)
            .collect();
        if matching.is_empty() {
            continue;
        }
        let payload = serde_json::json!({
            "tenant_id": tenant_id,
            "webhook_id": hook.id,
            "alerts": matching,
        });
        let Ok(body) = serde_json::to_vec(&payload) else {
            continue;
        };
        let sig = sign_webhook_payload(&hook.secret_hmac, &body);
        let res = http
            .post(&hook.url)
            .header("Content-Type", "application/json")
            .header("X-CIP-Signature-256", sig)
            .timeout(Duration::from_secs(5))
            .body(body)
            .send()
            .await;
        if let Err(err) = res {
            tracing::warn!(webhook_id = %hook.id, url = %hook.url, "webhook delivery failed: {err}");
        }
    }
}

/// Claims due schedules from storage and enqueues [`ScanJobMessage`]s.
pub async fn run_scheduler_tick(
    store: &Arc<dyn TwinStore>,
    queue: &Arc<dyn ScanQueue>,
    _metrics: &Arc<CipMetrics>,
) -> usize {
    let Ok(due) = store.claim_due_schedules(20).await else {
        return 0;
    };
    let mut enqueued = 0usize;
    for sched in due {
        let target = format!("{}:{}", sched.target_host, sched.target_port);
        let tp = current_traceparent();
        let Ok(job) = store
            .create_scan_job(
                sched.tenant_id,
                Some(sched.id),
                ScanJobKind::TlsTargets,
                vec![target.clone()],
                tp.clone(),
            )
            .await
        else {
            continue;
        };
        let msg = ScanJobMessage {
            job_id: job.id,
            tenant_id: sched.tenant_id,
            schedule_id: Some(sched.id),
            kind: ScanJobKind::TlsTargets.as_str().to_string(),
            targets: vec![target],
            paths: Vec::new(),
            traceparent: tp,
            attempt: 0,
        };
        if queue.enqueue(&msg).await.is_ok() {
            enqueued += 1;
        }
    }
    enqueued
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use axum::Router;
    use cip_queue::connect_queue;
    use cip_storage::{CreateWebhookInput, MemoryStore};
    use futures_util::StreamExt;
    use tokio::sync::Mutex;
    use uuid::Uuid;

    #[tokio::test]
    async fn execute_scan_job_persists_certs_alerts_and_delivers_signed_webhook() {
        let store: Arc<dyn TwinStore> = Arc::new(MemoryStore::new());
        let handle = connect_queue(Some("memory://")).await.unwrap();
        let metrics = Arc::new(CipMetrics::new("cip-worker-test").unwrap());
        let http = reqwest::Client::new();

        let tenant = store.create_tenant("acme", "Acme", false).await.unwrap();

        type WebhookLog = Arc<Mutex<Vec<(String, Vec<u8>)>>>;
        let received_webhooks: WebhookLog = Arc::new(Mutex::new(Vec::new()));
        let app =
            Router::new()
                .route(
                    "/hook",
                    post(
                        |State(log): State<WebhookLog>,
                         headers: HeaderMap,
                         body: axum::body::Bytes| async move {
                            let sig = headers
                                .get("x-cip-signature-256")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            log.lock().await.push((sig, body.to_vec()));
                            StatusCode::OK
                        },
                    ),
                )
                .with_state(Arc::clone(&received_webhooks));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        store
            .create_webhook(
                tenant.id,
                CreateWebhookInput {
                    name: "SOC Webhook".to_string(),
                    url: format!("http://{addr}/hook"),
                    min_severity: "Warning".to_string(),
                    secret_hmac: "top-secret".to_string(),
                },
            )
            .await
            .unwrap();

        let mut alert_sub = handle.alerts.subscribe(Some(tenant.id)).await.unwrap();

        let job_record = store
            .create_scan_job(
                tenant.id,
                None,
                ScanJobKind::X509Paths,
                vec!["../../testdata/weak.pem".to_string()],
                None,
            )
            .await
            .unwrap();
        let msg = ScanJobMessage {
            job_id: job_record.id,
            tenant_id: tenant.id,
            schedule_id: None,
            kind: ScanJobKind::X509Paths.as_str().to_string(),
            targets: Vec::new(),
            paths: vec!["../../testdata/weak.pem".to_string()],
            traceparent: None,
            attempt: 0,
        };

        let scanned = execute_scan_job(&store, &handle.alerts, &metrics, &http, &msg)
            .await
            .unwrap();
        assert_eq!(scanned, 1);

        let updated_job = store
            .get_scan_job(tenant.id, job_record.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(updated_job.status, "succeeded");

        let ev = tokio::time::timeout(Duration::from_secs(3), alert_sub.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(ev.tenant_id, tenant.id);

        let hooks = received_webhooks.lock().await;
        assert_eq!(hooks.len(), 1);
        let expected_sig = sign_webhook_payload("top-secret", &hooks[0].1);
        assert_eq!(hooks[0].0, expected_sig);
    }

    #[test]
    fn parse_tls_target_handles_host_port_and_ipv6() {
        let t1 = parse_tls_target("example.com").unwrap();
        assert_eq!(t1.host, "example.com");
        assert_eq!(t1.port, 443);

        let t2 = parse_tls_target("[::1]:8443").unwrap();
        assert_eq!(t2.host, "::1");
        assert_eq!(t2.port, 8443);
        let _ = Uuid::new_v4();
    }
}
