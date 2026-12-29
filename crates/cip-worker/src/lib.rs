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

mod policy;
mod revocation;
mod webhooks;

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cip_analysis::AnalysisEngine;
use cip_analysis_tls::{TlsPostureAnalyzer, TlsRiskModel};
use cip_analysis_trust::{TrustChainAnalyzer, TrustChainRiskModel};
use cip_analysis_x509::{CertPostureAnalyzer, CertRiskModel};
use cip_core::DigitalTwin;
use cip_discovery::{summarize_skipped, DiscoveryEngine};
use cip_discovery_tls::{TlsHandshakeDiscovery, TlsTarget};
use cip_discovery_x509::X509PathDiscovery;
use cip_policy::{Policy, PolicyEngine};
use cip_queue::{
    AlertBroker, AlertEvent, DeliveryStream, KeepaliveFn, QueueDelivery, QueueError, QueueHandle,
    ScanJobMessage, ScanQueue,
};
use cip_risk::RiskEngine;
use cip_storage::{ScanJobKind, StorageError, TwinStore};
use cip_telemetry::{current_traceparent, parent_context_from_traceparent, CipMetrics};
use futures_util::StreamExt;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::sync::Semaphore;
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;
use uuid::Uuid;

pub use cip_discovery_x509::MAX_SCAN_ITEMS;
pub use policy::{is_loopback_bind, ScanPolicy};
pub use revocation::RevocationPolicy;

const SCHEDULER_PERIOD: Duration = Duration::from_secs(10);
/// NATS and Valkey both redeliver a job after 60 s without an ack.
const LEASE_EXTENSION: Duration = Duration::from_secs(20);
const WEBHOOK_ATTEMPTS: u32 = 3;
const OUTBOX_ALERTS_PER_TICK: usize = 100;
const WEBHOOK_RETRY_DELAY: Duration = Duration::from_millis(500);

type HmacSha256 = Hmac<Sha256>;

/// Why a scan job failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanJobError {
    /// The request itself is refused: a malformed target, or one outside the
    /// scan limits. Running it again cannot succeed.
    Invalid(String),
    /// Anything that may work on a later attempt.
    Failed(String),
}

impl std::fmt::Display for ScanJobError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(e) | Self::Failed(e) => f.write_str(e),
        }
    }
}

impl std::error::Error for ScanJobError {}

/// Formats a host and port as a valid TLS target string, bracketing IPv6
/// literals so `parse_tls_target` and dialers never split on address colons.
pub fn format_tls_target(host: &str, port: i32) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !(trimmed.starts_with('[') && trimmed.ends_with(']')) {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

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

/// Runs discovery, revocation checks if `policy` asks for them, analysis, risk
/// scoring, and baseline policy evaluation for either X.509 paths or live TLS
/// targets, within `policy`. `store` only remembers which revocation lists were
/// seen; the result is not saved.
pub async fn run_discovery_and_analysis(
    store: &Arc<dyn TwinStore>,
    policy: &ScanPolicy,
    paths: Vec<PathBuf>,
    tls_targets: Vec<TlsTarget>,
) -> Result<DigitalTwin, String> {
    let discovery_policy = policy.clone();
    let mut twin = run_blocking(move || discover(&discovery_policy, paths, tls_targets)).await??;
    revocation::check_revocation(&mut twin, &policy.revocation, store).await;
    run_blocking(move || analyze(twin)).await
}

async fn run_blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| format!("scan task failed: {e}"))
}

fn discover(
    policy: &ScanPolicy,
    paths: Vec<PathBuf>,
    tls_targets: Vec<TlsTarget>,
) -> Result<DigitalTwin, String> {
    let mut twin = DigitalTwin::new();
    let mut discovery = DiscoveryEngine::new();
    if !paths.is_empty() {
        policy.check_paths(&paths)?;
        discovery.register(Box::new(
            X509PathDiscovery::new(paths).within(policy.scan_roots.clone()),
        ));
    }
    if !tls_targets.is_empty() {
        let mut module = TlsHandshakeDiscovery::new(tls_targets);
        if !policy.allow_private_targets {
            module = module.public_only();
        }
        discovery.register(Box::new(module));
    }
    let mut skipped = Vec::new();
    discovery
        .run_all_reporting(&mut twin, &mut skipped)
        .map_err(|e| e.0)?;
    for line in summarize_skipped(&skipped) {
        // Quoted, because the names come from users.
        tracing::warn!("scan skipped {line:?}");
    }
    cip_monitor::dedupe_certificates_by_identity(&mut twin);
    Ok(twin)
}

fn analyze(mut twin: DigitalTwin) -> DigitalTwin {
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
    twin
}

/// Executes one [`ScanJobMessage`] end-to-end: discovery, analysis, DB upsert,
/// metrics update, and [`AlertBroker`] fan-out. Webhooks are left to [`run_worker`], in this
/// process or another one, so `_http` is not used. Any error marks the job, and its schedule,
/// as failed.
pub async fn execute_scan_job(
    store: &Arc<dyn TwinStore>,
    alerts_broker: &Arc<dyn AlertBroker>,
    metrics: &Arc<CipMetrics>,
    _http: &reqwest::Client,
    policy: &ScanPolicy,
    job: &ScanJobMessage,
) -> Result<usize, ScanJobError> {
    let result = run_scan_job(store, alerts_broker, metrics, policy, job).await;
    if let Err(e) = &result {
        record_failure(store, metrics, job, &e.to_string()).await;
    }
    result
}

async fn record_failure(
    store: &Arc<dyn TwinStore>,
    metrics: &Arc<CipMetrics>,
    job: &ScanJobMessage,
    error: &str,
) {
    metrics
        .scans_total
        .with_label_values(&[job.kind.as_str(), "failed", &job.tenant_id.to_string()])
        .inc();
    if let Err(e) = store.mark_job_failed(job.job_id, error).await {
        tracing::error!(job_id = %job.job_id, "could not mark job failed: {e}");
    }
    if let Some(sid) = job.schedule_id {
        let _ = store
            .record_schedule_result(sid, "failed", Some(error))
            .await;
    }
}

async fn run_scan_job(
    store: &Arc<dyn TwinStore>,
    alerts_broker: &Arc<dyn AlertBroker>,
    metrics: &Arc<CipMetrics>,
    policy: &ScanPolicy,
    job: &ScanJobMessage,
) -> Result<usize, ScanJobError> {
    let span = tracing::info_span!(
        "worker.execute_scan_job",
        job_id = %job.job_id,
        tenant_id = %job.tenant_id,
        kind = %job.kind
    );
    let parent_ctx = parent_context_from_traceparent(job.traceparent.as_deref());
    span.set_parent(parent_ctx);

    async move {
        let start = Instant::now();
        let _ = store.mark_job_running(job.job_id).await;

        let paths: Vec<PathBuf> = job.paths.iter().map(PathBuf::from).collect();
        let tls_targets = policy
            .check_targets(&job.targets)
            .map_err(ScanJobError::Invalid)?;
        policy.check_paths(&paths).map_err(ScanJobError::Invalid)?;

        let twin = run_discovery_and_analysis(store, policy, paths, tls_targets)
            .await
            .map_err(ScanJobError::Failed)?;

        let upsert = store
            .upsert_twin_snapshot(job.tenant_id, &twin)
            .await
            .map_err(|e| ScanJobError::Failed(e.to_string()))?;

        let scanned = upsert.certificates_upserted + upsert.services_upserted;
        store
            .mark_job_succeeded(job.job_id, i32::try_from(scanned).unwrap_or(i32::MAX))
            .await
            .map_err(|e| ScanJobError::Failed(e.to_string()))?;
        if let Some(sid) = job.schedule_id {
            let _ = store.record_schedule_result(sid, "succeeded", None).await;
        }

        metrics
            .scans_total
            .with_label_values(&[job.kind.as_str(), "succeeded", &job.tenant_id.to_string()])
            .inc();
        metrics
            .scan_duration_seconds
            .with_label_values(&[&job.kind])
            .observe(start.elapsed().as_secs_f64());

        let traceparent = current_traceparent().or_else(|| job.traceparent.clone());
        webhooks::entries_added();
        let _ = run_outbox_tick(store, alerts_broker, metrics, traceparent).await;

        Ok(scanned)
    }
    .instrument(span)
    .await
}

/// Stores what a scan found that a request ran without a job, and publishes its alerts. A failure
/// to publish is not one of the scan: the outbox tries again.
pub async fn store_scan_and_publish(
    store: &Arc<dyn TwinStore>,
    alerts_broker: &Arc<dyn AlertBroker>,
    metrics: &Arc<CipMetrics>,
    tenant_id: Uuid,
    twin: &DigitalTwin,
) -> Result<(), StorageError> {
    store.upsert_twin_snapshot(tenant_id, twin).await?;
    webhooks::entries_added();
    run_outbox_tick(store, alerts_broker, metrics, current_traceparent()).await;
    Ok(())
}

pub fn sign_webhook_payload(secret: &str, payload: &[u8]) -> String {
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return String::new();
    };
    mac.update(payload);
    let result = mac.finalize().into_bytes();
    format!("sha256={}", hex::encode(result))
}

fn outbox_backoff_secs(attempts: i32) -> i64 {
    let exp = u32::try_from(attempts.clamp(0, 6)).unwrap_or(6);
    (30i64).saturating_mul(1i64 << exp).min(3600)
}

/// The one entry that was asked for, if any was due.
fn claimed<T>(entries: Result<Vec<T>, StorageError>) -> Option<T> {
    match entries {
        Ok(entries) => entries.into_iter().next(),
        Err(err) => {
            tracing::warn!("cannot read the outbox: {err}");
            None
        }
    }
}

/// Drains pending alert outbox entries persisted atomically with scan completions. Transient failures are scheduled for durable retry with
/// exponential backoff until the entry reaches `max_attempts` (dead-lettered).
pub async fn run_outbox_tick(
    store: &Arc<dyn TwinStore>,
    alerts_broker: &Arc<dyn AlertBroker>,
    metrics: &Arc<CipMetrics>,
    traceparent: Option<String>,
) -> usize {
    let mut delivered = 0usize;
    // One at a time, so that none waits here for longer than it is reserved.
    for _ in 0..OUTBOX_ALERTS_PER_TICK {
        let Some(entry) = claimed(store.claim_pending_alert_outbox(1).await) else {
            break;
        };
        let alert = entry.alert;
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
        match alerts_broker.publish(&ev).await {
            Ok(()) => {
                metrics
                    .alerts_emitted_total
                    .with_label_values(&[alert.severity.as_str(), &alert.source])
                    .inc();
                let _ = store.mark_alert_outbox_delivered(entry.id).await;
                delivered += 1;
            }
            Err(err) => {
                let backoff = outbox_backoff_secs(entry.attempts);
                tracing::warn!(
                    outbox_id = %entry.id,
                    alert_id = %entry.alert_id,
                    "alert publish failed, scheduling retry in {backoff}s: {err}"
                );
                let _ = store
                    .mark_alert_outbox_retry(entry.id, &err.to_string(), backoff)
                    .await;
            }
        }
    }
    delivered
}

/// Posts a signed payload. Tries again, with a growing delay, after connection
/// errors and the statuses that mean "try later"; any other status is final.
async fn deliver_webhook(
    http: &reqwest::Client,
    url: &str,
    signature: &str,
    body: Vec<u8>,
) -> Result<(), String> {
    let mut delay = WEBHOOK_RETRY_DELAY;
    let mut attempt = 1;
    loop {
        let res = http
            .post(url)
            .header("Content-Type", "application/json")
            .header("X-CIP-Signature-256", signature)
            .timeout(Duration::from_secs(5))
            .body(body.clone())
            .send()
            .await;
        let (error, retry) = match res {
            Ok(resp) if resp.status().is_success() => return Ok(()),
            Ok(resp) => {
                let status = resp.status();
                let later = status.is_server_error() || matches!(status.as_u16(), 408 | 429);
                (format!("receiver answered {status}"), later)
            }
            Err(e) => (e.to_string(), true),
        };
        if !retry || attempt >= WEBHOOK_ATTEMPTS {
            return Err(format!("{error} (attempt {attempt})"));
        }
        tokio::time::sleep(delay).await;
        delay *= 2;
        attempt += 1;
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
        let target = format_tls_target(&sched.target_host, sched.target_port);
        let tp = current_traceparent();
        let job = match store
            .create_scan_job(
                sched.tenant_id,
                Some(sched.id),
                ScanJobKind::TlsTargets,
                vec![target.clone()],
                tp.clone(),
            )
            .await
        {
            Ok(job) => job,
            Err(err) => {
                let msg = format!("could not create scheduled scan job: {err}");
                tracing::error!(schedule_id = %sched.id, target = %target, "{msg}");
                let _ = store
                    .record_schedule_result(sched.id, "failed", Some(&msg))
                    .await;
                continue;
            }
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
        match queue.enqueue(&msg).await {
            Ok(()) => enqueued += 1,
            Err(err) => {
                let reason = format!("enqueue failed: {err}");
                tracing::error!(
                    schedule_id = %sched.id,
                    job_id = %job.id,
                    "could not enqueue scheduled scan job: {reason}"
                );
                if let Err(e) = store.mark_job_failed(job.id, &reason).await {
                    tracing::error!(job_id = %job.id, "could not mark job failed: {e}");
                }
                let _ = store
                    .record_schedule_result(sched.id, "failed", Some(&reason))
                    .await;
            }
        }
    }
    enqueued
}

/// Everything a worker needs to run jobs.
#[derive(Clone)]
pub struct WorkerContext {
    pub store: Arc<dyn TwinStore>,
    pub queue: QueueHandle,
    pub metrics: Arc<CipMetrics>,
    pub http: reqwest::Client,
    pub policy: Arc<ScanPolicy>,
}

/// Reads `CIP_WORKER_CONCURRENCY` (default 4).
pub fn concurrency_from_env() -> usize {
    std::env::var("CIP_WORKER_CONCURRENCY")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(4)
}

/// Enqueues due schedules, runs queued jobs and delivers webhooks until the queue closes.
pub async fn run_worker(ctx: WorkerContext, concurrency: usize) -> Result<(), QueueError> {
    run_worker_until(ctx, concurrency, std::future::pending()).await
}

/// Like [`run_worker`], but also ends after `shutdown`. Webhook deliveries that have begun
/// are finished first, since breaking them off would send them twice.
pub async fn run_worker_until(
    ctx: WorkerContext,
    concurrency: usize,
    shutdown: impl Future<Output = ()>,
) -> Result<(), QueueError> {
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let sender = webhooks::Sender {
        store: Arc::clone(&ctx.store),
        http: ctx.http.clone(),
        policy: Arc::clone(&ctx.policy),
    };
    let work = async {
        let result = tokio::select! {
            () = shutdown => Ok(()),
            () = run_scheduler(&ctx) => Ok(()),
            result = consume_jobs(&ctx, concurrency) => result,
        };
        let _ = stop.send(true);
        result
    };
    let webhooks = webhooks::run(sender, webhooks::Limits::default(), stopped);
    let (result, ()) = tokio::join!(work, webhooks);
    result
}

async fn run_scheduler(ctx: &WorkerContext) {
    let mut interval = tokio::time::interval(SCHEDULER_PERIOD);
    loop {
        interval.tick().await;
        let count = run_scheduler_tick(&ctx.store, &ctx.queue.scans, &ctx.metrics).await;
        if count > 0 {
            tracing::info!(enqueued = count, "scheduled scan jobs enqueued");
        }
        let flushed = run_outbox_tick(
            &ctx.store,
            &ctx.queue.alerts,
            &ctx.metrics,
            current_traceparent(),
        )
        .await;
        if flushed > 0 {
            tracing::debug!(flushed, "outbox notifications delivered");
        }
    }
}

async fn consume_jobs(ctx: &WorkerContext, concurrency: usize) -> Result<(), QueueError> {
    let backend = ctx.queue.scans.backend_name();
    tracing::info!(backend, concurrency, "scan worker started");
    let stream = ctx
        .queue
        .scans
        .subscribe("cip-workers", &format!("worker-{}", std::process::id()))
        .await?;
    let store = Arc::clone(&ctx.store);
    let stream = stream.filter_map(move |item| {
        let store = Arc::clone(&store);
        async move {
            match item {
                Err(QueueError::Exhausted { job_id, reason }) => {
                    tracing::error!(job_id = %job_id, "scan job exhausted retries: {reason}");
                    if let Err(e) = store.mark_job_failed(job_id, &reason).await {
                        tracing::error!(job_id = %job_id, "could not mark exhausted job failed: {e}");
                    }
                    None
                }
                other => Some(other),
            }
        }
    });
    run_deliveries(Box::pin(stream), concurrency, |delivery| {
        run_delivery(ctx.clone(), delivery)
    })
    .await;
    Ok(())
}

/// Handles up to `concurrency` deliveries at once. The broker's lease on a job
/// starts when the job is taken, so one is taken only when it can start: until
/// then it waits in the broker, where another worker may pick it up.
async fn run_deliveries<F, Fut>(mut stream: DeliveryStream, concurrency: usize, handle: F)
where
    F: Fn(QueueDelivery) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let sem = Arc::new(Semaphore::new(concurrency));
    while let Ok(permit) = Arc::clone(&sem).acquire_owned().await {
        match stream.next().await {
            Some(Ok(delivery)) => {
                let work = handle(delivery);
                tokio::spawn(async move {
                    let _permit = permit;
                    work.await;
                });
            }
            Some(Err(err)) => {
                tracing::error!("queue delivery error: {err}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            None => break,
        }
    }
}

async fn run_delivery(ctx: WorkerContext, delivery: QueueDelivery) {
    let backend = ctx.queue.scans.backend_name();
    let job = delivery.job.clone();
    let work = execute_scan_job(
        &ctx.store,
        &ctx.queue.alerts,
        &ctx.metrics,
        &ctx.http,
        &ctx.policy,
        &job,
    );
    let jobs_total = &ctx.metrics.queue_jobs_total;
    match hold_lease(delivery.keepalive.clone(), work).await {
        Ok(_) => {
            jobs_total.with_label_values(&[backend, "ack"]).inc();
            let _ = delivery.ack().await;
        }
        Err(ScanJobError::Invalid(err)) => {
            tracing::warn!(job_id = %job.job_id, "scan job refused, not retrying: {err}");
            jobs_total.with_label_values(&[backend, "invalid"]).inc();
            let _ = delivery.ack().await;
        }
        Err(ScanJobError::Failed(err)) => {
            tracing::warn!(job_id = %job.job_id, "scan job failed: {err}");
            jobs_total.with_label_values(&[backend, "nack"]).inc();
            let _ = delivery.nack(Some(Duration::from_secs(5))).await;
        }
    }
}

/// Runs `work`, extending the broker's lease on the job so that a long scan is
/// not handed to a second worker.
async fn hold_lease<F: Future>(keepalive: Option<KeepaliveFn>, work: F) -> F::Output {
    let Some(keepalive) = keepalive else {
        return work.await;
    };
    tokio::pin!(work);
    let mut tick = tokio::time::interval_at(
        tokio::time::Instant::now() + LEASE_EXTENSION,
        LEASE_EXTENSION,
    );
    loop {
        tokio::select! {
            output = &mut work => return output,
            _ = tick.tick() => {
                let extended = tokio::time::timeout(Duration::from_secs(5), keepalive()).await;
                if !matches!(extended, Ok(Ok(()))) {
                    tracing::warn!("could not extend the lease on a scan job");
                }
            }
        }
    }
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
    use tokio::sync::Mutex;
    use uuid::Uuid;

    pub(crate) fn testdata_policy(allow_private_targets: bool) -> ScanPolicy {
        ScanPolicy {
            allow_private_targets,
            scan_roots: cip_discovery_x509::ScanRoots::new(&["../../testdata"]).unwrap(),
            ..ScanPolicy::default()
        }
    }

    async fn deliver_webhooks(store: &Arc<dyn TwinStore>, policy: &ScanPolicy) -> usize {
        webhooks::deliver_due(&webhooks::Sender {
            store: Arc::clone(store),
            http: policy.http_client().unwrap(),
            policy: Arc::new(policy.clone()),
        })
        .await
    }

    #[tokio::test]
    async fn a_worker_scans_delivers_webhooks_and_stops() {
        let store: Arc<dyn TwinStore> = Arc::new(MemoryStore::new());
        let queue = connect_queue(None).await.unwrap();
        let policy = testdata_policy(true);
        let tenant = store.create_tenant("acme", "Acme", false).await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        let (arrived, mut arrivals) = tokio::sync::mpsc::unbounded_channel();
        let app = Router::new().route(
            "/hook",
            post(move || {
                arrived.send(()).unwrap();
                tokio::time::sleep(Duration::from_millis(500))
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
        let ctx = WorkerContext {
            store: Arc::clone(&store),
            queue: queue.clone(),
            metrics: Arc::new(CipMetrics::new("cip-worker-stop-test").unwrap()),
            http: policy.http_client().unwrap(),
            policy: Arc::new(policy.clone()),
        };
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let worker = tokio::spawn(run_worker_until(ctx, 1, async move {
            let _ = stopped.await;
        }));
        let message = ScanJobMessage {
            job_id: Uuid::new_v4(),
            tenant_id: tenant.id,
            schedule_id: None,
            kind: ScanJobKind::X509Paths.as_str().to_string(),
            targets: Vec::new(),
            paths: vec!["../../testdata/weak.pem".to_string()],
            traceparent: None,
            attempt: 0,
        };
        queue.scans.enqueue(&message).await.unwrap();
        let first = tokio::time::timeout(Duration::from_secs(30), arrivals.recv());
        assert!(first.await.unwrap().is_some());

        // The receiver has not answered yet, and the worker waits for it.
        stop.send(()).unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(30), worker);
        ended.await.unwrap().unwrap().unwrap();
        assert_eq!(deliver_webhooks(&store, &policy).await, 0);
        assert!(arrivals.try_recv().is_err(), "delivered twice");
    }

    #[tokio::test]
    async fn failures_never_leave_a_job_running() {
        let store: Arc<dyn TwinStore> = Arc::new(MemoryStore::new());
        let metrics = Arc::new(CipMetrics::new("cip-worker-fail-test").unwrap());
        let tenant = store.create_tenant("acme", "Acme", false).await.unwrap();
        let job = store
            .create_scan_job(tenant.id, None, ScanJobKind::X509Paths, Vec::new(), None)
            .await
            .unwrap();
        store.mark_job_running(job.id).await.unwrap();
        let msg = ScanJobMessage {
            job_id: job.id,
            tenant_id: tenant.id,
            schedule_id: None,
            kind: ScanJobKind::X509Paths.as_str().to_string(),
            targets: Vec::new(),
            paths: Vec::new(),
            traceparent: None,
            attempt: 0,
        };
        record_failure(&store, &metrics, &msg, "storage went away").await;
        let job = store
            .get_scan_job(tenant.id, job.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(job.status, "failed");
        assert_eq!(job.error.as_deref(), Some("storage went away"));
    }

    #[tokio::test]
    async fn webhook_delivery_checks_the_status_and_retries() {
        // Answers with each status in turn, then 200.
        let statuses = Arc::new(Mutex::new(vec![503u16, 429]));
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let app = {
            let (statuses, hits) = (Arc::clone(&statuses), Arc::clone(&hits));
            Router::new().route(
                "/hook",
                post(move || async move {
                    hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let mut left = statuses.lock().await;
                    let status = if left.is_empty() { 200 } else { left.remove(0) };
                    StatusCode::from_u16(status).unwrap()
                }),
            )
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let http = reqwest::Client::new();
        let count = || hits.swap(0, std::sync::atomic::Ordering::SeqCst);

        assert!(deliver_webhook(&http, &url, "sig", vec![]).await.is_ok());
        assert_eq!(count(), 3);

        *statuses.lock().await = vec![400];
        let err = deliver_webhook(&http, &url, "sig", vec![]).await;
        assert!(err.unwrap_err().contains("400"));
        assert_eq!(count(), 1);

        *statuses.lock().await = vec![500; 5];
        assert!(deliver_webhook(&http, &url, "sig", vec![]).await.is_err());
        assert_eq!(count(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn lease_is_extended_while_a_job_runs() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let keepalive: KeepaliveFn = Arc::new(move || {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        });
        hold_lease(
            Some(keepalive),
            tokio::time::sleep(LEASE_EXTENSION * 3 + Duration::from_secs(1)),
        )
        .await;
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn waiting_jobs_are_left_in_the_queue() {
        let taken = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&taken);
        let stream = futures_util::stream::iter(0..3).map(move |_| {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(QueueDelivery::new(
                ScanJobMessage {
                    job_id: Uuid::new_v4(),
                    tenant_id: Uuid::new_v4(),
                    schedule_id: None,
                    kind: ScanJobKind::X509Paths.as_str().to_string(),
                    targets: Vec::new(),
                    paths: Vec::new(),
                    traceparent: None,
                    attempt: 0,
                },
                Box::new(|| Box::pin(async { Ok(()) })),
                Box::new(|_| Box::pin(async { Ok(()) })),
            ))
        });
        let count = || taken.load(std::sync::atomic::Ordering::SeqCst);

        tokio::spawn(run_deliveries(Box::pin(stream), 1, |_| {
            tokio::time::sleep(Duration::from_secs(100))
        }));
        // Longer than the brokers' 60 s lease, while the first job still runs.
        tokio::time::sleep(Duration::from_secs(90)).await;
        assert_eq!(count(), 1);
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert_eq!(count(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn invalid_jobs_are_not_retried() {
        let store: Arc<dyn TwinStore> = Arc::new(MemoryStore::new());
        let queue = connect_queue(None).await.unwrap();
        let policy = testdata_policy(false);
        let ctx = WorkerContext {
            store: Arc::clone(&store),
            queue: queue.clone(),
            metrics: Arc::new(CipMetrics::new("cip-worker-invalid-test").unwrap()),
            http: policy.http_client().unwrap(),
            policy: Arc::new(policy),
        };
        let tenant = store.create_tenant("acme", "Acme", false).await.unwrap();
        let mut jobs = Vec::new();
        for (kind, item, attempts) in [
            (ScanJobKind::TlsTargets, "169.254.169.254:80", 1),
            (ScanJobKind::TlsTargets, "example.com:notaport", 1),
            (ScanJobKind::X509Paths, "Cargo.toml", 1),
            // Allowed, but holds no certificate: the file may still be replaced.
            (ScanJobKind::X509Paths, "../../testdata/weak.key", 5),
        ] {
            let items = vec![item.to_string()];
            let job = store
                .create_scan_job(tenant.id, None, kind, items.clone(), None)
                .await
                .unwrap();
            let (targets, paths) = match kind {
                ScanJobKind::TlsTargets => (items, Vec::new()),
                ScanJobKind::X509Paths => (Vec::new(), items),
            };
            queue
                .scans
                .enqueue(&ScanJobMessage {
                    job_id: job.id,
                    tenant_id: tenant.id,
                    schedule_id: None,
                    kind: kind.as_str().to_string(),
                    targets,
                    paths,
                    traceparent: None,
                    attempt: 0,
                })
                .await
                .unwrap();
            jobs.push((job.id, item, attempts));
        }

        tokio::spawn(async move { consume_jobs(&ctx, 4).await });
        tokio::time::sleep(Duration::from_secs(120)).await;
        for (id, item, attempts) in jobs {
            let job = store.get_scan_job(tenant.id, id).await.unwrap().unwrap();
            assert_eq!(job.status, "failed", "{item}");
            assert_eq!(job.attempts, attempts, "{item}");
        }
    }

    #[tokio::test]
    async fn webhooks_do_not_reach_internal_addresses() {
        let store: Arc<dyn TwinStore> = Arc::new(MemoryStore::new());
        let handle = connect_queue(None).await.unwrap();
        let metrics = Arc::new(CipMetrics::new("cip-worker-ssrf-test").unwrap());
        let policy = testdata_policy(false);
        let http = policy.http_client().unwrap();
        let tenant = store.create_tenant("acme", "Acme", false).await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        for host in ["127.0.0.1", "localhost"] {
            store
                .create_webhook(
                    tenant.id,
                    CreateWebhookInput {
                        name: host.to_string(),
                        url: format!("http://{host}:{port}/hook"),
                        min_severity: "Info".to_string(),
                        secret_hmac: "s".to_string(),
                    },
                )
                .await
                .unwrap();
        }
        let msg = ScanJobMessage {
            job_id: Uuid::new_v4(),
            tenant_id: tenant.id,
            schedule_id: None,
            kind: ScanJobKind::X509Paths.as_str().to_string(),
            targets: Vec::new(),
            paths: vec!["../../testdata/weak.pem".to_string()],
            traceparent: None,
            attempt: 0,
        };
        execute_scan_job(&store, &handle.alerts, &metrics, &http, &policy, &msg)
            .await
            .unwrap();
        assert_eq!(deliver_webhooks(&store, &policy).await, 2);
        let accepted = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(accepted.is_err(), "a webhook connected to loopback");
    }

    #[tokio::test]
    async fn execute_scan_job_persists_certs_alerts_and_delivers_signed_webhook() {
        let store: Arc<dyn TwinStore> = Arc::new(MemoryStore::new());
        let handle = connect_queue(Some("memory://")).await.unwrap();
        let metrics = Arc::new(CipMetrics::new("cip-worker-test").unwrap());
        let policy = testdata_policy(true);
        let http = policy.http_client().unwrap();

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

        let scanned = execute_scan_job(&store, &handle.alerts, &metrics, &http, &policy, &msg)
            .await
            .unwrap();
        assert_eq!(scanned, 1);
        assert!(received_webhooks.lock().await.is_empty());
        assert_eq!(deliver_webhooks(&store, &policy).await, 1);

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

        let formatted = format_tls_target("2001:db8::1", 8443);
        assert_eq!(formatted, "[2001:db8::1]:8443");
        let parsed = parse_tls_target(&formatted).unwrap();
        assert_eq!(parsed.host, "2001:db8::1");
        assert_eq!(parsed.port, 8443);
        assert_eq!(format_tls_target("[::1]", 443), "[::1]:443");
        assert_eq!(format_tls_target("example.com", 443), "example.com:443");
        let _ = Uuid::new_v4();
    }

    #[tokio::test]
    async fn rescan_does_not_republish_unchanged_alerts_or_webhooks() {
        let store: Arc<dyn TwinStore> = Arc::new(MemoryStore::new());
        let handle = connect_queue(Some("memory://")).await.unwrap();
        let metrics = Arc::new(CipMetrics::new("cip-worker-dedup-test").unwrap());
        let policy = testdata_policy(true);
        let http = policy.http_client().unwrap();
        let tenant = store.create_tenant("dedup", "Dedup", false).await.unwrap();

        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        let app = Router::new().route(
            "/hook",
            post(move || {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { StatusCode::OK }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        store
            .create_webhook(
                tenant.id,
                CreateWebhookInput {
                    name: "Dedup Hook".to_string(),
                    url: format!("http://{addr}/hook"),
                    min_severity: "Info".to_string(),
                    secret_hmac: "secret".to_string(),
                },
            )
            .await
            .unwrap();

        let mut alert_sub = handle.alerts.subscribe(Some(tenant.id)).await.unwrap();
        let msg = ScanJobMessage {
            job_id: Uuid::new_v4(),
            tenant_id: tenant.id,
            schedule_id: None,
            kind: ScanJobKind::X509Paths.as_str().to_string(),
            targets: Vec::new(),
            paths: vec!["../../testdata/weak.pem".to_string()],
            traceparent: None,
            attempt: 0,
        };

        execute_scan_job(&store, &handle.alerts, &metrics, &http, &policy, &msg)
            .await
            .unwrap();
        deliver_webhooks(&store, &policy).await;
        let first_hook_hits = hits.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(first_hook_hits, 1);
        let mut first_alert_count = 0usize;
        while tokio::time::timeout(Duration::from_millis(50), alert_sub.next())
            .await
            .is_ok()
        {
            first_alert_count += 1;
        }
        assert!(first_alert_count > 0);

        // Second scan of the same file must not publish any duplicate alerts or webhooks.
        execute_scan_job(&store, &handle.alerts, &metrics, &http, &policy, &msg)
            .await
            .unwrap();
        assert_eq!(deliver_webhooks(&store, &policy).await, 0);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), alert_sub.next())
                .await
                .is_err(),
            "unchanged alerts must not be republished"
        );
    }

    struct FailingQueue;

    impl ScanQueue for FailingQueue {
        fn backend_name(&self) -> &'static str {
            "failing"
        }

        fn enqueue<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _job: &'life1 ScanJobMessage,
        ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), QueueError>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Err(QueueError::Publish("broker unavailable".to_string())) })
        }

        fn subscribe<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _group: &'life1 str,
            _consumer: &'life2 str,
        ) -> std::pin::Pin<
            Box<dyn Future<Output = Result<DeliveryStream, QueueError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(Box::pin(futures_util::stream::empty()) as DeliveryStream) })
        }

        fn health_check<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), QueueError>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn scheduler_marks_job_failed_when_enqueue_fails() {
        let store: Arc<dyn TwinStore> = Arc::new(MemoryStore::new());
        let queue: Arc<dyn ScanQueue> = Arc::new(FailingQueue);
        let metrics = Arc::new(CipMetrics::new("cip-worker-sched-fail-test").unwrap());
        let tenant = store.create_tenant("sf", "SchedFail", false).await.unwrap();
        let sched = store
            .create_schedule(
                tenant.id,
                cip_storage::CreateScheduleInput {
                    name: "IPv6 edge".to_string(),
                    target_host: "2001:db8::1".to_string(),
                    target_port: 8443,
                    interval_secs: 120,
                },
            )
            .await
            .unwrap();

        let enqueued = run_scheduler_tick(&store, &queue, &metrics).await;
        assert_eq!(enqueued, 0);

        let jobs = store.list_scan_jobs(tenant.id, 10).await.unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].status, "failed");
        assert!(jobs[0]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("enqueue failed"));
        assert_eq!(jobs[0].targets, vec!["[2001:db8::1]:8443"]);

        let scheds = store.list_schedules(tenant.id).await.unwrap();
        let updated = scheds.iter().find(|s| s.id == sched.id).unwrap();
        assert_eq!(updated.last_status.as_deref(), Some("failed"));
    }

    struct ExhaustedQueue(Uuid);

    impl ScanQueue for ExhaustedQueue {
        fn backend_name(&self) -> &'static str {
            "exhausted"
        }

        fn enqueue<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _job: &'life1 ScanJobMessage,
        ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), QueueError>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }

        fn subscribe<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _group: &'life1 str,
            _consumer: &'life2 str,
        ) -> std::pin::Pin<
            Box<dyn Future<Output = Result<DeliveryStream, QueueError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            let job_id = self.0;
            Box::pin(async move {
                Ok(Box::pin(futures_util::stream::once(async move {
                    Err(QueueError::Exhausted {
                        job_id,
                        reason: "exceeded max attempts (5)".to_string(),
                    })
                })) as DeliveryStream)
            })
        }

        fn health_check<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), QueueError>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn consume_jobs_marks_exhausted_job_failed_in_storage() {
        let store: Arc<dyn TwinStore> = Arc::new(MemoryStore::new());
        let tenant = store.create_tenant("ex", "Exhausted", false).await.unwrap();
        let job = store
            .create_scan_job(tenant.id, None, ScanJobKind::TlsTargets, vec![], None)
            .await
            .unwrap();
        store.mark_job_running(job.id).await.unwrap();

        let mem_alerts = Arc::new(cip_queue::MemoryQueue::new());
        let ctx = WorkerContext {
            store: Arc::clone(&store),
            queue: QueueHandle {
                scans: Arc::new(ExhaustedQueue(job.id)),
                alerts: mem_alerts,
            },
            metrics: Arc::new(CipMetrics::new("cip-worker-exhausted-test").unwrap()),
            http: reqwest::Client::new(),
            policy: Arc::new(ScanPolicy::default()),
        };

        consume_jobs(&ctx, 1).await.unwrap();
        let updated = store
            .get_scan_job(tenant.id, job.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(updated.status, "failed");
        assert!(updated
            .error
            .as_deref()
            .unwrap_or("")
            .contains("exceeded max attempts"));
    }
}
