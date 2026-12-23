#![deny(warnings)]
#![cfg_attr(test, allow(clippy::unwrap_used))]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cip_analysis::AnalysisEngine;
use cip_analysis_x509::{CertPostureAnalyzer, CertRiskModel};
use cip_cluster::{ClientRequest, ClusterClient, ClusterCommand, ClusterError, CommandOutcome};
use cip_core::DigitalTwin;
use cip_discovery::{summarize_skipped, DiscoveryEngine};
use cip_discovery_x509::{ScanRoots, X509PathDiscovery};
use cip_monitor::{diff_twins, ChangeEvent};
use cip_observatory::snapshot_from_twin;
use cip_policy::{Policy, PolicyEngine};
use cip_risk::RiskEngine;

const DEFAULT_LEASE_TTL_MS: u64 = 5_000;
const HEARTBEAT_PERIOD: Duration = Duration::from_millis(1_500);
const POLL_IDLE_PERIOD: Duration = Duration::from_millis(500);
/// Each one already asks all nodes several times.
const REPORT_ATTEMPTS: usize = 5;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Whether every cluster node this worker takes jobs from is on this machine.
fn peers_are_local(peers: &str) -> bool {
    peers
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| entry.split_once('=').map_or(entry, |(_, addr)| addr.trim()))
        .all(|addr| {
            addr.starts_with("localhost:")
                || addr
                    .parse::<SocketAddr>()
                    .is_ok_and(|a| a.ip().is_loopback())
        })
}

fn scan_paths_into_delta(
    roots: &ScanRoots,
    paths: Vec<String>,
) -> Result<(DigitalTwin, Vec<ChangeEvent>), String> {
    roots.check(&paths)?;
    let mut twin = DigitalTwin::new();
    let mut discovery = DiscoveryEngine::new();
    discovery.register(Box::new(
        X509PathDiscovery::new(paths.into_iter().map(Into::into).collect()).within(roots.clone()),
    ));
    let mut skipped = Vec::new();
    let ids = discovery
        .run_all_reporting(&mut twin, &mut skipped)
        .map_err(|e| e.0)?;
    for line in summarize_skipped(&skipped) {
        eprintln!("cip-scan-worker: skipped {line}");
    }
    cip_monitor::dedupe_certificates_by_identity(&mut twin);

    let mut analysis = AnalysisEngine::new();
    analysis.register(Box::new(CertPostureAnalyzer));
    let mut risk = RiskEngine::new();
    risk.register(Box::new(CertRiskModel));

    for id in ids {
        let _ = analysis.analyze(&twin, id);
        if let Ok(assessment) = risk.assess(&twin, id) {
            if let Some(cert) = twin.certificates.get_mut(&id) {
                cert.meta.risk_score = Some(assessment.score);
            }
        }
    }
    let _ = PolicyEngine::new(Policy::baseline()).evaluate(&mut twin);
    let events = diff_twins(&DigitalTwin::new(), &twin);
    Ok((twin, events))
}

/// Sends the result of a job, and again if it is not known to have arrived. The request
/// keeps its ID, so the cluster records the result once.
async fn report(
    client: &ClusterClient,
    request: ClientRequest,
) -> Result<CommandOutcome, ClusterError> {
    let mut result = client.propose_request(request.clone()).await;
    for _ in 1..REPORT_ATTEMPTS {
        if result.is_ok() {
            break;
        }
        tokio::time::sleep(POLL_IDLE_PERIOD).await;
        result = client.propose_request(request.clone()).await;
    }
    result
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let worker_id = std::env::var("CIP_WORKER_ID").unwrap_or_else(|_| "worker-1".to_string());
    let peers_raw = std::env::var("CIP_CLUSTER_PEERS")
        .unwrap_or_else(|_| "127.0.0.1:7001,127.0.0.1:7002,127.0.0.1:7003".to_string());
    let client = ClusterClient::from_peers_env(&peers_raw)?;
    let roots = ScanRoots::from_env(peers_are_local(&peers_raw))?;
    println!("cip-scan-worker '{worker_id}' connected to {peers_raw}");

    // A request for a job that may have been granted without the answer arriving.
    let mut unanswered: Option<ClientRequest> = None;
    loop {
        let request = unanswered.take().unwrap_or_else(|| {
            client.request(ClusterCommand::AcquireScanJob {
                worker_id: worker_id.clone(),
                now_ms: now_ms(),
                lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
            })
        });
        match client.propose_request(request.clone()).await {
            Ok(CommandOutcome::JobAcquired { job: Some(job) }) => {
                let stop_hb = Arc::new(AtomicBool::new(false));
                let hb_stop = Arc::clone(&stop_hb);
                let hb_client = client.clone();
                let hb_worker = worker_id.clone();
                let hb_token = job.fencing_token;
                let hb_job_id = job.id;

                let hb_task = tokio::spawn(async move {
                    while !hb_stop.load(Ordering::Relaxed) {
                        tokio::time::sleep(HEARTBEAT_PERIOD).await;
                        if hb_stop.load(Ordering::Relaxed) {
                            break;
                        }
                        let _ = hb_client
                            .renew_lease(
                                hb_job_id,
                                hb_worker.clone(),
                                hb_token,
                                now_ms(),
                                DEFAULT_LEASE_TTL_MS,
                            )
                            .await;
                    }
                });

                let paths = job.paths.clone();
                let scan_roots = roots.clone();
                let scan_res =
                    tokio::task::spawn_blocking(move || scan_paths_into_delta(&scan_roots, paths))
                        .await
                        .unwrap_or_else(|e| Err(format!("scan task panicked: {e}")));

                stop_hb.store(true, Ordering::Relaxed);
                let _ = hb_task.await;

                let (delta, events, snapshot, error) = match scan_res {
                    Ok((delta, events)) => {
                        let snap = snapshot_from_twin(&delta);
                        (Some(delta), events, Some(snap), None)
                    }
                    Err(err_msg) => (None, Vec::new(), None, Some(err_msg)),
                };
                let request = client.request(ClusterCommand::CompleteScanJob {
                    job_id: job.id,
                    worker_id: worker_id.clone(),
                    fencing_token: job.fencing_token,
                    delta,
                    events,
                    snapshot,
                    error,
                });

                match report(&client, request).await {
                    Ok(CommandOutcome::StaleFencingToken) => eprintln!(
                        "cip-scan-worker '{worker_id}': job {} fenced out by newer lease",
                        job.id
                    ),
                    Ok(_) => {}
                    Err(err) => eprintln!(
                        "cip-scan-worker '{worker_id}': the result of job {} may be lost: {err}",
                        job.id
                    ),
                }
            }
            other => {
                if matches!(other, Err(ClusterError::OutcomeUnknown(_))) {
                    unanswered = Some(request);
                }
                tokio::time::sleep(POLL_IDLE_PERIOD).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cip_discovery_x509::MAX_SCAN_ITEMS;

    #[test]
    fn scans_stay_inside_the_allowed_directories() {
        let roots = ScanRoots::new(&["../../testdata"]).unwrap();
        let scan =
            |path: &str, count: usize| scan_paths_into_delta(&roots, vec![path.to_string(); count]);
        let (twin, _) = scan("../../testdata/weak.pem", 1).unwrap();
        assert_eq!(twin.certificates.len(), 1);
        for outside in ["Cargo.toml", "../../testdata/../Cargo.toml", "../.."] {
            assert!(scan(outside, 1).unwrap_err().contains("CIP_SCAN_ROOTS"));
        }
        assert!(scan("../../testdata/weak.pem", MAX_SCAN_ITEMS + 1).is_err());
    }

    #[test]
    fn only_loopback_peers_count_as_local() {
        assert!(peers_are_local(
            "127.0.0.1:7001, localhost:7002,3=[::1]:7003"
        ));
        assert!(!peers_are_local("127.0.0.1:7001,10.0.0.2:7001"));
        assert!(!peers_are_local("1=node-a:7001"));
    }
}
