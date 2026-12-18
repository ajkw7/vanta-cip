#![deny(warnings)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cip_analysis::AnalysisEngine;
use cip_analysis_x509::{CertPostureAnalyzer, CertRiskModel};
use cip_cluster::{ClusterClient, CommandOutcome};
use cip_core::DigitalTwin;
use cip_discovery::DiscoveryEngine;
use cip_discovery_x509::X509PathDiscovery;
use cip_monitor::{diff_twins, ChangeEvent};
use cip_observatory::snapshot_from_twin;
use cip_policy::{Policy, PolicyEngine};
use cip_risk::RiskEngine;

const DEFAULT_LEASE_TTL_MS: u64 = 5_000;
const HEARTBEAT_PERIOD: Duration = Duration::from_millis(1_500);
const POLL_IDLE_PERIOD: Duration = Duration::from_millis(500);

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn scan_paths_into_delta(paths: Vec<String>) -> Result<(DigitalTwin, Vec<ChangeEvent>), String> {
    let mut twin = DigitalTwin::new();
    let mut discovery = DiscoveryEngine::new();
    discovery.register(Box::new(X509PathDiscovery::new(
        paths.into_iter().map(Into::into).collect(),
    )));
    let ids = discovery.run_all(&mut twin).map_err(|e| e.0)?;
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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let worker_id = std::env::var("CIP_WORKER_ID").unwrap_or_else(|_| "worker-1".to_string());
    let peers_raw = std::env::var("CIP_CLUSTER_PEERS")
        .unwrap_or_else(|_| "127.0.0.1:7001,127.0.0.1:7002,127.0.0.1:7003".to_string());
    let client = ClusterClient::from_peers_env(&peers_raw)?;
    println!("cip-scan-worker '{worker_id}' connected to {peers_raw}");

    loop {
        match client
            .acquire_scan_job(worker_id.clone(), now_ms(), DEFAULT_LEASE_TTL_MS)
            .await
        {
            Ok(Some(job)) => {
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
                let scan_res = tokio::task::spawn_blocking(move || scan_paths_into_delta(paths))
                    .await
                    .unwrap_or_else(|e| Err(format!("scan task panicked: {e}")));

                stop_hb.store(true, Ordering::Relaxed);
                let _ = hb_task.await;

                let outcome = match scan_res {
                    Ok((delta, events)) => {
                        let snap = Some(snapshot_from_twin(&delta));
                        client
                            .complete_scan_job(
                                job.id,
                                worker_id.clone(),
                                job.fencing_token,
                                Some(delta),
                                events,
                                snap,
                                None,
                            )
                            .await
                    }
                    Err(err_msg) => {
                        client
                            .complete_scan_job(
                                job.id,
                                worker_id.clone(),
                                job.fencing_token,
                                None,
                                Vec::new(),
                                None,
                                Some(err_msg),
                            )
                            .await
                    }
                };

                if let Ok(CommandOutcome::StaleFencingToken) = outcome {
                    eprintln!(
                        "cip-scan-worker '{worker_id}': job {} fenced out by newer lease",
                        job.id
                    );
                }
            }
            Ok(None) | Err(_) => {
                tokio::time::sleep(POLL_IDLE_PERIOD).await;
            }
        }
    }
}
