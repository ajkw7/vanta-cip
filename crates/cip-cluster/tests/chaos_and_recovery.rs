#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use cip_cluster::http::build_ops_router;
use cip_cluster::raft::ClusterTransport;
use cip_cluster::state_machine::{ClientRequest, ClusterCommand, CommandOutcome, JobStatus};
use cip_cluster::{
    ClusterClient, ClusterError, LogEntry, RaftConfig, RaftHandle, RaftNode, Role, SimNetwork,
    TcpRpcServer, TcpTransport, Wal, WalRecord,
};
use cip_core::{Certificate, DigitalTwin, NodeMeta};
use cip_monitor::{ChangeEvent, ChangeKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sample_delta(label: &str, subject: &str) -> (DigitalTwin, Vec<ChangeEvent>) {
    let mut twin = DigitalTwin::new();
    let cert = Certificate {
        meta: NodeMeta::new(label),
        service_id: None,
        subject: subject.to_string(),
        issuer: "CN=Test-CA".to_string(),
        not_before: SystemTime::UNIX_EPOCH,
        not_after: SystemTime::UNIX_EPOCH,
        key_id: None,
        signature_algorithm_id: None,
    };
    let id = cert.meta.id;
    twin.certificates.insert(id, cert);
    let event = ChangeEvent {
        node: id,
        kind: ChangeKind::CertificateIssued,
        observed_at: SystemTime::now(),
        detail: format!("issued {subject}"),
    };
    (twin, vec![event])
}

async fn wait_for_leader(handles: &[RaftHandle]) -> RaftHandle {
    for _ in 0..150 {
        for h in handles {
            if let Ok(st) = h.status().await {
                if st.role == Role::Leader {
                    return h.clone();
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for leader election");
}

async fn spawn_sim_cluster(
    dir: &std::path::Path,
    net: &Arc<SimNetwork>,
    ids: &[u64],
    snapshot_threshold: usize,
) -> Vec<RaftHandle> {
    let mut handles = Vec::new();
    for &id in ids {
        let peers: Vec<u64> = ids.iter().copied().filter(|&p| p != id).collect();
        let mut cfg = RaftConfig::with_defaults(id, peers, dir.join(format!("node-{id}")));
        cfg.election_timeout_min_ms = 110;
        cfg.election_timeout_max_ms = 190;
        cfg.heartbeat_interval_ms = 30;
        cfg.snapshot_threshold = snapshot_threshold;
        let transport: Arc<dyn ClusterTransport> = net.transport_for(id);
        let handle = RaftNode::spawn(cfg, transport).unwrap();
        net.register_node(id, handle.clone());
        handles.push(handle);
    }
    handles
}

#[test]
fn wal_crash_recovery_truncates_torn_tail_and_detects_midfile_corruption() {
    let dir = tempfile::tempdir().unwrap();
    {
        let (mut wal, recovered) = Wal::open(dir.path()).unwrap();
        assert_eq!(recovered.entries.len(), 0);
        wal.append(&WalRecord::HardState {
            current_term: 2,
            voted_for: Some(1),
        })
        .unwrap();
        for idx in 1..=3 {
            let (delta, events) = sample_delta(&format!("c{idx}"), &format!("CN=c{idx}"));
            wal.append(&WalRecord::AppendEntry(LogEntry {
                index: idx,
                term: 2,
                request: ClientRequest {
                    client_id: "wal-test".to_string(),
                    request_id: idx,
                    command: ClusterCommand::MergeTwin {
                        delta,
                        events,
                        snapshot: None,
                    },
                },
            }))
            .unwrap();
        }
    }

    // Append a torn trailing frame (header + partial payload) to simulate crash mid-write.
    let wal_path = Wal::wal_path(dir.path());
    {
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        f.write_all(b"CIPW").unwrap();
        f.write_all(&500u32.to_be_bytes()).unwrap();
        f.write_all(&0xdead_beefu32.to_be_bytes()).unwrap();
        f.write_all(b"partial-unflushed-json").unwrap();
        f.sync_data().unwrap();
    }

    {
        let (_wal, recovered) = Wal::open(dir.path()).unwrap();
        assert_eq!(recovered.current_term, 2);
        assert_eq!(recovered.voted_for, Some(1));
        assert_eq!(recovered.entries.len(), 3);
        assert_eq!(recovered.truncated_tails, 1);
    }

    // Flip a byte inside a committed middle frame -> must fail loudly with Corruption.
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&wal_path)
            .unwrap();
        f.seek(SeekFrom::Start(20)).unwrap();
        let mut byte = [0u8; 1];
        f.read_exact(&mut byte).unwrap();
        byte[0] ^= 0xff;
        f.seek(SeekFrom::Start(20)).unwrap();
        f.write_all(&byte).unwrap();
        f.sync_data().unwrap();
    }

    let err = Wal::open(dir.path()).unwrap_err();
    assert!(matches!(err, ClusterError::Corruption(_)));
}

#[tokio::test]
async fn three_node_election_replication_and_linearizable_reads() {
    let dir = tempfile::tempdir().unwrap();
    let net = Arc::new(SimNetwork::new(42));
    let handles = spawn_sim_cluster(dir.path(), &net, &[1, 2, 3], 256).await;

    let leader = wait_for_leader(&handles).await;
    for i in 1..=5 {
        let (delta, events) = sample_delta(&format!("cert-{i}"), &format!("CN=svc-{i}.local"));
        let outcome = leader
            .propose(ClientRequest {
                client_id: "c1".to_string(),
                request_id: i,
                command: ClusterCommand::MergeTwin {
                    delta,
                    events,
                    snapshot: None,
                },
            })
            .await
            .unwrap();
        assert_eq!(outcome, CommandOutcome::Applied);
    }

    let sm = leader.read_state_machine().await.unwrap();
    assert_eq!(sm.twin.certificates.len(), 5);
    assert_eq!(sm.monitor.events().len(), 5);

    // Wait briefly for commit_index propagation and verify followers agree.
    tokio::time::sleep(Duration::from_millis(120)).await;
    for h in &handles {
        let st = h.status().await.unwrap();
        assert!(st.commit_index >= 6); // 1 NoOp + 5 writes
    }

    for h in handles {
        h.shutdown();
    }
}

#[tokio::test]
async fn leader_kill_mid_workload_recovers_without_losing_committed_writes() {
    let dir = tempfile::tempdir().unwrap();
    let net = Arc::new(SimNetwork::new(77));
    let mut handles = spawn_sim_cluster(dir.path(), &net, &[1, 2, 3], 256).await;

    let leader = wait_for_leader(&handles).await;
    let old_leader_id = leader.node_id;

    for i in 1..=4 {
        let (delta, events) = sample_delta(&format!("pre-{i}"), &format!("CN=pre-{i}.local"));
        leader
            .propose(ClientRequest {
                client_id: "failover".to_string(),
                request_id: i,
                command: ClusterCommand::MergeTwin {
                    delta,
                    events,
                    snapshot: None,
                },
            })
            .await
            .unwrap();
    }

    // Kill the current leader.
    net.unregister_node(old_leader_id);
    leader.shutdown();
    handles.retain(|h| h.node_id != old_leader_id);

    let new_leader = wait_for_leader(&handles).await;
    assert_ne!(new_leader.node_id, old_leader_id);

    let (delta, events) = sample_delta("post-1", "CN=post-1.local");
    new_leader
        .propose(ClientRequest {
            client_id: "failover".to_string(),
            request_id: 5,
            command: ClusterCommand::MergeTwin {
                delta,
                events,
                snapshot: None,
            },
        })
        .await
        .unwrap();

    let twin = new_leader.read_twin().await.unwrap();
    assert_eq!(twin.certificates.len(), 5);

    for h in handles {
        h.shutdown();
    }
}

#[tokio::test]
async fn network_partition_prevents_split_brain_and_stale_reads() {
    let dir = tempfile::tempdir().unwrap();
    let net = Arc::new(SimNetwork::new(99));
    let handles = spawn_sim_cluster(dir.path(), &net, &[1, 2, 3], 256).await;

    let initial_leader = wait_for_leader(&handles).await;
    let isolated_id = initial_leader.node_id;
    let majority_ids: Vec<u64> = [1, 2, 3]
        .into_iter()
        .filter(|&id| id != isolated_id)
        .collect();

    // Isolate the old leader into a minority partition [isolated_id] vs [majority].
    net.set_partition(&[isolated_id], &majority_ids);

    // Majority elects a new leader and commits a new write.
    let majority_handles: Vec<RaftHandle> = handles
        .iter()
        .filter(|h| h.node_id != isolated_id)
        .cloned()
        .collect();
    let new_leader = wait_for_leader(&majority_handles).await;
    assert_ne!(new_leader.node_id, isolated_id);

    let (delta, events) = sample_delta("maj-1", "CN=majority.local");
    new_leader
        .propose(ClientRequest {
            client_id: "part".to_string(),
            request_id: 1,
            command: ClusterCommand::MergeTwin {
                delta,
                events,
                snapshot: None,
            },
        })
        .await
        .unwrap();

    // Isolated old leader cannot serve linearizable reads (no quorum).
    let read_res = tokio::time::timeout(
        Duration::from_millis(450),
        initial_leader.read_state_machine(),
    )
    .await;
    if let Ok(Ok(_)) = read_res {
        panic!("isolated minority leader must never serve linearizable read");
    }

    // Heal partition and verify isolated node steps down and catches up.
    net.heal();
    tokio::time::sleep(Duration::from_millis(250)).await;
    let healed_status = initial_leader.status().await.unwrap();
    assert_eq!(healed_status.role, Role::Follower);
    assert!(healed_status.commit_index >= new_leader.status().await.unwrap().commit_index);

    for h in handles {
        h.shutdown();
    }
}

#[tokio::test]
async fn log_compaction_and_install_snapshot_catches_up_lagging_follower() {
    let dir = tempfile::tempdir().unwrap();
    let net = Arc::new(SimNetwork::new(123));
    // Low snapshot threshold so log compaction triggers quickly.
    let handles = spawn_sim_cluster(dir.path(), &net, &[1, 2, 3], 6).await;

    let leader = wait_for_leader(&handles).await;
    let lagging_id = handles
        .iter()
        .find(|h| h.node_id != leader.node_id)
        .unwrap()
        .node_id;

    // Partition out one follower completely before writing 15 entries.
    net.isolate_node(lagging_id, &[1, 2, 3]);

    for i in 1..=15 {
        let (delta, events) = sample_delta(&format!("snap-{i}"), &format!("CN=snap-{i}.local"));
        leader
            .propose(ClientRequest {
                client_id: "snap".to_string(),
                request_id: i,
                command: ClusterCommand::MergeTwin {
                    delta,
                    events,
                    snapshot: None,
                },
            })
            .await
            .unwrap();
    }

    assert!(
        leader.metrics.snapshots_taken_total.load(Ordering::Relaxed) >= 1,
        "leader should have compacted a snapshot"
    );

    // Heal and verify lagging follower catches up via InstallSnapshot.
    net.heal();
    let lagging_handle = handles.iter().find(|h| h.node_id == lagging_id).unwrap();
    let mut caught_up = false;
    for _ in 0..80 {
        let st = lagging_handle.status().await.unwrap();
        if st.snapshot_index > 0 && st.last_applied >= 15 {
            caught_up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        caught_up,
        "lagging follower did not catch up via InstallSnapshot"
    );

    for h in handles {
        h.shutdown();
    }
}

#[tokio::test]
async fn idempotent_client_retry_applies_exactly_once() {
    let dir = tempfile::tempdir().unwrap();
    let net = Arc::new(SimNetwork::new(202));
    let handles = spawn_sim_cluster(dir.path(), &net, &[1, 2, 3], 256).await;
    let leader = wait_for_leader(&handles).await;

    let req = ClientRequest {
        client_id: "idem-client".to_string(),
        request_id: 1,
        command: ClusterCommand::SubmitScanJob {
            paths: vec!["../../testdata/weak.pem".to_string()],
            max_attempts: 3,
        },
    };

    let first = leader.propose(req.clone()).await.unwrap();
    let second = leader.propose(req).await.unwrap();
    assert_eq!(first, second);
    assert_eq!(leader.read_jobs().await.unwrap().len(), 1);

    for h in handles {
        h.shutdown();
    }
}

#[tokio::test]
async fn leased_scan_job_fencing_and_worker_crash_requeue() {
    let dir = tempfile::tempdir().unwrap();
    let net = Arc::new(SimNetwork::new(303));
    let handles = spawn_sim_cluster(dir.path(), &net, &[1, 2, 3], 256).await;
    let leader = wait_for_leader(&handles).await;

    // Submit 1 scan job.
    let submit = leader
        .propose(ClientRequest {
            client_id: "submitter".to_string(),
            request_id: 1,
            command: ClusterCommand::SubmitScanJob {
                paths: vec!["../../testdata/weak.pem".to_string()],
                max_attempts: 3,
            },
        })
        .await
        .unwrap();
    let CommandOutcome::JobSubmitted { job_id } = submit else {
        panic!("expected JobSubmitted");
    };

    // Worker A acquires lease at t=1000 with TTL=500ms (expires at 1500).
    let acq_a = leader
        .propose(ClientRequest {
            client_id: "worker-a".to_string(),
            request_id: 1,
            command: ClusterCommand::AcquireScanJob {
                worker_id: "worker-a".to_string(),
                now_ms: 1000,
                lease_ttl_ms: 500,
            },
        })
        .await
        .unwrap();
    let CommandOutcome::JobAcquired { job: Some(job_a) } = acq_a else {
        panic!("expected worker-a to acquire job");
    };

    // Worker A crashes/hangs; at t=2000 Worker B acquires expired lease with higher fencing token.
    let acq_b = leader
        .propose(ClientRequest {
            client_id: "worker-b".to_string(),
            request_id: 1,
            command: ClusterCommand::AcquireScanJob {
                worker_id: "worker-b".to_string(),
                now_ms: 2000,
                lease_ttl_ms: 500,
            },
        })
        .await
        .unwrap();
    let CommandOutcome::JobAcquired { job: Some(job_b) } = acq_b else {
        panic!("expected worker-b to steal expired job");
    };
    assert!(job_b.fencing_token > job_a.fencing_token);

    // Stale Worker A wakes up and tries to commit with its old fencing token -> MUST be fenced out!
    let (stale_delta, _) = sample_delta("stale", "CN=stale");
    let stale_res = leader
        .propose(ClientRequest {
            client_id: "worker-a".to_string(),
            request_id: 2,
            command: ClusterCommand::CompleteScanJob {
                job_id,
                worker_id: "worker-a".to_string(),
                fencing_token: job_a.fencing_token,
                delta: Some(stale_delta),
                events: Vec::new(),
                snapshot: None,
                error: None,
            },
        })
        .await
        .unwrap();
    assert_eq!(stale_res, CommandOutcome::StaleFencingToken);

    // Worker B commits with the current fencing token -> succeeds!
    let (good_delta, events) = sample_delta("good", "CN=good");
    let good_res = leader
        .propose(ClientRequest {
            client_id: "worker-b".to_string(),
            request_id: 2,
            command: ClusterCommand::CompleteScanJob {
                job_id,
                worker_id: "worker-b".to_string(),
                fencing_token: job_b.fencing_token,
                delta: Some(good_delta),
                events,
                snapshot: None,
                error: None,
            },
        })
        .await
        .unwrap();
    assert_eq!(good_res, CommandOutcome::JobCompleted);

    let sm = leader.read_state_machine().await.unwrap();
    assert_eq!(sm.jobs.get(&job_id).unwrap().status, JobStatus::Completed);
    assert_eq!(sm.twin.certificates.len(), 1);
    assert_eq!(
        sm.twin.certificates.values().next().unwrap().subject,
        "CN=good"
    );

    for h in handles {
        h.shutdown();
    }
}

#[tokio::test]
async fn real_tcp_three_node_cluster_failover_and_prometheus_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let mut rpc_listeners = Vec::new();
    let mut addrs = HashMap::new();
    for id in 1u64..=3 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        addrs.insert(id, addr);
        rpc_listeners.push((id, listener));
    }

    let mut handles = Vec::new();
    let mut tasks = Vec::new();
    for (id, listener) in rpc_listeners {
        let mut peer_map = addrs.clone();
        peer_map.remove(&id);
        let peer_ids: Vec<u64> = peer_map.keys().copied().collect();
        let transport = Arc::new(TcpTransport::new(peer_map, Duration::from_millis(400)));
        let mut cfg =
            RaftConfig::with_defaults(id, peer_ids, dir.path().join(format!("node-{id}")));
        cfg.election_timeout_min_ms = 100;
        cfg.election_timeout_max_ms = 180;
        cfg.heartbeat_interval_ms = 30;
        let handle = RaftNode::spawn(cfg, transport).unwrap();
        let task = TcpRpcServer::spawn(listener, handle.clone());
        handles.push(handle);
        tasks.push(task);
    }

    let leader = wait_for_leader(&handles).await;
    let client = ClusterClient::new(addrs.values().cloned().collect()).unwrap();

    let (d1, e1) = sample_delta("tcp-1", "CN=tcp-1.local");
    client.merge_twin(d1, e1, None).await.unwrap();

    // Serve HTTP ops router on one surviving node and scrape /metrics.
    let survivor = handles
        .iter()
        .find(|h| h.node_id != leader.node_id)
        .unwrap()
        .clone();
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let app = build_ops_router(survivor.clone());
    let http_task = tokio::spawn(async move {
        axum::serve(http_listener, app).await.unwrap();
    });

    // Kill the current leader over real TCP.
    let killed_id = leader.node_id;
    let killed_idx = handles.iter().position(|h| h.node_id == killed_id).unwrap();
    let killed_handle = handles.remove(killed_idx);
    let killed_task = tasks.remove(killed_idx);
    killed_handle.shutdown();
    killed_task.abort();

    // ClusterClient automatically retries onto the newly elected leader.
    let (d2, e2) = sample_delta("tcp-2", "CN=tcp-2.local");
    client.merge_twin(d2, e2, None).await.unwrap();

    let twin = client.read_twin().await.unwrap();
    assert_eq!(twin.certificates.len(), 2);

    // Scrape /metrics via raw TCP HTTP GET.
    let mut stream = tokio::net::TcpStream::connect(http_addr).await.unwrap();
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut body = String::new();
    stream.read_to_string(&mut body).await.unwrap();
    assert!(body.contains("200 OK"));
    assert!(body.contains("cip_raft_term"));
    assert!(body.contains("cip_wal_syncs_total"));
    assert!(body.contains("cip_raft_proposal_duration_ms_bucket"));

    http_task.abort();
    for h in handles {
        h.shutdown();
    }
    for t in tasks {
        t.abort();
    }
}
