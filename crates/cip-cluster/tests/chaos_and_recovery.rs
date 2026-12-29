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
use std::time::{Duration, Instant, SystemTime};

use cip_cluster::http::build_ops_router;
use cip_cluster::raft::ClusterTransport;
use cip_cluster::state_machine::{
    ClientRequest, ClusterCommand, ClusterStateMachine, CommandOutcome, JobStatus,
};
use cip_cluster::{
    ClusterClient, ClusterError, FeatureLevel, LogEntry, RaftConfig, RaftHandle, RaftNode, Role,
    SimNetwork, TcpRpcServer, TcpTransport, Wal, WalRecord,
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
        x509: Default::default(),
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

/// Only bounds how long a broken cluster takes to fail; a busy machine can delay
/// elections and replication far beyond their usual few hundred milliseconds.
const DEADLINE: Duration = Duration::from_secs(20);

async fn wait_for_leader(handles: &[RaftHandle]) -> RaftHandle {
    let start = Instant::now();
    while start.elapsed() < DEADLINE {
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

/// Sends `request` to the leader, whichever node that is by then: Raft may
/// replace a leader at any time. Repeating a request is safe, because the cluster
/// applies each `(client_id, request_id)` once.
async fn propose_to_leader(handles: &[RaftHandle], request: ClientRequest) -> CommandOutcome {
    let start = Instant::now();
    while start.elapsed() < DEADLINE {
        match wait_for_leader(handles)
            .await
            .propose(request.clone())
            .await
        {
            Err(ClusterError::NotLeader { .. } | ClusterError::OutcomeUnknown(_)) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            result => return result.unwrap(),
        }
    }
    panic!("no leader stayed long enough to apply the request");
}

/// Linearizable read from the leader, whichever node that is by then.
async fn read_from_leader(handles: &[RaftHandle]) -> ClusterStateMachine {
    let start = Instant::now();
    while start.elapsed() < DEADLINE {
        match wait_for_leader(handles).await.read_state_machine().await {
            Err(ClusterError::NotLeader { .. }) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            result => return result.unwrap(),
        }
    }
    panic!("no leader stayed long enough to serve a read");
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

    for i in 1..=5 {
        let (delta, events) = sample_delta(&format!("cert-{i}"), &format!("CN=svc-{i}.local"));
        let outcome = propose_to_leader(
            &handles,
            ClientRequest {
                client_id: "c1".to_string(),
                request_id: i,
                command: ClusterCommand::MergeTwin {
                    delta,
                    events,
                    snapshot: None,
                },
            },
        )
        .await;
        assert_eq!(outcome, CommandOutcome::Applied);
    }

    let sm = read_from_leader(&handles).await;
    assert_eq!(sm.twin.certificates.len(), 5);
    assert_eq!(sm.monitor.events().len(), 5);

    // Every follower learns of the commits.
    for h in &handles {
        let start = Instant::now();
        loop {
            let st = h.status().await.unwrap();
            if st.commit_index >= 6 {
                break; // 1 NoOp + 5 writes
            }
            assert!(start.elapsed() < DEADLINE, "never caught up: {st:?}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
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

    for i in 1..=4 {
        let (delta, events) = sample_delta(&format!("pre-{i}"), &format!("CN=pre-{i}.local"));
        propose_to_leader(
            &handles,
            ClientRequest {
                client_id: "failover".to_string(),
                request_id: i,
                command: ClusterCommand::MergeTwin {
                    delta,
                    events,
                    snapshot: None,
                },
            },
        )
        .await;
    }

    // Kill the current leader.
    let leader = wait_for_leader(&handles).await;
    let old_leader_id = leader.node_id;
    net.unregister_node(old_leader_id);
    leader.shutdown();
    handles.retain(|h| h.node_id != old_leader_id);

    let new_leader = wait_for_leader(&handles).await;
    assert_ne!(new_leader.node_id, old_leader_id);

    let (delta, events) = sample_delta("post-1", "CN=post-1.local");
    propose_to_leader(
        &handles,
        ClientRequest {
            client_id: "failover".to_string(),
            request_id: 5,
            command: ClusterCommand::MergeTwin {
                delta,
                events,
                snapshot: None,
            },
        },
    )
    .await;

    let twin = read_from_leader(&handles).await.twin;
    assert_eq!(twin.certificates.len(), 5);

    for h in handles {
        h.shutdown();
    }
}

fn assert_only_majority_write(sm: &ClusterStateMachine) {
    let subjects: Vec<&str> = sm
        .twin
        .certificates
        .values()
        .map(|c| c.subject.as_str())
        .collect();
    assert_eq!(subjects, ["CN=majority.local"], "stale read or split brain");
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

    // The isolated leader may accept a write, but must never confirm it.
    let (delta, events) = sample_delta("min-1", "CN=minority.local");
    let minority_write = tokio::spawn({
        let isolated = initial_leader.clone();
        async move {
            isolated
                .propose(ClientRequest {
                    client_id: "minority".to_string(),
                    request_id: 1,
                    command: ClusterCommand::MergeTwin {
                        delta,
                        events,
                        snapshot: None,
                    },
                })
                .await
        }
    });

    // Majority elects a new leader and commits a new write.
    let majority_handles: Vec<RaftHandle> = handles
        .iter()
        .filter(|h| h.node_id != isolated_id)
        .cloned()
        .collect();
    let new_leader = wait_for_leader(&majority_handles).await;
    assert_ne!(new_leader.node_id, isolated_id);

    let (delta, events) = sample_delta("maj-1", "CN=majority.local");
    propose_to_leader(
        &majority_handles,
        ClientRequest {
            client_id: "part".to_string(),
            request_id: 1,
            command: ClusterCommand::MergeTwin {
                delta,
                events,
                snapshot: None,
            },
        },
    )
    .await;

    // Isolated old leader cannot serve linearizable reads (no quorum).
    let read_res = tokio::time::timeout(
        Duration::from_millis(450),
        initial_leader.read_state_machine(),
    )
    .await;
    if let Ok(Ok(_)) = read_res {
        panic!("isolated minority leader must never serve linearizable read");
    }

    assert!(
        !minority_write.is_finished() || minority_write.await.unwrap().is_err(),
        "isolated minority leader must never confirm a write"
    );

    // Heal partition and verify isolated node steps down and catches up.
    net.heal();
    let start = Instant::now();
    loop {
        // Until it has caught up it may refuse reads, but never answer with old state.
        let read = tokio::time::timeout(
            Duration::from_millis(100),
            initial_leader.read_state_machine(),
        );
        if let Ok(Ok(sm)) = read.await {
            assert_only_majority_write(&sm);
        }
        // Asked first, so the healed node must know at least what the leader knew.
        let leader_status = new_leader.status().await.unwrap();
        let healed_status = initial_leader.status().await.unwrap();
        if healed_status.role == Role::Follower
            && healed_status.commit_index >= leader_status.commit_index
            && healed_status.last_applied >= leader_status.commit_index
        {
            break;
        }
        assert!(
            start.elapsed() < DEADLINE,
            "healed node did not step down and catch up\nhealed: {healed_status:?}\nleader: {leader_status:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_only_majority_write(&read_from_leader(&handles).await);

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
    let majority_handles: Vec<RaftHandle> = handles
        .iter()
        .filter(|h| h.node_id != lagging_id)
        .cloned()
        .collect();

    for i in 1..=15 {
        let (delta, events) = sample_delta(&format!("snap-{i}"), &format!("CN=snap-{i}.local"));
        propose_to_leader(
            &majority_handles,
            ClientRequest {
                client_id: "snap".to_string(),
                request_id: i,
                command: ClusterCommand::MergeTwin {
                    delta,
                    events,
                    snapshot: None,
                },
            },
        )
        .await;
    }

    let leader = wait_for_leader(&majority_handles).await;
    let start = Instant::now();
    while leader.metrics.snapshots_taken_total.load(Ordering::Relaxed) == 0 {
        assert!(
            start.elapsed() < DEADLINE,
            "leader should have compacted a snapshot"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Heal and verify lagging follower catches up via InstallSnapshot.
    net.heal();
    let lagging_handle = handles.iter().find(|h| h.node_id == lagging_id).unwrap();
    let start = Instant::now();
    loop {
        let st = lagging_handle.status().await.unwrap();
        if st.snapshot_index > 0 && st.last_applied >= 15 {
            break;
        }
        assert!(
            start.elapsed() < DEADLINE,
            "lagging follower did not catch up via InstallSnapshot: {st:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    for h in handles {
        h.shutdown();
    }
}

#[tokio::test]
async fn idempotent_client_retry_applies_exactly_once() {
    let dir = tempfile::tempdir().unwrap();
    let net = Arc::new(SimNetwork::new(202));
    let handles = spawn_sim_cluster(dir.path(), &net, &[1, 2, 3], 256).await;

    let req = ClientRequest {
        client_id: "idem-client".to_string(),
        request_id: 1,
        command: ClusterCommand::SubmitScanJob {
            paths: vec!["../../testdata/weak.pem".to_string()],
            max_attempts: 3,
        },
    };

    let first = propose_to_leader(&handles, req.clone()).await;
    let second = propose_to_leader(&handles, req).await;
    assert_eq!(first, second);
    assert_eq!(read_from_leader(&handles).await.jobs.len(), 1);

    for h in handles {
        h.shutdown();
    }
}

#[tokio::test]
async fn leased_scan_job_fencing_and_worker_crash_requeue() {
    let dir = tempfile::tempdir().unwrap();
    let net = Arc::new(SimNetwork::new(303));
    let handles = spawn_sim_cluster(dir.path(), &net, &[1, 2, 3], 256).await;

    // Submit 1 scan job.
    let submit = propose_to_leader(
        &handles,
        ClientRequest {
            client_id: "submitter".to_string(),
            request_id: 1,
            command: ClusterCommand::SubmitScanJob {
                paths: vec!["../../testdata/weak.pem".to_string()],
                max_attempts: 3,
            },
        },
    )
    .await;
    let CommandOutcome::JobSubmitted { job_id } = submit else {
        panic!("expected JobSubmitted");
    };

    // Worker A acquires lease at t=1000 with TTL=500ms (expires at 1500).
    let acq_a = propose_to_leader(
        &handles,
        ClientRequest {
            client_id: "worker-a".to_string(),
            request_id: 1,
            command: ClusterCommand::AcquireScanJob {
                worker_id: "worker-a".to_string(),
                now_ms: 1000,
                lease_ttl_ms: 500,
            },
        },
    )
    .await;
    let CommandOutcome::JobAcquired { job: Some(job_a) } = acq_a else {
        panic!("expected worker-a to acquire job");
    };

    // The leader's clock counts, not `now_ms`.
    tokio::time::sleep(Duration::from_millis(600)).await;

    // Worker A crashes/hangs; at t=2000 Worker B acquires expired lease with higher fencing token.
    let acq_b = propose_to_leader(
        &handles,
        ClientRequest {
            client_id: "worker-b".to_string(),
            request_id: 1,
            command: ClusterCommand::AcquireScanJob {
                worker_id: "worker-b".to_string(),
                now_ms: 2000,
                lease_ttl_ms: 500,
            },
        },
    )
    .await;
    let CommandOutcome::JobAcquired { job: Some(job_b) } = acq_b else {
        panic!("expected worker-b to steal expired job");
    };
    assert!(job_b.fencing_token > job_a.fencing_token);

    // Stale Worker A wakes up and tries to commit with its old fencing token -> MUST be fenced out!
    let (stale_delta, _) = sample_delta("stale", "CN=stale");
    let stale_res = propose_to_leader(
        &handles,
        ClientRequest {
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
        },
    )
    .await;
    assert_eq!(stale_res, CommandOutcome::StaleFencingToken);

    // Worker B commits with the current fencing token -> succeeds!
    let (good_delta, events) = sample_delta("good", "CN=good");
    let good_res = propose_to_leader(
        &handles,
        ClientRequest {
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
        },
    )
    .await;
    assert_eq!(good_res, CommandOutcome::JobCompleted);

    let sm = read_from_leader(&handles).await;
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

/// Nodes of a cluster that can be stopped and started with other settings.
struct UpgradeCluster {
    dir: tempfile::TempDir,
    net: Arc<SimNetwork>,
    nodes: Vec<RaftHandle>,
    requests: u64,
}

impl UpgradeCluster {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            net: Arc::new(SimNetwork::new(7)),
            nodes: Vec::new(),
            requests: 0,
        }
    }

    fn data_dir(&self, id: u64) -> std::path::PathBuf {
        self.dir.path().join(format!("node-{id}"))
    }

    async fn start(&mut self, id: u64, start_level: Option<FeatureLevel>, hold_level: bool) {
        self.stop(id).await;
        let peers = (1..=3).filter(|p| *p != id).collect();
        let mut cfg = RaftConfig::with_defaults(id, peers, self.data_dir(id));
        cfg.election_timeout_min_ms = 110;
        cfg.election_timeout_max_ms = 190;
        cfg.heartbeat_interval_ms = 30;
        cfg.snapshot_threshold = 16;
        cfg.start_level = start_level;
        cfg.hold_level = hold_level;
        let node = RaftNode::spawn(cfg, self.net.transport_for(id)).unwrap();
        self.net.register_node(id, node.clone());
        self.nodes.push(node);
    }

    async fn stop(&mut self, id: u64) {
        self.net.unregister_node(id);
        let Some(at) = self.nodes.iter().position(|n| n.node_id == id) else {
            return;
        };
        let node = self.nodes.remove(at);
        node.shutdown();
        // Until then it may still write to its files.
        while node.status().await.is_ok() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    async fn apply(&mut self, command: ClusterCommand) -> CommandOutcome {
        self.requests += 1;
        let request = ClientRequest {
            client_id: "upgrade".to_string(),
            request_id: self.requests,
            command,
        };
        propose_to_leader(&self.nodes, request).await
    }

    /// Work whose result depends on the level: a job whose workers all crash.
    async fn crash_workers(&mut self) {
        self.apply(ClusterCommand::SubmitScanJob {
            paths: Vec::new(),
            max_attempts: 1,
        })
        .await;
        for _ in 0..3 {
            let now_ms = self.requests * 100;
            self.apply(ClusterCommand::AcquireScanJob {
                worker_id: "w".to_string(),
                now_ms,
                lease_ttl_ms: 10,
            })
            .await;
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }

    async fn levels(&self) -> Vec<Option<u32>> {
        let mut levels = Vec::new();
        for node in &self.nodes {
            levels.push(node.status().await.unwrap().feature_level);
        }
        levels
    }

    /// Waits until every running node applied what was committed, up to the returned index.
    async fn wait_until_equal(&mut self) -> u64 {
        // Its answer says that a leader has applied everything before it.
        self.apply(ClusterCommand::NoOp).await;
        let mut committed = 0;
        for node in &self.nodes {
            committed = committed.max(node.status().await.unwrap().commit_index);
        }
        let start = Instant::now();
        for node in &self.nodes {
            while node.status().await.unwrap().last_applied < committed {
                assert!(start.elapsed() < DEADLINE, "a node did not catch up");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        committed
    }

    /// Stops every node and compares what each of them makes of its own files.
    async fn assert_equal_states(mut self) {
        let committed = self.wait_until_equal().await;
        let mut states = Vec::new();
        for id in 1..=3 {
            self.stop(id).await;
            let (_, recovered) = Wal::open(&self.data_dir(id)).unwrap();
            let mut state = ClusterStateMachine::new();
            state.feature_level = recovered.base_level;
            let mut from = 0;
            if let Some(snap) = &recovered.snapshot {
                state = serde_json::from_slice(snap.state_bytes.as_slice()).unwrap();
                from = snap.last_included_index;
            }
            for entry in recovered.entries {
                if entry.index > from && entry.index <= committed {
                    state.apply_client_request(entry.request);
                }
            }
            states.push(serde_json::to_value(&state).unwrap());
        }
        assert_eq!(states[0], states[1]);
        assert_eq!(states[0], states[2]);
    }
}

#[tokio::test]
async fn a_cluster_changes_its_rules_only_when_every_node_supports_them() {
    let mut cluster = UpgradeCluster::new();
    // Until it is restarted without the hold, a node answers like one of the first
    // release, and it also applies and stores everything the same way.
    for id in 1..=3 {
        cluster.start(id, Some(FeatureLevel::V0), true).await;
    }
    for id in 1..=3 {
        cluster.crash_workers().await;
        assert_eq!(cluster.levels().await, [Some(0); 3]);
        cluster.start(id, None, false).await;
        cluster.crash_workers().await;
    }
    let jobs = read_from_leader(&cluster.nodes).await.jobs;
    assert!(jobs.values().any(|job| job.attempts > job.max_attempts));

    let start = Instant::now();
    while cluster.levels().await != [Some(4); 3] {
        assert!(start.elapsed() < DEADLINE, "the level was not raised");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // A node that is away meanwhile, one that restarts, and one that lost its data.
    cluster.stop(1).await;
    cluster.crash_workers().await;
    cluster.start(2, None, false).await;
    cluster.start(1, None, false).await;
    cluster.crash_workers().await;
    cluster.stop(3).await;
    // The others must not need the entries that only this node still has.
    cluster.wait_until_equal().await;
    std::fs::remove_dir_all(cluster.data_dir(3)).unwrap();
    cluster.start(3, None, false).await;
    cluster.crash_workers().await;
    let jobs = read_from_leader(&cluster.nodes).await.jobs;
    // How many jobs got that far depends on when the level was raised.
    assert!(jobs
        .values()
        .any(|job| matches!(job.status, JobStatus::DeadLetter { .. })));
    cluster.assert_equal_states().await;
}

#[tokio::test]
async fn a_node_that_replays_the_whole_log_switches_at_the_same_entry() {
    let mut cluster = UpgradeCluster::new();
    for id in 1..=2 {
        cluster.start(id, Some(FeatureLevel::V0), false).await;
    }
    // The third node is away, so nobody knows its version.
    cluster.crash_workers().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(cluster.levels().await, [Some(0); 2]);

    // It has no data and no setting, and gets the log from the first entry on.
    cluster.start(3, None, false).await;
    let start = Instant::now();
    while cluster.levels().await != [Some(4); 3] {
        assert!(start.elapsed() < DEADLINE, "the level was not raised");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    cluster.crash_workers().await;
    cluster.assert_equal_states().await;
}

#[tokio::test]
async fn a_client_tells_a_lost_answer_from_a_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = RaftConfig::with_defaults(1, Vec::new(), dir.path().to_path_buf());
    let net = Arc::new(SimNetwork::new(3));
    let node = RaftNode::spawn(cfg, net.transport_for(1)).unwrap();
    let rpc = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rpc_addr = rpc.local_addr().unwrap().to_string();
    TcpRpcServer::spawn(rpc, node.clone());
    wait_for_leader(std::slice::from_ref(&node)).await;

    // The first node this client asks takes the request on, but its answer is lost.
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap().to_string();
    let target = rpc_addr.clone();
    tokio::spawn(async move {
        while let Ok((mut from, _)) = proxy.accept().await {
            let mut to = tokio::net::TcpStream::connect(&target).await.unwrap();
            let mut header = [0u8; 8];
            from.read_exact(&mut header).await.unwrap();
            let len = u32::from_be_bytes(header[..4].try_into().unwrap());
            let mut body = vec![0u8; len as usize];
            from.read_exact(&mut body).await.unwrap();
            to.write_all(&header).await.unwrap();
            to.write_all(&body).await.unwrap();
            let _ = to.read_exact(&mut header).await;
        }
    });
    let submit = || ClusterCommand::SubmitScanJob {
        paths: vec!["a".to_string()],
        max_attempts: 1,
    };
    let client = ClusterClient::new(vec![proxy_addr.clone()]).unwrap();
    let request = client.request(submit());
    let err = client.propose_request(request.clone()).await.unwrap_err();
    assert!(matches!(err, ClusterError::OutcomeUnknown(_)), "{err}");

    // Another node knows the request by its IDs, and does not apply it again.
    let other = ClusterClient::new(vec![proxy_addr, rpc_addr]).unwrap();
    let outcome = other.propose_request(request).await.unwrap();
    assert_eq!(outcome, CommandOutcome::JobSubmitted { job_id: 1 });
    assert_eq!(node.read_jobs().await.unwrap().len(), 1);

    // Nobody received this one.
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nowhere = closed.local_addr().unwrap().to_string();
    drop(closed);
    let client = ClusterClient::new(vec![nowhere])
        .unwrap()
        .with_timeout(Duration::from_millis(100));
    let err = client.propose(submit()).await.unwrap_err();
    assert!(!matches!(err, ClusterError::OutcomeUnknown(_)), "{err}");

    // Over HTTP a client can name its requests too.
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http.local_addr().unwrap();
    let app = build_ops_router(node.clone());
    tokio::spawn(async move { axum::serve(http, app).await.unwrap() });
    for (ids, expected, jobs) in [
        (r#","client_id":"c","request_id":1"#, "202", 2),
        (r#","client_id":"c","request_id":1"#, "202", 2),
        (r#","client_id":"c""#, "400", 2),
        (r#","client_id":"","request_id":1"#, "400", 2),
        (r#","client_id":"c","request_id":0"#, "400", 2),
        ("", "202", 3),
    ] {
        let body = format!(r#"{{"paths":["a"]{ids}}}"#);
        let mut stream = tokio::net::TcpStream::connect(http_addr).await.unwrap();
        let request = format!(
            "POST /jobs HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        let status = answer.split(' ').nth(1).unwrap();
        assert_eq!(status, expected, "{ids}: {answer}");
        assert_eq!(node.read_jobs().await.unwrap().len(), jobs, "{ids}");
    }
    node.shutdown();
}

#[tokio::test]
async fn a_node_that_was_cut_off_does_not_depose_the_leader() {
    let dir = tempfile::tempdir().unwrap();
    let net = Arc::new(SimNetwork::new(77));
    let handles = spawn_sim_cluster(dir.path(), &net, &[1, 2, 3], 1_000).await;
    let leader = wait_for_leader(&handles).await;
    let away = handles.iter().find(|h| h.node_id != leader.node_id);
    let away = away.unwrap();
    net.isolate_node(away.node_id, &[1, 2, 3]);
    let before = away.status().await.unwrap().current_term;
    let elections = away.metrics.elections_started_total.load(Ordering::Relaxed);

    // Many election timeouts, in which it would like to be elected but finds no majority.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let status = away.status().await.unwrap();
    assert_eq!((status.current_term, status.leader_id), (before, None));
    let started = away.metrics.elections_started_total.load(Ordering::Relaxed);
    assert_eq!(started, elections);

    net.heal();
    let start = Instant::now();
    while away.status().await.unwrap().leader_id.is_none() {
        assert!(start.elapsed() < DEADLINE, "it found no leader");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let started = away.metrics.elections_started_total.load(Ordering::Relaxed);
    assert_eq!(started, elections);
}
