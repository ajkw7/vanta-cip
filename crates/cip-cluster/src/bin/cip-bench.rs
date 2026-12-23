#![deny(warnings)]

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use cip_cluster::{
    ClusterClient, RaftConfig, RaftHandle, RaftNode, Role, TcpRpcServer, TcpTransport,
};
use cip_core::{Certificate, DigitalTwin, NodeMeta};
use cip_monitor::{ChangeEvent, ChangeKind};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

fn make_sample_delta(i: usize) -> (DigitalTwin, Vec<ChangeEvent>) {
    let mut twin = DigitalTwin::new();
    let cert = Certificate {
        meta: NodeMeta::new(format!("bench-cert-{i}")),
        service_id: None,
        subject: format!("CN=svc-{i}.internal"),
        issuer: "CN=Bench-CA".to_string(),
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
        detail: format!("bench cert {i}"),
    };
    (twin, vec![event])
}

fn percentile_ms(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len().saturating_sub(1)) as f64 * pct).round() as usize;
    sorted.get(idx).copied().unwrap_or(0.0)
}

struct BenchNode {
    addr: String,
    handle: RaftHandle,
    server_task: JoinHandle<()>,
}

async fn boot_three_node_cluster(
    base_dir: &std::path::Path,
    snapshot_threshold: usize,
) -> Result<(Vec<BenchNode>, ClusterClient), Box<dyn std::error::Error>> {
    let mut listeners = Vec::new();
    let mut addrs = HashMap::new();
    for id in 1u64..=3 {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?.to_string();
        addrs.insert(id, addr);
        listeners.push((id, listener));
    }

    let mut nodes = Vec::new();
    for (id, listener) in listeners {
        let mut peer_map = addrs.clone();
        peer_map.remove(&id);
        let peer_ids: Vec<u64> = peer_map.keys().copied().collect();
        let transport = Arc::new(TcpTransport::new(peer_map, Duration::from_millis(500)));
        let mut cfg = RaftConfig::with_defaults(id, peer_ids, base_dir.join(format!("node-{id}")));
        cfg.snapshot_threshold = snapshot_threshold;
        cfg.election_timeout_min_ms = 120;
        cfg.election_timeout_max_ms = 220;
        cfg.heartbeat_interval_ms = 35;

        let handle = RaftNode::spawn(cfg, transport)?;
        let server_task = TcpRpcServer::spawn(listener, handle.clone());
        let addr = addrs.get(&id).cloned().unwrap_or_default();
        nodes.push(BenchNode {
            addr,
            handle,
            server_task,
        });
    }

    // Wait for leader election.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        for n in &nodes {
            if let Ok(st) = n.handle.status().await {
                if st.role == Role::Leader {
                    let client_peers: Vec<String> = nodes.iter().map(|x| x.addr.clone()).collect();
                    let client = ClusterClient::new(client_peers)?;
                    return Ok((nodes, client));
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    Err("timed out waiting for initial leader election".into())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let (mut nodes, client) = boot_three_node_cluster(temp.path(), 120).await?;

    // 1. Committed MergeTwin writes (sequential)
    let write_count = 100usize;
    let mut write_latencies = Vec::with_capacity(write_count);
    let write_start = Instant::now();
    for i in 0..write_count {
        let (delta, events) = make_sample_delta(i);
        let t0 = Instant::now();
        client.merge_twin(delta, events, None).await?;
        write_latencies.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let write_total = write_start.elapsed().as_secs_f64();
    write_latencies.sort_by(|a, b| a.total_cmp(b));

    // 2. Linearizable ReadIndex reads
    let read_count = 200usize;
    let mut read_latencies = Vec::with_capacity(read_count);
    let read_start = Instant::now();
    for _ in 0..read_count {
        let t0 = Instant::now();
        let _ = client.read_twin().await?;
        read_latencies.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let read_total = read_start.elapsed().as_secs_f64();
    read_latencies.sort_by(|a, b| a.total_cmp(b));

    // 3. Leader kill & failover recovery time
    let mut leader_idx = None;
    for (idx, n) in nodes.iter().enumerate() {
        if let Ok(st) = n.handle.status().await {
            if st.role == Role::Leader {
                leader_idx = Some(idx);
                break;
            }
        }
    }
    let failover_ms = if let Some(idx) = leader_idx {
        let killed = nodes.remove(idx);
        let kill_time = Instant::now();
        killed.handle.shutdown();
        killed.server_task.abort();

        let (delta, events) = make_sample_delta(9999);
        client.merge_twin(delta, events, None).await?;
        kill_time.elapsed().as_secs_f64() * 1000.0
    } else {
        0.0
    };

    // 4. Snapshot compaction status
    let mut snapshots_taken = 0u64;
    for n in &nodes {
        snapshots_taken = snapshots_taken.max(
            n.handle
                .metrics
                .snapshots_taken_total
                .load(std::sync::atomic::Ordering::Relaxed),
        );
    }

    println!("# Vanta CIP Distributed Benchmarks\n");
    println!("| Workload | Ops | Throughput (ops/s) | p50 (ms) | p95 (ms) | p99 (ms) |");
    println!("|---|---:|---:|---:|---:|---:|");
    println!(
        "| Committed `MergeTwin` writes (3-node Raft + WAL fsync) | {} | {:.1} | {:.2} | {:.2} | {:.2} |",
        write_count,
        write_count as f64 / write_total,
        percentile_ms(&write_latencies, 0.50),
        percentile_ms(&write_latencies, 0.95),
        percentile_ms(&write_latencies, 0.99),
    );
    println!(
        "| Linearizable `ReadIndex` reads (quorum heartbeat) | {} | {:.1} | {:.2} | {:.2} | {:.2} |",
        read_count,
        read_count as f64 / read_total,
        percentile_ms(&read_latencies, 0.50),
        percentile_ms(&read_latencies, 0.95),
        percentile_ms(&read_latencies, 0.99),
    );
    println!();
    println!("- **Leader failover time (kill -> first committed write on new leader):** {failover_ms:.2} ms");
    println!("- **Snapshots compacted during run:** {snapshots_taken}");

    for n in nodes {
        n.handle.shutdown();
        n.server_task.abort();
    }

    Ok(())
}
