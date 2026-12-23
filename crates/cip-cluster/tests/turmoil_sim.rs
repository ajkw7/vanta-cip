#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Seeded deterministic network and virtual-clock simulation tests for `cip-cluster`
//! Raft consensus using `turmoil`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cip_cluster::error::ClusterError;
use cip_cluster::raft::{
    AppendEntriesReq, AppendEntriesResp, BoxFuture, ClusterTransport, InstallSnapshotReq,
    InstallSnapshotResp, NodeStatus, RaftConfig, RaftHandle, RaftNode, RequestVoteReq,
    RequestVoteResp, Role,
};
use cip_cluster::state_machine::{ClientRequest, ClusterCommand};
use cip_cluster::transport::{
    dispatch_rpc, read_wire_message, write_wire_message, RpcRequest, RpcResponse,
};
use tempfile::TempDir;
use turmoil::net::{TcpListener, TcpStream};
use turmoil::{Builder, Sim};

const RPC_PORT: u16 = 9100;
const RPC_TIMEOUT: Duration = Duration::from_millis(500);
const NODE_IDS: [u64; 3] = [1, 2, 3];
const MAX_WAIT_TICKS: usize = 400;

fn host_name(node_id: u64) -> String {
    format!("node-{node_id}")
}

fn peer_addr(node_id: u64) -> String {
    format!("{}:{RPC_PORT}", host_name(node_id))
}

#[derive(Clone)]
struct TurmoilTransport {
    peers: HashMap<u64, String>,
    timeout: Duration,
}

impl TurmoilTransport {
    fn new(peers: HashMap<u64, String>, timeout: Duration) -> Self {
        Self { peers, timeout }
    }

    async fn call(&self, target: u64, req: RpcRequest) -> Result<RpcResponse, ClusterError> {
        let addr = self
            .peers
            .get(&target)
            .ok_or_else(|| ClusterError::Transport(format!("unknown peer node {target}")))?
            .clone();
        let mut stream = tokio::time::timeout(self.timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| ClusterError::Timeout)?
            .map_err(|e| ClusterError::Transport(e.to_string()))?;
        let limit = Some(self.timeout);
        write_wire_message(&mut stream, &req, limit).await?;
        read_wire_message(&mut stream, limit, limit).await
    }
}

impl ClusterTransport for TurmoilTransport {
    fn request_vote(
        &self,
        target: u64,
        req: RequestVoteReq,
    ) -> BoxFuture<'_, Result<RequestVoteResp, ClusterError>> {
        Box::pin(async move {
            match self.call(target, RpcRequest::RequestVote(req)).await? {
                RpcResponse::RequestVote(resp) => Ok(resp),
                _ => Err(ClusterError::Transport(
                    "unexpected RequestVote response".to_string(),
                )),
            }
        })
    }

    fn append_entries(
        &self,
        target: u64,
        req: AppendEntriesReq,
    ) -> BoxFuture<'_, Result<AppendEntriesResp, ClusterError>> {
        Box::pin(async move {
            match self.call(target, RpcRequest::AppendEntries(req)).await? {
                RpcResponse::AppendEntries(resp) => Ok(resp),
                _ => Err(ClusterError::Transport(
                    "unexpected AppendEntries response".to_string(),
                )),
            }
        })
    }

    fn install_snapshot(
        &self,
        target: u64,
        req: InstallSnapshotReq,
    ) -> BoxFuture<'_, Result<InstallSnapshotResp, ClusterError>> {
        Box::pin(async move {
            match self.call(target, RpcRequest::InstallSnapshot(req)).await? {
                RpcResponse::InstallSnapshot(resp) => Ok(resp),
                _ => Err(ClusterError::Transport(
                    "unexpected InstallSnapshot response".to_string(),
                )),
            }
        })
    }
}

async fn serve_turmoil_node(listener: TcpListener, handle: RaftHandle) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(10)).await;
            continue;
        };
        let h = handle.clone();
        tokio::spawn(async move {
            let limit = Some(Duration::from_secs(5));
            let Ok(req) = read_wire_message::<_, RpcRequest>(&mut stream, limit, limit).await
            else {
                return;
            };
            let resp = dispatch_rpc(&h, req).await;
            let _ = write_wire_message(&mut stream, &resp, limit).await;
        });
    }
}

type SharedHandles = Arc<Mutex<BTreeMap<u64, RaftHandle>>>;

fn build_cluster(sim: &mut Sim<'_>, dirs: &[TempDir]) -> SharedHandles {
    let handles: SharedHandles = Arc::new(Mutex::new(BTreeMap::new()));
    let all_peers: HashMap<u64, String> = NODE_IDS.iter().map(|&id| (id, peer_addr(id))).collect();

    for (idx, &node_id) in NODE_IDS.iter().enumerate() {
        let data_dir = dirs[idx].path().to_path_buf();
        let peers: Vec<u64> = NODE_IDS
            .iter()
            .copied()
            .filter(|&id| id != node_id)
            .collect();
        let peer_addrs = all_peers.clone();
        let handles_ref = Arc::clone(&handles);

        sim.host(host_name(node_id), move || {
            let dir = data_dir.clone();
            let peers = peers.clone();
            let peer_addrs = peer_addrs.clone();
            let handles_ref = Arc::clone(&handles_ref);
            async move {
                let mut config = RaftConfig::with_defaults(node_id, peers, dir);
                config.election_timeout_min_ms = 200;
                config.election_timeout_max_ms = 400;
                config.heartbeat_interval_ms = 60;
                let transport = Arc::new(TurmoilTransport::new(peer_addrs, RPC_TIMEOUT));
                let handle = RaftNode::spawn(config, transport)
                    .map_err(|e| Box::new(e) as Box<dyn std::error::Error>)?;
                handles_ref.lock().unwrap().insert(node_id, handle.clone());
                let listener = TcpListener::bind(("0.0.0.0", RPC_PORT)).await?;
                let server = tokio::spawn(serve_turmoil_node(listener, handle.clone()));
                std::future::pending::<()>().await;
                server.abort();
                Ok(())
            }
        });
    }
    handles
}

async fn fetch_statuses(handles: &SharedHandles) -> BTreeMap<u64, NodeStatus> {
    let snapshot: Vec<(u64, RaftHandle)> = handles
        .lock()
        .unwrap()
        .iter()
        .map(|(&id, h)| (id, h.clone()))
        .collect();
    let mut statuses = BTreeMap::new();
    for (id, handle) in snapshot {
        if let Ok(st) = handle.status().await {
            statuses.insert(id, st);
        }
    }
    statuses
}

async fn wait_for_leader(handles: &SharedHandles) -> (u64, u64) {
    for _ in 0..MAX_WAIT_TICKS {
        let statuses = fetch_statuses(handles).await;
        if let Some((&id, st)) = statuses.iter().find(|(_, s)| s.role == Role::Leader) {
            return (id, st.current_term);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("cluster did not elect a leader within {MAX_WAIT_TICKS} ticks");
}

async fn wait_for_convergence(handles: &SharedHandles, min_commit: u64) {
    for _ in 0..MAX_WAIT_TICKS {
        let statuses = fetch_statuses(handles).await;
        let ready = statuses.len() == NODE_IDS.len()
            && statuses
                .values()
                .all(|s| s.commit_index >= min_commit && s.last_applied >= min_commit);
        if ready {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("cluster did not converge to index {min_commit} within {MAX_WAIT_TICKS} ticks");
}

fn shutdown_handles(handles: &SharedHandles) {
    for handle in handles.lock().unwrap().values() {
        handle.shutdown();
    }
}

fn noop_request(client_id: &str, request_id: u64) -> ClientRequest {
    ClientRequest {
        client_id: client_id.to_string(),
        request_id,
        command: ClusterCommand::NoOp,
    }
}

fn run_election_once(seed: u64) -> (u64, u64) {
    let dirs: Vec<TempDir> = (0..NODE_IDS.len())
        .map(|_| TempDir::new().unwrap())
        .collect();
    let mut sim = Builder::new()
        .simulation_duration(Duration::from_secs(60))
        .min_message_latency(Duration::from_millis(5))
        .max_message_latency(Duration::from_millis(25))
        .rng_seed(seed)
        .build();

    let handles = build_cluster(&mut sim, &dirs);
    let handles_client = Arc::clone(&handles);
    let result: Arc<Mutex<Option<(u64, u64)>>> = Arc::new(Mutex::new(None));
    let result_ref = Arc::clone(&result);

    sim.client("client", async move {
        let (leader_id, term) = wait_for_leader(&handles_client).await;
        let leader = handles_client
            .lock()
            .unwrap()
            .get(&leader_id)
            .cloned()
            .unwrap();
        let _ = leader.propose(noop_request("sim-c1", 1)).await.unwrap();
        let committed = leader.status().await.unwrap().commit_index;
        assert!(committed >= 1);
        wait_for_convergence(&handles_client, committed).await;
        *result_ref.lock().unwrap() = Some((leader_id, term));
        shutdown_handles(&handles_client);
        Ok(())
    });

    sim.run().unwrap();
    let elected = result.lock().unwrap().unwrap();
    elected
}

#[test]
fn turmoil_three_node_election_and_replication() {
    let first = run_election_once(0x5EED_0001);
    let second = run_election_once(0x5EED_0001);
    assert_eq!(first, second, "same seed must reproduce leader and term");
}

#[test]
fn turmoil_partition_and_heal_preserves_safety() {
    let dirs: Vec<TempDir> = (0..NODE_IDS.len())
        .map(|_| TempDir::new().unwrap())
        .collect();
    let mut sim = Builder::new()
        .simulation_duration(Duration::from_secs(120))
        .min_message_latency(Duration::from_millis(5))
        .max_message_latency(Duration::from_millis(20))
        .rng_seed(0x5EED_0002)
        .build();

    let handles = build_cluster(&mut sim, &dirs);
    let handles_client = Arc::clone(&handles);
    let (part_tx, part_rx) = tokio::sync::oneshot::channel::<u64>();
    let (heal_tx, heal_rx) = tokio::sync::oneshot::channel::<u64>();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

    sim.client("client", async move {
        let (old_leader, _) = wait_for_leader(&handles_client).await;
        let leader = handles_client
            .lock()
            .unwrap()
            .get(&old_leader)
            .cloned()
            .unwrap();
        let _ = leader.propose(noop_request("part-c1", 1)).await.unwrap();
        let first_commit = leader.status().await.unwrap().commit_index;
        wait_for_convergence(&handles_client, first_commit).await;

        let _ = part_tx.send(old_leader);
        tokio::time::sleep(Duration::from_millis(1200)).await;

        let mut new_leader = old_leader;
        for _ in 0..MAX_WAIT_TICKS {
            let statuses = fetch_statuses(&handles_client).await;
            if let Some((&id, _)) = statuses
                .iter()
                .find(|(&id, s)| id != old_leader && s.role == Role::Leader)
            {
                new_leader = id;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_ne!(new_leader, old_leader, "majority must elect a new leader");

        let new_h = handles_client
            .lock()
            .unwrap()
            .get(&new_leader)
            .cloned()
            .unwrap();
        let _ = new_h.propose(noop_request("part-c1", 2)).await.unwrap();
        let second_commit = new_h.status().await.unwrap().commit_index;
        assert!(second_commit > first_commit);

        let _ = heal_tx.send(old_leader);
        wait_for_convergence(&handles_client, second_commit).await;
        shutdown_handles(&handles_client);
        let _ = done_tx.send(());
        Ok(())
    });

    let mut part_rx = Some(part_rx);
    let mut heal_rx = Some(heal_rx);
    let mut done_rx = Some(done_rx);
    for _ in 0..200_000 {
        let _ = sim.step().unwrap();
        if let Some(rx) = part_rx.as_mut() {
            if let Ok(old_leader) = rx.try_recv() {
                part_rx = None;
                for &id in &NODE_IDS {
                    if id != old_leader {
                        sim.partition(host_name(old_leader), host_name(id));
                    }
                }
            }
        }
        if let Some(rx) = heal_rx.as_mut() {
            if let Ok(old_leader) = rx.try_recv() {
                heal_rx = None;
                for &id in &NODE_IDS {
                    if id != old_leader {
                        sim.repair(host_name(old_leader), host_name(id));
                    }
                }
            }
        }
        if let Some(rx) = done_rx.as_mut() {
            if rx.try_recv().is_ok() {
                done_rx = None;
                break;
            }
        }
    }
    assert!(done_rx.is_none(), "partition/heal test did not finish");
}

#[test]
fn turmoil_seeded_fault_sweep() {
    for seed in [101u64, 202, 303, 404, 505] {
        let dirs: Vec<TempDir> = (0..NODE_IDS.len())
            .map(|_| TempDir::new().unwrap())
            .collect();
        let mut sim = Builder::new()
            .simulation_duration(Duration::from_secs(90))
            .min_message_latency(Duration::from_millis(5))
            .max_message_latency(Duration::from_millis(35))
            .fail_rate(0.05)
            .rng_seed(seed)
            .build();

        let handles = build_cluster(&mut sim, &dirs);
        let handles_client = Arc::clone(&handles);
        sim.client("client", async move {
            let mut leaders_by_term: HashMap<u64, u64> = HashMap::new();
            let mut elected_leader = None;
            for _ in 0..MAX_WAIT_TICKS {
                let statuses = fetch_statuses(&handles_client).await;
                for (&id, st) in &statuses {
                    if st.role == Role::Leader {
                        if let Some(&prev) = leaders_by_term.get(&st.current_term) {
                            assert_eq!(prev, id, "two leaders elected in term {}", st.current_term);
                        } else {
                            leaders_by_term.insert(st.current_term, id);
                        }
                        elected_leader = Some(id);
                    }
                }
                if elected_leader.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let leader_id = elected_leader.expect("cluster must elect a leader despite 5% drops");
            let leader = handles_client
                .lock()
                .unwrap()
                .get(&leader_id)
                .cloned()
                .unwrap();
            let mut committed = 0u64;
            for req_id in 1..=3u64 {
                if leader.propose(noop_request("sweep", req_id)).await.is_ok() {
                    if let Ok(st) = leader.status().await {
                        committed = committed.max(st.commit_index);
                    }
                }
            }
            if committed > 0 {
                wait_for_convergence(&handles_client, committed).await;
            }
            shutdown_handles(&handles_client);
            Ok(())
        });
        sim.run().unwrap();
    }
}
