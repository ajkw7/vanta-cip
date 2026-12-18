#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! TCP wire transport (CRC32-framed JSON over Tokio TCP) and `SimNetwork`
//! for deterministic fault injection (partitions, node kills, drops, jitter).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use cip_core::DigitalTwin;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::crc32::crc32;
use crate::error::ClusterError;
use crate::raft::{
    AppendEntriesReq, AppendEntriesResp, BoxFuture, ClusterTransport, InstallSnapshotReq,
    InstallSnapshotResp, NodeStatus, RaftHandle, RequestVoteReq, RequestVoteResp,
};
use crate::state_machine::{ClientRequest, ClusterStateMachine, CommandOutcome, ScanJob};

const MAX_WIRE_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum RpcRequest {
    RequestVote(RequestVoteReq),
    AppendEntries(AppendEntriesReq),
    InstallSnapshot(InstallSnapshotReq),
    ClientPropose(ClientRequest),
    ClientReadTwin,
    ClientReadStateMachine,
    ClientReadJobs,
    ClientStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RpcResponse {
    RequestVote(RequestVoteResp),
    AppendEntries(AppendEntriesResp),
    InstallSnapshot(InstallSnapshotResp),
    ClientPropose(Result<CommandOutcome, ClusterError>),
    ClientReadTwin(Result<DigitalTwin, ClusterError>),
    ClientReadStateMachine(Result<ClusterStateMachine, ClusterError>),
    ClientReadJobs(Result<BTreeMap<u64, ScanJob>, ClusterError>),
    ClientStatus(Result<NodeStatus, ClusterError>),
}

async fn write_wire_frame<T: Serialize>(
    stream: &mut TcpStream,
    msg: &T,
) -> Result<(), ClusterError> {
    let payload = serde_json::to_vec(msg)?;
    if payload.len() > MAX_WIRE_FRAME_BYTES {
        return Err(ClusterError::Transport(format!(
            "wire frame {} bytes exceeds max {}",
            payload.len(),
            MAX_WIRE_FRAME_BYTES
        )));
    }
    let len_u32 = u32::try_from(payload.len())
        .map_err(|_| ClusterError::Transport("wire frame length overflow".to_string()))?;
    let checksum = crc32(&payload);
    let mut buf = Vec::with_capacity(8 + payload.len());
    buf.extend_from_slice(&len_u32.to_be_bytes());
    buf.extend_from_slice(&checksum.to_be_bytes());
    buf.extend_from_slice(&payload);
    stream.write_all(&buf).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_wire_frame<T: for<'de> Deserialize<'de>>(
    stream: &mut TcpStream,
) -> Result<T, ClusterError> {
    let mut header = [0u8; 8];
    stream.read_exact(&mut header).await?;
    let len_bytes: [u8; 4] = header
        .get(0..4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| ClusterError::Transport("short header".to_string()))?;
    let crc_bytes: [u8; 4] = header
        .get(4..8)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| ClusterError::Transport("short crc".to_string()))?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len > MAX_WIRE_FRAME_BYTES {
        return Err(ClusterError::Transport(format!(
            "wire frame {len} bytes exceeds max {MAX_WIRE_FRAME_BYTES}"
        )));
    }
    let expected_crc = u32::from_be_bytes(crc_bytes);
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    let actual_crc = crc32(&payload);
    if actual_crc != expected_crc {
        return Err(ClusterError::Corruption(format!(
            "wire CRC mismatch: expected {expected_crc:#x}, got {actual_crc:#x}"
        )));
    }
    Ok(serde_json::from_slice(&payload)?)
}

/// Sends a single RPC request over TCP with timeout and CRC32 framing.
pub async fn send_tcp_rpc(
    addr: &str,
    req: &RpcRequest,
    timeout: Duration,
) -> Result<RpcResponse, ClusterError> {
    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(addr)
            .await
            .map_err(|e| ClusterError::Transport(e.to_string()))?;
        let _ = stream.set_nodelay(true);
        write_wire_frame(&mut stream, req).await?;
        read_wire_frame(&mut stream).await
    })
    .await
    .map_err(|_| ClusterError::Timeout)?
}

/// TCP transport for Raft peer-to-peer communication.
#[derive(Debug, Clone)]
pub struct TcpTransport {
    peers: HashMap<u64, String>,
    timeout: Duration,
}

impl TcpTransport {
    pub fn new(peers: HashMap<u64, String>, timeout: Duration) -> Self {
        Self { peers, timeout }
    }
}

impl ClusterTransport for TcpTransport {
    fn request_vote(
        &self,
        target: u64,
        req: RequestVoteReq,
    ) -> BoxFuture<'_, Result<RequestVoteResp, ClusterError>> {
        let addr = self.peers.get(&target).cloned();
        let timeout = self.timeout;
        Box::pin(async move {
            let addr =
                addr.ok_or_else(|| ClusterError::Transport(format!("unknown peer node {target}")))?;
            match send_tcp_rpc(&addr, &RpcRequest::RequestVote(req), timeout).await? {
                RpcResponse::RequestVote(resp) => Ok(resp),
                _ => Err(ClusterError::Transport(
                    "unexpected RPC response".to_string(),
                )),
            }
        })
    }

    fn append_entries(
        &self,
        target: u64,
        req: AppendEntriesReq,
    ) -> BoxFuture<'_, Result<AppendEntriesResp, ClusterError>> {
        let addr = self.peers.get(&target).cloned();
        let timeout = self.timeout;
        Box::pin(async move {
            let addr =
                addr.ok_or_else(|| ClusterError::Transport(format!("unknown peer node {target}")))?;
            match send_tcp_rpc(&addr, &RpcRequest::AppendEntries(req), timeout).await? {
                RpcResponse::AppendEntries(resp) => Ok(resp),
                _ => Err(ClusterError::Transport(
                    "unexpected RPC response".to_string(),
                )),
            }
        })
    }

    fn install_snapshot(
        &self,
        target: u64,
        req: InstallSnapshotReq,
    ) -> BoxFuture<'_, Result<InstallSnapshotResp, ClusterError>> {
        let addr = self.peers.get(&target).cloned();
        let timeout = self.timeout;
        Box::pin(async move {
            let addr =
                addr.ok_or_else(|| ClusterError::Transport(format!("unknown peer node {target}")))?;
            match send_tcp_rpc(&addr, &RpcRequest::InstallSnapshot(req), timeout).await? {
                RpcResponse::InstallSnapshot(resp) => Ok(resp),
                _ => Err(ClusterError::Transport(
                    "unexpected RPC response".to_string(),
                )),
            }
        })
    }
}

/// TCP server dispatching peer Raft RPCs and client RPCs to a `RaftHandle`.
pub struct TcpRpcServer;

impl TcpRpcServer {
    pub fn spawn(listener: TcpListener, handle: RaftHandle) -> JoinHandle<()> {
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let _ = stream.set_nodelay(true);
                let h = handle.clone();
                tokio::spawn(async move {
                    let Ok(req) = read_wire_frame::<RpcRequest>(&mut stream).await else {
                        return;
                    };
                    let resp = dispatch_rpc(&h, req).await;
                    let _ = write_wire_frame(&mut stream, &resp).await;
                });
            }
        })
    }
}

async fn dispatch_rpc(handle: &RaftHandle, req: RpcRequest) -> RpcResponse {
    match req {
        RpcRequest::RequestVote(r) => match handle.handle_request_vote(r).await {
            Ok(resp) => RpcResponse::RequestVote(resp),
            Err(_) => RpcResponse::RequestVote(RequestVoteResp {
                from: handle.node_id,
                term: 0,
                vote_granted: false,
            }),
        },
        RpcRequest::AppendEntries(r) => match handle.handle_append_entries(r).await {
            Ok(resp) => RpcResponse::AppendEntries(resp),
            Err(_) => RpcResponse::AppendEntries(AppendEntriesResp {
                from: handle.node_id,
                term: 0,
                success: false,
                match_index: 0,
                conflict_index: None,
                conflict_term: None,
                round_id: 0,
            }),
        },
        RpcRequest::InstallSnapshot(r) => match handle.handle_install_snapshot(r).await {
            Ok(resp) => RpcResponse::InstallSnapshot(resp),
            Err(_) => RpcResponse::InstallSnapshot(InstallSnapshotResp {
                from: handle.node_id,
                term: 0,
                installed_index: 0,
            }),
        },
        RpcRequest::ClientPropose(r) => RpcResponse::ClientPropose(handle.propose(r).await),
        RpcRequest::ClientReadTwin => RpcResponse::ClientReadTwin(handle.read_twin().await),
        RpcRequest::ClientReadStateMachine => {
            RpcResponse::ClientReadStateMachine(handle.read_state_machine().await)
        }
        RpcRequest::ClientReadJobs => RpcResponse::ClientReadJobs(handle.read_jobs().await),
        RpcRequest::ClientStatus => RpcResponse::ClientStatus(handle.status().await),
    }
}

/// In-memory fault-injection network for chaos and partition testing.
pub struct SimNetwork {
    nodes: RwLock<HashMap<u64, RaftHandle>>,
    blocked_links: RwLock<HashSet<(u64, u64)>>,
    drop_ppm: AtomicU64,
    delay_ms: RwLock<(u64, u64)>,
    rng_state: Mutex<u64>,
    pub messages_sent: AtomicU64,
    pub messages_dropped: AtomicU64,
}

impl Default for SimNetwork {
    fn default() -> Self {
        Self::new(0x5eed_cafe_1234_5678)
    }
}

impl SimNetwork {
    pub fn new(rng_seed: u64) -> Self {
        Self {
            nodes: RwLock::new(HashMap::new()),
            blocked_links: RwLock::new(HashSet::new()),
            drop_ppm: AtomicU64::new(0),
            delay_ms: RwLock::new((0, 0)),
            rng_state: Mutex::new(rng_seed.max(1)),
            messages_sent: AtomicU64::new(0),
            messages_dropped: AtomicU64::new(0),
        }
    }

    pub fn register_node(&self, id: u64, handle: RaftHandle) {
        if let Ok(mut guard) = self.nodes.write() {
            guard.insert(id, handle);
        }
    }

    pub fn unregister_node(&self, id: u64) {
        if let Ok(mut guard) = self.nodes.write() {
            guard.remove(&id);
        }
    }

    pub fn set_partition(&self, group_a: &[u64], group_b: &[u64]) {
        if let Ok(mut guard) = self.blocked_links.write() {
            guard.clear();
            for &a in group_a {
                for &b in group_b {
                    guard.insert((a, b));
                    guard.insert((b, a));
                }
            }
        }
    }

    pub fn isolate_node(&self, id: u64, all_nodes: &[u64]) {
        if let Ok(mut guard) = self.blocked_links.write() {
            for &other in all_nodes {
                if other != id {
                    guard.insert((id, other));
                    guard.insert((other, id));
                }
            }
        }
    }

    pub fn heal(&self) {
        if let Ok(mut guard) = self.blocked_links.write() {
            guard.clear();
        }
        self.drop_ppm.store(0, Ordering::Relaxed);
    }

    pub fn set_drop_rate(&self, rate: f64) {
        let clamped = rate.clamp(0.0, 1.0);
        let ppm = (clamped * 1_000_000.0) as u64;
        self.drop_ppm.store(ppm, Ordering::Relaxed);
    }

    pub fn set_delay_ms(&self, min: u64, max: u64) {
        if let Ok(mut guard) = self.delay_ms.write() {
            *guard = (min, max.max(min));
        }
    }

    pub fn transport_for(self: &Arc<Self>, from_node: u64) -> Arc<SimTransport> {
        Arc::new(SimTransport {
            from_node,
            net: Arc::clone(self),
        })
    }

    fn next_rand(&self) -> u64 {
        let Ok(mut state) = self.rng_state.lock() else {
            return 1;
        };
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x.max(1);
        *state
    }

    async fn route_delay_and_check(&self, from: u64, to: u64) -> Result<RaftHandle, ClusterError> {
        self.messages_sent.fetch_add(1, Ordering::Relaxed);

        let blocked = self
            .blocked_links
            .read()
            .map(|g| g.contains(&(from, to)))
            .unwrap_or(false);
        if blocked {
            self.messages_dropped.fetch_add(1, Ordering::Relaxed);
            return Err(ClusterError::Transport("link partitioned".to_string()));
        }

        let ppm = self.drop_ppm.load(Ordering::Relaxed);
        if ppm > 0 && (self.next_rand() % 1_000_000) < ppm {
            self.messages_dropped.fetch_add(1, Ordering::Relaxed);
            return Err(ClusterError::Transport("packet dropped".to_string()));
        }

        let (min_d, max_d) = self.delay_ms.read().map(|g| *g).unwrap_or((0, 0));
        if max_d > 0 {
            let span = max_d.saturating_sub(min_d).max(1);
            let delay = min_d.saturating_add(self.next_rand() % span);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
        }

        let handle = self
            .nodes
            .read()
            .ok()
            .and_then(|g| g.get(&to).cloned())
            .ok_or_else(|| ClusterError::Transport(format!("node {to} unreachable")))?;

        Ok(handle)
    }
}

/// Per-node handle into `SimNetwork` implementing `ClusterTransport`.
pub struct SimTransport {
    from_node: u64,
    net: Arc<SimNetwork>,
}

impl ClusterTransport for SimTransport {
    fn request_vote(
        &self,
        target: u64,
        req: RequestVoteReq,
    ) -> BoxFuture<'_, Result<RequestVoteResp, ClusterError>> {
        let from = self.from_node;
        Box::pin(async move {
            let handle = self.net.route_delay_and_check(from, target).await?;
            handle.handle_request_vote(req).await
        })
    }

    fn append_entries(
        &self,
        target: u64,
        req: AppendEntriesReq,
    ) -> BoxFuture<'_, Result<AppendEntriesResp, ClusterError>> {
        let from = self.from_node;
        Box::pin(async move {
            let handle = self.net.route_delay_and_check(from, target).await?;
            handle.handle_append_entries(req).await
        })
    }

    fn install_snapshot(
        &self,
        target: u64,
        req: InstallSnapshotReq,
    ) -> BoxFuture<'_, Result<InstallSnapshotResp, ClusterError>> {
        let from = self.from_node;
        Box::pin(async move {
            let handle = self.net.route_delay_and_check(from, target).await?;
            handle.handle_install_snapshot(req).await
        })
    }
}
