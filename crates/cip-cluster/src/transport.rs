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
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use cip_core::DigitalTwin;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::crc32::crc32;
use crate::error::ClusterError;
use crate::metrics::record_failure;
use crate::raft::{
    AppendEntriesReq, AppendEntriesResp, BoxFuture, ClusterTransport, InstallSnapshotReq,
    InstallSnapshotResp, NodeStatus, RaftHandle, RequestVoteReq, RequestVoteResp,
};
use crate::state_machine::{ClientRequest, ClusterStateMachine, CommandOutcome, ScanJob};

/// Smaller in unit tests, so that they can exceed it cheaply.
pub(crate) const MAX_WIRE_FRAME_BYTES: usize = if cfg!(test) { 1 } else { 16 } * 1024 * 1024;
const MAX_WIRE_MESSAGE_BYTES: usize = 1024 * 1024 * 1024;
/// Set in the length of a frame if the message goes on in another one.
const MORE_FOLLOWS: u32 = 1 << 31;
/// How long the server waits for a request on a new connection, and for each step after that.
const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(10);
const SERVER_STEP_TIMEOUT: Duration = Duration::from_secs(30);
/// Before the next attempt after `accept` failed, for example for lack of file descriptors.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);
/// Added to the time limits for a full frame, and in proportion for less: to send it, and for a
/// peer to read, apply and store what came in it.
const EXTRA_TIME_PER_FRAME: Duration = Duration::from_secs(5);

fn extra_time(bytes: usize) -> Duration {
    EXTRA_TIME_PER_FRAME.mul_f64(bytes as f64 / MAX_WIRE_FRAME_BYTES as f64)
}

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
    ClientReadTwin(Result<Box<DigitalTwin>, ClusterError>),
    ClientReadStateMachine(Result<Box<ClusterStateMachine>, ClusterError>),
    ClientReadJobs(Result<BTreeMap<u64, ScanJob>, ClusterError>),
    ClientStatus(Result<NodeStatus, ClusterError>),
}

/// Every step of a slow transfer may take this long, but not the whole of it.
async fn step<T, E: Into<ClusterError>>(
    limit: Option<Duration>,
    work: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, ClusterError> {
    match limit {
        Some(limit) => tokio::time::timeout(limit, work)
            .await
            .map_err(|_| ClusterError::Timeout)?
            .map_err(Into::into),
        None => work.await.map_err(Into::into),
    }
}

/// Sends a message as one frame, or as several if it is larger than a frame may be. Older
/// nodes refuse the latter, as they do any frame that is too large.
/// Returns the number of frames.
#[doc(hidden)]
pub async fn write_wire_message<W, T>(
    stream: &mut W,
    msg: &T,
    limit: Option<Duration>,
) -> Result<u32, ClusterError>
where
    W: tokio::io::AsyncWrite + Unpin,
    T: Serialize,
{
    write_wire_payload(stream, &serde_json::to_vec(msg)?, limit).await
}

async fn write_wire_payload<W: tokio::io::AsyncWrite + Unpin>(
    stream: &mut W,
    payload: &[u8],
    limit: Option<Duration>,
) -> Result<u32, ClusterError> {
    if payload.len() > MAX_WIRE_MESSAGE_BYTES {
        return Err(ClusterError::Transport(format!(
            "message of {} bytes exceeds max {MAX_WIRE_MESSAGE_BYTES}",
            payload.len(),
        )));
    }
    let mut frames = 0u32;
    let mut parts = payload.chunks(MAX_WIRE_FRAME_BYTES).peekable();
    while let Some(part) = parts.next() {
        let len = u32::try_from(part.len())
            .map_err(|_| ClusterError::Transport("wire frame length overflow".to_string()))?;
        let more = if parts.peek().is_some() {
            MORE_FOLLOWS
        } else {
            0
        };
        let mut buf = Vec::with_capacity(8 + part.len());
        buf.extend_from_slice(&(len | more).to_be_bytes());
        buf.extend_from_slice(&crc32(part).to_be_bytes());
        buf.extend_from_slice(part);
        let limit = limit.map(|limit| limit.saturating_add(extra_time(part.len())));
        step(limit, stream.write_all(&buf)).await?;
        frames = frames.saturating_add(1);
    }
    step(limit, stream.flush()).await?;
    Ok(frames)
}

/// `first` limits the wait for the first frame, and `limit` that for every other.
#[doc(hidden)]
pub async fn read_wire_message<R, T>(
    stream: &mut R,
    first: Option<Duration>,
    limit: Option<Duration>,
) -> Result<T, ClusterError>
where
    R: tokio::io::AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut message = Vec::new();
    let mut wait = first;
    loop {
        let mut header = [0u8; 8];
        step(wait, stream.read_exact(&mut header)).await?;
        wait = limit;
        let [a, b, c, d, crc @ ..] = header;
        let word = u32::from_be_bytes([a, b, c, d]);
        let expected_crc = u32::from_be_bytes(crc);
        let len = (word & !MORE_FOLLOWS) as usize;
        if len > MAX_WIRE_FRAME_BYTES {
            return Err(ClusterError::Transport(format!(
                "wire frame {len} bytes exceeds max {MAX_WIRE_FRAME_BYTES}"
            )));
        }
        if message.len().saturating_add(len) > MAX_WIRE_MESSAGE_BYTES {
            return Err(ClusterError::Transport(format!(
                "message exceeds max {MAX_WIRE_MESSAGE_BYTES} bytes"
            )));
        }
        let mut part = vec![0u8; len];
        let limit = limit.map(|limit| limit.saturating_add(extra_time(len)));
        step(limit, stream.read_exact(&mut part)).await?;
        let actual_crc = crc32(&part);
        if actual_crc != expected_crc {
            return Err(ClusterError::Corruption(format!(
                "wire CRC mismatch: expected {expected_crc:#x}, got {actual_crc:#x}"
            )));
        }
        if message.is_empty() {
            message = part;
        } else {
            message.extend_from_slice(&part);
        }
        if word & MORE_FOLLOWS == 0 {
            return Ok(serde_json::from_slice(&message)?);
        }
    }
}

/// Sends a single RPC request over TCP with CRC32 framing. `timeout` is for connecting, for each
/// frame and for the answer. Large requests and answers get longer.
pub async fn send_tcp_rpc(
    addr: &str,
    req: &RpcRequest,
    timeout: Duration,
) -> Result<RpcResponse, ClusterError> {
    exchange(connect(addr, timeout).await?, req, timeout).await
}

pub(crate) async fn connect(addr: &str, timeout: Duration) -> Result<TcpStream, ClusterError> {
    let stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| ClusterError::Timeout)?
        .map_err(|e| ClusterError::Transport(e.to_string()))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Sends the request and waits for the answer. After an error the peer may have acted on
/// the request all the same.
pub(crate) async fn exchange(
    mut stream: TcpStream,
    req: &RpcRequest,
    timeout: Duration,
) -> Result<RpcResponse, ClusterError> {
    let limit = Some(timeout);
    let payload = serde_json::to_vec(req)?;
    write_wire_payload(&mut stream, &payload, limit).await?;
    let answer = timeout.saturating_add(extra_time(payload.len()));
    drop(payload);
    read_wire_message(&mut stream, Some(answer), limit).await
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
        tokio::spawn(serve(
            move |cx: &mut Context<'_>| listener.poll_accept(cx),
            handle,
            FIRST_FRAME_TIMEOUT,
        ))
    }
}

async fn serve<A>(mut poll_accept: A, handle: RaftHandle, first_frame: Duration)
where
    A: FnMut(&mut Context<'_>) -> Poll<io::Result<(TcpStream, SocketAddr)>>,
{
    let failures = AtomicU64::new(0);
    loop {
        let mut stream = match std::future::poll_fn(&mut poll_accept).await {
            Ok((stream, _)) => stream,
            Err(err) => {
                // Without this server the node would be lost to its cluster.
                let what = format!("node {} could not accept a connection", handle.node_id);
                record_failure(&failures, &what, &err);
                tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let h = handle.clone();
        tokio::spawn(async move {
            let limit = Some(SERVER_STEP_TIMEOUT);
            let Ok(req) =
                read_wire_message::<_, RpcRequest>(&mut stream, Some(first_frame), limit).await
            else {
                return;
            };
            let resp = dispatch_rpc(&h, req).await;
            let _ = write_wire_message(&mut stream, &resp, limit).await;
        });
    }
}

#[doc(hidden)]
pub async fn dispatch_rpc(handle: &RaftHandle, req: RpcRequest) -> RpcResponse {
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
                ..AppendEntriesResp::default()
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
        RpcRequest::ClientReadTwin => {
            RpcResponse::ClientReadTwin(handle.read_twin().await.map(Box::new))
        }
        RpcRequest::ClientReadStateMachine => {
            RpcResponse::ClientReadStateMachine(handle.read_state_machine().await.map(Box::new))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feature_level::FeatureLevel;
    use crate::wal::StateBytes;

    /// What nodes that only know the array format read and write.
    #[derive(Serialize, Deserialize)]
    struct OldInstallSnapshotReq {
        term: u64,
        leader_id: u64,
        last_included_index: u64,
        last_included_term: u64,
        state_bytes: Vec<u8>,
    }

    fn install(state: Vec<u8>, level: FeatureLevel) -> InstallSnapshotReq {
        let state_bytes = StateBytes::new(state, level, MAX_WIRE_FRAME_BYTES);
        InstallSnapshotReq {
            term: 3,
            leader_id: 1,
            last_included_index: 7,
            last_included_term: 2,
            state_bytes,
        }
    }

    #[tokio::test]
    async fn a_state_too_large_as_an_array_of_numbers_can_be_sent() {
        let state = serde_json::to_vec(&vec!["a certificate subject"; 20_000]).unwrap();
        assert!(serde_json::to_vec(&state).unwrap().len() > MAX_WIRE_FRAME_BYTES);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut sender = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut receiver, _) = listener.accept().await.unwrap();
        let req = RpcRequest::InstallSnapshot(install(state.clone(), FeatureLevel::V0));
        let (sent, received) = tokio::join!(
            async move { write_wire_message(&mut sender, &req, None).await },
            read_wire_message::<_, RpcRequest>(&mut receiver, None, None)
        );
        assert_eq!(sent.unwrap(), 1);
        let RpcRequest::InstallSnapshot(received) = received.unwrap() else {
            panic!("another request arrived");
        };
        assert!(received.state_bytes.as_slice() == state);
    }

    /// A follower that needs a snapshot larger than a frame gets it over TCP, once, and hears its
    /// leader meanwhile.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_follower_catches_up_with_a_state_larger_than_a_frame() {
        use crate::raft::{RaftConfig, RaftNode, Role};
        use crate::state_machine::ClusterCommand;
        let dir = tempfile::tempdir().unwrap();
        // Kept until the nodes get them, so that no other process can take the ports.
        let mut listeners = Vec::new();
        let mut addrs = HashMap::new();
        for id in 1..=3u64 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            addrs.insert(id, listener.local_addr().unwrap().to_string());
            listeners.push(listener);
        }
        let spawn = |id: u64, listener: TcpListener| {
            let peers: Vec<u64> = (1..=3).filter(|p| *p != id).collect();
            let known = addrs
                .clone()
                .into_iter()
                .filter(|(p, _)| *p != id)
                .collect();
            let mut config = RaftConfig::with_defaults(id, peers, dir.path().join(id.to_string()));
            config.snapshot_threshold = 8;
            config.election_timeout_min_ms = 1500;
            config.election_timeout_max_ms = 3000;
            config.heartbeat_interval_ms = 100;
            let transport = TcpTransport::new(known, Duration::from_secs(5));
            let node = RaftNode::spawn(config, Arc::new(transport)).unwrap();
            TcpRpcServer::spawn(listener, node.clone());
            node
        };
        // While the third node is away, its connections end at once.
        let third = listeners.pop().unwrap();
        let (comes_back, mut is_back) = tokio::sync::oneshot::channel::<()>();
        let away = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut is_back => return third,
                    connection = third.accept() => drop(connection),
                }
            }
        });
        let nodes = [2, 1].map(|id| spawn(id, listeners.pop().unwrap()));
        let leader = 'found: loop {
            for node in &nodes {
                if node.status().await.unwrap().role == Role::Leader {
                    break 'found node;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        for i in 0..20u64 {
            let request = ClientRequest {
                client_id: "c".to_string(),
                request_id: i + 1,
                command: ClusterCommand::SubmitScanJob {
                    paths: vec!["p".repeat(MAX_WIRE_FRAME_BYTES / 6)],
                    max_attempts: 1,
                },
            };
            leader.propose(request).await.unwrap();
        }
        // Compaction goes on in the background, and starts with a commit. Afterwards the log is
        // too short for another one.
        let mut fillers = 0;
        let before = loop {
            let status = leader.status().await.unwrap();
            if status.log_len < 8 {
                break status;
            }
            fillers += 1;
            let request = ClientRequest {
                client_id: "filler".to_string(),
                request_id: fillers,
                command: ClusterCommand::NoOp,
            };
            leader.propose(request).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert!(before.snapshot_index > 0);

        // The third node has been away until now.
        comes_back.send(()).unwrap();
        let late = spawn(3, away.await.unwrap());
        let caught_up = async {
            while late.status().await.unwrap().last_applied < before.last_applied {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(60), caught_up)
            .await
            .unwrap();
        let after = leader.status().await.unwrap();
        assert_eq!(
            (after.role, after.current_term),
            (Role::Leader, before.current_term)
        );
        // An older one may have been on its way when the node came back.
        let installed = late.metrics.snapshots_taken_total.load(Ordering::Relaxed);
        assert!((1..=2).contains(&installed), "{installed}");

        // Clients can read such a state too.
        let addr = addrs.get(&leader.node_id).unwrap();
        let read = send_tcp_rpc(addr, &RpcRequest::ClientReadJobs, Duration::from_secs(20)).await;
        let RpcResponse::ClientReadJobs(Ok(jobs)) = read.unwrap() else {
            panic!("another response arrived");
        };
        assert_eq!(jobs.len(), 20);
        for node in nodes.iter().chain([&late]) {
            node.shutdown();
        }
    }

    #[tokio::test]
    async fn the_server_outlives_accept_errors_and_silent_connections() {
        use crate::raft::{RaftConfig, RaftNode};
        let dir = tempfile::tempdir().unwrap();
        let config = RaftConfig::with_defaults(1, Vec::new(), dir.path().to_path_buf());
        let transport = TcpTransport::new(HashMap::new(), Duration::from_secs(1));
        let node = RaftNode::spawn(config, Arc::new(transport)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let mut errors = 3;
        let accept = move |cx: &mut Context<'_>| {
            if errors > 0 {
                errors -= 1;
                return Poll::Ready(Err(io::Error::other("too many open files")));
            }
            listener.poll_accept(cx)
        };
        let server = tokio::spawn(serve(accept, node.clone(), Duration::from_millis(500)));

        let mut silent = TcpStream::connect(&addr).await.unwrap();
        let status = send_tcp_rpc(&addr, &RpcRequest::ClientStatus, Duration::from_secs(20)).await;
        assert!(matches!(status, Ok(RpcResponse::ClientStatus(Ok(_)))));
        // The server closes it, instead of keeping it for ever.
        let mut buf = [0u8; 1];
        let closed = tokio::time::timeout(Duration::from_secs(20), silent.read(&mut buf));
        assert_eq!(closed.await.unwrap().unwrap(), 0);
        server.abort();
        node.shutdown();
    }

    #[test]
    fn small_snapshots_can_be_exchanged_with_older_nodes() {
        let state = br#"{"jobs":{}}"#.to_vec();
        let sent = serde_json::to_vec(&install(state.clone(), FeatureLevel::V0)).unwrap();
        let old: OldInstallSnapshotReq = serde_json::from_slice(&sent).unwrap();
        assert_eq!(old.state_bytes, state);
        let from_old = serde_json::to_vec(&old).unwrap();
        let new: InstallSnapshotReq = serde_json::from_slice(&from_old).unwrap();
        let received = (new.last_included_index, new.state_bytes);
        assert_eq!(received, (7, StateBytes::Numbers(state.clone())));

        // They do not know the rules of later levels, so they must not go on from there.
        let sent = serde_json::to_vec(&install(state, FeatureLevel::V1)).unwrap();
        assert!(serde_json::from_slice::<OldInstallSnapshotReq>(&sent).is_err());
    }

    #[tokio::test]
    async fn a_large_request_gets_longer_than_a_small_one() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let _: RpcRequest = read_wire_message(&mut stream, None, None).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    let answer = RpcResponse::ClientReadTwin(Err(ClusterError::Shutdown));
                    let _ = write_wire_message(&mut stream, &answer, None).await;
                });
            }
        });
        let timeout = Duration::from_millis(200);
        let request = |len| RpcRequest::InstallSnapshot(install(vec![b'x'; len], FeatureLevel::V1));
        let small = send_tcp_rpc(&addr, &request(1), timeout).await;
        assert!(matches!(small, Err(ClusterError::Timeout)), "{small:?}");
        let large = request(MAX_WIRE_FRAME_BYTES / 2);
        assert!(serde_json::to_vec(&large).unwrap().len() < MAX_WIRE_FRAME_BYTES);
        let large = send_tcp_rpc(&addr, &large, timeout).await;
        assert!(large.is_ok(), "{large:?}");
    }
}
