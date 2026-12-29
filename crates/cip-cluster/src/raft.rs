#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Raft consensus engine with WAL persistence, log compaction (`InstallSnapshot`),
//! and linearizable `ReadIndex` reads.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::error::ClusterError;
use crate::feature_level::FeatureLevel;
use crate::metrics::{record_failure, ClusterMetrics};
use crate::state_machine::{
    ClientRequest, ClusterCommand, ClusterStateMachine, CommandOutcome, ScanJob,
};
use crate::transport::MAX_WIRE_FRAME_BYTES;
use crate::wal::{
    LogEntry, RecoveredState, SnapshotFile, StateBytes, Wal, WalRecord, MAX_FRAME_LEN,
};

const MAX_BATCH_ENTRIES: usize = 64;
/// At least one entry is sent, whatever its size.
const MAX_BATCH_BYTES: usize = 4 * 1024 * 1024;
/// From this size on, entries are sent to a peer only once at a time: sending them again
/// with every heartbeat would delay both.
const LARGE_APPEND_BYTES: usize = 64 * 1024;
/// How long heartbeats go on by themselves while the leader is busy, for example writing
/// a large entry. A leader that hangs for longer is replaced.
const MAX_BUSY: Duration = Duration::from_secs(5);
/// Ample for the other fields of an `AppendEntriesReq` with one entry.
const FRAME_RESERVE: usize = 1024;
/// How long to wait before sending a snapshot again that did not arrive.
const SNAPSHOT_RETRY_HEARTBEATS: u32 = 4;
const COMPACTION_RETRY_MIN: Duration = Duration::from_secs(1);
const COMPACTION_RETRY_MAX: Duration = Duration::from_secs(300);

/// The length of `value` as JSON.
fn json_len(value: &impl Serialize) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(bytes.len());
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    let _ = serde_json::to_writer(&mut count, value);
    count.0
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Transport abstraction for Raft peer-to-peer RPCs (TCP or in-memory fault-injection sim).
pub trait ClusterTransport: Send + Sync + 'static {
    fn request_vote(
        &self,
        target: u64,
        req: RequestVoteReq,
    ) -> BoxFuture<'_, Result<RequestVoteResp, ClusterError>>;

    fn append_entries(
        &self,
        target: u64,
        req: AppendEntriesReq,
    ) -> BoxFuture<'_, Result<AppendEntriesResp, ClusterError>>;

    fn install_snapshot(
        &self,
        target: u64,
        req: InstallSnapshotReq,
    ) -> BoxFuture<'_, Result<InstallSnapshotResp, ClusterError>>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    Follower,
    Candidate,
    Leader,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeStatus {
    pub node_id: u64,
    pub role: Role,
    pub current_term: u64,
    pub leader_id: Option<u64>,
    pub commit_index: u64,
    pub last_applied: u64,
    pub snapshot_index: u64,
    pub log_len: usize,
    pub peers: Vec<u64>,
    /// `None` from versions without levels, and while a new node has not learned it yet.
    #[serde(default)]
    pub feature_level: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestVoteReq {
    pub term: u64,
    pub candidate_id: u64,
    pub last_log_index: u64,
    pub last_log_term: u64,
    /// Only asks whether the node would vote like this, before the candidate enters `term`.
    /// Versions that do not know this vote at once. That is safe, since the candidate goes on to
    /// ask for the same vote, and it is what they did before.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pre_vote: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestVoteResp {
    pub from: u64,
    pub term: u64,
    pub vote_granted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppendEntriesReq {
    pub term: u64,
    pub leader_id: u64,
    pub prev_log_index: u64,
    pub prev_log_term: u64,
    pub entries: Vec<LogEntry>,
    pub leader_commit: u64,
    pub round_id: u64,
    /// The level that the entry at index 1 is applied by, if the leader still has it.
    #[serde(default)]
    pub base_level: Option<FeatureLevel>,
    /// The leader's level once `leader_commit` is applied. A plain number, so that a peer
    /// can read the message without knowing the level.
    #[serde(default)]
    pub commit_level: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppendEntriesResp {
    pub from: u64,
    pub term: u64,
    pub success: bool,
    pub match_index: u64,
    pub conflict_index: Option<u64>,
    pub conflict_term: Option<u64>,
    pub round_id: u64,
    /// The highest feature level that the sender agrees to. Versions without levels do
    /// not send it, which counts as 0.
    #[serde(default)]
    pub supported_level: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallSnapshotReq {
    pub term: u64,
    pub leader_id: u64,
    pub last_included_index: u64,
    pub last_included_term: u64,
    pub state_bytes: StateBytes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallSnapshotResp {
    pub from: u64,
    pub term: u64,
    pub installed_index: u64,
}

/// Configuration for a single `RaftNode`.
#[derive(Debug, Clone)]
pub struct RaftConfig {
    pub node_id: u64,
    pub peers: Vec<u64>,
    pub data_dir: PathBuf,
    pub election_timeout_min_ms: u64,
    pub election_timeout_max_ms: u64,
    pub heartbeat_interval_ms: u64,
    pub snapshot_threshold: usize,
    pub rng_seed: u64,
    /// The rules by which the cluster applied its commands until now, for a node whose
    /// data does not say so. All nodes need the same value.
    pub start_level: Option<FeatureLevel>,
    /// Keeps the cluster at its level while any node has this set, so that it can go back
    /// to the older version.
    pub hold_level: bool,
}

impl RaftConfig {
    pub fn with_defaults(node_id: u64, peers: Vec<u64>, data_dir: PathBuf) -> Self {
        Self {
            node_id,
            peers,
            data_dir,
            election_timeout_min_ms: 150,
            election_timeout_max_ms: 300,
            heartbeat_interval_ms: 45,
            snapshot_threshold: 256,
            rng_seed: node_id.wrapping_mul(6_364_136_223_846_793_005).max(1),
            start_level: None,
            hold_level: false,
        }
    }
}

#[allow(clippy::large_enum_variant)]
enum NodeMsg {
    Propose {
        request: ClientRequest,
        reply: oneshot::Sender<Result<CommandOutcome, ClusterError>>,
    },
    ReadIndex {
        reply: oneshot::Sender<Result<ClusterStateMachine, ClusterError>>,
    },
    Status {
        reply: oneshot::Sender<NodeStatus>,
    },
    RequestVote {
        req: RequestVoteReq,
        reply: oneshot::Sender<RequestVoteResp>,
    },
    AppendEntries {
        req: AppendEntriesReq,
        reply: oneshot::Sender<AppendEntriesResp>,
    },
    InstallSnapshot {
        req: InstallSnapshotReq,
        reply: oneshot::Sender<InstallSnapshotResp>,
    },
    VoteResponse(RequestVoteResp),
    /// The answer to whether a peer would vote for this node in `term`.
    PreVoteResponse {
        term: u64,
        resp: RequestVoteResp,
    },
    AppendResponse(AppendEntriesResp),
    /// The end of sending a snapshot to a peer, with its answer if there was one.
    SnapshotSent {
        peer: u64,
        resp: Option<InstallSnapshotResp>,
    },
    /// The end of sending large entries to a peer, after its answer if there was one.
    LargeAppendSent {
        peer: u64,
        answered: bool,
    },
}

struct PendingRead {
    read_index: u64,
    round_id: u64,
    acks: HashSet<u64>,
    reply: oneshot::Sender<Result<ClusterStateMachine, ClusterError>>,
}

/// Cloneable handle to interact with a running `RaftNode`.
#[derive(Clone)]
pub struct RaftHandle {
    pub node_id: u64,
    pub metrics: Arc<ClusterMetrics>,
    tx: mpsc::Sender<NodeMsg>,
    shutdown_tx: Arc<watch::Sender<bool>>,
}

impl RaftHandle {
    /// Proposes a client request and waits until it is committed and applied. After
    /// `OutcomeUnknown` it may still be applied later; other errors mean that it is not.
    pub async fn propose(&self, request: ClientRequest) -> Result<CommandOutcome, ClusterError> {
        let start = Instant::now();
        self.metrics.proposals_total.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(NodeMsg::Propose { request, reply: tx })
            .await
            .map_err(|_| ClusterError::Shutdown)?;
        let res = rx
            .await
            .unwrap_or_else(|_| Err(outcome_unknown_at_shutdown()));
        match &res {
            Ok(_) => {
                let elapsed = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                self.metrics.observe_proposal_latency_ms(elapsed);
            }
            Err(_) => {
                self.metrics
                    .proposals_failed_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        res
    }

    /// Performs a linearizable `ReadIndex` read of the replicated state machine.
    pub async fn read_state_machine(&self) -> Result<ClusterStateMachine, ClusterError> {
        self.metrics
            .linearizable_reads_total
            .fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(NodeMsg::ReadIndex { reply: tx })
            .await
            .map_err(|_| ClusterError::Shutdown)?;
        rx.await.map_err(|_| ClusterError::Shutdown)?
    }

    /// Convenience helper for reading the replicated `DigitalTwin`.
    pub async fn read_twin(&self) -> Result<cip_core::DigitalTwin, ClusterError> {
        Ok(self.read_state_machine().await?.twin)
    }

    /// Convenience helper for reading the replicated scan job table.
    pub async fn read_jobs(&self) -> Result<BTreeMap<u64, ScanJob>, ClusterError> {
        Ok(self.read_state_machine().await?.jobs)
    }

    /// Returns the node's current Raft status.
    pub async fn status(&self) -> Result<NodeStatus, ClusterError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(NodeMsg::Status { reply: tx })
            .await
            .map_err(|_| ClusterError::Shutdown)?;
        rx.await.map_err(|_| ClusterError::Shutdown)
    }

    pub async fn handle_request_vote(
        &self,
        req: RequestVoteReq,
    ) -> Result<RequestVoteResp, ClusterError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(NodeMsg::RequestVote { req, reply: tx })
            .await
            .map_err(|_| ClusterError::Shutdown)?;
        rx.await.map_err(|_| ClusterError::Shutdown)
    }

    pub async fn handle_append_entries(
        &self,
        req: AppendEntriesReq,
    ) -> Result<AppendEntriesResp, ClusterError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(NodeMsg::AppendEntries { req, reply: tx })
            .await
            .map_err(|_| ClusterError::Shutdown)?;
        rx.await.map_err(|_| ClusterError::Shutdown)
    }

    pub async fn handle_install_snapshot(
        &self,
        req: InstallSnapshotReq,
    ) -> Result<InstallSnapshotResp, ClusterError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(NodeMsg::InstallSnapshot { req, reply: tx })
            .await
            .map_err(|_| ClusterError::Shutdown)?;
        rx.await.map_err(|_| ClusterError::Shutdown)
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

fn unix_time_ms() -> u64 {
    let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH);
    since_epoch.map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn outcome_unknown_at_shutdown() -> ClusterError {
    ClusterError::OutcomeUnknown("the node shut down".to_string())
}

/// The level to apply the entries after the snapshot by, or those from index 1 if there is
/// none. `snapshot_level` is what the snapshot itself says. `None` for a node without data,
/// which learns the level from the leader that sends it the first entry.
fn starting_level(
    config: &RaftConfig,
    recovered: &RecoveredState,
    snapshot_level: Option<FeatureLevel>,
) -> Result<Option<FeatureLevel>, ClusterError> {
    if snapshot_level.is_some() {
        return Ok(snapshot_level);
    }
    let conflict = |found: FeatureLevel, what: &str| {
        let declared = config.start_level.filter(|declared| *declared != found);
        declared.map_or(Ok(Some(found)), |declared| {
            Err(ClusterError::Config(format!(
                "the start level is set to {}, but {what} shows that this node used level {}",
                u32::from(declared),
                u32::from(found)
            )))
        })
    };
    if let Some(snap) = &recovered.snapshot {
        if matches!(snap.state_bytes, StateBytes::Text(_)) {
            // Only the second release writes text without naming a level.
            return conflict(FeatureLevel::V1, "snapshot.bin");
        }
    }
    if let Some(stored) = recovered.base_level {
        return conflict(stored, "the file base-level");
    }
    let is_empty = recovered.snapshot.is_none() && recovered.entries.is_empty();
    if config.start_level.is_some() || is_empty {
        return Ok(config.start_level);
    }
    if config.peers.is_empty() {
        // There is no other node to differ from.
        return Ok(Some(FeatureLevel::V1));
    }
    Err(ClusterError::Config(
        "the data of this node does not show whether its cluster drops jobs whose workers \
         keep crashing (level 1) or tries them again without limit, as the first release \
         does (level 0), and nodes that disagree would drift apart: set \
         CIP_CLUSTER_START_LEVEL to 0 on every node if the cluster comes from the first \
         release, and otherwise to 1"
            .to_string(),
    ))
}

/// Spawns a Raft consensus node on the Tokio runtime.
pub struct RaftNode;

impl RaftNode {
    pub fn spawn(
        config: RaftConfig,
        transport: Arc<dyn ClusterTransport>,
    ) -> Result<RaftHandle, ClusterError> {
        let metrics = Arc::new(ClusterMetrics::new());
        let (wal, recovered) = Wal::open(&config.data_dir)?;
        if recovered.truncated_tails > 0 {
            metrics
                .truncated_tails_total
                .fetch_add(recovered.truncated_tails, Ordering::Relaxed);
        }

        let mut state_machine = ClusterStateMachine::new();
        let mut snapshot_index = 0u64;
        let mut snapshot_term = 0u64;
        let mut last_snapshot = None;

        if let Some(snap) = &recovered.snapshot {
            state_machine = serde_json::from_slice(snap.state_bytes.as_slice())?;
            state_machine.twin.advance_id_counter();
        }
        let snapshot_level = state_machine.feature_level;
        let level = starting_level(&config, &recovered, snapshot_level)?;
        if let Some(level) = level.filter(|_| snapshot_level.is_none()) {
            if recovered.base_level != Some(level) {
                wal.save_base_level(level)?;
            }
        }
        state_machine.feature_level = level;

        if let Some(mut snap) = recovered.snapshot {
            if let Some(level) = level.filter(|_| snapshot_level.is_none()) {
                // Peers that get it from this node must learn the level too.
                let bytes = serde_json::to_vec(&state_machine)?;
                snap.state_bytes = StateBytes::new(bytes, level, MAX_FRAME_LEN);
            }
            snapshot_index = snap.last_included_index;
            snapshot_term = snap.last_included_term;
            last_snapshot = Some(snap);
        }

        let entries: Vec<LogEntry> = recovered
            .entries
            .into_iter()
            .filter(|e| e.index > snapshot_index)
            .collect();

        let (tx, rx) = mpsc::channel(512);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let (heartbeats, last_heartbeats) = watch::channel(Vec::new());
        tokio::spawn(repeat_heartbeats(
            last_heartbeats,
            Arc::clone(&transport),
            heartbeat_interval(&config),
        ));

        let core = RaftCore {
            config: config.clone(),
            wal,
            metrics: Arc::clone(&metrics),
            transport,
            self_tx: tx.clone(),
            role: Role::Follower,
            current_term: recovered.current_term,
            voted_for: recovered.voted_for,
            leader_id: None,
            votes_received: HashSet::new(),
            pre_votes: None,
            leader_heard_at: None,
            snapshot_index,
            snapshot_term,
            last_snapshot,
            log: entries,
            commit_index: snapshot_index,
            last_applied: snapshot_index,
            // The level only changes with an entry of the log or a snapshot.
            base_level: level,
            state_machine,
            peer_levels: HashMap::new(),
            level_differs: false,
            next_index: HashMap::new(),
            match_index: HashMap::new(),
            pending_proposals: HashMap::new(),
            pending_reads: Vec::new(),
            term_start_index: 0,
            hb_round: 1,
            heartbeats,
            large_appends_in_flight: HashSet::new(),
            snapshots_in_flight: HashSet::new(),
            snapshot_rounds: HashMap::new(),
            compaction: None,
            compaction_retry: None,
            rng_state: config.rng_seed.max(1),
        };

        tokio::spawn(run_raft_loop(core, rx, shutdown_rx));

        Ok(RaftHandle {
            node_id: config.node_id,
            metrics,
            tx,
            shutdown_tx: Arc::new(shutdown_tx),
        })
    }
}

struct RaftCore {
    config: RaftConfig,
    wal: Wal,
    metrics: Arc<ClusterMetrics>,
    transport: Arc<dyn ClusterTransport>,
    self_tx: mpsc::Sender<NodeMsg>,

    role: Role,
    current_term: u64,
    voted_for: Option<u64>,
    leader_id: Option<u64>,
    votes_received: HashSet<u64>,
    /// The term that this node would like to stand for election in, and who would vote for it.
    pre_votes: Option<(u64, HashSet<u64>)>,
    /// When this node last accepted a message of a leader.
    leader_heard_at: Option<tokio::time::Instant>,

    snapshot_index: u64,
    snapshot_term: u64,
    last_snapshot: Option<SnapshotFile>,
    log: Vec<LogEntry>,

    commit_index: u64,
    last_applied: u64,
    state_machine: ClusterStateMachine,

    /// The level at the start of the log.
    base_level: Option<FeatureLevel>,
    /// What each peer said in this term that it supports.
    peer_levels: HashMap<u64, u32>,
    /// Whether the leader, after the same entries, last had another level than this node.
    level_differs: bool,

    next_index: HashMap<u64, u64>,
    match_index: HashMap<u64, u64>,

    pending_proposals: HashMap<u64, oneshot::Sender<Result<CommandOutcome, ClusterError>>>,
    pending_reads: Vec<PendingRead>,
    /// Index of the entry this node appended when it last became leader.
    term_start_index: u64,
    hb_round: u64,
    /// The last heartbeats of a leader for `repeat_heartbeats`, none in other roles.
    heartbeats: watch::Sender<Vec<Heartbeat>>,
    /// The peers that large entries are on their way to.
    large_appends_in_flight: HashSet<u64>,
    /// The peers that a snapshot is on its way to. A large one takes longer than a heartbeat.
    snapshots_in_flight: HashSet<u64>,
    /// The latest round when the last snapshot had reached a peer. What the peer refused up to then
    /// says nothing about its log now.
    snapshot_rounds: HashMap<u64, u64>,
    /// Writes a snapshot of the state in the background. The log and everything else goes on
    /// as if it did not exist until it has finished.
    compaction: Option<JoinHandle<Result<SnapshotFile, ClusterError>>>,
    /// When to try again after a failed compaction, and how long to wait if that fails too.
    compaction_retry: Option<(tokio::time::Instant, Duration)>,
    rng_state: u64,
}

impl RaftCore {
    fn total_nodes(&self) -> usize {
        self.config.peers.len().saturating_add(1)
    }

    fn quorum(&self) -> usize {
        self.total_nodes() / 2 + 1
    }

    fn last_log_index(&self) -> u64 {
        self.log
            .last()
            .map(|e| e.index)
            .unwrap_or(self.snapshot_index)
    }

    fn last_log_term(&self) -> u64 {
        self.log
            .last()
            .map(|e| e.term)
            .unwrap_or(self.snapshot_term)
    }

    fn term_at(&self, index: u64) -> Option<u64> {
        if index == 0 {
            return Some(0);
        }
        if index == self.snapshot_index {
            return Some(self.snapshot_term);
        }
        if index < self.snapshot_index {
            return None;
        }
        let offset = usize::try_from(index.saturating_sub(self.snapshot_index + 1)).ok()?;
        self.log.get(offset).map(|e| e.term)
    }

    fn next_election_duration(&mut self) -> Duration {
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng_state = x.max(1);
        let span = self
            .config
            .election_timeout_max_ms
            .saturating_sub(self.config.election_timeout_min_ms)
            .max(1);
        let jitter = x % span;
        Duration::from_millis(self.config.election_timeout_min_ms.saturating_add(jitter))
    }

    fn append_to_wal(&mut self, record: &WalRecord) -> Result<(), ClusterError> {
        if let Err(err) = self.wal.append(record) {
            let what = format!("node {} could not write its WAL", self.config.node_id);
            record_failure(&self.metrics.wal_failures_total, &what, &err);
            return Err(err);
        }
        self.metrics.wal_syncs_total.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Adopts a term and vote, but only once they are durable: a node that forgot them
    /// in a crash could vote twice in a term. After an error the node keeps the old
    /// ones, so it must not act on the new ones; the next message or timeout retries.
    fn persist_hard_state(
        &mut self,
        current_term: u64,
        voted_for: Option<u64>,
    ) -> Result<(), ClusterError> {
        self.append_to_wal(&WalRecord::HardState {
            current_term,
            voted_for,
        })?;
        self.current_term = current_term;
        self.voted_for = voted_for;
        Ok(())
    }

    fn persist_entry(&mut self, entry: &LogEntry) -> Result<(), ClusterError> {
        self.append_to_wal(&WalRecord::AppendEntry(entry.clone()))
    }

    /// Becomes a follower in `new_term`. Returns false if that term could not be made
    /// durable: the node is a follower then too, but still in its old term.
    fn step_down(&mut self, new_term: u64, new_leader: Option<u64>) -> bool {
        let term_changed = new_term > self.current_term;
        let adopted = !term_changed || self.persist_hard_state(new_term, None).is_ok();
        if self.role == Role::Leader {
            let hint = new_leader.or(self.leader_id);
            for (_, tx) in self.pending_proposals.drain() {
                // The entry is in the log, and may be on peers that elect the next leader.
                let _ = tx.send(Err(ClusterError::OutcomeUnknown(
                    "the node lost its leadership before the request was committed".to_string(),
                )));
            }
            for read in self.pending_reads.drain(..) {
                let _ = read
                    .reply
                    .send(Err(ClusterError::NotLeader { leader_hint: hint }));
            }
        }
        self.role = Role::Follower;
        self.heartbeats.send_replace(Vec::new());
        self.votes_received.clear();
        self.pre_votes = None;
        if adopted && new_leader.is_some() {
            self.leader_id = new_leader;
        } else if term_changed {
            self.leader_id = None;
        }
        adopted
    }

    /// Notes that there is a leader, so that this node does not help to replace it.
    fn heard_leader(&mut self) {
        self.leader_heard_at = Some(tokio::time::Instant::now());
        self.pre_votes = None;
    }

    /// Gives up leadership because the node cannot store entries. Its heartbeats would
    /// only keep the peers from electing a leader that can.
    fn resign(&mut self) {
        self.leader_id = None;
        self.step_down(self.current_term, None);
    }

    /// Asks the peers whether they would elect this node, and starts an election only if a
    /// majority would. A node that merely cannot follow the leader thus does not raise the
    /// term, which would depose that leader. Returns whether an election has started.
    fn start_pre_vote(&mut self) -> bool {
        let term = self.current_term.saturating_add(1);
        self.leader_id = None;
        self.pre_votes = Some((term, HashSet::new()));
        if self.count_pre_vote(term, self.config.node_id) {
            return true;
        }
        self.ask_for_votes(term, true);
        false
    }

    /// Returns whether that was the last vote needed and an election has started.
    fn count_pre_vote(&mut self, term: u64, from: u64) -> bool {
        let quorum = self.quorum();
        let enough = match &mut self.pre_votes {
            Some((wanted, votes)) if *wanted == term => {
                votes.insert(from);
                votes.len() >= quorum
            }
            _ => false,
        };
        if enough {
            self.start_election();
        }
        enough
    }

    fn handle_pre_vote_response(&mut self, term: u64, resp: &RequestVoteResp) -> bool {
        // A peer that does not know pre-votes has entered `term` when it grants one.
        if resp.vote_granted {
            return self.count_pre_vote(term, resp.from);
        }
        if resp.term > self.current_term {
            self.step_down(resp.term, None);
        }
        false
    }

    /// Whether this node would vote for the sender. Changes nothing.
    fn answer_pre_vote(&self, req: &RequestVoteReq) -> RequestVoteResp {
        let patience = Duration::from_millis(self.config.election_timeout_min_ms);
        let has_leader = self.role == Role::Leader
            || self
                .leader_heard_at
                .is_some_and(|heard| heard.elapsed() < patience);
        RequestVoteResp {
            from: self.config.node_id,
            term: self.current_term,
            vote_granted: !has_leader && req.term > self.current_term && self.is_up_to_date(req),
        }
    }

    /// Whether the sender's log holds all that this node's does, as far as Raft can tell.
    fn is_up_to_date(&self, req: &RequestVoteReq) -> bool {
        (req.last_log_term, req.last_log_index) >= (self.last_log_term(), self.last_log_index())
    }

    fn start_election(&mut self) {
        self.pre_votes = None;
        let term = self.current_term.saturating_add(1);
        if self
            .persist_hard_state(term, Some(self.config.node_id))
            .is_err()
        {
            return;
        }
        self.role = Role::Candidate;
        self.leader_id = None;
        self.votes_received.clear();
        self.votes_received.insert(self.config.node_id);
        self.metrics
            .elections_started_total
            .fetch_add(1, Ordering::Relaxed);

        if self.votes_received.len() >= self.quorum() {
            self.become_leader();
            return;
        }

        self.ask_for_votes(self.current_term, false);
    }

    fn ask_for_votes(&self, term: u64, pre_vote: bool) {
        let req = RequestVoteReq {
            term,
            candidate_id: self.config.node_id,
            last_log_index: self.last_log_index(),
            last_log_term: self.last_log_term(),
            pre_vote,
        };

        for &peer in &self.config.peers {
            let transport = Arc::clone(&self.transport);
            let tx = self.self_tx.clone();
            let req_clone = req.clone();
            tokio::spawn(async move {
                if let Ok(resp) = transport.request_vote(peer, req_clone).await {
                    let msg = if pre_vote {
                        NodeMsg::PreVoteResponse { term, resp }
                    } else {
                        NodeMsg::VoteResponse(resp)
                    };
                    let _ = tx.send(msg).await;
                }
            });
        }
    }

    fn become_leader(&mut self) {
        // A majority without any entries elected a node without any: the cluster is new.
        // The level rises at once if the peers know a later one, but until they have said so
        // they may be of a version that could not even read it.
        let first_level = if self.config.peers.is_empty() && !self.config.hold_level {
            FeatureLevel::LATEST
        } else {
            FeatureLevel::V1
        };
        if self.state_machine.feature_level.is_none() && !self.adopt_base_level(Some(first_level)) {
            self.resign();
            return;
        }
        self.role = Role::Leader;
        self.leader_id = Some(self.config.node_id);
        let next_idx = self.last_log_index().saturating_add(1);
        self.next_index.clear();
        self.match_index.clear();
        self.peer_levels.clear();
        for &peer in &self.config.peers {
            self.next_index.insert(peer, next_idx);
            self.match_index.insert(peer, 0);
        }

        self.term_start_index = next_idx;
        // Append a NoOp entry in the new term (Raft §8) so prior-term entries can commit.
        let noop_entry = LogEntry {
            index: next_idx,
            term: self.current_term,
            request: ClientRequest {
                client_id: String::new(),
                request_id: 0,
                command: ClusterCommand::NoOp,
            },
        };
        if self.persist_entry(&noop_entry).is_err() {
            self.resign();
            return;
        }
        self.log.push(noop_entry);
        self.advance_commit_index();
        self.apply_committed();
        self.maybe_raise_level();
        self.broadcast_append_entries();
    }

    /// Fixes the level of a node that has no entries yet, before it stores the first one.
    fn adopt_base_level(&mut self, level: Option<FeatureLevel>) -> bool {
        let saved = match level {
            Some(level) => self.wal.save_base_level(level),
            None => Err(ClusterError::Config(
                "this node has no data, and its leader is of a version that does not name \
                 its feature level: update the leader too, or set CIP_CLUSTER_START_LEVEL"
                    .to_string(),
            )),
        };
        if let Err(err) = saved {
            let what = format!("node {} has no feature level", self.config.node_id);
            record_failure(&self.metrics.feature_level_failures_total, &what, &err);
            return false;
        }
        self.base_level = level;
        self.state_machine.feature_level = level;
        true
    }

    /// Appends the entry that raises the level to the highest that every peer supports, once
    /// all entries of earlier terms are applied, since one of them may have done it. If a
    /// peer goes back to an older version after its answer, it cannot read the entry, and
    /// so cannot confirm it or anything after it.
    fn maybe_raise_level(&mut self) {
        let supported = (self.config.peers.iter())
            .map(|peer| self.peer_levels.get(peer).copied().unwrap_or(0))
            .fold(FeatureLevel::LATEST.into(), u32::min);
        let Ok(target) = FeatureLevel::try_from(supported) else {
            return;
        };
        let is_ready = self.role == Role::Leader
            && self.state_machine.level() < target
            && !self.config.hold_level
            && self.last_applied >= self.term_start_index;
        let raises = |e: &LogEntry| matches!(e.request.command, ClusterCommand::SetFeatureLevel(_));
        if !is_ready
            || self
                .log
                .iter()
                .any(|e| e.index > self.last_applied && raises(e))
        {
            return;
        }
        let entry = LogEntry {
            index: self.last_log_index().saturating_add(1),
            term: self.current_term,
            request: ClientRequest {
                client_id: String::new(),
                request_id: 0,
                command: ClusterCommand::SetFeatureLevel(target),
            },
        };
        if self.persist_entry(&entry).is_err() {
            self.resign();
            return;
        }
        self.log.push(entry);
        self.advance_commit_index();
        self.apply_committed();
    }

    fn broadcast_append_entries(&mut self) {
        if self.role != Role::Leader {
            return;
        }
        self.hb_round = self.hb_round.saturating_add(1);
        let round_id = self.hb_round;
        let base_level = self.base_level.filter(|_| self.snapshot_index == 0);
        let commit_level = (self.last_applied == self.commit_index)
            .then_some(self.state_machine.feature_level)
            .flatten()
            .map(u32::from);
        let mut heartbeats = Vec::with_capacity(self.config.peers.len());

        for &peer in &self.config.peers {
            let next_idx = self.next_index.get(&peer).copied().unwrap_or(1);
            let is_behind = next_idx <= self.snapshot_index;
            if is_behind && self.snapshots_in_flight.insert(peer) {
                if let Some(snap) = &self.last_snapshot {
                    let req = InstallSnapshotReq {
                        term: self.current_term,
                        leader_id: self.config.node_id,
                        last_included_index: snap.last_included_index,
                        last_included_term: snap.last_included_term,
                        state_bytes: snap.state_bytes.clone().within(MAX_WIRE_FRAME_BYTES),
                    };
                    let transport = Arc::clone(&self.transport);
                    let tx = self.self_tx.clone();
                    let metrics = Arc::clone(&self.metrics);
                    let pause = Duration::from_millis(self.config.heartbeat_interval_ms)
                        .saturating_mul(SNAPSHOT_RETRY_HEARTBEATS);
                    tokio::spawn(async move {
                        let index = req.last_included_index;
                        let resp = match transport.install_snapshot(peer, req).await {
                            Ok(resp) => Some(resp),
                            Err(err) => {
                                let what = format!("could not send a snapshot to node {peer}");
                                record_failure(&metrics.snapshot_send_failures_total, &what, &err);
                                None
                            }
                        };
                        if resp.as_ref().is_none_or(|r| r.installed_index < index) {
                            tokio::time::sleep(pause).await;
                        }
                        let _ = tx.send(NodeMsg::SnapshotSent { peer, resp }).await;
                    });
                }
            }

            // A peer that gets a snapshot only needs to hear that there is a leader.
            let prev_log_index = if is_behind {
                self.last_log_index()
            } else {
                next_idx.saturating_sub(1)
            };
            let prev_log_term = self.term_at(prev_log_index).unwrap_or(0);
            let (entries, bytes) = if self.large_appends_in_flight.contains(&peer) {
                (Vec::new(), 0)
            } else {
                self.entries_after(prev_log_index)
            };
            let is_large = bytes >= LARGE_APPEND_BYTES;

            let mut req = AppendEntriesReq {
                term: self.current_term,
                leader_id: self.config.node_id,
                prev_log_index,
                prev_log_term,
                entries: Vec::new(),
                leader_commit: self.commit_index,
                round_id,
                base_level,
                commit_level,
            };
            heartbeats.push(Heartbeat {
                peer,
                req: req.clone(),
            });
            if is_large {
                self.large_appends_in_flight.insert(peer);
                // The peer hears its leader while the entries are on their way.
                let (transport, heartbeat) = (Arc::clone(&self.transport), req.clone());
                tokio::spawn(async move {
                    let _ = transport.append_entries(peer, heartbeat).await;
                });
            }
            req.entries = entries;

            let transport = Arc::clone(&self.transport);
            let tx = self.self_tx.clone();
            tokio::spawn(async move {
                let resp = transport.append_entries(peer, req).await.ok();
                let answered = resp.is_some();
                if let Some(resp) = resp {
                    let _ = tx.send(NodeMsg::AppendResponse(resp)).await;
                }
                if is_large {
                    let _ = tx.send(NodeMsg::LargeAppendSent { peer, answered }).await;
                }
            });
        }
        self.heartbeats.send_replace(heartbeats);
    }

    fn handle_large_append_sent(&mut self, peer: u64, answered: bool) {
        self.large_appends_in_flight.remove(&peer);
        // What came in meanwhile need not wait for the next heartbeat.
        let next = self.next_index.get(&peer).copied().unwrap_or(u64::MAX);
        if answered && next <= self.last_log_index() {
            self.broadcast_append_entries();
        }
    }

    /// The next entries to send to a peer, which are not too many for one message, and
    /// their size.
    fn entries_after(&self, prev_log_index: u64) -> (Vec<LogEntry>, usize) {
        let start = usize::try_from(prev_log_index.saturating_sub(self.snapshot_index));
        let rest = start
            .ok()
            .and_then(|start| self.log.get(start..))
            .unwrap_or_default();
        let mut bytes = 0usize;
        let entries = rest
            .iter()
            .take(MAX_BATCH_ENTRIES)
            .take_while(|entry| {
                let is_first = bytes == 0;
                bytes = bytes.saturating_add(json_len(entry));
                is_first || bytes <= MAX_BATCH_BYTES
            })
            .cloned()
            .collect();
        (entries, bytes)
    }

    fn handle_request_vote(&mut self, req: RequestVoteReq) -> (RequestVoteResp, bool) {
        if req.pre_vote {
            return (self.answer_pre_vote(&req), false);
        }
        let mut reset_timer = false;
        let in_term = req.term <= self.current_term || self.step_down(req.term, None);

        let vote_granted = if !in_term || req.term < self.current_term {
            false
        } else {
            let can_vote = self.voted_for.is_none() || self.voted_for == Some(req.candidate_id);
            if can_vote
                && self.is_up_to_date(&req)
                && self
                    .persist_hard_state(req.term, Some(req.candidate_id))
                    .is_ok()
            {
                self.pre_votes = None;
                reset_timer = true;
                true
            } else {
                false
            }
        };

        (
            RequestVoteResp {
                from: self.config.node_id,
                term: self.current_term,
                vote_granted,
            },
            reset_timer,
        )
    }

    fn handle_vote_response(&mut self, resp: RequestVoteResp) {
        if resp.term > self.current_term {
            self.step_down(resp.term, None);
            return;
        }
        if self.role != Role::Candidate || resp.term != self.current_term {
            return;
        }
        if resp.vote_granted {
            self.votes_received.insert(resp.from);
            if self.votes_received.len() >= self.quorum() {
                self.become_leader();
            }
        }
    }

    fn handle_append_entries(&mut self, req: AppendEntriesReq) -> (AppendEntriesResp, bool) {
        let (leader_commit, leader_level) = (req.leader_commit, req.commit_level);
        let (mut resp, reset) = self.append_entries(req);

        // After the same entries, both nodes must be at the same level.
        let own_level = self.state_machine.feature_level.map(u32::from);
        if let (true, Some(own), Some(leader)) = (
            resp.success && self.last_applied == leader_commit,
            own_level,
            leader_level,
        ) {
            self.level_differs = own != leader;
            if self.level_differs {
                let what = format!("node {} may drift apart", self.config.node_id);
                let err = format!("it is at feature level {own}, but its leader is at {leader}");
                record_failure(&self.metrics.feature_level_failures_total, &what, &err);
            }
        }
        resp.supported_level = if self.config.hold_level || self.level_differs {
            0
        } else {
            FeatureLevel::LATEST.into()
        };
        (resp, reset)
    }

    fn append_entries(&mut self, mut req: AppendEntriesReq) -> (AppendEntriesResp, bool) {
        if req.term < self.current_term {
            return (
                AppendEntriesResp {
                    from: self.config.node_id,
                    term: self.current_term,
                    success: false,
                    match_index: self.last_log_index(),
                    conflict_index: None,
                    conflict_term: None,
                    round_id: req.round_id,
                    ..AppendEntriesResp::default()
                },
                false,
            );
        }

        if req.term > self.current_term || self.role != Role::Follower {
            if !self.step_down(req.term, Some(req.leader_id)) {
                // The leader ignores a reply from an older term and tries again.
                return (
                    AppendEntriesResp {
                        from: self.config.node_id,
                        term: self.current_term,
                        success: false,
                        match_index: 0,
                        conflict_index: None,
                        conflict_term: None,
                        round_id: req.round_id,
                        ..AppendEntriesResp::default()
                    },
                    true,
                );
            }
        } else {
            self.leader_id = Some(req.leader_id);
        }

        if req.prev_log_index < self.snapshot_index {
            return (
                AppendEntriesResp {
                    from: self.config.node_id,
                    term: self.current_term,
                    success: false,
                    match_index: self.snapshot_index,
                    conflict_index: Some(self.snapshot_index.saturating_add(1)),
                    conflict_term: None,
                    round_id: req.round_id,
                    ..AppendEntriesResp::default()
                },
                true,
            );
        }

        let Some(local_prev_term) = self.term_at(req.prev_log_index) else {
            return (
                AppendEntriesResp {
                    from: self.config.node_id,
                    term: self.current_term,
                    success: false,
                    match_index: self.last_log_index(),
                    conflict_index: Some(self.last_log_index().saturating_add(1)),
                    conflict_term: None,
                    round_id: req.round_id,
                    ..AppendEntriesResp::default()
                },
                true,
            );
        };

        if local_prev_term != req.prev_log_term {
            let conflict_term = local_prev_term;
            let first_of_term = self
                .log
                .iter()
                .find(|e| e.term == conflict_term)
                .map(|e| e.index)
                .unwrap_or_else(|| self.snapshot_index.saturating_add(1));
            return (
                AppendEntriesResp {
                    from: self.config.node_id,
                    term: self.current_term,
                    success: false,
                    match_index: self.last_log_index(),
                    conflict_index: Some(first_of_term),
                    conflict_term: Some(conflict_term),
                    round_id: req.round_id,
                    ..AppendEntriesResp::default()
                },
                true,
            );
        }

        // Highest index known to match the leader's log. Entries of our own beyond
        // it may be leftovers from an old term, so they must not be acknowledged. Nor
        // must entries that could not be stored: the leader sends those again.
        let mut match_index = req.prev_log_index;
        if self.state_machine.feature_level.is_none()
            && !req.entries.is_empty()
            && !self.adopt_base_level(req.base_level)
        {
            req.entries.clear();
        }
        for entry in req.entries {
            if entry.index <= self.snapshot_index {
                match_index = entry.index;
                continue;
            }
            let offset = usize::try_from(entry.index.saturating_sub(self.snapshot_index + 1));
            if let Ok(idx) = offset {
                if let Some(existing) = self.log.get(idx) {
                    if existing.term == entry.term {
                        match_index = entry.index;
                        continue;
                    }
                    if self
                        .append_to_wal(&WalRecord::TruncateFrom(entry.index))
                        .is_err()
                    {
                        break;
                    }
                    self.log.truncate(idx);
                }
                if self.persist_entry(&entry).is_err() {
                    break;
                }
                match_index = entry.index;
                self.log.push(entry);
            }
        }

        let committed = req.leader_commit.min(match_index);
        if committed > self.commit_index {
            self.commit_index = committed;
            self.apply_committed();
            self.maybe_compact_snapshot();
        }

        (
            AppendEntriesResp {
                from: self.config.node_id,
                term: self.current_term,
                success: true,
                match_index,
                conflict_index: None,
                conflict_term: None,
                round_id: req.round_id,
                ..AppendEntriesResp::default()
            },
            true,
        )
    }

    fn handle_append_response(&mut self, resp: AppendEntriesResp) {
        if resp.term > self.current_term {
            self.step_down(resp.term, None);
            return;
        }
        if self.role != Role::Leader || resp.term != self.current_term {
            return;
        }
        self.peer_levels.insert(resp.from, resp.supported_level);

        if resp.success {
            let current_match = self.match_index.get(&resp.from).copied().unwrap_or(0);
            if resp.match_index > current_match {
                self.match_index.insert(resp.from, resp.match_index);
            }
            // A late reply to an older request must not move the peer backwards.
            let next = resp.match_index.max(current_match).saturating_add(1);
            self.next_index.insert(resp.from, next);

            self.advance_commit_index();
            self.apply_committed();
            self.maybe_compact_snapshot();

            for read in &mut self.pending_reads {
                if resp.round_id >= read.round_id {
                    read.acks.insert(resp.from);
                }
            }
            self.flush_ready_reads();
            self.maybe_raise_level();
        } else if !self.snapshots_in_flight.contains(&resp.from)
            && self
                .snapshot_rounds
                .get(&resp.from)
                .is_none_or(|round| resp.round_id > *round)
        {
            let current_next = self.next_index.get(&resp.from).copied().unwrap_or(1);
            let new_next = match (resp.conflict_term, resp.conflict_index) {
                (Some(ct), Some(ci)) => {
                    let last_of_ct = self
                        .log
                        .iter()
                        .rev()
                        .find(|e| e.term == ct)
                        .map(|e| e.index);
                    match last_of_ct {
                        Some(idx) => idx.saturating_add(1),
                        None => ci,
                    }
                }
                (None, Some(ci)) => ci,
                _ => current_next.saturating_sub(1),
            }
            .max(1);
            self.next_index.insert(resp.from, new_next);
        }
    }

    fn handle_install_snapshot(&mut self, req: InstallSnapshotReq) -> (InstallSnapshotResp, bool) {
        if req.term < self.current_term {
            return (
                InstallSnapshotResp {
                    from: self.config.node_id,
                    term: self.current_term,
                    installed_index: self.snapshot_index,
                },
                false,
            );
        }
        if req.term > self.current_term || self.role != Role::Follower {
            if !self.step_down(req.term, Some(req.leader_id)) {
                // The leader ignores a reply from an older term and tries again.
                return (
                    InstallSnapshotResp {
                        from: self.config.node_id,
                        term: self.current_term,
                        installed_index: 0,
                    },
                    true,
                );
            }
        } else {
            self.leader_id = Some(req.leader_id);
        }

        // A late snapshot must not replace newer state. Applied entries are committed,
        // so the leader has them too and can continue after `last_applied`.
        if req.last_included_index <= self.last_applied {
            return (
                InstallSnapshotResp {
                    from: self.config.node_id,
                    term: self.current_term,
                    installed_index: self.last_applied,
                },
                true,
            );
        }

        // On failure the reply names the old snapshot, so the leader sends this one again. The
        // same goes while this node writes one of its own.
        if self.compaction.is_some() {
            return (
                InstallSnapshotResp {
                    from: self.config.node_id,
                    term: self.current_term,
                    installed_index: self.snapshot_index,
                },
                true,
            );
        }
        if let Err(err) = self.install_snapshot(req) {
            let what = format!("node {} could not install a snapshot", self.config.node_id);
            record_failure(&self.metrics.snapshot_failures_total, &what, &err);
        }

        (
            InstallSnapshotResp {
                from: self.config.node_id,
                term: self.current_term,
                installed_index: self.snapshot_index,
            },
            true,
        )
    }

    /// Replaces the state by a newer snapshot. Nothing in memory changes on failure.
    fn install_snapshot(&mut self, req: InstallSnapshotReq) -> Result<(), ClusterError> {
        let mut restored: ClusterStateMachine = serde_json::from_slice(req.state_bytes.as_slice())?;
        let mut state_bytes = req.state_bytes;
        if restored.feature_level.is_none() {
            // The leader is of a version without levels, so this node must know it.
            let Some(level) = self.state_machine.feature_level else {
                return Err(ClusterError::Config(
                    "the snapshot does not name its feature level: update the leader too, or \
                     set CIP_CLUSTER_START_LEVEL"
                        .to_string(),
                ));
            };
            restored.feature_level = Some(level);
            state_bytes = StateBytes::new(serde_json::to_vec(&restored)?, level, MAX_FRAME_LEN);
        }
        let snap = SnapshotFile {
            last_included_index: req.last_included_index,
            last_included_term: req.last_included_term,
            state_bytes,
        };
        // Later entries continue the snapshot only if the log has its last entry.
        // Otherwise they are leftovers from an old term.
        let retained: Vec<LogEntry> =
            if self.term_at(snap.last_included_index) == Some(snap.last_included_term) {
                self.log
                    .iter()
                    .filter(|e| e.index > snap.last_included_index)
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };
        self.wal.save_snapshot_and_compact(
            &snap,
            &retained,
            (self.current_term, self.voted_for),
        )?;

        restored.twin.advance_id_counter();
        restored.limits = self.state_machine.limits;
        self.log = retained;
        self.snapshot_index = snap.last_included_index;
        self.snapshot_term = snap.last_included_term;
        self.last_snapshot = Some(snap);
        self.state_machine = restored;
        self.commit_index = self.commit_index.max(self.snapshot_index);
        self.last_applied = self.snapshot_index;
        self.metrics
            .snapshots_taken_total
            .fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn handle_snapshot_sent(&mut self, peer: u64, resp: Option<InstallSnapshotResp>) {
        self.snapshots_in_flight.remove(&peer);
        let Some(resp) = resp else {
            return;
        };
        if resp.term > self.current_term {
            self.step_down(resp.term, None);
            return;
        }
        if self.role != Role::Leader || resp.term != self.current_term {
            return;
        }
        self.snapshot_rounds.insert(peer, self.hb_round);
        let next = resp.installed_index.saturating_add(1);
        self.match_index.insert(resp.from, resp.installed_index);
        self.next_index.insert(resp.from, next);
    }

    fn advance_commit_index(&mut self) {
        if self.role != Role::Leader {
            return;
        }
        let quorum = self.quorum();
        let last_idx = self.last_log_index();
        for idx in (self.commit_index.saturating_add(1)..=last_idx).rev() {
            if self.term_at(idx) != Some(self.current_term) {
                continue;
            }
            let mut count = 1usize;
            for &peer in &self.config.peers {
                if self.match_index.get(&peer).copied().unwrap_or(0) >= idx {
                    count += 1;
                }
            }
            if count >= quorum {
                self.commit_index = idx;
                break;
            }
        }
    }

    fn apply_committed(&mut self) {
        while self.last_applied < self.commit_index {
            let next_apply = self.last_applied.saturating_add(1);
            let Some(offset) = usize::try_from(next_apply.saturating_sub(self.snapshot_index + 1))
                .ok()
                .filter(|&o| o < self.log.len())
            else {
                break;
            };
            let Some(entry) = self.log.get(offset).cloned() else {
                break;
            };
            let outcome = self.state_machine.apply_client_request(entry.request);
            self.last_applied = next_apply;
            if let Some(reply) = self.pending_proposals.remove(&next_apply) {
                let _ = reply.send(Ok(outcome));
            }
        }
        self.flush_ready_reads();
    }

    fn flush_ready_reads(&mut self) {
        let quorum = self.quorum();
        let mut remaining = Vec::new();
        for read in self.pending_reads.drain(..) {
            if read.acks.len() >= quorum && self.last_applied >= read.read_index {
                let _ = read.reply.send(Ok(self.state_machine.clone()));
            } else {
                remaining.push(read);
            }
        }
        self.pending_reads = remaining;
    }

    fn maybe_compact_snapshot(&mut self) {
        if self.compaction.is_some() {
            return;
        }
        if self.config.snapshot_threshold == 0 || self.log.len() < self.config.snapshot_threshold {
            return;
        }
        if self.last_applied <= self.snapshot_index {
            return;
        }
        if self
            .compaction_retry
            .is_some_and(|(at, _)| tokio::time::Instant::now() < at)
        {
            return;
        }
        let Some(term) = self.term_at(self.last_applied) else {
            return;
        };
        // Copying the state takes a small part of the time that writing it does.
        let (index, state) = (self.last_applied, self.state_machine.clone());
        let dir = self.config.data_dir.clone();
        self.compaction = Some(tokio::task::spawn_blocking(move || {
            let snap = SnapshotFile {
                last_included_index: index,
                last_included_term: term,
                state_bytes: StateBytes::new(
                    serde_json::to_vec(&state)?,
                    state.level(),
                    MAX_FRAME_LEN,
                ),
            };
            Wal::write_snapshot(&dir, &snap)?;
            Ok(snap)
        }));
    }

    /// Waits for the background part of a compaction, for ever if there is none.
    async fn compaction_written(
        compaction: &mut Option<JoinHandle<Result<SnapshotFile, ClusterError>>>,
    ) -> Result<SnapshotFile, ClusterError> {
        match compaction {
            Some(task) => task
                .await
                .unwrap_or_else(|err| Err(ClusterError::Io(err.to_string()))),
            None => std::future::pending().await,
        }
    }

    fn finish_compaction(&mut self, written: Result<SnapshotFile, ClusterError>) {
        self.compaction = None;
        match written.and_then(|snap| self.compact_log(snap)) {
            Ok(()) => self.compaction_retry = None,
            Err(err) => {
                // It writes the whole state, so not again at every commit.
                let wait = self
                    .compaction_retry
                    .map_or(COMPACTION_RETRY_MIN, |(_, wait)| wait);
                let next = wait.saturating_mul(2).min(COMPACTION_RETRY_MAX);
                self.compaction_retry = tokio::time::Instant::now()
                    .checked_add(wait)
                    .map(|at| (at, next));
                let what = format!("node {} could not compact its log", self.config.node_id);
                record_failure(&self.metrics.snapshot_failures_total, &what, &err);
            }
        }
    }

    /// Replaces the start of the log by a snapshot that `Wal::write_snapshot` has written.
    /// What it covers was applied, so it is still in the log, which may have got new entries
    /// or lost uncommitted ones since. The term and vote are those of now, too. Nothing in
    /// memory changes on failure.
    fn compact_log(&mut self, snap: SnapshotFile) -> Result<(), ClusterError> {
        let retained: Vec<LogEntry> = self
            .log
            .iter()
            .filter(|e| e.index > snap.last_included_index)
            .cloned()
            .collect();
        self.wal
            .compact(&retained, (self.current_term, self.voted_for))?;
        self.snapshot_index = snap.last_included_index;
        self.snapshot_term = snap.last_included_term;
        self.last_snapshot = Some(snap);
        self.log = retained;
        self.metrics
            .snapshots_taken_total
            .fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn handle_propose(
        &mut self,
        mut request: ClientRequest,
        reply: oneshot::Sender<Result<CommandOutcome, ClusterError>>,
    ) {
        if self.role != Role::Leader {
            let _ = reply.send(Err(ClusterError::NotLeader {
                leader_hint: self.leader_id,
            }));
            return;
        }

        if let Err(err) = self.check_command(&request) {
            let _ = reply.send(Err(err));
            return;
        }

        if self.state_machine.level() >= FeatureLevel::V2 {
            // Leases end by one clock, whatever those of the workers say.
            if let ClusterCommand::AcquireScanJob { now_ms, .. }
            | ClusterCommand::RenewLease { now_ms, .. } = &mut request.command
            {
                *now_ms = unix_time_ms();
            }
        }

        let idx = self.last_log_index().saturating_add(1);
        let entry = LogEntry {
            index: idx,
            term: self.current_term,
            request,
        };
        if let Err(err) = self.persist_entry(&entry) {
            // Other errors only concern this request, for example its size.
            if matches!(err, ClusterError::Io(_) | ClusterError::OutcomeUnknown(_)) {
                self.resign();
            }
            let _ = reply.send(Err(err));
            return;
        }
        self.log.push(entry);
        self.pending_proposals.insert(idx, reply);
        self.advance_commit_index();
        self.apply_committed();
        self.maybe_compact_snapshot();
        if self.role == Role::Leader && !self.config.peers.is_empty() {
            self.broadcast_append_entries();
        }
    }

    fn check_command(&self, request: &ClientRequest) -> Result<(), ClusterError> {
        if matches!(request.command, ClusterCommand::SetFeatureLevel(_)) {
            return Err(ClusterError::Config(
                "only the leader raises the feature level".to_string(),
            ));
        }
        // Nodes of the first release may still be there, and they read one frame only.
        if self.state_machine.level() < FeatureLevel::V1
            && json_len(request).saturating_add(FRAME_RESERVE) > MAX_WIRE_FRAME_BYTES
        {
            return Err(ClusterError::Config(
                "the request is too large while the cluster is at feature level 0".to_string(),
            ));
        }
        Ok(())
    }

    fn handle_read_index(
        &mut self,
        reply: oneshot::Sender<Result<ClusterStateMachine, ClusterError>>,
    ) {
        if self.role != Role::Leader {
            let _ = reply.send(Err(ClusterError::NotLeader {
                leader_hint: self.leader_id,
            }));
            return;
        }
        if self.config.peers.is_empty() {
            if self.last_applied >= self.commit_index {
                let _ = reply.send(Ok(self.state_machine.clone()));
            } else {
                self.apply_committed();
                let _ = reply.send(Ok(self.state_machine.clone()));
            }
            return;
        }

        self.hb_round = self.hb_round.saturating_add(1);
        let round_id = self.hb_round;
        let mut acks = HashSet::new();
        acks.insert(self.config.node_id);

        self.pending_reads.push(PendingRead {
            // A new leader may not know yet that older entries are committed. It
            // does once an entry of its own term is, so reads wait for that one.
            read_index: self.commit_index.max(self.term_start_index),
            round_id,
            acks,
            reply,
        });
        // Trigger immediate heartbeat round so ReadIndex resolves in 1 RTT.
        self.broadcast_append_entries();
    }

    fn status(&self) -> NodeStatus {
        NodeStatus {
            node_id: self.config.node_id,
            role: self.role,
            current_term: self.current_term,
            leader_id: self.leader_id,
            commit_index: self.commit_index,
            last_applied: self.last_applied,
            snapshot_index: self.snapshot_index,
            log_len: self.log.len(),
            peers: self.config.peers.clone(),
            feature_level: self.state_machine.feature_level.map(u32::from),
        }
    }
}

/// An `AppendEntriesReq` without entries.
#[derive(Clone)]
struct Heartbeat {
    peer: u64,
    req: AppendEntriesReq,
}

fn heartbeat_interval(config: &RaftConfig) -> Duration {
    Duration::from_millis(config.heartbeat_interval_ms.max(5))
}

/// Sends the last heartbeats of a leader again while its loop is busy, so that it is not
/// replaced for that. For its peers they are messages that arrive twice or late, which
/// Raft allows for: if there is a newer leader, they are refused. The answers do not count.
async fn repeat_heartbeats(
    mut last: watch::Receiver<Vec<Heartbeat>>,
    transport: Arc<dyn ClusterTransport>,
    interval: Duration,
) {
    loop {
        let heartbeats = last.borrow_and_update().clone();
        let busy_since = tokio::time::Instant::now();
        // The loop itself sends them in time unless it is busy.
        let mut wait = interval.saturating_mul(3) / 2;
        loop {
            let may_repeat = !heartbeats.is_empty() && busy_since.elapsed() < MAX_BUSY;
            tokio::select! {
                changed = last.changed() => match changed {
                    Ok(()) => break,
                    Err(_) => return,
                },
                () = tokio::time::sleep(wait), if may_repeat => {}
            }
            for Heartbeat { peer, req } in heartbeats.clone() {
                let transport = Arc::clone(&transport);
                tokio::spawn(async move {
                    let _ = transport.append_entries(peer, req).await;
                });
            }
            wait = interval;
        }
    }
}

async fn run_raft_loop(
    mut core: RaftCore,
    mut rx: mpsc::Receiver<NodeMsg>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut election_deadline = tokio::time::Instant::now() + core.next_election_duration();
    let hb_interval = heartbeat_interval(&core.config);
    let mut hb_deadline = tokio::time::Instant::now() + hb_interval;
    // Whether this follower already waited longer since it last heard a leader.
    let mut extended = false;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let next_tick = if core.role == Role::Leader {
            hb_deadline
        } else {
            election_deadline
        };

        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = tokio::time::sleep_until(next_tick) => {
                if core.role == Role::Leader {
                    core.broadcast_append_entries();
                    hb_deadline = tokio::time::Instant::now() + hb_interval;
                } else if core.role == Role::Follower
                    && !extended
                    && (election_deadline.elapsed() >= hb_interval || !rx.is_empty())
                {
                    // This node was not running or is behind on its messages, so the
                    // silence may be its own. Listen once more before replacing a
                    // leader that may be healthy.
                    extended = true;
                    election_deadline = tokio::time::Instant::now() + core.next_election_duration();
                } else {
                    extended = false;
                    core.start_pre_vote();
                    election_deadline = tokio::time::Instant::now() + core.next_election_duration();
                    hb_deadline = tokio::time::Instant::now() + hb_interval;
                }
            }
            written = RaftCore::compaction_written(&mut core.compaction) => {
                core.finish_compaction(written);
            }
            maybe_msg = rx.recv() => {
                let Some(msg) = maybe_msg else {
                    break;
                };
                match msg {
                    NodeMsg::Propose { request, reply } => {
                        core.handle_propose(request, reply);
                        hb_deadline = tokio::time::Instant::now() + hb_interval;
                    }
                    NodeMsg::ReadIndex { reply } => {
                        core.handle_read_index(reply);
                    }
                    NodeMsg::Status { reply } => {
                        let _ = reply.send(core.status());
                    }
                    NodeMsg::RequestVote { req, reply } => {
                        let (resp, reset) = core.handle_request_vote(req);
                        if reset {
                            extended = false;
                            election_deadline = tokio::time::Instant::now() + core.next_election_duration();
                        }
                        let _ = reply.send(resp);
                    }
                    NodeMsg::AppendEntries { req, reply } => {
                        let (resp, reset) = core.handle_append_entries(req);
                        if reset {
                            core.heard_leader();
                            extended = false;
                            election_deadline = tokio::time::Instant::now() + core.next_election_duration();
                        }
                        let _ = reply.send(resp);
                    }
                    NodeMsg::InstallSnapshot { req, reply } => {
                        let (resp, reset) = core.handle_install_snapshot(req);
                        if reset {
                            core.heard_leader();
                            extended = false;
                            election_deadline = tokio::time::Instant::now() + core.next_election_duration();
                        }
                        let _ = reply.send(resp);
                    }
                    NodeMsg::VoteResponse(resp) => {
                        core.handle_vote_response(resp);
                    }
                    NodeMsg::PreVoteResponse { term, resp } => {
                        if core.handle_pre_vote_response(term, &resp) {
                            election_deadline = tokio::time::Instant::now() + core.next_election_duration();
                            hb_deadline = tokio::time::Instant::now() + hb_interval;
                        }
                    }
                    NodeMsg::AppendResponse(resp) => {
                        core.handle_append_response(resp);
                    }
                    NodeMsg::SnapshotSent { peer, resp } => {
                        core.handle_snapshot_sent(peer, resp);
                    }
                    NodeMsg::LargeAppendSent { peer, answered } => {
                        core.handle_large_append_sent(peer, answered);
                    }
                }
            }
        }
    }

    // Fail any in-flight client calls on clean shutdown.
    for (_, tx) in core.pending_proposals.drain() {
        let _ = tx.send(Err(outcome_unknown_at_shutdown()));
    }
    for read in core.pending_reads.drain(..) {
        let _ = read.reply.send(Err(ClusterError::Shutdown));
    }
    // Whoever opens the directory next must not meet another writer.
    if let Some(task) = core.compaction.take() {
        let _ = task.await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, AtomicU64};

    use super::*;
    use crate::state_machine::JobStatus;

    struct NoTransport;

    impl ClusterTransport for NoTransport {
        fn request_vote(
            &self,
            _target: u64,
            _req: RequestVoteReq,
        ) -> BoxFuture<'_, Result<RequestVoteResp, ClusterError>> {
            Box::pin(async { Err(ClusterError::Shutdown) })
        }

        fn append_entries(
            &self,
            _target: u64,
            _req: AppendEntriesReq,
        ) -> BoxFuture<'_, Result<AppendEntriesResp, ClusterError>> {
            Box::pin(async { Err(ClusterError::Shutdown) })
        }

        fn install_snapshot(
            &self,
            _target: u64,
            _req: InstallSnapshotReq,
        ) -> BoxFuture<'_, Result<InstallSnapshotResp, ClusterError>> {
            Box::pin(async { Err(ClusterError::Shutdown) })
        }
    }

    fn append(
        term: u64,
        prev: (u64, u64),
        entries: &[(u64, u64)],
        commit: u64,
    ) -> AppendEntriesReq {
        AppendEntriesReq {
            term,
            leader_id: 1,
            prev_log_index: prev.0,
            prev_log_term: prev.1,
            entries: entries
                .iter()
                .map(|&(index, term)| LogEntry {
                    index,
                    term,
                    request: ClientRequest {
                        client_id: String::new(),
                        request_id: 0,
                        command: ClusterCommand::NoOp,
                    },
                })
                .collect(),
            leader_commit: commit,
            round_id: 1,
            base_level: Some(FeatureLevel::V1),
            commit_level: None,
        }
    }

    #[tokio::test]
    async fn a_follower_does_not_blame_the_leader_for_its_own_pause() {
        let dir = std::env::temp_dir().join(format!("cip-raft-pause-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut config = RaftConfig::with_defaults(2, vec![1, 3], dir.clone());
        config.election_timeout_min_ms = 1000;
        config.election_timeout_max_ms = 1001;
        // Peers that would vote for it, so that only its patience holds it back.
        let node = RaftNode::spawn(config, Arc::new(LaggingPeers::default())).unwrap();
        node.handle_append_entries(append(1, (0, 0), &[], 0))
            .await
            .unwrap();

        // Blocks the only thread, as a busy machine would, past the timeout.
        std::thread::sleep(Duration::from_millis(1200));
        tokio::time::sleep(Duration::from_millis(5)).await;
        let status = node.status().await.unwrap();
        assert_eq!((status.role, status.current_term), (Role::Follower, 1));

        // A leader that stays silent is still replaced.
        let election = async {
            while node.metrics.elections_started_total.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(30), election)
            .await
            .unwrap();

        node.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn follower_acknowledges_only_entries_the_leader_sent() {
        let dir = std::env::temp_dir().join(format!("cip-raft-match-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut config = RaftConfig::with_defaults(2, vec![1, 3], dir.clone());
        // Keep the node a follower for the whole test.
        config.election_timeout_min_ms = 60_000;
        config.election_timeout_max_ms = 120_000;
        let node = RaftNode::spawn(config, Arc::new(NoTransport)).unwrap();

        // Entries 2 and 3 come from a leader of term 1 that never committed them.
        let resp = node
            .handle_append_entries(append(1, (0, 0), &[(1, 1), (2, 1), (3, 1)], 0))
            .await
            .unwrap();
        assert_eq!(resp.match_index, 3);

        // The leader of term 2 only shares entry 1. Its heartbeat says nothing about
        // 2 and 3, even though it has committed up to 3 in its own log.
        let resp = node
            .handle_append_entries(append(2, (1, 1), &[], 3))
            .await
            .unwrap();
        assert!(resp.success);
        assert_eq!(resp.match_index, 1);
        assert_eq!(node.status().await.unwrap().commit_index, 1);

        let resp = node
            .handle_append_entries(append(2, (1, 1), &[(2, 2), (3, 2)], 3))
            .await
            .unwrap();
        assert_eq!(resp.match_index, 3);
        assert_eq!(node.status().await.unwrap().commit_index, 3);

        node.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Peers that vote for the node, and store its entries up to an index.
    #[derive(Default)]
    struct LaggingPeers {
        stored_up_to: Arc<AtomicU64>,
        supported_level: AtomicU32,
    }

    impl ClusterTransport for LaggingPeers {
        fn request_vote(
            &self,
            target: u64,
            req: RequestVoteReq,
        ) -> BoxFuture<'_, Result<RequestVoteResp, ClusterError>> {
            Box::pin(async move {
                Ok(RequestVoteResp {
                    from: target,
                    term: req.term,
                    vote_granted: true,
                })
            })
        }

        fn append_entries(
            &self,
            target: u64,
            req: AppendEntriesReq,
        ) -> BoxFuture<'_, Result<AppendEntriesResp, ClusterError>> {
            let sent = req.entries.last().map_or(req.prev_log_index, |e| e.index);
            let match_index = sent.min(self.stored_up_to.load(Ordering::Relaxed));
            let supported_level = self.supported_level.load(Ordering::Relaxed);
            Box::pin(async move {
                Ok(AppendEntriesResp {
                    from: target,
                    term: req.term,
                    success: true,
                    match_index,
                    conflict_index: None,
                    conflict_term: None,
                    round_id: req.round_id,
                    supported_level,
                })
            })
        }

        fn install_snapshot(
            &self,
            _target: u64,
            _req: InstallSnapshotReq,
        ) -> BoxFuture<'_, Result<InstallSnapshotResp, ClusterError>> {
            Box::pin(async { Err(ClusterError::Shutdown) })
        }
    }

    #[tokio::test]
    async fn a_new_leader_does_not_read_before_it_knows_what_is_committed() {
        let dir = std::env::temp_dir().join(format!("cip-raft-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let stored_up_to = Arc::new(std::sync::atomic::AtomicU64::new(3));
        let transport = Arc::new(LaggingPeers {
            stored_up_to: Arc::clone(&stored_up_to),
            ..LaggingPeers::default()
        });
        let config = RaftConfig::with_defaults(2, vec![1, 3], dir.clone());
        let node = RaftNode::spawn(config, transport).unwrap();
        // The old leader may have committed these, but had not said so.
        node.handle_append_entries(append(1, (0, 0), &[(1, 1), (2, 1), (3, 1)], 0))
            .await
            .unwrap();
        while node.status().await.unwrap().role != Role::Leader {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let read = node.read_state_machine();
        tokio::pin!(read);
        let early = tokio::time::timeout(Duration::from_millis(300), &mut read).await;
        assert!(early.is_err(), "read without the entries of the old term");

        stored_up_to.store(u64::MAX, Ordering::Relaxed);
        let late = tokio::time::timeout(Duration::from_secs(20), read).await;
        assert!(late.unwrap().is_ok());
        assert!(node.status().await.unwrap().last_applied >= 4);
        node.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn submit_jobs(indices: std::ops::RangeInclusive<u64>) -> Vec<LogEntry> {
        indices
            .map(|index| LogEntry {
                index,
                term: 1,
                request: ClientRequest {
                    client_id: String::new(),
                    request_id: 0,
                    command: ClusterCommand::SubmitScanJob {
                        paths: vec![format!("job-{index}")],
                        max_attempts: 1,
                    },
                },
            })
            .collect()
    }

    #[tokio::test]
    async fn a_late_snapshot_does_not_roll_back_applied_entries() {
        let dir = std::env::temp_dir().join(format!("cip-raft-late-snap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut config = RaftConfig::with_defaults(2, vec![1, 3], dir.clone());
        // Keep the node a follower for the whole test.
        config.election_timeout_min_ms = 60_000;
        config.election_timeout_max_ms = 120_000;
        config.snapshot_threshold = 12;
        let node = RaftNode::spawn(config, Arc::new(NoTransport)).unwrap();

        let mut req = append(1, (0, 0), &[], 10);
        req.entries = submit_jobs(1..=10);
        node.handle_append_entries(req).await.unwrap();

        // The leader sent this before it learned that the node had the entries.
        let mut old_state = ClusterStateMachine::new();
        for entry in submit_jobs(1..=5) {
            old_state.apply_client_request(entry.request);
        }
        let late = node
            .handle_install_snapshot(InstallSnapshotReq {
                term: 1,
                leader_id: 1,
                last_included_index: 5,
                last_included_term: 1,
                state_bytes: StateBytes::Text(serde_json::to_vec(&old_state).unwrap()),
            })
            .await
            .unwrap();
        let after_late = node.status().await.unwrap();

        // Enough entries for the node to write a snapshot of its own.
        let mut req = append(1, (10, 1), &[], 17);
        req.entries = submit_jobs(11..=17);
        node.handle_append_entries(req).await.unwrap();
        wait_for_shape(&node, (17, 0)).await;
        stop(node).await;

        let (_, recovered) = Wal::open(&dir).unwrap();
        let persisted: ClusterStateMachine =
            serde_json::from_slice(recovered.snapshot.unwrap().state_bytes.as_slice()).unwrap();
        assert_eq!(persisted.jobs.len(), 17, "applied jobs were lost");

        // The leader continues after this index instead of sending a snapshot again.
        assert_eq!(late.installed_index, 10);
        assert_eq!(
            (
                after_late.commit_index,
                after_late.last_applied,
                after_late.snapshot_index,
                after_late.log_len
            ),
            (10, 10, 0, 10)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn only_a_node_without_a_leader_supports_a_new_election() {
        let dir = tempfile::tempdir().unwrap();
        let node = spawn_follower(dir.path(), 1_000);
        let ask = |term, last_log| RequestVoteReq {
            pre_vote: true,
            ..vote(term, 3, last_log)
        };
        // It has no leader yet. The question changes nothing, however often it is asked.
        for _ in 0..2 {
            let resp = node.handle_request_vote(ask(1, (0, 0))).await.unwrap();
            assert_eq!((resp.vote_granted, resp.term), (true, 0));
        }
        let mut other = vote(1, 1, (0, 0));
        assert!(
            node.handle_request_vote(other.clone())
                .await
                .unwrap()
                .vote_granted
        );
        let resp = node.handle_request_vote(ask(1, (0, 0))).await.unwrap();
        assert_eq!((resp.vote_granted, resp.term), (false, 1));

        let entries = append(1, (0, 0), &[(1, 1)], 1);
        assert!(node.handle_append_entries(entries).await.unwrap().success);
        let resp = node.handle_request_vote(ask(9, (5, 1))).await.unwrap();
        assert_eq!((resp.vote_granted, resp.term), (false, 1));
        assert_eq!(node.status().await.unwrap().current_term, 1);
        // An election that really takes place is another matter.
        (other.term, other.last_log_index, other.last_log_term) = (2, 1, 1);
        assert!(node.handle_request_vote(other).await.unwrap().vote_granted);
        stop(node).await;
    }

    #[test]
    fn older_nodes_can_read_votes() {
        let json = serde_json::to_value(vote(1, 3, (0, 0))).unwrap();
        assert!(json.get("pre_vote").is_none());
        let read: RequestVoteReq = serde_json::from_value(json).unwrap();
        assert!(!read.pre_vote);
    }

    /// A follower that never starts an election by itself.
    fn spawn_follower(dir: &std::path::Path, snapshot_threshold: usize) -> RaftHandle {
        let mut config = RaftConfig::with_defaults(2, vec![1, 3], dir.to_path_buf());
        config.election_timeout_min_ms = 60_000;
        config.election_timeout_max_ms = 120_000;
        config.snapshot_threshold = snapshot_threshold;
        RaftNode::spawn(config, Arc::new(NoTransport)).unwrap()
    }

    fn install(term: u64, last_included: (u64, u64)) -> InstallSnapshotReq {
        let mut state = ClusterStateMachine::new();
        state.feature_level = Some(FeatureLevel::V1);
        for entry in submit_jobs(1..=last_included.0) {
            state.apply_client_request(entry.request);
        }
        InstallSnapshotReq {
            term,
            leader_id: 1,
            last_included_index: last_included.0,
            last_included_term: last_included.1,
            state_bytes: StateBytes::Text(serde_json::to_vec(&state).unwrap()),
        }
    }

    fn vote(term: u64, candidate_id: u64, last_log: (u64, u64)) -> RequestVoteReq {
        RequestVoteReq {
            term,
            candidate_id,
            last_log_index: last_log.0,
            last_log_term: last_log.1,
            pre_vote: false,
        }
    }

    /// (snapshot_index, log_len)
    async fn log_shape(node: &RaftHandle) -> (u64, usize) {
        let status = node.status().await.unwrap();
        (status.snapshot_index, status.log_len)
    }

    /// Compaction ends some time after the commit that started it.
    async fn wait_for_shape(node: &RaftHandle, expected: (u64, usize)) {
        let start = Instant::now();
        loop {
            let shape = log_shape(node).await;
            if shape == expected {
                return;
            }
            assert!(start.elapsed() < Duration::from_secs(20), "{shape:?}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Returns when the node no longer writes to its files.
    async fn stop(node: RaftHandle) {
        node.shutdown();
        while node.status().await.is_ok() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_node_takes_part_in_the_cluster_while_it_compacts() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("slow-snapshot");
        std::fs::write(&marker, "").unwrap();
        let node = spawn_follower(dir.path(), 5);
        let start = Instant::now();
        let mut req = append(1, (0, 0), &[], 5);
        req.entries = submit_jobs(1..=7);
        node.handle_append_entries(req).await.unwrap();

        // A heartbeat, a newer term, a vote in it, and a leader that replaces 7 and adds 8.
        let resp = node.handle_append_entries(append(1, (7, 1), &[], 5)).await;
        assert!(resp.unwrap().success);
        let resp = node.handle_request_vote(vote(3, 3, (9, 1))).await.unwrap();
        assert!(resp.vote_granted);
        let newer = append(3, (6, 1), &[(7, 3), (8, 3)], 6);
        let resp = node.handle_append_entries(newer).await.unwrap();
        assert_eq!((resp.success, resp.match_index), (true, 8));
        // Both would write the same file, so the leader has to send this again.
        let resp = node.handle_install_snapshot(install(3, (20, 3))).await;
        assert_eq!(resp.unwrap().installed_index, 0);
        let status = node.status().await.unwrap();
        assert_eq!((status.snapshot_index, status.last_applied), (0, 6));
        assert!(start.elapsed() < Duration::from_secs(8), "it was blocked");

        std::fs::remove_file(&marker).unwrap();
        wait_for_shape(&node, (5, 3)).await;
        let failures = &node.metrics.snapshot_failures_total;
        assert_eq!(failures.load(Ordering::Relaxed), 0);
        stop(node).await;
        let (_, recovered) = Wal::open(dir.path()).unwrap();
        assert_eq!((recovered.current_term, recovered.voted_for), (3, Some(3)));
        let log: Vec<_> = (recovered.entries.iter())
            .map(|e| (e.index, e.term))
            .collect();
        assert_eq!(log, [(6, 1), (7, 3), (8, 3)]);
        let state: ClusterStateMachine =
            serde_json::from_slice(recovered.snapshot.unwrap().state_bytes.as_slice()).unwrap();
        assert_eq!(state.jobs.len(), 5);

        let node = spawn_follower(dir.path(), 5);
        let resp = node.handle_install_snapshot(install(3, (20, 3))).await;
        assert_eq!(resp.unwrap().installed_index, 20);
        stop(node).await;
    }

    #[tokio::test]
    async fn a_snapshot_keeps_only_a_log_tail_that_continues_it() {
        let dir = tempfile::tempdir().unwrap();
        let node = spawn_follower(dir.path(), 0);
        let mut req = append(1, (0, 0), &[], 2);
        req.entries = submit_jobs(1..=8);
        node.handle_append_entries(req).await.unwrap();

        // Entry 5 has the term of the snapshot, so 6 to 8 may be kept.
        let resp = node.handle_install_snapshot(install(1, (5, 1))).await;
        assert_eq!(resp.unwrap().installed_index, 5);
        assert_eq!(log_shape(&node).await, (5, 3));

        // Entry 7 was replaced in term 2, so 8 is a leftover too.
        let resp = node.handle_install_snapshot(install(3, (7, 2))).await;
        assert_eq!(resp.unwrap().installed_index, 7);
        assert_eq!(log_shape(&node).await, (7, 0));
        let (_, recovered) = Wal::open(dir.path()).unwrap();
        assert!(recovered.entries.is_empty());

        // This candidate lacks entry 7 of term 2, which is committed.
        let resp = node.handle_request_vote(vote(4, 3, (9, 1))).await.unwrap();
        assert!(!resp.vote_granted);
        node.shutdown();
    }

    #[tokio::test]
    async fn a_failed_snapshot_install_changes_nothing() {
        for step in ["snapshot.tmp", "wal.tmp", "snapshot.bin", "wal.log"] {
            let dir = tempfile::tempdir().unwrap();
            let blocked = dir.path().join(step);
            let aside = dir.path().join("aside");
            let node = spawn_follower(dir.path(), 0);
            let mut req = append(1, (0, 0), &[], 2);
            req.entries = submit_jobs(1..=8);
            node.handle_append_entries(req).await.unwrap();

            // A directory with content can be neither opened nor replaced.
            if blocked.exists() {
                std::fs::rename(&blocked, &aside).unwrap();
            }
            std::fs::create_dir_all(blocked.join("content")).unwrap();
            let resp = node.handle_install_snapshot(install(3, (5, 2))).await;
            assert!(resp.unwrap().installed_index <= 2, "{step}");
            assert_eq!(log_shape(&node).await, (0, 8), "{step}");
            assert_eq!(node.status().await.unwrap().last_applied, 2, "{step}");
            std::fs::remove_dir_all(&blocked).unwrap();
            if aside.exists() {
                std::fs::rename(&aside, &blocked).unwrap();
            }
            node.shutdown();

            // After a crash at this step, the node has either the old state or the
            // snapshot without the entries that contradict it.
            let node = spawn_follower(dir.path(), 0);
            let shape = log_shape(&node).await;
            let expected = if step == "wal.log" { (5, 0) } else { (0, 8) };
            assert_eq!(shape, expected, "{step}");

            let resp = node.handle_install_snapshot(install(3, (5, 2))).await;
            assert_eq!(resp.unwrap().installed_index, 5, "{step}");
            let resp = node
                .handle_append_entries(append(3, (5, 2), &[(6, 3)], 6))
                .await
                .unwrap();
            assert_eq!((resp.success, resp.match_index), (true, 6), "{step}");
            node.shutdown();
            let node = spawn_follower(dir.path(), 0);
            assert_eq!(log_shape(&node).await, (5, 1), "{step}");
            node.shutdown();
        }
    }

    #[tokio::test]
    async fn an_unreadable_snapshot_is_refused_and_counted() {
        let dir = tempfile::tempdir().unwrap();
        let node = spawn_follower(dir.path(), 0);
        let mut req = install(1, (5, 1));
        req.state_bytes = StateBytes::Text(b"not a state".to_vec());
        let resp = node.handle_install_snapshot(req).await.unwrap();
        assert_eq!(resp.installed_index, 0);
        assert_eq!(log_shape(&node).await, (0, 0));
        assert!(!Wal::snapshot_path(dir.path()).exists());
        let failures = &node.metrics.snapshot_failures_total;
        assert_eq!(failures.load(Ordering::Relaxed), 1);
        node.shutdown();
    }

    #[tokio::test]
    async fn a_failed_compaction_changes_nothing_and_is_counted() {
        for step in ["snapshot.tmp", "wal.tmp", "snapshot.bin", "wal.log"] {
            let dir = tempfile::tempdir().unwrap();
            let blocked = dir.path().join(step);
            let aside = dir.path().join("aside");
            let node = spawn_follower(dir.path(), 5);
            if blocked.exists() {
                std::fs::rename(&blocked, &aside).unwrap();
            }
            std::fs::create_dir_all(blocked.join("content")).unwrap();
            let mut req = append(1, (0, 0), &[], 5);
            req.entries = submit_jobs(1..=6);
            node.handle_append_entries(req).await.unwrap();
            let failures = &node.metrics.snapshot_failures_total;
            let start = Instant::now();
            while failures.load(Ordering::Relaxed) == 0 {
                assert!(start.elapsed() < Duration::from_secs(20), "{step}");
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            assert_eq!(log_shape(&node).await, (0, 6), "{step}");
            assert_eq!(failures.load(Ordering::Relaxed), 1, "{step}");
            std::fs::remove_dir_all(&blocked).unwrap();
            if aside.exists() {
                std::fs::rename(&aside, &blocked).unwrap();
            }

            // Entry 7 lands in the WAL that the failed compaction left in place.
            let mut req = append(1, (6, 1), &[], 5);
            req.entries = submit_jobs(7..=7);
            node.handle_append_entries(req).await.unwrap();
            stop(node).await;
            let node = spawn_follower(dir.path(), 5);
            let (snapshot_index, log_len) = log_shape(&node).await;
            assert_eq!(snapshot_index + log_len as u64, 7, "{step}");
            node.handle_append_entries(append(1, (7, 1), &[(8, 1)], 8))
                .await
                .unwrap();
            assert_eq!(node.status().await.unwrap().last_applied, 8, "{step}");
            stop(node).await;
        }
    }

    #[tokio::test]
    async fn a_failing_compaction_is_not_tried_at_every_commit() {
        let dir = tempfile::tempdir().unwrap();
        let node = spawn_follower(dir.path(), 5);
        let blocked = dir.path().join("snapshot.tmp");
        std::fs::create_dir_all(blocked.join("content")).unwrap();
        let commit = |index: u64| {
            let mut req = append(1, (index - 1, u64::from(index > 1)), &[], index);
            req.entries = submit_jobs(index..=index);
            node.handle_append_entries(req)
        };
        let failures = || node.metrics.snapshot_failures_total.load(Ordering::Relaxed);
        let start = std::time::Instant::now();
        for index in 1..=30 {
            commit(index).await.unwrap();
        }
        // Every failure is followed by a wait of a second.
        let at_most = 1 + start.elapsed().as_secs();
        assert!((1..=at_most).contains(&failures()), "{}", failures());
        assert_eq!(log_shape(&node).await, (0, 30));

        std::fs::remove_dir_all(&blocked).unwrap();
        tokio::time::sleep(Duration::from_millis(2100)).await;
        commit(31).await.unwrap();
        wait_for_shape(&node, (31, 0)).await;
        node.shutdown();
    }

    #[tokio::test]
    async fn a_vote_that_is_not_durable_is_not_granted() {
        for fault in ["fail-write", "fail-sync"] {
            let dir = tempfile::tempdir().unwrap();
            let marker = dir.path().join(fault);
            let node = spawn_follower(dir.path(), 0);

            // Neither the new term nor the vote can be stored.
            std::fs::write(&marker, "").unwrap();
            let resp = node.handle_request_vote(vote(5, 1, (0, 0))).await.unwrap();
            assert_eq!((resp.vote_granted, resp.term), (false, 0), "{fault}");
            assert!(node.metrics.wal_failures_total.load(Ordering::Relaxed) > 0);

            // The term is stored, but the vote is not.
            std::fs::remove_file(&marker).unwrap();
            node.handle_append_entries(append(5, (0, 0), &[], 0))
                .await
                .unwrap();
            std::fs::write(&marker, "").unwrap();
            let resp = node.handle_request_vote(vote(5, 1, (0, 0))).await.unwrap();
            assert_eq!((resp.vote_granted, resp.term), (false, 5), "{fault}");

            // The refused vote binds nobody, and a granted one survives a restart.
            std::fs::remove_file(&marker).unwrap();
            let resp = node.handle_request_vote(vote(5, 3, (0, 0))).await.unwrap();
            assert!(resp.vote_granted, "{fault}");
            node.shutdown();
            let node = spawn_follower(dir.path(), 0);
            let resp = node.handle_request_vote(vote(5, 1, (0, 0))).await.unwrap();
            assert_eq!((resp.vote_granted, resp.term), (false, 5), "{fault}");
            node.shutdown();
        }
    }

    #[tokio::test]
    async fn a_follower_acknowledges_only_durable_terms_and_entries() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("fail-write");
        let node = spawn_follower(dir.path(), 0);
        node.handle_append_entries(append(1, (0, 0), &[(1, 1), (2, 1), (3, 1)], 1))
            .await
            .unwrap();

        std::fs::write(&marker, "").unwrap();
        let newer = append(2, (1, 1), &[(2, 2)], 2);
        let resp = node.handle_append_entries(newer.clone()).await.unwrap();
        assert_eq!((resp.success, resp.term), (false, 1));
        let resp = node.handle_install_snapshot(install(2, (3, 2))).await;
        assert_eq!(resp.unwrap().term, 1);
        assert_eq!(log_shape(&node).await, (0, 3));

        // In a durable term, only what could be stored is acknowledged.
        std::fs::remove_file(&marker).unwrap();
        node.handle_append_entries(append(2, (1, 1), &[], 1))
            .await
            .unwrap();
        std::fs::write(&marker, "").unwrap();
        let resp = node.handle_append_entries(newer.clone()).await.unwrap();
        assert_eq!((resp.term, resp.match_index), (2, 1));
        let status = node.status().await.unwrap();
        assert_eq!((status.commit_index, status.log_len), (1, 3));

        std::fs::remove_file(&marker).unwrap();
        let resp = node.handle_append_entries(newer).await.unwrap();
        assert_eq!((resp.success, resp.match_index), (true, 2));
        node.shutdown();
        let (_, recovered) = Wal::open(dir.path()).unwrap();
        let log: Vec<_> = recovered
            .entries
            .iter()
            .map(|e| (e.index, e.term))
            .collect();
        assert_eq!(log, [(1, 1), (2, 2)]);
    }

    #[tokio::test]
    async fn an_election_waits_until_the_vote_for_itself_is_durable() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("fail-write");
        std::fs::write(&marker, "").unwrap();
        // The peers would elect it at once.
        let transport = Arc::new(LaggingPeers {
            stored_up_to: Arc::new(AtomicU64::new(u64::MAX)),
            ..LaggingPeers::default()
        });
        let mut config = RaftConfig::with_defaults(2, vec![1, 3], dir.path().to_path_buf());
        config.election_timeout_min_ms = 20;
        config.election_timeout_max_ms = 40;
        let node = RaftNode::spawn(config, transport).unwrap();

        // It tries again and again.
        let wait = async {
            while node.metrics.wal_failures_total.load(Ordering::Relaxed) < 3 {
                let status = node.status().await.unwrap();
                assert_eq!((status.role, status.current_term), (Role::Follower, 0));
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(20), wait)
            .await
            .unwrap();

        std::fs::remove_file(&marker).unwrap();
        let wait = async {
            while node.status().await.unwrap().role != Role::Leader {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(20), wait)
            .await
            .unwrap();

        // A leader that cannot store entries leaves the job to its peers.
        std::fs::write(&marker, "").unwrap();
        let request = submit_jobs(1..=1).remove(0).request;
        let err = node.propose(request).await.unwrap_err();
        assert!(matches!(err, ClusterError::Io(_)), "{err}");
        let status = node.status().await.unwrap();
        assert_eq!((status.role, status.leader_id), (Role::Follower, None));
        node.shutdown();
    }

    fn cluster_config(id: u64, dir: &std::path::Path) -> RaftConfig {
        let peers = (1..=3).filter(|p| *p != id).collect();
        let mut config = RaftConfig::with_defaults(id, peers, dir.join(id.to_string()));
        config.election_timeout_min_ms = 60_000;
        config.election_timeout_max_ms = 120_000;
        config
    }

    fn start(config: &RaftConfig) -> Result<RaftHandle, ClusterError> {
        RaftNode::spawn(config.clone(), Arc::new(NoTransport))
    }

    async fn level(node: &RaftHandle) -> Option<u32> {
        node.status().await.unwrap().feature_level
    }

    fn save_state(dir: &std::path::Path, state_bytes: StateBytes) {
        let snap = SnapshotFile {
            last_included_index: 1,
            last_included_term: 1,
            state_bytes,
        };
        let (mut wal, _) = Wal::open(dir).unwrap();
        wal.save_snapshot_and_compact(&snap, &[], (1, None))
            .unwrap();
    }

    /// The state as versions without levels write it.
    fn state_without_level() -> Vec<u8> {
        let mut state = serde_json::to_value(ClusterStateMachine::new()).unwrap();
        state.as_object_mut().unwrap().remove("feature_level");
        serde_json::to_vec(&state).unwrap()
    }

    #[tokio::test]
    async fn a_node_starts_at_the_level_that_its_data_or_the_operator_names() {
        let text = || StateBytes::Text(state_without_level());
        let numbers = || StateBytes::Numbers(state_without_level());
        let (v0, v1) = (Some(FeatureLevel::V0), Some(FeatureLevel::V1));
        // The snapshot, the start level, and the level or `Err` if the node must not start.
        for (snapshot, declared, expected) in [
            (None, None, Ok(None)),
            (None, v0, Ok(Some(0))),
            // Only the second release writes this, so nothing has to be set after it.
            (Some(text()), None, Ok(Some(1))),
            (Some(text()), v1, Ok(Some(1))),
            (Some(text()), v0, Err(())),
            // Either release may have applied what came after this.
            (Some(numbers()), None, Err(())),
            (Some(numbers()), v0, Ok(Some(0))),
            (Some(numbers()), v1, Ok(Some(1))),
        ] {
            let case = format!("{snapshot:?} {declared:?}");
            let dir = tempfile::tempdir().unwrap();
            let mut config = cluster_config(2, dir.path());
            if let Some(snapshot) = snapshot {
                save_state(&config.data_dir, snapshot);
            }
            config.start_level = declared;
            let node = start(&config);
            assert_eq!(node.is_err(), expected.is_err(), "{case}");
            let (Ok(node), Ok(expected)) = (node, expected) else {
                continue;
            };
            assert_eq!(level(&node).await, expected, "{case}");
            node.shutdown();

            // It is remembered, and nobody can change it by mistake.
            config.start_level = None;
            let node = start(&config).unwrap();
            assert_eq!(level(&node).await, expected, "{case}");
            node.shutdown();
            if let Some(expected) = expected {
                config.start_level = Some(FeatureLevel::try_from(1 - expected).unwrap());
                assert!(start(&config).is_err(), "{case}");
            }
        }

        // The log of an older version does not tell either, except to a node on its own.
        let dir = tempfile::tempdir().unwrap();
        let mut config = cluster_config(2, dir.path());
        let (mut wal, _) = Wal::open(&config.data_dir).unwrap();
        wal.append(&WalRecord::AppendEntry(submit_jobs(1..=1).remove(0)))
            .unwrap();
        drop(wal);
        assert!(start(&config).is_err());
        config.peers.clear();
        assert_eq!(level(&start(&config).unwrap()).await, Some(1));
    }

    #[tokio::test]
    async fn a_node_without_data_takes_the_level_from_its_leader() {
        for base in [FeatureLevel::V0, FeatureLevel::V1] {
            let dir = tempfile::tempdir().unwrap();
            let config = cluster_config(2, dir.path());
            let node = start(&config).unwrap();

            // An older leader does not name it. Without entries that does not matter.
            let mut req = append(1, (0, 0), &[(1, 1)], 1);
            req.base_level = None;
            let resp = node.handle_append_entries(req.clone()).await.unwrap();
            assert_eq!((resp.match_index, level(&node).await), (0, None));
            let mut snapshot = install(1, (5, 1));
            snapshot.state_bytes = StateBytes::Numbers(state_without_level());
            let resp = node.handle_install_snapshot(snapshot).await.unwrap();
            assert_eq!(resp.installed_index, 0);
            assert_eq!(log_shape(&node).await, (0, 0));

            req.base_level = Some(base);
            let resp = node.handle_append_entries(req).await.unwrap();
            assert_eq!(resp.match_index, 1);
            assert_eq!(level(&node).await, Some(base.into()));
            node.shutdown();
            let node = start(&config).unwrap();
            assert_eq!(level(&node).await, Some(base.into()));
            node.shutdown();
        }
    }

    #[tokio::test]
    async fn at_level_0_the_first_release_can_read_what_is_stored() {
        #[derive(Deserialize)]
        struct OldSnapshotFile {
            last_included_index: u64,
            state_bytes: Vec<u8>,
        }
        let dir = tempfile::tempdir().unwrap();
        let mut config = cluster_config(2, dir.path());
        config.start_level = Some(FeatureLevel::V0);
        config.snapshot_threshold = 3;
        let node = start(&config).unwrap();
        let read = || {
            let bytes = std::fs::read(Wal::snapshot_path(&config.data_dir)).unwrap();
            serde_json::from_slice::<OldSnapshotFile>(&bytes[12..])
        };
        let mut req = append(1, (0, 0), &[], 3);
        req.entries = submit_jobs(1..=3);
        node.handle_append_entries(req).await.unwrap();
        wait_for_shape(&node, (3, 0)).await;
        let old = read().unwrap();
        assert_eq!(old.last_included_index, 3);
        assert!(serde_json::from_slice::<ClusterStateMachine>(&old.state_bytes).is_ok());

        // Afterwards it must not be able to, because it would apply other rules.
        let mut req = append(1, (3, 1), &[(4, 1), (5, 1), (6, 1)], 6);
        req.entries[0].request.command = ClusterCommand::SetFeatureLevel(FeatureLevel::V1);
        node.handle_append_entries(req).await.unwrap();
        wait_for_shape(&node, (6, 0)).await;
        assert!(read().is_err());
        stop(node).await;
        config.start_level = None;
        let node = start(&config).unwrap();
        assert_eq!(level(&node).await, Some(1));
        node.shutdown();
    }

    #[tokio::test]
    async fn a_node_at_another_level_than_its_leader_does_not_agree_to_a_new_one() {
        let dir = tempfile::tempdir().unwrap();
        let node = start(&cluster_config(2, dir.path())).unwrap();
        let mut req = append(1, (0, 0), &[(1, 1)], 1);
        let latest = u32::from(FeatureLevel::LATEST);
        // Not known to be wrong before the node has applied what the leader has.
        for (commit, leader_level, supported) in
            [(1, 1, latest), (1, 0, 0), (2, 0, 0), (1, 1, latest)]
        {
            req.leader_commit = commit;
            req.commit_level = Some(leader_level);
            let resp = node.handle_append_entries(req.clone()).await.unwrap();
            assert_eq!(resp.supported_level, supported);
        }
        let failures = &node.metrics.feature_level_failures_total;
        assert_eq!(failures.load(Ordering::Relaxed), 1);
        node.shutdown();
    }

    #[tokio::test]
    async fn at_level_0_a_leader_refuses_what_older_nodes_cannot_read() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = RaftConfig::with_defaults(1, Vec::new(), dir.path().to_path_buf());
        config.start_level = Some(FeatureLevel::V0);
        config.hold_level = true;
        let submit = |bytes: usize| {
            let mut request = submit_jobs(1..=1).remove(0).request;
            request.command = ClusterCommand::SubmitScanJob {
                paths: vec!["p".repeat(bytes)],
                max_attempts: 1,
            };
            request
        };
        let node = start(&config).unwrap();
        while node.status().await.unwrap().role != Role::Leader {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(level(&node).await, Some(0));
        // Two of them are more than a frame, which is no reason to refuse them.
        assert!(node.propose(submit(MAX_WIRE_FRAME_BYTES / 2)).await.is_ok());
        let err = node.propose(submit(MAX_WIRE_FRAME_BYTES)).await;
        assert!(matches!(err, Err(ClusterError::Config(_))), "{err:?}");
        // Nor may a client raise the level: it does not know who supports it.
        let mut request = submit(1);
        request.command = ClusterCommand::SetFeatureLevel(FeatureLevel::V1);
        let err = node.propose(request).await;
        assert!(matches!(err, Err(ClusterError::Config(_))), "{err:?}");
        assert_eq!(level(&node).await, Some(0));
        node.shutdown();

        config.hold_level = false;
        let node = start(&config).unwrap();
        while level(&node).await != Some(u32::from(FeatureLevel::LATEST)) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        node.shutdown();
    }

    #[tokio::test]
    async fn the_level_rises_as_far_as_every_peer_supports() {
        for start_level in [None, Some(FeatureLevel::V0)] {
            let dir = tempfile::tempdir().unwrap();
            let transport = Arc::new(LaggingPeers {
                stored_up_to: Arc::new(AtomicU64::new(u64::MAX)),
                supported_level: AtomicU32::new(1),
            });
            let mut config = RaftConfig::with_defaults(2, vec![1, 3], dir.path().to_path_buf());
            config.start_level = start_level;
            let node = RaftNode::spawn(config, Arc::clone(&transport) as _).unwrap();
            let start = Instant::now();
            while level(&node).await != Some(1) {
                assert!(start.elapsed() < Duration::from_secs(20));
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // The previous release could not read the entry for more.
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(level(&node).await, Some(1));
            transport.supported_level.store(2, Ordering::Relaxed);
            while level(&node).await != Some(2) {
                assert!(start.elapsed() < Duration::from_secs(20));
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            node.shutdown();
        }
    }

    #[tokio::test]
    async fn the_clock_of_the_leader_ends_leases() {
        for level_2 in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut config = RaftConfig::with_defaults(1, Vec::new(), dir.path().to_path_buf());
            config.hold_level = !level_2;
            let node = start(&config).unwrap();
            while node.status().await.unwrap().role != Role::Leader {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            node.propose(submit_jobs(1..=1).remove(0).request)
                .await
                .unwrap();
            // The clock of the first worker is far behind, and that of the second far ahead.
            let mut got_job = Vec::new();
            for (worker, now_ms) in [("slow", 1000), ("fast", u64::MAX / 2)] {
                let command = ClusterCommand::AcquireScanJob {
                    worker_id: worker.to_string(),
                    now_ms,
                    lease_ttl_ms: 60_000,
                };
                let request = ClientRequest {
                    client_id: worker.to_string(),
                    request_id: 1,
                    command,
                };
                let outcome = node.propose(request).await.unwrap();
                got_job.push(matches!(
                    outcome,
                    CommandOutcome::JobAcquired { job: Some(_) }
                ));
            }
            let jobs = node.read_jobs().await.unwrap();
            let is_leased = matches!(jobs[&1].status, JobStatus::Leased { .. });
            assert_eq!((got_job[0], is_leased), (true, level_2));
            node.shutdown();
        }
    }

    #[tokio::test]
    async fn a_request_that_another_leader_may_commit_has_an_unknown_outcome() {
        let dir = tempfile::tempdir().unwrap();
        let transport = Arc::new(LaggingPeers::default());
        let config = RaftConfig::with_defaults(2, vec![1, 3], dir.path().to_path_buf());
        let node = RaftNode::spawn(config, transport).unwrap();
        while node.status().await.unwrap().role != Role::Leader {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let request = submit_jobs(1..=1).remove(0).request;
        let proposal = tokio::spawn({
            let (node, request) = (node.clone(), request.clone());
            async move { node.propose(request).await }
        });
        while node.status().await.unwrap().log_len < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let term = node.status().await.unwrap().current_term;
        node.handle_append_entries(append(term + 1, (0, 0), &[], 0))
            .await
            .unwrap();
        let err = proposal.await.unwrap();
        assert!(
            matches!(err, Err(ClusterError::OutcomeUnknown(_))),
            "{err:?}"
        );
        // A follower does not even store the request, so this is a definite refusal.
        let err = node.propose(request).await;
        assert!(
            matches!(err, Err(ClusterError::NotLeader { .. })),
            "{err:?}"
        );
        node.shutdown();
    }

    /// Peers that take large entries only when the test lets them.
    #[derive(Default)]
    struct SlowPeers {
        may_answer: tokio::sync::Notify,
        heartbeats: AtomicU64,
        appends: AtomicU64,
    }

    impl ClusterTransport for SlowPeers {
        fn request_vote(
            &self,
            target: u64,
            req: RequestVoteReq,
        ) -> BoxFuture<'_, Result<RequestVoteResp, ClusterError>> {
            Box::pin(async move {
                Ok(RequestVoteResp {
                    from: target,
                    term: req.term,
                    vote_granted: true,
                })
            })
        }

        fn append_entries(
            &self,
            target: u64,
            req: AppendEntriesReq,
        ) -> BoxFuture<'_, Result<AppendEntriesResp, ClusterError>> {
            Box::pin(async move {
                if req.entries.is_empty() {
                    self.heartbeats.fetch_add(1, Ordering::Relaxed);
                } else if req.entries.iter().map(json_len).sum::<usize>() >= LARGE_APPEND_BYTES {
                    let answer = self.may_answer.notified();
                    self.appends.fetch_add(1, Ordering::Relaxed);
                    answer.await;
                }
                Ok(AppendEntriesResp {
                    from: target,
                    term: req.term,
                    success: true,
                    match_index: req.entries.last().map_or(req.prev_log_index, |e| e.index),
                    conflict_index: None,
                    conflict_term: None,
                    round_id: req.round_id,
                    supported_level: 0,
                })
            })
        }

        fn install_snapshot(
            &self,
            _target: u64,
            _req: InstallSnapshotReq,
        ) -> BoxFuture<'_, Result<InstallSnapshotResp, ClusterError>> {
            Box::pin(async { Err(ClusterError::Shutdown) })
        }
    }

    #[tokio::test]
    async fn a_large_entry_is_sent_once_while_heartbeats_go_on() {
        let dir = tempfile::tempdir().unwrap();
        let transport = Arc::new(SlowPeers::default());
        let config = RaftConfig::with_defaults(2, vec![1, 3], dir.path().to_path_buf());
        let interval = heartbeat_interval(&config);
        let node = RaftNode::spawn(config, Arc::clone(&transport) as _).unwrap();
        while node.status().await.unwrap().commit_index < 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let request = ClientRequest {
            client_id: String::new(),
            request_id: 0,
            command: ClusterCommand::SubmitScanJob {
                paths: vec!["x".repeat(LARGE_APPEND_BYTES)],
                max_attempts: 1,
            },
        };
        let proposal = tokio::spawn({
            let node = node.clone();
            async move { node.propose(request).await }
        });
        while transport.appends.load(Ordering::Relaxed) < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let before = transport.heartbeats.load(Ordering::Relaxed);
        while transport.heartbeats.load(Ordering::Relaxed) < before + 10 {
            tokio::time::sleep(interval).await;
        }
        assert_eq!(transport.appends.load(Ordering::Relaxed), 2, "one per peer");
        assert!(!proposal.is_finished());

        transport.may_answer.notify_waiters();
        let done = tokio::time::timeout(Duration::from_secs(20), proposal).await;
        assert!(done.unwrap().unwrap().is_ok());
        node.shutdown();
    }

    #[tokio::test]
    async fn heartbeats_go_on_while_the_leader_is_busy_until_it_steps_down() {
        let transport = Arc::new(SlowPeers::default());
        let (tx, rx) = watch::channel(Vec::new());
        let interval = Duration::from_millis(10);
        tokio::spawn(repeat_heartbeats(rx, Arc::clone(&transport) as _, interval));
        tx.send_replace(vec![Heartbeat {
            peer: 1,
            req: append(1, (0, 0), &[], 0),
        }]);
        let repeated = async {
            while transport.heartbeats.load(Ordering::Relaxed) < 3 {
                tokio::time::sleep(interval).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(20), repeated)
            .await
            .unwrap();

        tx.send_replace(Vec::new());
        tokio::time::sleep(interval * 5).await;
        let sent = transport.heartbeats.load(Ordering::Relaxed);
        tokio::time::sleep(interval * 10).await;
        assert_eq!(transport.heartbeats.load(Ordering::Relaxed), sent);
    }
}

#[cfg(test)]
#[path = "raft_replay.rs"]
mod raft_replay;
