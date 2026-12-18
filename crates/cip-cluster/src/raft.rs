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
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot, watch};

use crate::error::ClusterError;
use crate::metrics::ClusterMetrics;
use crate::state_machine::{
    ClientRequest, ClusterCommand, ClusterStateMachine, CommandOutcome, ScanJob,
};
use crate::wal::{LogEntry, SnapshotFile, Wal, WalRecord};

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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestVoteReq {
    pub term: u64,
    pub candidate_id: u64,
    pub last_log_index: u64,
    pub last_log_term: u64,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppendEntriesResp {
    pub from: u64,
    pub term: u64,
    pub success: bool,
    pub match_index: u64,
    pub conflict_index: Option<u64>,
    pub conflict_term: Option<u64>,
    pub round_id: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallSnapshotReq {
    pub term: u64,
    pub leader_id: u64,
    pub last_included_index: u64,
    pub last_included_term: u64,
    pub state_bytes: Vec<u8>,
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
    AppendResponse(AppendEntriesResp),
    SnapshotResponse(InstallSnapshotResp),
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
    /// Proposes a client request and waits until it is committed and applied.
    pub async fn propose(&self, request: ClientRequest) -> Result<CommandOutcome, ClusterError> {
        let start = Instant::now();
        self.metrics.proposals_total.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(NodeMsg::Propose { request, reply: tx })
            .await
            .map_err(|_| ClusterError::Shutdown)?;
        let res = rx.await.map_err(|_| ClusterError::Shutdown)?;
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

        if let Some(snap) = recovered.snapshot {
            state_machine = serde_json::from_slice(&snap.state_bytes)?;
            state_machine.twin.advance_id_counter();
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
            snapshot_index,
            snapshot_term,
            last_snapshot,
            log: entries,
            commit_index: snapshot_index,
            last_applied: snapshot_index,
            state_machine,
            next_index: HashMap::new(),
            match_index: HashMap::new(),
            pending_proposals: HashMap::new(),
            pending_reads: Vec::new(),
            hb_round: 1,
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

    snapshot_index: u64,
    snapshot_term: u64,
    last_snapshot: Option<SnapshotFile>,
    log: Vec<LogEntry>,

    commit_index: u64,
    last_applied: u64,
    state_machine: ClusterStateMachine,

    next_index: HashMap<u64, u64>,
    match_index: HashMap<u64, u64>,

    pending_proposals: HashMap<u64, oneshot::Sender<Result<CommandOutcome, ClusterError>>>,
    pending_reads: Vec<PendingRead>,
    hb_round: u64,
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

    fn persist_hard_state(&mut self) -> Result<(), ClusterError> {
        self.wal.append(&WalRecord::HardState {
            current_term: self.current_term,
            voted_for: self.voted_for,
        })?;
        self.metrics.wal_syncs_total.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn persist_entry(&mut self, entry: &LogEntry) -> Result<(), ClusterError> {
        self.wal.append(&WalRecord::AppendEntry(entry.clone()))?;
        self.metrics.wal_syncs_total.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn step_down(&mut self, new_term: u64, new_leader: Option<u64>) {
        let term_changed = new_term > self.current_term;
        if term_changed {
            self.current_term = new_term;
            self.voted_for = None;
            let _ = self.persist_hard_state();
        }
        if self.role == Role::Leader {
            let hint = new_leader.or(self.leader_id);
            for (_, tx) in self.pending_proposals.drain() {
                let _ = tx.send(Err(ClusterError::NotLeader { leader_hint: hint }));
            }
            for read in self.pending_reads.drain(..) {
                let _ = read
                    .reply
                    .send(Err(ClusterError::NotLeader { leader_hint: hint }));
            }
        }
        self.role = Role::Follower;
        self.votes_received.clear();
        if new_leader.is_some() {
            self.leader_id = new_leader;
        } else if term_changed {
            self.leader_id = None;
        }
    }

    fn start_election(&mut self) {
        self.current_term = self.current_term.saturating_add(1);
        self.role = Role::Candidate;
        self.voted_for = Some(self.config.node_id);
        self.leader_id = None;
        self.votes_received.clear();
        self.votes_received.insert(self.config.node_id);
        let _ = self.persist_hard_state();
        self.metrics
            .elections_started_total
            .fetch_add(1, Ordering::Relaxed);

        if self.votes_received.len() >= self.quorum() {
            self.become_leader();
            return;
        }

        let req = RequestVoteReq {
            term: self.current_term,
            candidate_id: self.config.node_id,
            last_log_index: self.last_log_index(),
            last_log_term: self.last_log_term(),
        };

        for &peer in &self.config.peers {
            let transport = Arc::clone(&self.transport);
            let tx = self.self_tx.clone();
            let req_clone = req.clone();
            tokio::spawn(async move {
                if let Ok(resp) = transport.request_vote(peer, req_clone).await {
                    let _ = tx.send(NodeMsg::VoteResponse(resp)).await;
                }
            });
        }
    }

    fn become_leader(&mut self) {
        self.role = Role::Leader;
        self.leader_id = Some(self.config.node_id);
        let next_idx = self.last_log_index().saturating_add(1);
        self.next_index.clear();
        self.match_index.clear();
        for &peer in &self.config.peers {
            self.next_index.insert(peer, next_idx);
            self.match_index.insert(peer, 0);
        }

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
        if self.persist_entry(&noop_entry).is_ok() {
            self.log.push(noop_entry);
            self.advance_commit_index();
            self.apply_committed();
        }
        self.broadcast_append_entries();
    }

    fn broadcast_append_entries(&mut self) {
        if self.role != Role::Leader {
            return;
        }
        self.hb_round = self.hb_round.saturating_add(1);
        let round_id = self.hb_round;

        for &peer in &self.config.peers {
            let next_idx = self.next_index.get(&peer).copied().unwrap_or(1);
            if next_idx <= self.snapshot_index {
                if let Some(snap) = &self.last_snapshot {
                    let req = InstallSnapshotReq {
                        term: self.current_term,
                        leader_id: self.config.node_id,
                        last_included_index: snap.last_included_index,
                        last_included_term: snap.last_included_term,
                        state_bytes: snap.state_bytes.clone(),
                    };
                    let transport = Arc::clone(&self.transport);
                    let tx = self.self_tx.clone();
                    tokio::spawn(async move {
                        if let Ok(resp) = transport.install_snapshot(peer, req).await {
                            let _ = tx.send(NodeMsg::SnapshotResponse(resp)).await;
                        }
                    });
                }
                continue;
            }

            let prev_log_index = next_idx.saturating_sub(1);
            let prev_log_term = self.term_at(prev_log_index).unwrap_or(0);
            let start_offset =
                usize::try_from(next_idx.saturating_sub(self.snapshot_index + 1)).unwrap_or(0);
            let entries: Vec<LogEntry> = self
                .log
                .get(start_offset..)
                .map(|s| s.iter().take(64).cloned().collect())
                .unwrap_or_default();

            let req = AppendEntriesReq {
                term: self.current_term,
                leader_id: self.config.node_id,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit: self.commit_index,
                round_id,
            };

            let transport = Arc::clone(&self.transport);
            let tx = self.self_tx.clone();
            tokio::spawn(async move {
                if let Ok(resp) = transport.append_entries(peer, req).await {
                    let _ = tx.send(NodeMsg::AppendResponse(resp)).await;
                }
            });
        }
    }

    fn handle_request_vote(&mut self, req: RequestVoteReq) -> (RequestVoteResp, bool) {
        let mut reset_timer = false;
        if req.term > self.current_term {
            self.step_down(req.term, None);
        }

        let vote_granted = if req.term < self.current_term {
            false
        } else {
            let can_vote = self.voted_for.is_none() || self.voted_for == Some(req.candidate_id);
            let my_last_term = self.last_log_term();
            let my_last_idx = self.last_log_index();
            let up_to_date = req.last_log_term > my_last_term
                || (req.last_log_term == my_last_term && req.last_log_index >= my_last_idx);
            if can_vote && up_to_date {
                self.voted_for = Some(req.candidate_id);
                let _ = self.persist_hard_state();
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
                },
                false,
            );
        }

        if req.term > self.current_term || self.role != Role::Follower {
            self.step_down(req.term, Some(req.leader_id));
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
                },
                true,
            );
        }

        for entry in req.entries {
            if entry.index <= self.snapshot_index {
                continue;
            }
            let offset = usize::try_from(entry.index.saturating_sub(self.snapshot_index + 1));
            if let Ok(idx) = offset {
                if let Some(existing) = self.log.get(idx) {
                    if existing.term == entry.term {
                        continue;
                    }
                    self.log.truncate(idx);
                    let _ = self.wal.append(&WalRecord::TruncateFrom(entry.index));
                }
                if self.persist_entry(&entry).is_ok() {
                    self.log.push(entry);
                }
            }
        }

        if req.leader_commit > self.commit_index {
            self.commit_index = req.leader_commit.min(self.last_log_index());
            self.apply_committed();
            self.maybe_compact_snapshot();
        }

        (
            AppendEntriesResp {
                from: self.config.node_id,
                term: self.current_term,
                success: true,
                match_index: self.last_log_index(),
                conflict_index: None,
                conflict_term: None,
                round_id: req.round_id,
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

        if resp.success {
            let current_match = self.match_index.get(&resp.from).copied().unwrap_or(0);
            if resp.match_index > current_match {
                self.match_index.insert(resp.from, resp.match_index);
            }
            let next = resp.match_index.saturating_add(1);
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
        } else {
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
            self.step_down(req.term, Some(req.leader_id));
        } else {
            self.leader_id = Some(req.leader_id);
        }

        if req.last_included_index <= self.snapshot_index {
            return (
                InstallSnapshotResp {
                    from: self.config.node_id,
                    term: self.current_term,
                    installed_index: self.snapshot_index,
                },
                true,
            );
        }

        if let Ok(restored) = serde_json::from_slice::<ClusterStateMachine>(&req.state_bytes) {
            restored.twin.advance_id_counter();
            let snap = SnapshotFile {
                last_included_index: req.last_included_index,
                last_included_term: req.last_included_term,
                state_bytes: req.state_bytes,
            };
            self.log.retain(|e| e.index > req.last_included_index);
            if self
                .wal
                .save_snapshot_and_compact(&snap, &self.log, (self.current_term, self.voted_for))
                .is_ok()
            {
                self.snapshot_index = req.last_included_index;
                self.snapshot_term = req.last_included_term;
                self.last_snapshot = Some(snap);
                self.state_machine = restored;
                if self.commit_index < self.snapshot_index {
                    self.commit_index = self.snapshot_index;
                }
                if self.last_applied < self.snapshot_index {
                    self.last_applied = self.snapshot_index;
                }
                self.metrics
                    .snapshots_taken_total
                    .fetch_add(1, Ordering::Relaxed);
            }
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

    fn handle_snapshot_response(&mut self, resp: InstallSnapshotResp) {
        if resp.term > self.current_term {
            self.step_down(resp.term, None);
            return;
        }
        if self.role != Role::Leader || resp.term != self.current_term {
            return;
        }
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
        if self.config.snapshot_threshold == 0 || self.log.len() < self.config.snapshot_threshold {
            return;
        }
        if self.last_applied <= self.snapshot_index {
            return;
        }
        let Some(applied_term) = self.term_at(self.last_applied) else {
            return;
        };
        let Ok(state_bytes) = serde_json::to_vec(&self.state_machine) else {
            return;
        };
        let snap = SnapshotFile {
            last_included_index: self.last_applied,
            last_included_term: applied_term,
            state_bytes,
        };
        let retained: Vec<LogEntry> = self
            .log
            .iter()
            .filter(|e| e.index > self.last_applied)
            .cloned()
            .collect();
        if self
            .wal
            .save_snapshot_and_compact(&snap, &retained, (self.current_term, self.voted_for))
            .is_ok()
        {
            self.snapshot_index = snap.last_included_index;
            self.snapshot_term = snap.last_included_term;
            self.last_snapshot = Some(snap);
            self.log = retained;
            self.metrics
                .snapshots_taken_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn handle_propose(
        &mut self,
        request: ClientRequest,
        reply: oneshot::Sender<Result<CommandOutcome, ClusterError>>,
    ) {
        if self.role != Role::Leader {
            let _ = reply.send(Err(ClusterError::NotLeader {
                leader_hint: self.leader_id,
            }));
            return;
        }

        let idx = self.last_log_index().saturating_add(1);
        let entry = LogEntry {
            index: idx,
            term: self.current_term,
            request,
        };
        if let Err(err) = self.persist_entry(&entry) {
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
            read_index: self.commit_index,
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
        }
    }
}

async fn run_raft_loop(
    mut core: RaftCore,
    mut rx: mpsc::Receiver<NodeMsg>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut election_deadline = tokio::time::Instant::now() + core.next_election_duration();
    let hb_interval = Duration::from_millis(core.config.heartbeat_interval_ms.max(5));
    let mut hb_deadline = tokio::time::Instant::now() + hb_interval;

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
                } else {
                    core.start_election();
                    election_deadline = tokio::time::Instant::now() + core.next_election_duration();
                    hb_deadline = tokio::time::Instant::now() + hb_interval;
                }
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
                            election_deadline = tokio::time::Instant::now() + core.next_election_duration();
                        }
                        let _ = reply.send(resp);
                    }
                    NodeMsg::AppendEntries { req, reply } => {
                        let (resp, reset) = core.handle_append_entries(req);
                        if reset {
                            election_deadline = tokio::time::Instant::now() + core.next_election_duration();
                        }
                        let _ = reply.send(resp);
                    }
                    NodeMsg::InstallSnapshot { req, reply } => {
                        let (resp, reset) = core.handle_install_snapshot(req);
                        if reset {
                            election_deadline = tokio::time::Instant::now() + core.next_election_duration();
                        }
                        let _ = reply.send(resp);
                    }
                    NodeMsg::VoteResponse(resp) => {
                        core.handle_vote_response(resp);
                    }
                    NodeMsg::AppendResponse(resp) => {
                        core.handle_append_response(resp);
                    }
                    NodeMsg::SnapshotResponse(resp) => {
                        core.handle_snapshot_response(resp);
                    }
                }
            }
        }
    }

    // Fail any in-flight client calls on clean shutdown.
    for (_, tx) in core.pending_proposals.drain() {
        let _ = tx.send(Err(ClusterError::Shutdown));
    }
    for read in core.pending_reads.drain(..) {
        let _ = read.reply.send(Err(ClusterError::Shutdown));
    }
}
