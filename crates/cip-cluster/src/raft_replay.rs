#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    unsafe_code
)]

//! Runs scenarios on the real `RaftCore` + `Wal` + `ClusterStateMachine`, one step at a time.
//!
//! Those in `tests/traces` are written by hand in the trace format of Quint. They name only the
//! variables to check, and have steps that the model does not, such as a reply of the first
//! release. `quint_replay.rs` replays traces that Quint made from the model.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

use tempfile::TempDir;
use tokio::sync::{mpsc, oneshot, watch};

use super::{
    starting_level, AppendEntriesReq, AppendEntriesResp, BoxFuture, ClusterError, ClusterTransport,
    FeatureLevel, InstallSnapshotReq, InstallSnapshotResp, LogEntry, RaftConfig, RaftCore,
    RequestVoteReq, RequestVoteResp, Role, SnapshotFile, StateBytes, Wal, MAX_FRAME_LEN,
};
use crate::itf::{ItfTrace, ItfValue};
use crate::metrics::ClusterMetrics;
use crate::state_machine::{
    ClientRequest, ClusterCommand, ClusterStateMachine, CommandOutcome, StateMachineLimits,
};

#[path = "quint_replay.rs"]
mod quint_replay;

type ReplayResult<T> = Result<T, String>;

#[derive(Debug, Clone)]
enum CapturedRpc {
    RequestVote {
        target: u64,
        req: RequestVoteReq,
    },
    AppendEntries {
        target: u64,
        req: AppendEntriesReq,
    },
    InstallSnapshot {
        target: u64,
        req: InstallSnapshotReq,
    },
}

struct CaptureTransport {
    outbox: Arc<Mutex<Vec<CapturedRpc>>>,
}

impl CaptureTransport {
    fn new() -> Self {
        Self {
            outbox: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn drain(&self) -> ReplayResult<Vec<CapturedRpc>> {
        let mut guard = self
            .outbox
            .lock()
            .map_err(|_| "capture transport mutex poisoned".to_string())?;
        Ok(std::mem::take(&mut *guard))
    }
}

impl ClusterTransport for CaptureTransport {
    fn request_vote(
        &self,
        target: u64,
        req: RequestVoteReq,
    ) -> BoxFuture<'_, Result<RequestVoteResp, ClusterError>> {
        if let Ok(mut guard) = self.outbox.lock() {
            guard.push(CapturedRpc::RequestVote { target, req });
        }
        Box::pin(async { Err(ClusterError::Transport("captured".to_string())) })
    }

    fn append_entries(
        &self,
        target: u64,
        req: AppendEntriesReq,
    ) -> BoxFuture<'_, Result<AppendEntriesResp, ClusterError>> {
        if let Ok(mut guard) = self.outbox.lock() {
            guard.push(CapturedRpc::AppendEntries { target, req });
        }
        Box::pin(async { Err(ClusterError::Transport("captured".to_string())) })
    }

    fn install_snapshot(
        &self,
        target: u64,
        req: InstallSnapshotReq,
    ) -> BoxFuture<'_, Result<InstallSnapshotResp, ClusterError>> {
        if let Ok(mut guard) = self.outbox.lock() {
            guard.push(CapturedRpc::InstallSnapshot { target, req });
        }
        Box::pin(async { Err(ClusterError::Transport("captured".to_string())) })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ObservedNodeState {
    role: Role,
    current_term: u64,
    voted_for: Option<u64>,
    leader_id: Option<u64>,
    snapshot_index: u64,
    snapshot_term: u64,
    log_len: usize,
    commit_index: u64,
    last_applied: u64,
    feature_level: Option<u32>,
    base_level: Option<u32>,
    level_differs: bool,
    client_clock: u64,
    dedup_keys: BTreeSet<String>,
    client_last_active: BTreeMap<String, u64>,
    pending_reads: usize,
}

struct SyncRaftNode {
    _dir: TempDir,
    config: RaftConfig,
    limits: StateMachineLimits,
    transport: Arc<CaptureTransport>,
    core: RaftCore,
    _hb_rx: watch::Receiver<Vec<super::Heartbeat>>,
    _msg_rx: mpsc::Receiver<super::NodeMsg>,
    last_proposal: Option<oneshot::Receiver<Result<CommandOutcome, ClusterError>>>,
    last_read: Option<oneshot::Receiver<Result<ClusterStateMachine, ClusterError>>>,
}

fn open_core(
    config: &RaftConfig,
    transport: Arc<dyn ClusterTransport>,
    limits: StateMachineLimits,
) -> ReplayResult<(
    RaftCore,
    mpsc::Receiver<super::NodeMsg>,
    watch::Receiver<Vec<super::Heartbeat>>,
)> {
    let (wal, recovered) = Wal::open(&config.data_dir)
        .map_err(|err| format!("wal open failed for node {}: {err}", config.node_id))?;
    let mut state_machine = ClusterStateMachine::new();
    state_machine.set_limits(limits);
    let mut snapshot_index = 0u64;
    let mut snapshot_term = 0u64;
    let mut last_snapshot = None;

    if let Some(snap) = &recovered.snapshot {
        state_machine = serde_json::from_slice(snap.state_bytes.as_slice())
            .map_err(|err| format!("snapshot decode failed: {err}"))?;
        state_machine.twin.advance_id_counter();
        state_machine.set_limits(limits);
    }
    let snapshot_level = state_machine.feature_level;
    let level = starting_level(config, &recovered, snapshot_level)
        .map_err(|err| format!("starting_level failed: {err}"))?;
    if let Some(lvl) = level.filter(|_| snapshot_level.is_none()) {
        if recovered.base_level != Some(lvl) {
            wal.save_base_level(lvl)
                .map_err(|err| format!("save_base_level failed: {err}"))?;
        }
    }
    state_machine.feature_level = level;

    if let Some(mut snap) = recovered.snapshot {
        if let Some(lvl) = level.filter(|_| snapshot_level.is_none()) {
            let bytes = serde_json::to_vec(&state_machine)
                .map_err(|err| format!("snapshot re-encode failed: {err}"))?;
            snap.state_bytes = StateBytes::new(bytes, lvl, MAX_FRAME_LEN);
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
    let (tx, rx) = mpsc::channel(128);
    let (hb_tx, hb_rx) = watch::channel(Vec::new());
    let core = RaftCore {
        config: config.clone(),
        wal,
        metrics: Arc::new(ClusterMetrics::new()),
        transport,
        self_tx: tx,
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
        heartbeats: hb_tx,
        large_appends_in_flight: HashSet::new(),
        snapshots_in_flight: HashSet::new(),
        snapshot_rounds: HashMap::new(),
        compaction: None,
        compaction_retry: None,
        rng_state: config.rng_seed.max(1),
    };
    Ok((core, rx, hb_rx))
}

impl SyncRaftNode {
    fn new(
        node_id: u64,
        peers: Vec<u64>,
        start_level: Option<FeatureLevel>,
        hold_level: bool,
        limits: StateMachineLimits,
    ) -> ReplayResult<Self> {
        let dir = TempDir::new().map_err(|err| format!("tempdir failed: {err}"))?;
        let mut config = RaftConfig::with_defaults(node_id, peers, dir.path().to_path_buf());
        config.start_level = start_level;
        config.hold_level = hold_level;
        config.election_timeout_min_ms = 5_000;
        config.election_timeout_max_ms = 10_000;
        let transport = Arc::new(CaptureTransport::new());
        let dyn_transport: Arc<dyn ClusterTransport> = Arc::clone(&transport) as _;
        let (core, msg_rx, hb_rx) = open_core(&config, dyn_transport, limits)?;
        Ok(Self {
            _dir: dir,
            config,
            limits,
            transport,
            core,
            _hb_rx: hb_rx,
            _msg_rx: msg_rx,
            last_proposal: None,
            last_read: None,
        })
    }

    fn expire_leader_patience(&mut self) {
        self.core.leader_heard_at = None;
    }

    fn take_snapshot(&mut self) -> ReplayResult<SnapshotFile> {
        let index = self.core.last_applied;
        let term = self
            .core
            .term_at(index)
            .ok_or_else(|| format!("missing term at applied index {index}"))?;
        let bytes = serde_json::to_vec(&self.core.state_machine)
            .map_err(|err| format!("snapshot encode failed: {err}"))?;
        let snap = SnapshotFile {
            last_included_index: index,
            last_included_term: term,
            state_bytes: StateBytes::new(bytes, self.core.state_machine.level(), MAX_FRAME_LEN),
        };
        Wal::write_snapshot(&self.config.data_dir, &snap)
            .map_err(|err| format!("write_snapshot failed: {err}"))?;
        self.core
            .compact_log(snap.clone())
            .map_err(|err| format!("compact_log failed: {err}"))?;
        Ok(snap)
    }

    fn crash_and_restart(&mut self) -> ReplayResult<()> {
        let dyn_transport: Arc<dyn ClusterTransport> = Arc::clone(&self.transport) as _;
        let (core, msg_rx, hb_rx) = open_core(&self.config, dyn_transport, self.limits)?;
        self.core = core;
        self._msg_rx = msg_rx;
        self._hb_rx = hb_rx;
        self.last_proposal = None;
        self.last_read = None;
        let _ = self.transport.drain();
        Ok(())
    }

    fn observe(&self) -> ObservedNodeState {
        let dedup_keys: BTreeSet<String> = self
            .core
            .state_machine
            .dedup_table
            .keys()
            .cloned()
            .collect();
        let client_last_active: BTreeMap<String, u64> = self
            .core
            .state_machine
            .client_last_active()
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        ObservedNodeState {
            role: self.core.role,
            current_term: self.core.current_term,
            voted_for: self.core.voted_for,
            leader_id: self.core.leader_id,
            snapshot_index: self.core.snapshot_index,
            snapshot_term: self.core.snapshot_term,
            log_len: self.core.log.len(),
            commit_index: self.core.commit_index,
            last_applied: self.core.last_applied,
            feature_level: self.core.state_machine.feature_level.map(u32::from),
            base_level: self.core.base_level.map(u32::from),
            level_differs: self.core.level_differs,
            client_clock: self.core.state_machine.client_clock(),
            dedup_keys,
            client_last_active,
            pending_reads: self.core.pending_reads.len(),
        }
    }
}

struct SyncRaftCluster {
    nodes: BTreeMap<u64, SyncRaftNode>,
    limits: StateMachineLimits,
    rv_reqs: Vec<(u64, RequestVoteReq)>,
    rv_resps: Vec<(u64, u64, bool, RequestVoteResp)>,
    ae_reqs: Vec<(u64, AppendEntriesReq)>,
    ae_resps: Vec<(u64, AppendEntriesResp)>,
    snap_reqs: Vec<(u64, InstallSnapshotReq)>,
    snap_resps: Vec<(u64, InstallSnapshotResp)>,
}

impl SyncRaftCluster {
    fn from_meta(meta: &BTreeMap<String, ItfValue>) -> ReplayResult<Self> {
        let max_clients = meta
            .get("maxClients")
            .and_then(|v| v.as_u64().ok())
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(StateMachineLimits::default().max_clients);
        let clients_kept = meta
            .get("clientsKept")
            .and_then(|v| v.as_u64().ok())
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(StateMachineLimits::default().clients_kept);
        let limits = StateMachineLimits {
            max_clients,
            clients_kept,
            ..StateMachineLimits::default()
        };
        let start_level = match meta.get("startLevel") {
            Some(v) => {
                let raw = v.as_int().map_err(|e| format!("meta.startLevel: {e}"))?;
                if raw < 0 {
                    None
                } else {
                    let num = u32::try_from(raw)
                        .map_err(|_| format!("invalid meta.startLevel: {raw}"))?;
                    Some(
                        FeatureLevel::try_from(num)
                            .map_err(|err| format!("unknown meta.startLevel: {err}"))?,
                    )
                }
            }
            None => None,
        };
        let mut nodes = BTreeMap::new();
        for id in [1u64, 2, 3] {
            let peers: Vec<u64> = [1u64, 2, 3].into_iter().filter(|&p| p != id).collect();
            let node = SyncRaftNode::new(id, peers, start_level, false, limits)?;
            nodes.insert(id, node);
        }
        Ok(Self {
            nodes,
            limits,
            rv_reqs: Vec::new(),
            rv_resps: Vec::new(),
            ae_reqs: Vec::new(),
            ae_resps: Vec::new(),
            snap_reqs: Vec::new(),
            snap_resps: Vec::new(),
        })
    }

    fn node_mut(&mut self, id: u64) -> ReplayResult<&mut SyncRaftNode> {
        self.nodes
            .get_mut(&id)
            .ok_or_else(|| format!("unknown node id {id}"))
    }

    async fn collect_outbox(&mut self, node_id: u64) -> ReplayResult<()> {
        // The transport answers at once, so the tasks that send need no time, only a turn each.
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
        let drained = self.node_mut(node_id)?.transport.drain()?;
        for rpc in drained {
            match rpc {
                CapturedRpc::RequestVote { target, req } => self.rv_reqs.push((target, req)),
                CapturedRpc::AppendEntries { target, req } => self.ae_reqs.push((target, req)),
                CapturedRpc::InstallSnapshot { target, req } => self.snap_reqs.push((target, req)),
            }
        }
        Ok(())
    }

    async fn replay_trace(&mut self, trace: &ItfTrace) -> ReplayResult<()> {
        if trace.states.is_empty() {
            return Err("trace contains no states".to_string());
        }
        for (idx, state) in trace.states.iter().enumerate() {
            let action = state
                .get("lastAction")
                .ok_or_else(|| format!("step {idx}: missing 'lastAction'"))?;
            self.apply_action(action)
                .await
                .map_err(|err| format!("step {idx}: {err}"))?;
            self.verify_state(state, idx)?;
        }
        Ok(())
    }

    async fn apply_action(&mut self, action: &ItfValue) -> ReplayResult<()> {
        let (tag, payload) = action.as_variant()?;
        match tag {
            "Init" => Ok(()),
            "ExpireLeaderPatience" => {
                let id = payload.as_u64()?;
                self.node_mut(id)?.expire_leader_patience();
                Ok(())
            }
            "StartPreVote" => {
                let id = payload.as_u64()?;
                let _ = self.node_mut(id)?.core.start_pre_vote();
                self.collect_outbox(id).await
            }
            "HandlePreVoteReq" => self.step_pre_vote_req(payload),
            "HandlePreVoteResp" => self.step_pre_vote_resp(payload).await,
            "HandleVoteReq" => self.step_vote_req(payload),
            "HandleVoteResp" => self.step_vote_resp(payload).await,
            "BroadcastAppendEntries" => {
                let id = payload.as_u64()?;
                self.node_mut(id)?.core.broadcast_append_entries();
                self.collect_outbox(id).await
            }
            "HandleAppendEntries" => self.step_append_entries(payload),
            "HandleAppendResp" => self.step_append_resp(payload).await,
            "MaybeRaiseLevel" => self.step_maybe_raise_level(payload).await,
            "ToggleHoldLevel" => self.step_toggle_hold(payload),
            "TakeSnapshot" => self.step_take_snapshot(payload),
            "SendInstallSnapshot" => self.step_send_install_snapshot(payload),
            "HandleInstallSnapshot" => self.step_handle_install_snapshot(payload),
            "HandleInstallSnapshotResp" => self.step_handle_install_snapshot_resp(payload),
            "StartReadIndex" => self.step_start_read_index(payload).await,
            "ClientPropose" => self.step_client_propose(payload).await,
            "CrashAndRestart" => {
                let id = payload.as_u64()?;
                self.node_mut(id)?.crash_and_restart()
            }
            "AddFreshNode" => {
                let id = payload.as_u64()?;
                let peers: Vec<u64> = [1u64, 2, 3].into_iter().filter(|&p| p != id).collect();
                let node = SyncRaftNode::new(id, peers, None, false, self.limits)?;
                self.nodes.insert(id, node);
                Ok(())
            }
            "SimulateLegacyAppendResp" => self.step_legacy_append_resp(payload),
            "SimulateCommitLevelDrift" => self.step_commit_level_drift(payload),
            "DeliverStaleSnapshot" => self.step_deliver_stale_snapshot(payload),
            other => Err(format!("unsupported action tag '{other}'")),
        }
    }

    fn step_pre_vote_req(&mut self, payload: &ItfValue) -> ReplayResult<()> {
        let rec = payload.as_record()?;
        let target = get_u64(rec, "target")?;
        let from = get_u64(rec, "from")?;
        let term = get_u64(rec, "term")?;
        let req = take_matching(&mut self.rv_reqs, |(t, r)| {
            *t == target && r.candidate_id == from && r.term == term && r.pre_vote
        })
        .map(|(_, r)| r)
        .ok_or_else(|| {
            format!("no matching pre-vote req target={target} from={from} term={term}")
        })?;
        let (resp, _) = self.node_mut(target)?.core.handle_request_vote(req.clone());
        self.rv_resps.push((from, req.term, true, resp));
        Ok(())
    }

    async fn step_pre_vote_resp(&mut self, payload: &ItfValue) -> ReplayResult<()> {
        let rec = payload.as_record()?;
        let target = get_u64(rec, "target")?;
        let from = get_u64(rec, "from")?;
        let term = get_u64(rec, "term")?;
        let (_, req_term, _, resp) = take_matching(&mut self.rv_resps, |(to, rt, pv, r)| {
            *to == target && r.from == from && *rt == term && *pv
        })
        .ok_or_else(|| {
            format!("no matching pre-vote resp target={target} from={from} term={term}")
        })?;
        let _ = self
            .node_mut(target)?
            .core
            .handle_pre_vote_response(req_term, &resp);
        self.collect_outbox(target).await
    }

    fn step_vote_req(&mut self, payload: &ItfValue) -> ReplayResult<()> {
        let rec = payload.as_record()?;
        let target = get_u64(rec, "target")?;
        let from = get_u64(rec, "from")?;
        let term = get_u64(rec, "term")?;
        let (_, req) = take_matching(&mut self.rv_reqs, |(t, r)| {
            *t == target && r.candidate_id == from && r.term == term && !r.pre_vote
        })
        .ok_or_else(|| format!("no matching vote req target={target} from={from} term={term}"))?;
        let (resp, _) = self.node_mut(target)?.core.handle_request_vote(req.clone());
        self.rv_resps.push((from, req.term, false, resp));
        Ok(())
    }

    async fn step_vote_resp(&mut self, payload: &ItfValue) -> ReplayResult<()> {
        let rec = payload.as_record()?;
        let target = get_u64(rec, "target")?;
        let from = get_u64(rec, "from")?;
        let term = get_u64(rec, "term")?;
        let (_, _, _, resp) = take_matching(&mut self.rv_resps, |(to, _, pv, r)| {
            *to == target && r.from == from && r.term == term && !*pv
        })
        .ok_or_else(|| format!("no matching vote resp target={target} from={from} term={term}"))?;
        self.node_mut(target)?.core.handle_vote_response(resp);
        self.collect_outbox(target).await
    }

    fn step_append_entries(&mut self, payload: &ItfValue) -> ReplayResult<()> {
        let rec = payload.as_record()?;
        let target = get_u64(rec, "target")?;
        let leader = get_u64(rec, "leader")?;
        let term = get_u64(rec, "term")?;
        let (_, req) = take_matching(&mut self.ae_reqs, |(t, r)| {
            *t == target && r.leader_id == leader && r.term == term
        })
        .ok_or_else(|| {
            format!("no matching AppendEntries req target={target} leader={leader} term={term}")
        })?;
        let (resp, _) = self.node_mut(target)?.core.handle_append_entries(req);
        self.ae_resps.push((leader, resp));
        Ok(())
    }

    async fn step_append_resp(&mut self, payload: &ItfValue) -> ReplayResult<()> {
        let rec = payload.as_record()?;
        let target = get_u64(rec, "target")?;
        let from = get_u64(rec, "from")?;
        let term = get_u64(rec, "term")?;
        let (_, resp) = take_matching(&mut self.ae_resps, |(to, r)| {
            *to == target && r.from == from && r.term == term
        })
        .ok_or_else(|| {
            format!("no matching AppendEntries resp target={target} from={from} term={term}")
        })?;
        self.node_mut(target)?.core.handle_append_response(resp);
        self.collect_outbox(target).await
    }

    async fn step_maybe_raise_level(&mut self, payload: &ItfValue) -> ReplayResult<()> {
        let rec = payload.as_record()?;
        let leader = get_u64(rec, "leader")?;
        self.node_mut(leader)?.core.maybe_raise_level();
        self.collect_outbox(leader).await
    }

    fn step_toggle_hold(&mut self, payload: &ItfValue) -> ReplayResult<()> {
        let rec = payload.as_record()?;
        let node = get_u64(rec, "node")?;
        let hold = rec
            .get("hold")
            .ok_or_else(|| "ToggleHoldLevel missing 'hold'".to_string())?
            .as_bool()
            .map_err(|e| e.to_string())?;
        self.node_mut(node)?.config.hold_level = hold;
        self.node_mut(node)?.core.config.hold_level = hold;
        Ok(())
    }

    fn step_take_snapshot(&mut self, payload: &ItfValue) -> ReplayResult<()> {
        let rec = payload.as_record()?;
        let node = get_u64(rec, "node")?;
        let _ = self.node_mut(node)?.take_snapshot()?;
        Ok(())
    }

    fn step_send_install_snapshot(&mut self, payload: &ItfValue) -> ReplayResult<()> {
        let rec = payload.as_record()?;
        let leader = get_u64(rec, "leader")?;
        let target = get_u64(rec, "target")?;
        let leader_node = self.node_mut(leader)?;
        let snap = leader_node
            .core
            .last_snapshot
            .clone()
            .ok_or_else(|| format!("leader {leader} has no snapshot to send"))?;
        let req = InstallSnapshotReq {
            term: leader_node.core.current_term,
            leader_id: leader,
            last_included_index: snap.last_included_index,
            last_included_term: snap.last_included_term,
            state_bytes: snap.state_bytes,
        };
        self.snap_reqs.push((target, req));
        Ok(())
    }

    fn step_handle_install_snapshot(&mut self, payload: &ItfValue) -> ReplayResult<()> {
        let rec = payload.as_record()?;
        let target = get_u64(rec, "target")?;
        let leader = get_u64(rec, "leader")?;
        let (_, req) = take_matching(&mut self.snap_reqs, |(t, r)| {
            *t == target && r.leader_id == leader
        })
        .ok_or_else(|| format!("no matching InstallSnapshot target={target} leader={leader}"))?;
        let (resp, _) = self.node_mut(target)?.core.handle_install_snapshot(req);
        self.snap_resps.push((leader, resp));
        Ok(())
    }

    fn step_handle_install_snapshot_resp(&mut self, payload: &ItfValue) -> ReplayResult<()> {
        let rec = payload.as_record()?;
        let leader = get_u64(rec, "leader")?;
        let from = get_u64(rec, "from")?;
        let (_, resp) = take_matching(&mut self.snap_resps, |(to, r)| {
            *to == leader && r.from == from
        })
        .ok_or_else(|| format!("no matching InstallSnapshotResp leader={leader} from={from}"))?;
        self.node_mut(leader)?
            .core
            .handle_snapshot_sent(from, Some(resp));
        Ok(())
    }

    async fn step_start_read_index(&mut self, payload: &ItfValue) -> ReplayResult<()> {
        let rec = payload.as_record()?;
        let leader = get_u64(rec, "leader")?;
        let (tx, rx) = oneshot::channel();
        let node = self.node_mut(leader)?;
        node.core.handle_read_index(tx);
        node.last_read = Some(rx);
        self.collect_outbox(leader).await
    }

    async fn step_client_propose(&mut self, payload: &ItfValue) -> ReplayResult<()> {
        let rec = payload.as_record()?;
        let leader = get_u64(rec, "leader")?;
        let client_id = rec
            .get("clientId")
            .ok_or_else(|| "ClientPropose missing 'clientId'".to_string())?
            .as_str()
            .map_err(|e| e.to_string())?
            .to_string();
        let request_id = get_u64(rec, "reqId")?;
        let (tx, rx) = oneshot::channel();
        let req = ClientRequest {
            client_id,
            request_id,
            command: ClusterCommand::SubmitScanJob {
                paths: vec!["/etc/ssl".to_string()],
                max_attempts: 2,
            },
        };
        let node = self.node_mut(leader)?;
        node.core.handle_propose(req, tx);
        node.last_proposal = Some(rx);
        self.collect_outbox(leader).await
    }

    fn step_legacy_append_resp(&mut self, payload: &ItfValue) -> ReplayResult<()> {
        let rec = payload.as_record()?;
        let leader = get_u64(rec, "leader")?;
        let from = get_u64(rec, "from")?;
        let term = get_u64(rec, "term")?;
        let match_index = get_u64(rec, "matchIndex")?;
        let supported_level = get_u32(rec, "supportedLevel")?;
        let resp = AppendEntriesResp {
            from,
            term,
            success: true,
            match_index,
            conflict_index: None,
            conflict_term: None,
            round_id: 1,
            supported_level,
        };
        self.node_mut(leader)?.core.handle_append_response(resp);
        Ok(())
    }

    fn step_commit_level_drift(&mut self, payload: &ItfValue) -> ReplayResult<()> {
        let rec = payload.as_record()?;
        let target = get_u64(rec, "target")?;
        let leader = get_u64(rec, "leader")?;
        let term = get_u64(rec, "term")?;
        let commit_level = get_u32(rec, "commitLevel")?;
        let prev = self.node_mut(target)?.core.last_log_index();
        let prev_term = self.node_mut(target)?.core.term_at(prev).unwrap_or(0);
        let commit_index = self.node_mut(target)?.core.commit_index;
        let req = AppendEntriesReq {
            term,
            leader_id: leader,
            prev_log_index: prev,
            prev_log_term: prev_term,
            entries: Vec::new(),
            leader_commit: commit_index,
            round_id: 99,
            base_level: None,
            commit_level: Some(commit_level),
        };
        let (resp, _) = self.node_mut(target)?.core.handle_append_entries(req);
        if resp.supported_level != 0 {
            return Err(format!(
                "expected supported_level=0 after commit_level drift, got {}",
                resp.supported_level
            ));
        }
        Ok(())
    }

    fn step_deliver_stale_snapshot(&mut self, payload: &ItfValue) -> ReplayResult<()> {
        let rec = payload.as_record()?;
        let target = get_u64(rec, "target")?;
        let leader = get_u64(rec, "leader")?;
        let idx = get_u64(rec, "index")?;
        let term = get_u64(rec, "term")?;
        let state_bytes = StateBytes::new(
            serde_json::to_vec(&ClusterStateMachine::new()).map_err(|e| e.to_string())?,
            FeatureLevel::V1,
            MAX_FRAME_LEN,
        );
        let req = InstallSnapshotReq {
            term,
            leader_id: leader,
            last_included_index: idx,
            last_included_term: term,
            state_bytes,
        };
        let _ = self.node_mut(target)?.core.handle_install_snapshot(req);
        Ok(())
    }

    fn verify_state(&self, state: &BTreeMap<String, ItfValue>, step: usize) -> ReplayResult<()> {
        if let Some(m) = state.get("role") {
            verify_map(m, step, "role", |node_id, expected| {
                let actual = self.observe_node(node_id)?;
                let exp_role = parse_role(expected)?;
                if actual.role != exp_role {
                    return Err(format!(
                        "step {step} node {node_id} role: expected {exp_role:?}, got {:?}",
                        actual.role
                    ));
                }
                Ok(())
            })?;
        }
        self.verify_scalar_maps(state, step)?;
        self.verify_sm_maps(state, step)?;
        Ok(())
    }

    fn verify_scalar_maps(
        &self,
        state: &BTreeMap<String, ItfValue>,
        step: usize,
    ) -> ReplayResult<()> {
        if let Some(m) = state.get("currentTerm") {
            self.check_u64_map(m, step, "currentTerm", |s| s.current_term)?;
        }
        if let Some(m) = state.get("votedFor") {
            self.check_opt_u64_map(m, step, "votedFor", |s| s.voted_for)?;
        }
        if let Some(m) = state.get("leaderId") {
            self.check_opt_u64_map(m, step, "leaderId", |s| s.leader_id)?;
        }
        if let Some(m) = state.get("snapshotIndex") {
            self.check_u64_map(m, step, "snapshotIndex", |s| s.snapshot_index)?;
        }
        if let Some(m) = state.get("commitIndex") {
            self.check_u64_map(m, step, "commitIndex", |s| s.commit_index)?;
        }
        if let Some(m) = state.get("lastApplied") {
            self.check_u64_map(m, step, "lastApplied", |s| s.last_applied)?;
        }
        if let Some(m) = state.get("levelDiffers") {
            verify_map(m, step, "levelDiffers", |node_id, expected| {
                let actual = self.observe_node(node_id)?.level_differs;
                let exp = expected.as_bool().map_err(|e| e.to_string())?;
                if actual != exp {
                    return Err(format!(
                        "step {step} node {node_id} levelDiffers: expected {exp}, got {actual}"
                    ));
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    fn verify_sm_maps(&self, state: &BTreeMap<String, ItfValue>, step: usize) -> ReplayResult<()> {
        if let Some(m) = state.get("featureLevel") {
            self.check_opt_level_map(m, step, "featureLevel", |s| s.feature_level)?;
        }
        if let Some(m) = state.get("baseLevel") {
            self.check_opt_level_map(m, step, "baseLevel", |s| s.base_level)?;
        }
        if let Some(m) = state.get("clientClock") {
            self.check_u64_map(m, step, "clientClock", |s| s.client_clock)?;
        }
        if let Some(m) = state.get("dedupKeys") {
            verify_map(m, step, "dedupKeys", |node_id, expected| {
                let actual = self.observe_node(node_id)?.dedup_keys;
                let mut exp = BTreeSet::new();
                for item in expected.as_set().map_err(|e| e.to_string())? {
                    exp.insert(item.as_str().map_err(|e| e.to_string())?.to_string());
                }
                if actual != exp {
                    return Err(format!(
                        "step {step} node {node_id} dedupKeys: expected {exp:?}, got {actual:?}"
                    ));
                }
                Ok(())
            })?;
        }
        if let Some(m) = state.get("clientLastActive") {
            verify_map(m, step, "clientLastActive", |node_id, expected| {
                let actual = self.observe_node(node_id)?.client_last_active;
                let mut exp = BTreeMap::new();
                for (k, v) in expected.as_map().map_err(|e| e.to_string())? {
                    let cid = k.as_str().map_err(|e| e.to_string())?.to_string();
                    let ts = v.as_u64().map_err(|e| e.to_string())?;
                    exp.insert(cid, ts);
                }
                if actual != exp {
                    return Err(format!(
                        "step {step} node {node_id} clientLastActive: expected {exp:?}, got {actual:?}"
                    ));
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    fn observe_node(&self, node_id: u64) -> ReplayResult<ObservedNodeState> {
        self.nodes
            .get(&node_id)
            .map(SyncRaftNode::observe)
            .ok_or_else(|| format!("unknown node id {node_id}"))
    }

    fn check_u64_map(
        &self,
        map_val: &ItfValue,
        step: usize,
        field: &str,
        extract: impl Fn(&ObservedNodeState) -> u64,
    ) -> ReplayResult<()> {
        verify_map(map_val, step, field, |node_id, expected| {
            let actual = extract(&self.observe_node(node_id)?);
            let exp = expected.as_u64().map_err(|e| e.to_string())?;
            if actual != exp {
                return Err(format!(
                    "step {step} node {node_id} {field}: expected {exp}, got {actual}"
                ));
            }
            Ok(())
        })
    }

    fn check_opt_u64_map(
        &self,
        map_val: &ItfValue,
        step: usize,
        field: &str,
        extract: impl Fn(&ObservedNodeState) -> Option<u64>,
    ) -> ReplayResult<()> {
        verify_map(map_val, step, field, |node_id, expected| {
            let actual = extract(&self.observe_node(node_id)?);
            let raw = expected.as_u64().map_err(|e| e.to_string())?;
            let exp = (raw != 0).then_some(raw);
            if actual != exp {
                return Err(format!(
                    "step {step} node {node_id} {field}: expected {exp:?}, got {actual:?}"
                ));
            }
            Ok(())
        })
    }

    fn check_opt_level_map(
        &self,
        map_val: &ItfValue,
        step: usize,
        field: &str,
        extract: impl Fn(&ObservedNodeState) -> Option<u32>,
    ) -> ReplayResult<()> {
        verify_map(map_val, step, field, |node_id, expected| {
            let actual = extract(&self.observe_node(node_id)?);
            let raw = expected.as_int().map_err(|e| e.to_string())?;
            let exp = if raw < 0 {
                None
            } else {
                Some(u32::try_from(raw).map_err(|_| format!("invalid level {raw}"))?)
            };
            if actual != exp {
                return Err(format!(
                    "step {step} node {node_id} {field}: expected {exp:?}, got {actual:?}"
                ));
            }
            Ok(())
        })
    }
}

fn verify_map(
    map_val: &ItfValue,
    step: usize,
    field: &str,
    check: impl Fn(u64, &ItfValue) -> ReplayResult<()>,
) -> ReplayResult<()> {
    let entries = map_val
        .as_map()
        .map_err(|err| format!("step {step} field {field}: {err}"))?;
    for (k, v) in entries {
        let node_id = k
            .as_u64()
            .map_err(|err| format!("step {step} field {field} key: {err}"))?;
        check(node_id, v)?;
    }
    Ok(())
}

fn take_matching<T>(items: &mut Vec<T>, pred: impl Fn(&T) -> bool) -> Option<T> {
    let pos = items.iter().position(pred)?;
    Some(items.remove(pos))
}

fn get_u64(rec: &BTreeMap<String, ItfValue>, key: &str) -> ReplayResult<u64> {
    rec.get(key)
        .ok_or_else(|| format!("missing field '{key}'"))?
        .as_u64()
        .map_err(|e| format!("field '{key}': {e}"))
}

fn get_u32(rec: &BTreeMap<String, ItfValue>, key: &str) -> ReplayResult<u32> {
    rec.get(key)
        .ok_or_else(|| format!("missing field '{key}'"))?
        .as_u32()
        .map_err(|e| format!("field '{key}': {e}"))
}

fn parse_role(val: &ItfValue) -> ReplayResult<Role> {
    let tag = match val {
        ItfValue::Variant { tag, .. } => tag.as_str(),
        ItfValue::Str(s) => s.as_str(),
        other => return Err(format!("expected role variant/string, got {other:?}")),
    };
    match tag {
        "Follower" => Ok(Role::Follower),
        "Candidate" => Ok(Role::Candidate),
        "Leader" => Ok(Role::Leader),
        other => Err(format!("unknown role '{other}'")),
    }
}

async fn replay_file(name: &str) -> ReplayResult<()> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("traces")
        .join(name);
    let raw = std::fs::read_to_string(&path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let trace = ItfTrace::parse_str(&raw).map_err(|err| format!("parse {name}: {err}"))?;
    let mut cluster = SyncRaftCluster::from_meta(&trace.meta)?;
    cluster.replay_trace(&trace).await
}

#[tokio::test]
async fn trace_01_prevote_and_election() -> ReplayResult<()> {
    replay_file("01_prevote_and_election.itf.json").await
}

#[tokio::test]
async fn trace_02_read_index_and_failover() -> ReplayResult<()> {
    replay_file("02_read_index_and_failover.itf.json").await
}

#[tokio::test]
async fn trace_03_snapshot_install_and_tail() -> ReplayResult<()> {
    replay_file("03_snapshot_install_and_tail.itf.json").await
}

#[tokio::test]
async fn trace_04_rolling_upgrade_v0_to_v4() -> ReplayResult<()> {
    replay_file("04_rolling_upgrade_v0_to_v4.itf.json").await
}

#[tokio::test]
async fn trace_05_dedup_eviction_and_retry() -> ReplayResult<()> {
    replay_file("05_dedup_eviction_and_retry.itf.json").await
}

#[tokio::test]
async fn drift_detection_rejects_tampered_trace() -> ReplayResult<()> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("traces")
        .join("01_prevote_and_election.itf.json");
    let raw = std::fs::read_to_string(&path).map_err(|err| err.to_string())?;
    let mut doc: serde_json::Value = serde_json::from_str(&raw).map_err(|err| err.to_string())?;
    let states = doc
        .get_mut("states")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or_else(|| "missing states".to_string())?;
    let last = states
        .last_mut()
        .and_then(serde_json::Value::as_object_mut)
        .ok_or_else(|| "missing last state".to_string())?;
    last.insert(
        "currentTerm".to_string(),
        serde_json::json!({ "#map": [[ { "#bigint": "1" }, { "#bigint": "99" } ]] }),
    );
    let trace = ItfTrace::from_json(&doc).map_err(|err| err.to_string())?;
    let mut cluster = SyncRaftCluster::from_meta(&trace.meta)?;
    let err = cluster
        .replay_trace(&trace)
        .await
        .err()
        .ok_or_else(|| "tampered trace unexpectedly passed".to_string())?;
    if !err.contains("currentTerm") || !err.contains("expected 99") {
        return Err(format!("unexpected drift error message: {err}"));
    }
    Ok(())
}
