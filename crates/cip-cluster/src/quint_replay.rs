//! Replays traces that Quint made from `specs/cip_cluster.qnt`.
//!
//! Each step of such a trace names the whole message it handled. The replay takes that message
//! from those that the nodes here have really sent, and compares what the node then answers and
//! most of its state with the model.
//!
//! The model splits what `RaftCore` does at once, and nodes here all have the latest version.
//! For that, the replay
//! - numbers heartbeat rounds as the model does, since `RaftCore` sends more of them,
//! - keeps `RaftCore` from raising the level except in the step for it, and
//! - lowers the level that a node says it supports to that of its version in the model.

use super::*;

/// The variables that every trace must have. `specs/pick_traces.mjs` keeps only these.
const COMPARED: [&str; 24] = [
    "lastAction",
    "role",
    "currentTerm",
    "votedFor",
    "leaderId",
    "snapshotIndex",
    "snapshotTerm",
    "log",
    "commitIndex",
    "lastApplied",
    "termStartIndex",
    "hbRound",
    "nextIndex",
    "matchIndex",
    "baseLevel",
    "levelDiffers",
    "nodeMaxLevel",
    "featureLevel",
    "nextJobId",
    "dedupTable",
    "clientLastActive",
    "clientClock",
    "pendingReads",
    "holdLevel",
];
/// `MAX_CLIENTS` and `CLIENTS_KEPT` of the model.
const LIMITS: (usize, usize) = (3, 2);
/// So long that no test runs into it: patience only ends in the step for it.
const PATIENCE_MS: u64 = 3_600_000;

type State = BTreeMap<String, ItfValue>;

struct QuintReplay {
    cluster: SyncRaftCluster,
    /// The messages that the nodes have sent, without their round.
    sent: HashSet<String>,
    snapshots: Vec<(u64, InstallSnapshotReq)>,
}

impl QuintReplay {
    fn new() -> ReplayResult<Self> {
        let limits = StateMachineLimits {
            max_clients: LIMITS.0,
            clients_kept: LIMITS.1,
            ..StateMachineLimits::default()
        };
        let mut nodes = BTreeMap::new();
        for id in [1u64, 2, 3] {
            let peers = [1u64, 2, 3].into_iter().filter(|&p| p != id).collect();
            let mut node = SyncRaftNode::new(id, peers, None, false, limits)?;
            for config in [&mut node.config, &mut node.core.config] {
                config.election_timeout_min_ms = PATIENCE_MS;
                config.election_timeout_max_ms = PATIENCE_MS.saturating_mul(2);
            }
            nodes.insert(id, node);
        }
        Ok(Self {
            cluster: SyncRaftCluster {
                nodes,
                limits,
                rv_reqs: Vec::new(),
                rv_resps: Vec::new(),
                ae_reqs: Vec::new(),
                ae_resps: Vec::new(),
                snap_reqs: Vec::new(),
                snap_resps: Vec::new(),
            },
            sent: HashSet::new(),
            snapshots: Vec::new(),
        })
    }

    async fn replay(&mut self, trace: &ItfTrace) -> ReplayResult<()> {
        if trace.states.len() < 2 {
            return Err("the trace has no steps".to_string());
        }
        for (step, state) in trace.states.iter().enumerate() {
            for name in COMPARED {
                get(state, name)?;
            }
            let action = get(state, "lastAction")?;
            let (tag, payload) = action.as_variant()?;
            let result = match self.step(tag, payload, state).await {
                Ok(()) => self.compare(state),
                Err(err) => Err(err),
            };
            result.map_err(|err| format!("step {step}, {tag}: {err}"))?;
        }
        Ok(())
    }

    async fn step(&mut self, tag: &str, payload: &ItfValue, state: &State) -> ReplayResult<()> {
        match tag {
            "HandlePreVoteReq" | "HandleVoteReq" => self.vote_req(payload)?,
            "HandlePreVoteResp" | "HandleVoteResp" => self.vote_resp(payload).await?,
            "HandleAppendEntries" => self.append_entries(payload, state)?,
            "HandleAppendResp" => self.append_resp(payload)?,
            "MaybeRaiseLevel" => {
                let rec = payload.as_record()?;
                let leader = get_u64(rec, "leader")?;
                let own = u32::try_from(of_node(state, "nodeMaxLevel", leader)?.as_u64()?)
                    .map_err(|err| err.to_string())?;
                let core = &mut self.cluster.node_mut(leader)?.core;
                let levels = core.peer_levels.clone();
                for level in core.peer_levels.values_mut() {
                    *level = own.min(*level);
                }
                let len = core.log.len();
                core.maybe_raise_level();
                core.peer_levels = levels;
                if core.log.len() != len + 1 {
                    return Err("the leader did not raise the level".to_string());
                }
            }
            "SendInstallSnapshot" => {
                self.cluster.step_send_install_snapshot(payload)?;
                self.snapshots.append(&mut self.cluster.snap_reqs);
            }
            "HandleInstallSnapshot" => self.install_snapshot(payload)?,
            "HandleInstallSnapshotResp" => {
                let rec = payload.as_record()?;
                let leader = get_u64(rec, "leader")?;
                let msg = get(rec, "msg")?.as_record()?;
                let resp = InstallSnapshotResp {
                    from: get_u64(msg, "from")?,
                    term: get_u64(msg, "term")?,
                    installed_index: get_u64(msg, "installedIndex")?,
                };
                self.take_sent(leader, &resp)?;
                let core = &mut self.cluster.node_mut(leader)?.core;
                core.handle_snapshot_sent(resp.from, Some(resp));
            }
            "ClientPropose" => {
                // One that was carried out before is in the log a second time, as in the model.
                self.cluster.step_client_propose(payload).await?;
            }
            "DropMessage" | "UpgradeNodeBinary" => {}
            "Init"
            | "ExpireLeaderPatience"
            | "StartPreVote"
            | "BroadcastAppendEntries"
            | "ToggleHoldLevel"
            | "TakeSnapshot"
            | "StartReadIndex"
            | "CrashAndRestart" => {
                self.cluster
                    .apply_action(&ItfValue::Variant {
                        tag: tag.to_string(),
                        value: Box::new(payload.clone()),
                    })
                    .await?;
            }
            other => return Err(format!("unknown step '{other}'")),
        }

        for id in [1u64, 2, 3] {
            self.cluster.collect_outbox(id).await?;
            let round = of_node(state, "hbRound", id)?.as_u64()?;
            let core = &mut self.cluster.node_mut(id)?.core;
            core.hb_round = round;
            // Whether a snapshot is on its way is not part of the model.
            core.snapshots_in_flight.clear();
            core.snapshot_rounds.clear();
        }
        for (to, req) in std::mem::take(&mut self.cluster.rv_reqs) {
            self.sent.insert(form(to, &req));
        }
        for (to, mut req) in std::mem::take(&mut self.cluster.ae_reqs) {
            req.round_id = 0;
            self.sent.insert(form(to, &req));
        }
        self.cluster.snap_reqs.clear();
        Ok(())
    }

    /// Checks that a node has sent this message to `to`.
    fn take_sent(&self, to: u64, msg: &impl std::fmt::Debug) -> ReplayResult<()> {
        let wanted = form(to, msg);
        if self.sent.contains(&wanted) {
            return Ok(());
        }
        let kind = wanted.split(" {").next().unwrap_or_default();
        let others: Vec<&str> = self
            .sent
            .iter()
            .map(String::as_str)
            .filter(|sent| sent.starts_with(kind))
            .collect();
        Err(format!("nobody has sent {wanted}, but only {others:#?}"))
    }

    fn vote_req(&mut self, payload: &ItfValue) -> ReplayResult<()> {
        let rec = payload.as_record()?;
        let target = get_u64(rec, "target")?;
        let msg = get(rec, "msg")?.as_record()?;
        let req = RequestVoteReq {
            term: get_u64(msg, "term")?,
            candidate_id: get_u64(msg, "candidateId")?,
            last_log_index: get_u64(msg, "lastLogIndex")?,
            last_log_term: get_u64(msg, "lastLogTerm")?,
            pre_vote: get(msg, "preVote")?.as_bool()?,
        };
        self.take_sent(target, &req)?;
        let (from, about) = (req.candidate_id, (req.pre_vote, req.term));
        let (resp, _) = self.cluster.node_mut(target)?.core.handle_request_vote(req);
        expect(
            "granted",
            &get(rec, "granted")?.as_bool()?,
            &resp.vote_granted,
        )?;
        self.sent.insert(form(from, &(about, resp)));
        Ok(())
    }

    async fn vote_resp(&mut self, payload: &ItfValue) -> ReplayResult<()> {
        let rec = payload.as_record()?;
        let target = get_u64(rec, "target")?;
        let msg = get(rec, "msg")?.as_record()?;
        let resp = RequestVoteResp {
            from: get_u64(msg, "from")?,
            term: get_u64(msg, "term")?,
            vote_granted: get(msg, "voteGranted")?.as_bool()?,
        };
        let pre_vote = get(msg, "preVote")?.as_bool()?;
        let term = get_u64(msg, "reqTerm")?;
        self.take_sent(target, &((pre_vote, term), resp.clone()))?;
        let core = &mut self.cluster.node_mut(target)?.core;
        if pre_vote {
            core.handle_pre_vote_response(term, &resp);
        } else {
            core.handle_vote_response(resp);
        }
        Ok(())
    }

    fn append_entries(&mut self, payload: &ItfValue, state: &State) -> ReplayResult<()> {
        let rec = payload.as_record()?;
        let target = get_u64(rec, "target")?;
        let msg = get(rec, "msg")?.as_record()?;
        let mut req = AppendEntriesReq {
            term: get_u64(msg, "term")?,
            leader_id: get_u64(msg, "leaderId")?,
            prev_log_index: get_u64(msg, "prevLogIndex")?,
            prev_log_term: get_u64(msg, "prevLogTerm")?,
            entries: entries(get(msg, "entries")?)?,
            leader_commit: get_u64(msg, "leaderCommit")?,
            round_id: 0,
            base_level: match optional(get(msg, "baseLevel")?)? {
                Some(level) => Some(feature_level(level)?),
                None => None,
            },
            commit_level: match optional(get(msg, "commitLevel")?)? {
                Some(level) => Some(u32::try_from(level).map_err(|err| err.to_string())?),
                None => None,
            },
        };
        self.take_sent(target, &req)?;
        req.round_id = get_u64(msg, "roundId")?;
        let leader = req.leader_id;
        let known = of_node(state, "nodeMaxLevel", target)?.as_u32()?;
        let core = &mut self.cluster.node_mut(target)?.core;
        let (mut resp, heard) = core.handle_append_entries(req);
        if heard {
            core.heard_leader();
        }
        expect("success", &get(rec, "success")?.as_bool()?, &resp.success)?;
        resp.supported_level = resp.supported_level.min(known);
        self.sent.insert(form(leader, &resp));
        Ok(())
    }

    fn append_resp(&mut self, payload: &ItfValue) -> ReplayResult<()> {
        let rec = payload.as_record()?;
        let target = get_u64(rec, "target")?;
        let msg = get(rec, "msg")?.as_record()?;
        let index = get_u64(msg, "conflictIndex")?;
        let resp = AppendEntriesResp {
            from: get_u64(msg, "from")?,
            term: get_u64(msg, "term")?,
            success: get(msg, "success")?.as_bool()?,
            match_index: get_u64(msg, "matchIndex")?,
            conflict_index: (index != 0).then_some(index),
            conflict_term: optional(get(msg, "conflictTerm")?)?,
            round_id: get_u64(msg, "roundId")?,
            supported_level: get_u32(msg, "supportedLevel")?,
        };
        self.take_sent(target, &resp)?;
        let core = &mut self.cluster.node_mut(target)?.core;
        let hold = std::mem::replace(&mut core.config.hold_level, true);
        core.handle_append_response(resp);
        core.config.hold_level = hold;
        Ok(())
    }

    fn install_snapshot(&mut self, payload: &ItfValue) -> ReplayResult<()> {
        let rec = payload.as_record()?;
        let target = get_u64(rec, "target")?;
        let msg = get(rec, "msg")?.as_record()?;
        let (leader, term) = (get_u64(msg, "leaderId")?, get_u64(msg, "term")?);
        let last = (
            get_u64(msg, "lastIncludedIndex")?,
            get_u64(msg, "lastIncludedTerm")?,
        );
        let req = (self.snapshots.iter())
            .find(|(to, req)| {
                *to == target
                    && (req.leader_id, req.term) == (leader, term)
                    && (req.last_included_index, req.last_included_term) == last
            })
            .map(|(_, req)| req.clone())
            .ok_or("nobody has sent this snapshot")?;
        let core = &mut self.cluster.node_mut(target)?.core;
        let (resp, heard) = core.handle_install_snapshot(req);
        if heard {
            core.heard_leader();
        }
        self.sent.insert(form(leader, &resp));
        Ok(())
    }

    fn compare(&self, state: &State) -> ReplayResult<()> {
        self.cluster.verify_state(state, 0)?;
        for (&id, node) in &self.cluster.nodes {
            let core = &node.core;
            let model = |name| of_node(state, name, id);
            let check = || -> ReplayResult<()> {
                expect(
                    "snapshotTerm",
                    &model("snapshotTerm")?.as_u64()?,
                    &core.snapshot_term,
                )?;
                let log = entries(model("log")?)?;
                expect("log", &format!("{log:?}"), &format!("{:?}", core.log))?;
                let machine = &core.state_machine;
                expect(
                    "nextJobId",
                    &model("nextJobId")?.as_u64()?,
                    &machine.next_job_id,
                )?;
                let dedup: BTreeMap<_, _> = machine.dedup_table.clone().into_iter().collect();
                expect("dedupTable", &dedup_table(model("dedupTable")?)?, &dedup)?;
                expect(
                    "holdLevel",
                    &model("holdLevel")?.as_bool()?,
                    &core.config.hold_level,
                )?;

                let mut reads = Vec::new();
                for read in list(model("pendingReads")?)? {
                    let read = read.as_record()?;
                    let mut acks = BTreeSet::new();
                    for ack in get(read, "acks")?.as_set()? {
                        acks.insert(ack.as_u64()?);
                    }
                    reads.push((get_u64(read, "readIndex")?, get_u64(read, "roundId")?, acks));
                }
                let own: Vec<_> = (core.pending_reads.iter())
                    .map(|r| (r.read_index, r.round_id, r.acks.iter().copied().collect()))
                    .collect();
                expect("pendingReads", &reads, &own)?;

                if core.role != Role::Leader {
                    return Ok(());
                }
                let start = model("termStartIndex")?.as_u64()?;
                expect("termStartIndex", &start, &core.term_start_index)?;
                for (name, own) in [
                    ("nextIndex", &core.next_index),
                    ("matchIndex", &core.match_index),
                ] {
                    for (peer, index) in own {
                        let model = of(model(name)?, *peer)?.as_u64()?;
                        expect(&format!("{name} of peer {peer}"), &model, index)?;
                    }
                }
                Ok(())
            };
            check().map_err(|err| format!("node {id}: {err}"))?;
        }
        Ok(())
    }
}

/// How a message to `to` is remembered.
fn form(to: u64, msg: &impl std::fmt::Debug) -> String {
    format!("{msg:?} to {to}")
}

fn expect<T: PartialEq + std::fmt::Debug>(what: &str, model: &T, own: &T) -> ReplayResult<()> {
    if model == own {
        return Ok(());
    }
    Err(format!("{what}: {model:?} in the model, but {own:?}"))
}

fn get<'a>(rec: &'a State, key: &str) -> ReplayResult<&'a ItfValue> {
    rec.get(key).ok_or_else(|| format!("missing '{key}'"))
}

fn of(map: &ItfValue, id: u64) -> ReplayResult<&ItfValue> {
    (map.as_map()?.iter())
        .find(|(key, _)| key.as_u64() == Ok(id))
        .map(|(_, value)| value)
        .ok_or_else(|| format!("nothing for node {id}"))
}

fn of_node<'a>(state: &'a State, name: &str, id: u64) -> ReplayResult<&'a ItfValue> {
    of(get(state, name)?, id).map_err(|err| format!("{name}: {err}"))
}

fn list(value: &ItfValue) -> ReplayResult<&[ItfValue]> {
    match value {
        ItfValue::List(items) => Ok(items),
        other => Err(format!("expected a list, got {other:?}")),
    }
}

/// The model has -1 where the code has `None`.
fn optional(value: &ItfValue) -> ReplayResult<Option<u64>> {
    match value.as_int()? {
        -1 => Ok(None),
        _ => Ok(Some(value.as_u64()?)),
    }
}

fn feature_level(level: u64) -> ReplayResult<FeatureLevel> {
    let level = u32::try_from(level).map_err(|err| err.to_string())?;
    FeatureLevel::try_from(level).map_err(|err| err.to_string())
}

fn entries(value: &ItfValue) -> ReplayResult<Vec<LogEntry>> {
    let mut entries = Vec::new();
    for entry in list(value)? {
        let entry = entry.as_record()?;
        let command = match get(entry, "cmd")?.as_variant()? {
            ("NoOp", _) => ClusterCommand::NoOp,
            ("SetFeatureLevel", level) => {
                ClusterCommand::SetFeatureLevel(feature_level(level.as_u64()?)?)
            }
            ("SubmitScanJob", job) => {
                let job = job.as_record()?;
                let mut paths = Vec::new();
                for path in list(get(job, "paths")?)? {
                    paths.push(path.as_str()?.to_string());
                }
                ClusterCommand::SubmitScanJob {
                    paths,
                    max_attempts: get_u32(job, "maxAttempts")?,
                }
            }
            (other, _) => return Err(format!("unknown command '{other}'")),
        };
        entries.push(LogEntry {
            index: get_u64(entry, "index")?,
            term: get_u64(entry, "term")?,
            request: ClientRequest {
                client_id: get(entry, "clientId")?.as_str()?.to_string(),
                request_id: get_u64(entry, "reqId")?,
                command,
            },
        });
    }
    Ok(entries)
}

fn dedup_table(value: &ItfValue) -> ReplayResult<BTreeMap<String, (u64, CommandOutcome)>> {
    let mut table = BTreeMap::new();
    for (client, entry) in value.as_map()? {
        let entry = entry.as_record()?;
        let outcome = match get(entry, "outcome")?.as_variant()? {
            ("Applied", _) => CommandOutcome::Applied,
            ("StaleDuplicate", _) => CommandOutcome::StaleDuplicate,
            ("JobSubmitted", id) => CommandOutcome::JobSubmitted {
                job_id: id.as_u64()?,
            },
            (other, _) => return Err(format!("unknown outcome '{other}'")),
        };
        table.insert(
            client.as_str()?.to_string(),
            (get_u64(entry, "reqId")?, outcome),
        );
    }
    Ok(table)
}

fn read_trace(path: &Path) -> ReplayResult<ItfTrace> {
    let raw = std::fs::read_to_string(path).map_err(|err| format!("{}: {err}", path.display()))?;
    ItfTrace::parse_str(&raw).map_err(|err| format!("{}: {err}", path.display()))
}

/// The traces in `dir`, in order of their names.
fn traces_in(dir: &Path) -> ReplayResult<Vec<(String, ItfTrace)>> {
    let mut traces = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|err| err.to_string())? {
        let path = entry.map_err(|err| err.to_string())?.path();
        traces.push((path.display().to_string(), read_trace(&path)?));
    }
    traces.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(traces)
}

fn committed_traces() -> ReplayResult<Vec<(String, ItfTrace)>> {
    traces_in(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/traces/quint"))
}

#[tokio::test]
async fn quint_traces_match_the_code() -> ReplayResult<()> {
    let traces = committed_traces()?;
    let mut steps = BTreeSet::new();
    let mut levels = BTreeSet::new();
    for (name, trace) in &traces {
        (QuintReplay::new()?.replay(trace).await).map_err(|err| format!("{name}: {err}"))?;
        for state in &trace.states {
            steps.insert(get(state, "lastAction")?.as_variant()?.0);
            for id in [1u64, 2, 3] {
                levels.insert(of_node(state, "featureLevel", id)?.as_int()?);
            }
        }
    }
    // They are chosen to cover this. If the model changes, new ones have to as well.
    for step in [
        "HandlePreVoteResp",
        "HandleVoteResp",
        "HandleAppendResp",
        "MaybeRaiseLevel",
        "UpgradeNodeBinary",
        "TakeSnapshot",
        "HandleInstallSnapshotResp",
        "StartReadIndex",
        "ClientPropose",
        "CrashAndRestart",
    ] {
        if !steps.contains(step) {
            return Err(format!("no trace has the step {step}"));
        }
    }
    if !levels.contains(&4) {
        return Err("no trace gets to level 4".to_string());
    }
    Ok(())
}

#[tokio::test]
async fn quint_replay_notices_other_behaviour() -> ReplayResult<()> {
    let (_, trace) = (committed_traces()?.into_iter().next()).ok_or("no traces")?;
    let last = trace.states.len().saturating_sub(1);
    for name in ["currentTerm", "commitIndex", "nextJobId", "snapshotTerm"] {
        let mut changed = trace.clone();
        let value = changed.states.get_mut(last).and_then(|s| s.get_mut(name));
        let Some(ItfValue::Map(nodes)) = value else {
            return Err(format!("{name} is not a map"));
        };
        for (_, number) in nodes {
            *number = ItfValue::Int(99);
        }
        match QuintReplay::new()?.replay(&changed).await {
            Err(err) if err.contains(name) => {}
            other => return Err(format!("changed {name}, but got {other:?}")),
        }
    }
    Ok(())
}

/// Makes new traces and replays them. `QUINT` names the program if it is not on the `PATH`,
/// and `QUINT_TRACES` (default 20) sets how many.
async fn replay_new_traces(step: &str) -> ReplayResult<()> {
    let default = if cfg!(windows) { "quint.cmd" } else { "quint" };
    let quint = std::env::var("QUINT").unwrap_or_else(|_| default.to_string());
    let count = std::env::var("QUINT_TRACES").unwrap_or_else(|_| "20".to_string());
    let spec = Path::new(env!("CARGO_MANIFEST_DIR")).join("specs/cip_cluster.qnt");
    let dir = TempDir::new().map_err(|err| err.to_string())?;
    let output = std::process::Command::new(&quint)
        .arg("run")
        .arg(&spec)
        .args(["--max-steps=60", "--verbosity=1"])
        .arg("--invariant=allSafetyInvariants")
        .arg(format!("--step={step}"))
        .arg(format!("--max-samples={count}"))
        .arg(format!("--n-traces={count}"))
        .arg("--out-itf={seq}.itf.json")
        .current_dir(dir.path())
        .output()
        .map_err(|err| format!("could not run {quint}: {err}"))?;
    if !output.status.success() {
        let text = [output.stdout, output.stderr].concat();
        return Err(format!("quint: {}", String::from_utf8_lossy(&text)));
    }
    let traces = traces_in(dir.path())?;
    if traces.is_empty() {
        return Err("quint made no traces".to_string());
    }
    for (name, trace) in &traces {
        if let Err(err) = QuintReplay::new()?.replay(trace).await {
            let kept = dir.keep();
            return Err(format!("{name} (kept in {}): {err}", kept.display()));
        }
    }
    Ok(())
}

#[tokio::test]
#[ignore = "needs the Quint command line program"]
async fn live_quint_random_steps_match_the_code() -> ReplayResult<()> {
    replay_new_traces("step").await
}

#[tokio::test]
#[ignore = "needs the Quint command line program"]
async fn live_quint_guided_steps_match_the_code() -> ReplayResult<()> {
    replay_new_traces("guidedStep").await
}
