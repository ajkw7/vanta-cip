// -*- mode: Bluespec; -*-
// Quint specification for cip-cluster:
// Raft consensus + Pre-Vote + ReadIndex + Log Compaction / InstallSnapshot
// + Rolling Feature-Level Upgrades (V0..V4) + V4 Client Dedup Forgetting.
//
// Models crates/cip-cluster/src/raft.rs and crates/cip-cluster/src/state_machine.rs. Where one call
// there does several things, such as electing a leader and sending its first messages, they are
// separate steps here. src/raft_replay.rs runs traces of this model against that code.

module cip_cluster {

  // ---------------------------------------------------------------------------
  // Types
  // ---------------------------------------------------------------------------

  type NodeId = int
  type Term = int
  type Index = int
  type Level = int
  type ClientId = str
  type ReqId = int

  type Role = Follower | Candidate | Leader

  type Command =
    | NoOp
    | SetFeatureLevel(Level)
    | SubmitScanJob({ paths: List[str], maxAttempts: int })
    | MergeTwin

  type LogEntry = {
    index: Index,
    term: Term,
    clientId: ClientId,
    reqId: ReqId,
    cmd: Command,
  }

  type Outcome =
    | Applied
    | StaleDuplicate
    | JobSubmitted(int)

  type DedupEntry = {
    reqId: ReqId,
    outcome: Outcome,
  }

  type StateMachine = {
    featureLevel: int,   // -1 models None (uninitialized), 0..4 models Some(V0..V4)
    nextJobId: int,
    jobs: Set[int],
    dedupTable: ClientId -> DedupEntry,
    clientLastActive: ClientId -> int,
    clientClock: int,
  }

  type RequestVoteReq = {
    term: Term,
    candidateId: NodeId,
    lastLogIndex: Index,
    lastLogTerm: Term,
    preVote: bool,
    target: NodeId,
  }

  type RequestVoteResp = {
    from: NodeId,
    to: NodeId,
    term: Term,
    voteGranted: bool,
    preVote: bool,
    reqTerm: Term,
  }

  type AppendEntriesReq = {
    term: Term,
    leaderId: NodeId,
    prevLogIndex: Index,
    prevLogTerm: Term,
    entries: List[LogEntry],
    leaderCommit: Index,
    roundId: int,
    baseLevel: int,      // -1 models None
    commitLevel: int,    // -1 models None
    target: NodeId,
  }

  type AppendEntriesResp = {
    from: NodeId,
    to: NodeId,
    term: Term,
    success: bool,
    matchIndex: Index,
    conflictIndex: int,  // 0 models None
    conflictTerm: int,   // -1 models None
    roundId: int,
    supportedLevel: Level,
  }

  type InstallSnapshotReq = {
    term: Term,
    leaderId: NodeId,
    lastIncludedIndex: Index,
    lastIncludedTerm: Term,
    snapshotState: StateMachine,
    target: NodeId,
  }

  type InstallSnapshotResp = {
    from: NodeId,
    to: NodeId,
    term: Term,
    installedIndex: Index,
  }

  type PendingRead = {
    readId: int,
    readIndex: Index,
    roundId: int,
    acks: Set[NodeId],
  }

  type CompletedRead = {
    readId: int,
    readIndex: Index,
    maxCommittedAtStart: Index,
    appliedIndex: Index,
    featureLevel: int,
  }

  // Witness ADT recording the exact transition taken at every step for unambiguous ITF replay.
  type ActionWitness =
    | Init
    | ExpireLeaderPatience(NodeId)
    | StartPreVote(NodeId)
    | HandlePreVoteReq({ target: NodeId, from: NodeId, term: Term, granted: bool, msg: RequestVoteReq })
    | HandlePreVoteResp({ target: NodeId, from: NodeId, term: Term, granted: bool, msg: RequestVoteResp })
    | HandleVoteReq({ target: NodeId, from: NodeId, term: Term, granted: bool, msg: RequestVoteReq })
    | HandleVoteResp({ target: NodeId, from: NodeId, term: Term, granted: bool, msg: RequestVoteResp })
    | BroadcastAppendEntries(NodeId)
    | HandleAppendEntries({ target: NodeId, leader: NodeId, term: Term, success: bool, msg: AppendEntriesReq })
    | HandleAppendResp({ target: NodeId, from: NodeId, term: Term, success: bool, msg: AppendEntriesResp })
    | MaybeRaiseLevel({ leader: NodeId, targetLevel: Level })
    | ToggleHoldLevel({ node: NodeId, hold: bool })
    | UpgradeNodeBinary({ node: NodeId, maxLevel: Level })
    | TakeSnapshot({ node: NodeId, index: Index })
    | SendInstallSnapshot({ leader: NodeId, target: NodeId, index: Index })
    | HandleInstallSnapshot({ target: NodeId, leader: NodeId, index: Index, msg: InstallSnapshotReq })
    | HandleInstallSnapshotResp({ leader: NodeId, from: NodeId, index: Index, msg: InstallSnapshotResp })
    | StartReadIndex({ leader: NodeId, readId: int, readIndex: Index })
    | ClientPropose({ leader: NodeId, clientId: ClientId, reqId: ReqId })
    | DropMessage(str)
    | CrashAndRestart(NodeId)

  // ---------------------------------------------------------------------------
  // Constants
  // ---------------------------------------------------------------------------

  pure val NODES: Set[NodeId] = Set(1, 2, 3)
  pure val QUORUM: int = 2
  pure val MAX_LEVEL: Level = 4          // V0=0 .. V4=4
  pure val SNAPSHOT_THRESHOLD: int = 3
  pure val CLIENTS: Set[ClientId] = Set("c1", "c2", "c3", "c4")
  pure val MAX_CLIENTS: int = 3
  pure val CLIENTS_KEPT: int = 2

  pure val MAX_TERM: Term = 5
  pure val MAX_LOG_LEN: int = 8
  pure val NONE_ID: int = 0
  pure val NONE_LEVEL: int = -1

  // ---------------------------------------------------------------------------
  // State variables (1:1 with RaftCore & ClusterStateMachine)
  // ---------------------------------------------------------------------------

  // Consensus state
  var role: NodeId -> Role
  var currentTerm: NodeId -> Term
  var votedFor: NodeId -> NodeId          // 0 models None
  var leaderId: NodeId -> NodeId          // 0 models None
  var votesReceived: NodeId -> Set[NodeId]
  var preVotes: NodeId -> Set[NodeId]
  var preVoteTerm: NodeId -> Term         // 0 models None
  var heardLeader: NodeId -> bool

  // Log & snapshot state
  var snapshotIndex: NodeId -> Index
  var snapshotTerm: NodeId -> Term
  var snapshotState: NodeId -> StateMachine
  var log: NodeId -> List[LogEntry]
  var commitIndex: NodeId -> Index
  var lastApplied: NodeId -> Index
  var termStartIndex: NodeId -> Index
  var hbRound: NodeId -> int
  var nextIndex: NodeId -> (NodeId -> Index)
  var matchIndex: NodeId -> (NodeId -> Index)

  // Rolling feature-level upgrade state
  var baseLevel: NodeId -> int            // -1 models None, 0..4 models Some(V0..V4)
  var peerLevels: NodeId -> (NodeId -> Level)
  var levelDiffers: NodeId -> bool
  var holdLevel: NodeId -> bool
  var nodeMaxLevel: NodeId -> Level

  // Replicated state machine state (projected per node)
  var featureLevel: NodeId -> int         // -1 models None, 0..4 models Some(V0..V4)
  var nextJobId: NodeId -> int
  var jobs: NodeId -> Set[int]
  var dedupTable: NodeId -> (ClientId -> DedupEntry)
  var clientLastActive: NodeId -> (ClientId -> int)
  var clientClock: NodeId -> int

  // ReadIndex & ghost history
  var pendingReads: NodeId -> List[PendingRead]
  var completedReads: List[CompletedRead]
  var maxCommittedAtReadStart: int -> Index
  var nextReadId: int

  // Network message bags
  var rvReqs: Set[RequestVoteReq]
  var rvResps: Set[RequestVoteResp]
  var aeReqs: Set[AppendEntriesReq]
  var aeResps: Set[AppendEntriesResp]
  var snapReqs: Set[InstallSnapshotReq]
  var snapResps: Set[InstallSnapshotResp]

  // Ghost: what the invariants about single steps compare with, from before the step
  var before: {
    role: NodeId -> Role,
    term: NodeId -> Term,
    votedFor: NodeId -> NodeId,
    heardLeader: NodeId -> bool,
    applied: NodeId -> Index,
    level: NodeId -> int,
    dedup: NodeId -> (ClientId -> DedupEntry),
  }

  // Witness recording the exact transition at every step
  var lastAction: ActionWitness

  // ---------------------------------------------------------------------------
  // Pure helpers
  // ---------------------------------------------------------------------------

  pure def emptyStateMachine(lvl: int): StateMachine = {
    featureLevel: lvl,
    nextJobId: 1,
    jobs: Set(),
    dedupTable: Map(),
    clientLastActive: Map(),
    clientClock: 0,
  }

  pure def effectiveLevel(lvl: int): Level =
    if (lvl == NONE_LEVEL) 1 else lvl

  pure def lastIdx(n: NodeId, snapIdx: NodeId -> Index, lg: NodeId -> List[LogEntry]): Index =
    if (lg.get(n).length() == 0) snapIdx.get(n)
    else lg.get(n)[lg.get(n).length() - 1].index

  pure def lastTrm(n: NodeId, snapTrm: NodeId -> Term, lg: NodeId -> List[LogEntry]): Term =
    if (lg.get(n).length() == 0) snapTrm.get(n)
    else lg.get(n)[lg.get(n).length() - 1].term

  pure def termAtIndex(
    n: NodeId,
    idx: Index,
    snapIdx: NodeId -> Index,
    snapTrm: NodeId -> Term,
    lg: NodeId -> List[LogEntry]
  ): int =
    if (idx == 0) 0
    else if (idx == snapIdx.get(n)) snapTrm.get(n)
    else if (idx < snapIdx.get(n)) -1
    else {
      val off = idx - snapIdx.get(n) - 1
      if (off >= 0 and off < lg.get(n).length()) lg.get(n)[off].term
      else -1
    }

  pure def isUpToDate(cTerm: Term, cIdx: Index, lTerm: Term, lIdx: Index): bool =
    cTerm > lTerm or (cTerm == lTerm and cIdx >= lIdx)

  pure def logMatches(a: List[LogEntry], b: List[LogEntry]): bool =
    a.foldl(true, (acc, ea) =>
      acc and b.foldl(true, (acc2, eb) =>
        acc2 and ((ea.index == eb.index and ea.term == eb.term) implies ea.cmd == eb.cmd)
      )
    )

  pure def peersOf(n: NodeId): Set[NodeId] = NODES.exclude(Set(n))

  pure def minInt(a: int, b: int): int = if (a <= b) a else b
  pure def maxInt(a: int, b: int): int = if (a >= b) a else b

  // Quint does not compare strings. This is the order of CLIENTS.
  pure def clientRank(c: ClientId): int =
    if (c == "c1") 1 else if (c == "c2") 2 else if (c == "c3") 3 else 4

  // Computes the (lastActive, clientId) eviction order matching forget_idle_clients in state_machine.rs.
  // Clients missing from clientLastActive have lastActive = 0 and tie-break lexicographically by clientId.
  pure def evictKeyLess(
    aId: ClientId,
    bId: ClientId,
    lastActive: ClientId -> int
  ): bool = {
    val aAct = if (lastActive.keys().contains(aId)) lastActive.get(aId) else 0
    val bAct = if (lastActive.keys().contains(bId)) lastActive.get(bId) else 0
    aAct < bAct or (aAct == bAct and clientRank(aId) < clientRank(bId))
  }

  // Computes the single oldest client in a non-empty set for iterative trimming.
  pure def oldestClient(ids: Set[ClientId], lastActive: ClientId -> int): ClientId =
    ids.fold("", (best, cid) =>
      if (best == "" or evictKeyLess(cid, best, lastActive)) cid else best
    )

  // Trims dedupTable down to CLIENTS_KEPT when size > MAX_CLIENTS (matching forget_idle_clients).
  // Bounded for MAX_CLIENTS = 3, CLIENTS_KEPT = 2, CLIENTS size = 4 (at most 2 evictions).
  pure def trimClients(
    tbl: ClientId -> DedupEntry,
    la: ClientId -> int
  ): { tbl: ClientId -> DedupEntry, la: ClientId -> int } =
    if (tbl.keys().size() <= MAX_CLIENTS) { tbl: tbl, la: la }
    else {
      val victim1 = oldestClient(tbl.keys(), la)
      val tbl1 = tbl.keys().exclude(Set(victim1)).mapBy(k => tbl.get(k))
      val la1 = la.keys().exclude(Set(victim1)).mapBy(k => la.get(k))
      if (tbl1.keys().size() <= CLIENTS_KEPT) { tbl: tbl1, la: la1 }
      else {
        val victim2 = oldestClient(tbl1.keys(), la1)
        val tbl2 = tbl1.keys().exclude(Set(victim2)).mapBy(k => tbl1.get(k))
        val la2 = la1.keys().exclude(Set(victim2)).mapBy(k => la1.get(k))
        { tbl: tbl2, la: la2 }
      }
    }

  // Applies a single LogEntry to a node's StateMachine snapshot.
  // Models:
  // - retry hits return cached outcome WITHOUT updating clientLastActive or clientClock
  // - stale requests return StaleDuplicate without mutating state
  // - V3->V4 SetFeatureLevel(4) immediately trims surplus clients
  pure def applyEntryToSm(sm: StateMachine, entry: LogEntry): StateMachine = {
    val hasKey = entry.clientId != "" and entry.reqId > 0
    val isDup = hasKey and sm.dedupTable.keys().contains(entry.clientId)
      and entry.reqId <= sm.dedupTable.get(entry.clientId).reqId
    if (isDup) sm
    else {
      val afterCmd = match entry.cmd {
        | NoOp => { sm: sm, outcome: Applied }
        | MergeTwin => { sm: sm, outcome: Applied }
        | SubmitScanJob(_) => {
            val jid = sm.nextJobId
            val sm2 = { ...sm, nextJobId: jid + 1, jobs: sm.jobs.union(Set(jid)) }
            { sm: sm2, outcome: JobSubmitted(jid) }
          }
        | SetFeatureLevel(lvl) => {
            val cur = effectiveLevel(sm.featureLevel)
            val sm2 = { ...sm, featureLevel: maxInt(cur, lvl) }
            { sm: sm2, outcome: Applied }
          }
      }
      val eff = effectiveLevel(afterCmd.sm.featureLevel)
      val afterDedup =
        if (not(hasKey)) afterCmd.sm
        else {
          val newClock = if (eff >= 4) afterCmd.sm.clientClock + 1 else afterCmd.sm.clientClock
          val newLa =
            if (eff >= 4) afterCmd.sm.clientLastActive.put(entry.clientId, newClock)
            else afterCmd.sm.clientLastActive
          val newTbl = afterCmd.sm.dedupTable.put(entry.clientId, {
            reqId: entry.reqId,
            outcome: afterCmd.outcome,
          })
          { ...afterCmd.sm, clientClock: newClock, clientLastActive: newLa, dedupTable: newTbl }
        }
      if (eff >= 4) {
        val trimmed = trimClients(afterDedup.dedupTable, afterDedup.clientLastActive)
        { ...afterDedup, dedupTable: trimmed.tbl, clientLastActive: trimmed.la }
      } else afterDedup
    }
  }

  // ---------------------------------------------------------------------------
  // Initial state
  // ---------------------------------------------------------------------------

  action init = all {
    role' = NODES.mapBy(_ => Follower),
    currentTerm' = NODES.mapBy(_ => 0),
    votedFor' = NODES.mapBy(_ => NONE_ID),
    leaderId' = NODES.mapBy(_ => NONE_ID),
    votesReceived' = NODES.mapBy(_ => Set()),
    preVotes' = NODES.mapBy(_ => Set()),
    preVoteTerm' = NODES.mapBy(_ => 0),
    heardLeader' = NODES.mapBy(_ => false),

    snapshotIndex' = NODES.mapBy(_ => 0),
    snapshotTerm' = NODES.mapBy(_ => 0),
    snapshotState' = NODES.mapBy(_ => emptyStateMachine(NONE_LEVEL)),
    log' = NODES.mapBy(_ => []),
    commitIndex' = NODES.mapBy(_ => 0),
    lastApplied' = NODES.mapBy(_ => 0),
    termStartIndex' = NODES.mapBy(_ => 0),
    hbRound' = NODES.mapBy(_ => 1),
    nextIndex' = NODES.mapBy(_ => NODES.mapBy(_ => 1)),
    matchIndex' = NODES.mapBy(_ => NODES.mapBy(_ => 0)),

    baseLevel' = NODES.mapBy(_ => NONE_LEVEL),
    peerLevels' = NODES.mapBy(_ => NODES.mapBy(_ => 0)),
    levelDiffers' = NODES.mapBy(_ => false),
    holdLevel' = NODES.mapBy(_ => false),
    // A cluster of mixed versions
    nondet m = NODES.setOfMaps(Set(2, 3, 4)).oneOf(); nodeMaxLevel' = m,

    featureLevel' = NODES.mapBy(_ => NONE_LEVEL),
    nextJobId' = NODES.mapBy(_ => 1),
    jobs' = NODES.mapBy(_ => Set()),
    dedupTable' = NODES.mapBy(_ => Map()),
    clientLastActive' = NODES.mapBy(_ => Map()),
    clientClock' = NODES.mapBy(_ => 0),

    pendingReads' = NODES.mapBy(_ => []),
    completedReads' = [],
    maxCommittedAtReadStart' = Map(),
    nextReadId' = 1,

    rvReqs' = Set(),
    rvResps' = Set(),
    aeReqs' = Set(),
    aeResps' = Set(),
    snapReqs' = Set(),
    snapResps' = Set(),

    before' = {
      role: NODES.mapBy(_ => Follower),
      term: NODES.mapBy(_ => 0),
      votedFor: NODES.mapBy(_ => NONE_ID),
      heardLeader: NODES.mapBy(_ => false),
      applied: NODES.mapBy(_ => 0),
      level: NODES.mapBy(_ => NONE_LEVEL),
      dedup: NODES.mapBy(_ => Map()),
    },
    lastAction' = Init,
  }

  // ---------------------------------------------------------------------------
  // State-machine projection helpers
  // ---------------------------------------------------------------------------

  def nodeSm(n: NodeId): StateMachine = {
    featureLevel: featureLevel.get(n),
    nextJobId: nextJobId.get(n),
    jobs: jobs.get(n),
    dedupTable: dedupTable.get(n),
    clientLastActive: clientLastActive.get(n),
    clientClock: clientClock.get(n),
  }

  // Part of every step.
  action noteBefore: bool =
    before' = {
      role: role, term: currentTerm, votedFor: votedFor, heardLeader: heardLeader,
      applied: lastApplied, level: featureLevel, dedup: dedupTable,
    }

  action writeNodeSm(n: NodeId, sm: StateMachine): bool = all {
    featureLevel' = featureLevel.set(n, sm.featureLevel),
    nextJobId' = nextJobId.set(n, sm.nextJobId),
    jobs' = jobs.set(n, sm.jobs),
    dedupTable' = dedupTable.set(n, sm.dedupTable),
    clientLastActive' = clientLastActive.set(n, sm.clientLastActive),
    clientClock' = clientClock.set(n, sm.clientClock),
  }

  // ---------------------------------------------------------------------------
  // Pre-Vote & Election actions
  // ---------------------------------------------------------------------------

  action expireLeaderPatience(n: NodeId): bool = all {
    role.get(n) == Follower,
    heardLeader.get(n),
    heardLeader' = heardLeader.set(n, false),
    noteBefore,
    lastAction' = ExpireLeaderPatience(n),
    // unchanged
    role' = role, currentTerm' = currentTerm, votedFor' = votedFor, leaderId' = leaderId,
    votesReceived' = votesReceived, preVotes' = preVotes, preVoteTerm' = preVoteTerm,
    snapshotIndex' = snapshotIndex, snapshotTerm' = snapshotTerm, snapshotState' = snapshotState,
    log' = log, commitIndex' = commitIndex, lastApplied' = lastApplied,
    termStartIndex' = termStartIndex, hbRound' = hbRound, nextIndex' = nextIndex, matchIndex' = matchIndex,
    baseLevel' = baseLevel, peerLevels' = peerLevels, levelDiffers' = levelDiffers,
    holdLevel' = holdLevel, nodeMaxLevel' = nodeMaxLevel,
    featureLevel' = featureLevel, nextJobId' = nextJobId, jobs' = jobs,
    dedupTable' = dedupTable, clientLastActive' = clientLastActive, clientClock' = clientClock,
    pendingReads' = pendingReads, completedReads' = completedReads,
    maxCommittedAtReadStart' = maxCommittedAtReadStart, nextReadId' = nextReadId,
    rvReqs' = rvReqs, rvResps' = rvResps, aeReqs' = aeReqs, aeResps' = aeResps,
    snapReqs' = snapReqs, snapResps' = snapResps,
  }

  action startPreVote(n: NodeId): bool = {
    val t = currentTerm.get(n) + 1
    val reqs = peersOf(n).map(p => {
      term: t,
      candidateId: n,
      lastLogIndex: lastIdx(n, snapshotIndex, log),
      lastLogTerm: lastTrm(n, snapshotTerm, log),
      preVote: true,
      target: p,
    })
    all {
      role.get(n) != Leader,
      t <= MAX_TERM,
      leaderId' = leaderId.set(n, NONE_ID),
      preVotes' = preVotes.set(n, Set(n)),
      preVoteTerm' = preVoteTerm.set(n, t),
      rvReqs' = rvReqs.union(reqs),
      noteBefore,
      lastAction' = StartPreVote(n),
      role' = role, currentTerm' = currentTerm, votedFor' = votedFor,
      votesReceived' = votesReceived, heardLeader' = heardLeader,
      snapshotIndex' = snapshotIndex, snapshotTerm' = snapshotTerm, snapshotState' = snapshotState,
      log' = log, commitIndex' = commitIndex, lastApplied' = lastApplied,
      termStartIndex' = termStartIndex, hbRound' = hbRound, nextIndex' = nextIndex, matchIndex' = matchIndex,
      baseLevel' = baseLevel, peerLevels' = peerLevels, levelDiffers' = levelDiffers,
      holdLevel' = holdLevel, nodeMaxLevel' = nodeMaxLevel,
      featureLevel' = featureLevel, nextJobId' = nextJobId, jobs' = jobs,
      dedupTable' = dedupTable, clientLastActive' = clientLastActive, clientClock' = clientClock,
      pendingReads' = pendingReads, completedReads' = completedReads,
      maxCommittedAtReadStart' = maxCommittedAtReadStart, nextReadId' = nextReadId,
      rvResps' = rvResps, aeReqs' = aeReqs, aeResps' = aeResps,
      snapReqs' = snapReqs, snapResps' = snapResps,
    }
  }

  action handlePreVoteReq(req: RequestVoteReq): bool = {
    val n = req.target
    val hasLeader = role.get(n) == Leader or heardLeader.get(n)
    val upToDate = isUpToDate(
      req.lastLogTerm,
      req.lastLogIndex,
      lastTrm(n, snapshotTerm, log),
      lastIdx(n, snapshotIndex, log)
    )
    val grant = not(hasLeader) and req.term > currentTerm.get(n) and upToDate
    val resp = {
      from: n,
      to: req.candidateId,
      term: currentTerm.get(n),
      voteGranted: grant,
      preVote: true,
      reqTerm: req.term,
    }
    all {
      req.preVote,
      rvReqs.contains(req),
      rvResps' = rvResps.union(Set(resp)),
      noteBefore,
      lastAction' = HandlePreVoteReq({ target: n, from: req.candidateId, term: req.term, granted: grant, msg: req }),
      // Pre-vote never mutates target's term or votedFor
      role' = role, currentTerm' = currentTerm, votedFor' = votedFor, leaderId' = leaderId,
      votesReceived' = votesReceived, preVotes' = preVotes, preVoteTerm' = preVoteTerm, heardLeader' = heardLeader,
      snapshotIndex' = snapshotIndex, snapshotTerm' = snapshotTerm, snapshotState' = snapshotState,
      log' = log, commitIndex' = commitIndex, lastApplied' = lastApplied,
      termStartIndex' = termStartIndex, hbRound' = hbRound, nextIndex' = nextIndex, matchIndex' = matchIndex,
      baseLevel' = baseLevel, peerLevels' = peerLevels, levelDiffers' = levelDiffers,
      holdLevel' = holdLevel, nodeMaxLevel' = nodeMaxLevel,
      featureLevel' = featureLevel, nextJobId' = nextJobId, jobs' = jobs,
      dedupTable' = dedupTable, clientLastActive' = clientLastActive, clientClock' = clientClock,
      pendingReads' = pendingReads, completedReads' = completedReads,
      maxCommittedAtReadStart' = maxCommittedAtReadStart, nextReadId' = nextReadId,
      rvReqs' = rvReqs, aeReqs' = aeReqs, aeResps' = aeResps,
      snapReqs' = snapReqs, snapResps' = snapResps,
    }
  }

  action handlePreVoteResp(resp: RequestVoteResp): bool = {
    val n = resp.to
    val newVotes =
      if (resp.voteGranted and preVoteTerm.get(n) == resp.reqTerm)
        preVotes.get(n).union(Set(resp.from))
      else preVotes.get(n)
    val startElec = resp.voteGranted and preVoteTerm.get(n) == resp.reqTerm and newVotes.size() >= QUORUM
    val stepDown = not(resp.voteGranted) and resp.term > currentTerm.get(n)
    val nextTerm = if (startElec) currentTerm.get(n) + 1 else if (stepDown) resp.term else currentTerm.get(n)
    val newReqs =
      if (startElec)
        peersOf(n).map(p => {
          term: nextTerm,
          candidateId: n,
          lastLogIndex: lastIdx(n, snapshotIndex, log),
          lastLogTerm: lastTrm(n, snapshotTerm, log),
          preVote: false,
          target: p,
        })
      else Set()
    all {
      resp.preVote,
      rvResps.contains(resp),
      nextTerm <= MAX_TERM,
      role' = if (startElec) role.set(n, Candidate) else if (stepDown) role.set(n, Follower) else role,
      currentTerm' = currentTerm.set(n, nextTerm),
      votedFor' = if (startElec) votedFor.set(n, n) else if (stepDown) votedFor.set(n, NONE_ID) else votedFor,
      leaderId' = if (startElec or stepDown) leaderId.set(n, NONE_ID) else leaderId,
      votesReceived' = if (startElec) votesReceived.set(n, Set(n)) else if (stepDown) votesReceived.set(n, Set()) else votesReceived,
      preVotes' = if (startElec or stepDown) preVotes.set(n, Set()) else preVotes.set(n, newVotes),
      preVoteTerm' = if (startElec or stepDown) preVoteTerm.set(n, 0) else preVoteTerm,
      rvReqs' = rvReqs.union(newReqs),
      noteBefore,
      lastAction' = HandlePreVoteResp({ target: n, from: resp.from, term: resp.reqTerm, granted: resp.voteGranted, msg: resp }),
      heardLeader' = heardLeader,
      snapshotIndex' = snapshotIndex, snapshotTerm' = snapshotTerm, snapshotState' = snapshotState,
      log' = log, commitIndex' = commitIndex, lastApplied' = lastApplied,
      termStartIndex' = termStartIndex, hbRound' = hbRound, nextIndex' = nextIndex, matchIndex' = matchIndex,
      baseLevel' = baseLevel, peerLevels' = peerLevels, levelDiffers' = levelDiffers,
      holdLevel' = holdLevel, nodeMaxLevel' = nodeMaxLevel,
      featureLevel' = featureLevel, nextJobId' = nextJobId, jobs' = jobs,
      dedupTable' = dedupTable, clientLastActive' = clientLastActive, clientClock' = clientClock,
      pendingReads' = if (stepDown) pendingReads.set(n, []) else pendingReads,
      completedReads' = completedReads, maxCommittedAtReadStart' = maxCommittedAtReadStart, nextReadId' = nextReadId,
      rvResps' = rvResps, aeReqs' = aeReqs, aeResps' = aeResps,
      snapReqs' = snapReqs, snapResps' = snapResps,
    }
  }

  action handleVoteReq(req: RequestVoteReq): bool = {
    val n = req.target
    val newer = req.term > currentTerm.get(n)
    val effTerm = if (newer) req.term else currentTerm.get(n)
    val effVoted = if (newer) NONE_ID else votedFor.get(n)
    val canVote = effVoted == NONE_ID or effVoted == req.candidateId
    val upToDate = isUpToDate(
      req.lastLogTerm,
      req.lastLogIndex,
      lastTrm(n, snapshotTerm, log),
      lastIdx(n, snapshotIndex, log)
    )
    val grant = req.term >= effTerm and canVote and upToDate
    val resp = {
      from: n,
      to: req.candidateId,
      term: effTerm,
      voteGranted: grant,
      preVote: false,
      reqTerm: req.term,
    }
    all {
      not(req.preVote),
      rvReqs.contains(req),
      role' = if (newer) role.set(n, Follower) else role,
      currentTerm' = currentTerm.set(n, effTerm),
      votedFor' = if (grant) votedFor.set(n, req.candidateId) else votedFor.set(n, effVoted),
      leaderId' = if (newer) leaderId.set(n, NONE_ID) else leaderId,
      votesReceived' = if (newer) votesReceived.set(n, Set()) else votesReceived,
      preVotes' = if (newer or grant) preVotes.set(n, Set()) else preVotes,
      preVoteTerm' = if (newer or grant) preVoteTerm.set(n, 0) else preVoteTerm,
      pendingReads' = if (newer) pendingReads.set(n, []) else pendingReads,
      rvResps' = rvResps.union(Set(resp)),
      noteBefore,
      lastAction' = HandleVoteReq({ target: n, from: req.candidateId, term: req.term, granted: grant, msg: req }),
      heardLeader' = heardLeader,
      snapshotIndex' = snapshotIndex, snapshotTerm' = snapshotTerm, snapshotState' = snapshotState,
      log' = log, commitIndex' = commitIndex, lastApplied' = lastApplied,
      termStartIndex' = termStartIndex, hbRound' = hbRound, nextIndex' = nextIndex, matchIndex' = matchIndex,
      baseLevel' = baseLevel, peerLevels' = peerLevels, levelDiffers' = levelDiffers,
      holdLevel' = holdLevel, nodeMaxLevel' = nodeMaxLevel,
      featureLevel' = featureLevel, nextJobId' = nextJobId, jobs' = jobs,
      dedupTable' = dedupTable, clientLastActive' = clientLastActive, clientClock' = clientClock,
      completedReads' = completedReads, maxCommittedAtReadStart' = maxCommittedAtReadStart, nextReadId' = nextReadId,
      rvReqs' = rvReqs, aeReqs' = aeReqs, aeResps' = aeResps,
      snapReqs' = snapReqs, snapResps' = snapResps,
    }
  }

  action handleVoteResp(resp: RequestVoteResp): bool = {
    val n = resp.to
    val stepDown = resp.term > currentTerm.get(n)
    val count = not(stepDown) and role.get(n) == Candidate and resp.term == currentTerm.get(n) and resp.voteGranted
    val newVotes = if (count) votesReceived.get(n).union(Set(resp.from)) else votesReceived.get(n)
    val won = count and newVotes.size() >= QUORUM
    val noopIdx = lastIdx(n, snapshotIndex, log) + 1
    val noopEntry = { index: noopIdx, term: currentTerm.get(n), clientId: "", reqId: 0, cmd: NoOp }
    val adoptedBase = if (featureLevel.get(n) == NONE_LEVEL) 1 else baseLevel.get(n)
    val adoptedLvl = if (featureLevel.get(n) == NONE_LEVEL) 1 else featureLevel.get(n)
    all {
      not(resp.preVote),
      rvResps.contains(resp),
      not(won) or log.get(n).length() < MAX_LOG_LEN,
      role' = if (stepDown) role.set(n, Follower) else if (won) role.set(n, Leader) else role,
      currentTerm' = if (stepDown) currentTerm.set(n, resp.term) else currentTerm,
      votedFor' = if (stepDown) votedFor.set(n, NONE_ID) else votedFor,
      leaderId' = if (stepDown) leaderId.set(n, NONE_ID) else if (won) leaderId.set(n, n) else leaderId,
      votesReceived' = if (stepDown) votesReceived.set(n, Set()) else votesReceived.set(n, newVotes),
      preVotes' = if (stepDown) preVotes.set(n, Set()) else preVotes,
      preVoteTerm' = if (stepDown) preVoteTerm.set(n, 0) else preVoteTerm,
      baseLevel' = if (won) baseLevel.set(n, adoptedBase) else baseLevel,
      featureLevel' = if (won) featureLevel.set(n, adoptedLvl) else featureLevel,
      log' = if (won) log.set(n, log.get(n).append(noopEntry)) else log,
      termStartIndex' = if (won) termStartIndex.set(n, noopIdx) else termStartIndex,
      nextIndex' = if (won) nextIndex.set(n, NODES.mapBy(_ => noopIdx)) else nextIndex,
      matchIndex' = if (won) matchIndex.set(n, NODES.mapBy(_ => 0)) else matchIndex,
      peerLevels' = if (won) peerLevels.set(n, NODES.mapBy(_ => 0)) else peerLevels,
      pendingReads' = if (stepDown) pendingReads.set(n, []) else pendingReads,
      noteBefore,
      lastAction' = HandleVoteResp({ target: n, from: resp.from, term: resp.term, granted: resp.voteGranted, msg: resp }),
      heardLeader' = heardLeader,
      snapshotIndex' = snapshotIndex, snapshotTerm' = snapshotTerm, snapshotState' = snapshotState,
      commitIndex' = commitIndex, lastApplied' = lastApplied, hbRound' = hbRound,
      levelDiffers' = levelDiffers, holdLevel' = holdLevel, nodeMaxLevel' = nodeMaxLevel,
      nextJobId' = nextJobId, jobs' = jobs, dedupTable' = dedupTable,
      clientLastActive' = clientLastActive, clientClock' = clientClock,
      completedReads' = completedReads, maxCommittedAtReadStart' = maxCommittedAtReadStart, nextReadId' = nextReadId,
      rvReqs' = rvReqs, rvResps' = rvResps, aeReqs' = aeReqs, aeResps' = aeResps,
      snapReqs' = snapReqs, snapResps' = snapResps,
    }
  }

  // ---------------------------------------------------------------------------
  // AppendEntries, Commit, ReadIndex & Rolling Feature-Level actions
  // ---------------------------------------------------------------------------

  action broadcastAppendEntries(n: NodeId): bool = {
    val rnd = hbRound.get(n) + 1
    val bLvl = if (snapshotIndex.get(n) == 0) baseLevel.get(n) else NONE_LEVEL
    val cLvl = if (lastApplied.get(n) == commitIndex.get(n)) featureLevel.get(n) else NONE_LEVEL
    val reqs = peersOf(n).map(p => {
      val ni = nextIndex.get(n).get(p)
      val prevIdx = if (ni <= snapshotIndex.get(n)) lastIdx(n, snapshotIndex, log) else ni - 1
      val prevTrm = termAtIndex(n, prevIdx, snapshotIndex, snapshotTerm, log)
      val ents =
        if (ni <= snapshotIndex.get(n)) []
        else log.get(n).select(e => e.index > prevIdx)
      {
        term: currentTerm.get(n),
        leaderId: n,
        prevLogIndex: prevIdx,
        prevLogTerm: if (prevTrm < 0) 0 else prevTrm,
        entries: ents,
        leaderCommit: commitIndex.get(n),
        roundId: rnd,
        baseLevel: bLvl,
        commitLevel: cLvl,
        target: p,
      }
    })
    all {
      role.get(n) == Leader,
      hbRound' = hbRound.set(n, rnd),
      aeReqs' = aeReqs.union(reqs),
      noteBefore,
      lastAction' = BroadcastAppendEntries(n),
      role' = role, currentTerm' = currentTerm, votedFor' = votedFor, leaderId' = leaderId,
      votesReceived' = votesReceived, preVotes' = preVotes, preVoteTerm' = preVoteTerm, heardLeader' = heardLeader,
      snapshotIndex' = snapshotIndex, snapshotTerm' = snapshotTerm, snapshotState' = snapshotState,
      log' = log, commitIndex' = commitIndex, lastApplied' = lastApplied,
      termStartIndex' = termStartIndex, nextIndex' = nextIndex, matchIndex' = matchIndex,
      baseLevel' = baseLevel, peerLevels' = peerLevels, levelDiffers' = levelDiffers,
      holdLevel' = holdLevel, nodeMaxLevel' = nodeMaxLevel,
      featureLevel' = featureLevel, nextJobId' = nextJobId, jobs' = jobs,
      dedupTable' = dedupTable, clientLastActive' = clientLastActive, clientClock' = clientClock,
      pendingReads' = pendingReads, completedReads' = completedReads,
      maxCommittedAtReadStart' = maxCommittedAtReadStart, nextReadId' = nextReadId,
      rvReqs' = rvReqs, rvResps' = rvResps, aeResps' = aeResps,
      snapReqs' = snapReqs, snapResps' = snapResps,
    }
  }

  action handleAppendEntries(req: AppendEntriesReq): bool = {
    val n = req.target
    val stale = req.term < currentTerm.get(n)
    val localPrevTerm = termAtIndex(n, req.prevLogIndex, snapshotIndex, snapshotTerm, log)
    val prevOk = not(stale) and req.prevLogIndex >= snapshotIndex.get(n) and localPrevTerm == req.prevLogTerm
    val canAdopt = featureLevel.get(n) != NONE_LEVEL or req.entries.length() == 0 or req.baseLevel != NONE_LEVEL
    // Legacy nodes reject SetFeatureLevel entries above nodeMaxLevel
    val hasUnsupportedLvl = req.entries.foldl(false, (acc, e) =>
      acc or match e.cmd {
        | SetFeatureLevel(lvl) => lvl > nodeMaxLevel.get(n)
        | _ => false
      }
    )
    val accept = prevOk and canAdopt and not(hasUnsupportedLvl)
    val newLog =
      if (not(accept)) log.get(n)
      // A late message must not remove entries that match it, nor those after them.
      else if (req.entries.select(e => termAtIndex(n, e.index, snapshotIndex, snapshotTerm, log) != e.term).length() == 0)
        log.get(n)
      else {
        val kept = log.get(n).select(e => e.index <= req.prevLogIndex)
        kept.concat(req.entries)
      }
    val mIdx =
      if (accept)
        if (req.entries.length() == 0) req.prevLogIndex
        else req.entries[req.entries.length() - 1].index
      else if (not(stale) and req.prevLogIndex < snapshotIndex.get(n)) snapshotIndex.get(n)
      else lastIdx(n, snapshotIndex, log)
    val adoptedBase =
      if (accept and featureLevel.get(n) == NONE_LEVEL and req.entries.length() > 0) req.baseLevel
      else baseLevel.get(n)
    val adoptedLvl =
      if (accept and featureLevel.get(n) == NONE_LEVEL and req.entries.length() > 0) req.baseLevel
      else featureLevel.get(n)
    val newCommit = if (accept) maxInt(commitIndex.get(n), minInt(req.leaderCommit, mIdx)) else commitIndex.get(n)
    val toApply = if (accept) newLog.select(e => e.index > lastApplied.get(n) and e.index <= newCommit) else []
    val sm0 = { ...nodeSm(n), featureLevel: adoptedLvl }
    val sm1 = toApply.foldl(sm0, (s, e) => applyEntryToSm(s, e))
    val newApplied = if (accept) maxInt(lastApplied.get(n), newCommit) else lastApplied.get(n)
    val differs =
      if (accept and newApplied == req.leaderCommit and sm1.featureLevel != NONE_LEVEL and req.commitLevel != NONE_LEVEL)
        sm1.featureLevel != req.commitLevel
      else levelDiffers.get(n)
    val suppLvl = if (holdLevel.get(n) or differs) 0 else nodeMaxLevel.get(n)
    val cIdx =
      if (stale or accept) 0
      else if (req.prevLogIndex < snapshotIndex.get(n)) snapshotIndex.get(n) + 1
      else if (localPrevTerm < 0) lastIdx(n, snapshotIndex, log) + 1
      else {
        val ofTerm = log.get(n).select(e => e.term == localPrevTerm)
        if (ofTerm.length() > 0) ofTerm[0].index else snapshotIndex.get(n) + 1
      }
    val cTrm =
      if (stale or accept or req.prevLogIndex < snapshotIndex.get(n) or localPrevTerm < 0) -1
      else localPrevTerm
    val resp = {
      from: n,
      to: req.leaderId,
      term: if (stale) currentTerm.get(n) else req.term,
      success: accept,
      matchIndex: mIdx,
      conflictIndex: cIdx,
      conflictTerm: cTrm,
      roundId: req.roundId,
      supportedLevel: suppLvl,
    }
    all {
      aeReqs.contains(req),
      role' = if (stale) role else role.set(n, Follower),
      currentTerm' = if (stale) currentTerm else currentTerm.set(n, req.term),
      votedFor' = if (not(stale) and req.term > currentTerm.get(n)) votedFor.set(n, NONE_ID) else votedFor,
      leaderId' = if (stale) leaderId else leaderId.set(n, req.leaderId),
      heardLeader' = if (stale) heardLeader else heardLeader.set(n, true),
      preVotes' = if (stale) preVotes else preVotes.set(n, Set()),
      preVoteTerm' = if (stale) preVoteTerm else preVoteTerm.set(n, 0),
      log' = log.set(n, newLog),
      commitIndex' = commitIndex.set(n, newCommit),
      lastApplied' = lastApplied.set(n, newApplied),
      baseLevel' = baseLevel.set(n, adoptedBase),
      levelDiffers' = levelDiffers.set(n, differs),
      writeNodeSm(n, sm1),
      pendingReads' = if (not(stale) and req.term > currentTerm.get(n)) pendingReads.set(n, []) else pendingReads,
      aeResps' = aeResps.union(Set(resp)),
      noteBefore,
      lastAction' = HandleAppendEntries({ target: n, leader: req.leaderId, term: req.term, success: accept, msg: req }),
      votesReceived' = votesReceived,
      snapshotIndex' = snapshotIndex, snapshotTerm' = snapshotTerm, snapshotState' = snapshotState,
      termStartIndex' = termStartIndex, hbRound' = hbRound, nextIndex' = nextIndex, matchIndex' = matchIndex,
      peerLevels' = peerLevels, holdLevel' = holdLevel, nodeMaxLevel' = nodeMaxLevel,
      completedReads' = completedReads, maxCommittedAtReadStart' = maxCommittedAtReadStart, nextReadId' = nextReadId,
      rvReqs' = rvReqs, rvResps' = rvResps, aeReqs' = aeReqs,
      snapReqs' = snapReqs, snapResps' = snapResps,
    }
  }

  action handleAppendResp(resp: AppendEntriesResp): bool = {
    val n = resp.to
    val stepDown = resp.term > currentTerm.get(n)
    val valid = not(stepDown) and role.get(n) == Leader and resp.term == currentTerm.get(n)
    val newPeerLvls = if (valid) peerLevels.get(n).put(resp.from, resp.supportedLevel) else peerLevels.get(n)
    val oldMatch = matchIndex.get(n).get(resp.from)
    val newMatchVal = if (valid and resp.success) maxInt(oldMatch, resp.matchIndex) else oldMatch
    val newMatchMap = matchIndex.get(n).set(resp.from, newMatchVal)
    val oldNext = nextIndex.get(n).get(resp.from)
    val btNext =
      if (resp.conflictIndex > 0) {
        val ofTerm = log.get(n).select(e => e.term == resp.conflictTerm)
        if (ofTerm.length() > 0) ofTerm[ofTerm.length() - 1].index + 1 else resp.conflictIndex
      }
      else maxInt(1, oldNext - 1)
    val newNextVal = if (valid and resp.success) newMatchVal + 1 else if (valid) btNext else oldNext
    val newNextMap = nextIndex.get(n).set(resp.from, newNextVal)
    // Advance commitIndex for current-term entries replicated on a quorum
    val newCommit =
      if (not(valid and resp.success)) commitIndex.get(n)
      else log.get(n).foldl(commitIndex.get(n), (acc, e) => {
        val acks = 1 + peersOf(n).filter(p => newMatchMap.get(p) >= e.index).size()
        if (e.term == currentTerm.get(n) and acks >= QUORUM and e.index > acc) e.index else acc
      })
    val toApply = if (valid and resp.success) log.get(n).select(e => e.index > lastApplied.get(n) and e.index <= newCommit) else []
    val sm1 = toApply.foldl(nodeSm(n), (s, e) => applyEntryToSm(s, e))
    val newApplied = if (valid and resp.success) maxInt(lastApplied.get(n), newCommit) else lastApplied.get(n)
    // Record ReadIndex acks and flush ready reads
    val updatedReads =
      if (not(valid and resp.success)) pendingReads.get(n)
      else pendingReads.get(n).foldl([], (acc, r) => {
        val acks2 = if (resp.roundId >= r.roundId) r.acks.union(Set(resp.from)) else r.acks
        acc.append({ ...r, acks: acks2 })
      })
    val readyReads = updatedReads.select(r => r.acks.size() >= QUORUM and newApplied >= r.readIndex)
    val remainingReads = updatedReads.select(r => not(r.acks.size() >= QUORUM and newApplied >= r.readIndex))
    val flushed = readyReads.foldl(completedReads, (acc, r) => acc.append({
      readId: r.readId,
      readIndex: r.readIndex,
      maxCommittedAtStart: maxCommittedAtReadStart.get(r.readId),
      appliedIndex: newApplied,
      featureLevel: sm1.featureLevel,
    }))
    all {
      aeResps.contains(resp),
      role' = if (stepDown) role.set(n, Follower) else role,
      currentTerm' = if (stepDown) currentTerm.set(n, resp.term) else currentTerm,
      votedFor' = if (stepDown) votedFor.set(n, NONE_ID) else votedFor,
      leaderId' = if (stepDown) leaderId.set(n, NONE_ID) else leaderId,
      votesReceived' = if (stepDown) votesReceived.set(n, Set()) else votesReceived,
      peerLevels' = peerLevels.set(n, newPeerLvls),
      matchIndex' = matchIndex.set(n, newMatchMap),
      nextIndex' = nextIndex.set(n, newNextMap),
      commitIndex' = commitIndex.set(n, newCommit),
      lastApplied' = lastApplied.set(n, newApplied),
      writeNodeSm(n, sm1),
      pendingReads' = if (stepDown) pendingReads.set(n, []) else pendingReads.set(n, remainingReads),
      completedReads' = flushed,
      noteBefore,
      lastAction' = HandleAppendResp({ target: n, from: resp.from, term: resp.term, success: resp.success, msg: resp }),
      preVotes' = if (stepDown) preVotes.set(n, Set()) else preVotes,
      preVoteTerm' = if (stepDown) preVoteTerm.set(n, 0) else preVoteTerm,
      heardLeader' = heardLeader,
      snapshotIndex' = snapshotIndex, snapshotTerm' = snapshotTerm, snapshotState' = snapshotState,
      log' = log, termStartIndex' = termStartIndex, hbRound' = hbRound,
      baseLevel' = baseLevel, levelDiffers' = levelDiffers, holdLevel' = holdLevel, nodeMaxLevel' = nodeMaxLevel,
      maxCommittedAtReadStart' = maxCommittedAtReadStart, nextReadId' = nextReadId,
      rvReqs' = rvReqs, rvResps' = rvResps, aeReqs' = aeReqs, aeResps' = aeResps,
      snapReqs' = snapReqs, snapResps' = snapResps,
    }
  }

  action maybeRaiseLevel(n: NodeId): bool = {
    val target = peersOf(n).fold(nodeMaxLevel.get(n), (acc, p) => minInt(acc, peerLevels.get(n).get(p)))
    val hasPendingRaise = log.get(n).foldl(false, (acc, e) =>
      acc or (e.index > lastApplied.get(n) and match e.cmd {
        | SetFeatureLevel(_) => true
        | _ => false
      })
    )
    val idx = lastIdx(n, snapshotIndex, log) + 1
    val entry = { index: idx, term: currentTerm.get(n), clientId: "", reqId: 0, cmd: SetFeatureLevel(target) }
    all {
      role.get(n) == Leader,
      not(holdLevel.get(n)),
      lastApplied.get(n) >= termStartIndex.get(n),
      effectiveLevel(featureLevel.get(n)) < target,
      not(hasPendingRaise),
      log.get(n).length() < MAX_LOG_LEN,
      log' = log.set(n, log.get(n).append(entry)),
      noteBefore,
      lastAction' = MaybeRaiseLevel({ leader: n, targetLevel: target }),
      role' = role, currentTerm' = currentTerm, votedFor' = votedFor, leaderId' = leaderId,
      votesReceived' = votesReceived, preVotes' = preVotes, preVoteTerm' = preVoteTerm, heardLeader' = heardLeader,
      snapshotIndex' = snapshotIndex, snapshotTerm' = snapshotTerm, snapshotState' = snapshotState,
      commitIndex' = commitIndex, lastApplied' = lastApplied,
      termStartIndex' = termStartIndex, hbRound' = hbRound, nextIndex' = nextIndex, matchIndex' = matchIndex,
      baseLevel' = baseLevel, peerLevels' = peerLevels, levelDiffers' = levelDiffers,
      holdLevel' = holdLevel, nodeMaxLevel' = nodeMaxLevel,
      featureLevel' = featureLevel, nextJobId' = nextJobId, jobs' = jobs,
      dedupTable' = dedupTable, clientLastActive' = clientLastActive, clientClock' = clientClock,
      pendingReads' = pendingReads, completedReads' = completedReads,
      maxCommittedAtReadStart' = maxCommittedAtReadStart, nextReadId' = nextReadId,
      rvReqs' = rvReqs, rvResps' = rvResps, aeReqs' = aeReqs, aeResps' = aeResps,
      snapReqs' = snapReqs, snapResps' = snapResps,
    }
  }

  action toggleHoldLevel(n: NodeId, hold: bool): bool = all {
    holdLevel.get(n) != hold,
    holdLevel' = holdLevel.set(n, hold),
    noteBefore,
    lastAction' = ToggleHoldLevel({ node: n, hold: hold }),
    role' = role, currentTerm' = currentTerm, votedFor' = votedFor, leaderId' = leaderId,
    votesReceived' = votesReceived, preVotes' = preVotes, preVoteTerm' = preVoteTerm, heardLeader' = heardLeader,
    snapshotIndex' = snapshotIndex, snapshotTerm' = snapshotTerm, snapshotState' = snapshotState,
    log' = log, commitIndex' = commitIndex, lastApplied' = lastApplied,
    termStartIndex' = termStartIndex, hbRound' = hbRound, nextIndex' = nextIndex, matchIndex' = matchIndex,
    baseLevel' = baseLevel, peerLevels' = peerLevels, levelDiffers' = levelDiffers,
    nodeMaxLevel' = nodeMaxLevel,
    featureLevel' = featureLevel, nextJobId' = nextJobId, jobs' = jobs,
    dedupTable' = dedupTable, clientLastActive' = clientLastActive, clientClock' = clientClock,
    pendingReads' = pendingReads, completedReads' = completedReads,
    maxCommittedAtReadStart' = maxCommittedAtReadStart, nextReadId' = nextReadId,
    rvReqs' = rvReqs, rvResps' = rvResps, aeReqs' = aeReqs, aeResps' = aeResps,
    snapReqs' = snapReqs, snapResps' = snapResps,
  }

  action upgradeNodeBinary(n: NodeId, maxLvl: Level): bool = all {
    nodeMaxLevel.get(n) < maxLvl,
    maxLvl <= MAX_LEVEL,
    nodeMaxLevel' = nodeMaxLevel.set(n, maxLvl),
    noteBefore,
    lastAction' = UpgradeNodeBinary({ node: n, maxLevel: maxLvl }),
    role' = role, currentTerm' = currentTerm, votedFor' = votedFor, leaderId' = leaderId,
    votesReceived' = votesReceived, preVotes' = preVotes, preVoteTerm' = preVoteTerm, heardLeader' = heardLeader,
    snapshotIndex' = snapshotIndex, snapshotTerm' = snapshotTerm, snapshotState' = snapshotState,
    log' = log, commitIndex' = commitIndex, lastApplied' = lastApplied,
    termStartIndex' = termStartIndex, hbRound' = hbRound, nextIndex' = nextIndex, matchIndex' = matchIndex,
    baseLevel' = baseLevel, peerLevels' = peerLevels, levelDiffers' = levelDiffers,
    holdLevel' = holdLevel,
    featureLevel' = featureLevel, nextJobId' = nextJobId, jobs' = jobs,
    dedupTable' = dedupTable, clientLastActive' = clientLastActive, clientClock' = clientClock,
    pendingReads' = pendingReads, completedReads' = completedReads,
    maxCommittedAtReadStart' = maxCommittedAtReadStart, nextReadId' = nextReadId,
    rvReqs' = rvReqs, rvResps' = rvResps, aeReqs' = aeReqs, aeResps' = aeResps,
    snapReqs' = snapReqs, snapResps' = snapResps,
  }

  // ---------------------------------------------------------------------------
  // Snapshot & InstallSnapshot actions
  // ---------------------------------------------------------------------------

  action takeSnapshot(n: NodeId): bool = {
    val idx = lastApplied.get(n)
    val trm = termAtIndex(n, idx, snapshotIndex, snapshotTerm, log)
    val retained = log.get(n).select(e => e.index > idx)
    all {
      log.get(n).length() >= SNAPSHOT_THRESHOLD,
      idx > snapshotIndex.get(n),
      trm >= 0,
      snapshotIndex' = snapshotIndex.set(n, idx),
      snapshotTerm' = snapshotTerm.set(n, trm),
      snapshotState' = snapshotState.set(n, nodeSm(n)),
      log' = log.set(n, retained),
      noteBefore,
      lastAction' = TakeSnapshot({ node: n, index: idx }),
      role' = role, currentTerm' = currentTerm, votedFor' = votedFor, leaderId' = leaderId,
      votesReceived' = votesReceived, preVotes' = preVotes, preVoteTerm' = preVoteTerm, heardLeader' = heardLeader,
      commitIndex' = commitIndex, lastApplied' = lastApplied,
      termStartIndex' = termStartIndex, hbRound' = hbRound, nextIndex' = nextIndex, matchIndex' = matchIndex,
      baseLevel' = baseLevel, peerLevels' = peerLevels, levelDiffers' = levelDiffers,
      holdLevel' = holdLevel, nodeMaxLevel' = nodeMaxLevel,
      featureLevel' = featureLevel, nextJobId' = nextJobId, jobs' = jobs,
      dedupTable' = dedupTable, clientLastActive' = clientLastActive, clientClock' = clientClock,
      pendingReads' = pendingReads, completedReads' = completedReads,
      maxCommittedAtReadStart' = maxCommittedAtReadStart, nextReadId' = nextReadId,
      rvReqs' = rvReqs, rvResps' = rvResps, aeReqs' = aeReqs, aeResps' = aeResps,
      snapReqs' = snapReqs, snapResps' = snapResps,
    }
  }

  action sendInstallSnapshot(leader: NodeId, target: NodeId): bool = {
    val req = {
      term: currentTerm.get(leader),
      leaderId: leader,
      lastIncludedIndex: snapshotIndex.get(leader),
      lastIncludedTerm: snapshotTerm.get(leader),
      snapshotState: snapshotState.get(leader),
      target: target,
    }
    all {
      role.get(leader) == Leader,
      target != leader,
      snapshotIndex.get(leader) > 0,
      nextIndex.get(leader).get(target) <= snapshotIndex.get(leader),
      snapReqs' = snapReqs.union(Set(req)),
      noteBefore,
      lastAction' = SendInstallSnapshot({ leader: leader, target: target, index: snapshotIndex.get(leader) }),
      role' = role, currentTerm' = currentTerm, votedFor' = votedFor, leaderId' = leaderId,
      votesReceived' = votesReceived, preVotes' = preVotes, preVoteTerm' = preVoteTerm, heardLeader' = heardLeader,
      snapshotIndex' = snapshotIndex, snapshotTerm' = snapshotTerm, snapshotState' = snapshotState,
      log' = log, commitIndex' = commitIndex, lastApplied' = lastApplied,
      termStartIndex' = termStartIndex, hbRound' = hbRound, nextIndex' = nextIndex, matchIndex' = matchIndex,
      baseLevel' = baseLevel, peerLevels' = peerLevels, levelDiffers' = levelDiffers,
      holdLevel' = holdLevel, nodeMaxLevel' = nodeMaxLevel,
      featureLevel' = featureLevel, nextJobId' = nextJobId, jobs' = jobs,
      dedupTable' = dedupTable, clientLastActive' = clientLastActive, clientClock' = clientClock,
      pendingReads' = pendingReads, completedReads' = completedReads,
      maxCommittedAtReadStart' = maxCommittedAtReadStart, nextReadId' = nextReadId,
      rvReqs' = rvReqs, rvResps' = rvResps, aeReqs' = aeReqs, aeResps' = aeResps,
      snapResps' = snapResps,
    }
  }

  action handleInstallSnapshot(req: InstallSnapshotReq): bool = {
    val n = req.target
    val staleTerm = req.term < currentTerm.get(n)
    val staleSnap = req.lastIncludedIndex <= lastApplied.get(n)
    val unknownLvl = req.snapshotState.featureLevel > nodeMaxLevel.get(n)
    val install = not(staleTerm) and not(staleSnap) and not(unknownLvl)
    val matchTerm = termAtIndex(n, req.lastIncludedIndex, snapshotIndex, snapshotTerm, log) == req.lastIncludedTerm
    val retained =
      if (not(install)) log.get(n)
      else if (matchTerm) log.get(n).select(e => e.index > req.lastIncludedIndex)
      else []
    val installedIdx =
      if (staleTerm) snapshotIndex.get(n)
      else if (staleSnap) lastApplied.get(n)
      else if (unknownLvl) snapshotIndex.get(n)
      else req.lastIncludedIndex
    val resp = {
      from: n,
      to: req.leaderId,
      term: if (staleTerm) currentTerm.get(n) else req.term,
      installedIndex: installedIdx,
    }
    all {
      snapReqs.contains(req),
      role' = if (staleTerm) role else role.set(n, Follower),
      currentTerm' = if (staleTerm) currentTerm else currentTerm.set(n, req.term),
      votedFor' = if (not(staleTerm) and req.term > currentTerm.get(n)) votedFor.set(n, NONE_ID) else votedFor,
      leaderId' = if (staleTerm) leaderId else leaderId.set(n, req.leaderId),
      snapshotIndex' = if (install) snapshotIndex.set(n, req.lastIncludedIndex) else snapshotIndex,
      snapshotTerm' = if (install) snapshotTerm.set(n, req.lastIncludedTerm) else snapshotTerm,
      snapshotState' = if (install) snapshotState.set(n, req.snapshotState) else snapshotState,
      log' = log.set(n, retained),
      commitIndex' = if (install) commitIndex.set(n, maxInt(commitIndex.get(n), req.lastIncludedIndex)) else commitIndex,
      lastApplied' = if (install) lastApplied.set(n, req.lastIncludedIndex) else lastApplied,
      writeNodeSm(n, if (install) req.snapshotState else nodeSm(n)),
      pendingReads' = if (not(staleTerm) and req.term > currentTerm.get(n)) pendingReads.set(n, []) else pendingReads,
      snapResps' = snapResps.union(Set(resp)),
      noteBefore,
      lastAction' = HandleInstallSnapshot({ target: n, leader: req.leaderId, index: req.lastIncludedIndex, msg: req }),
      heardLeader' = if (staleTerm) heardLeader else heardLeader.set(n, true),
      preVotes' = if (staleTerm) preVotes else preVotes.set(n, Set()),
      preVoteTerm' = if (staleTerm) preVoteTerm else preVoteTerm.set(n, 0),
      votesReceived' = votesReceived,
      termStartIndex' = termStartIndex, hbRound' = hbRound, nextIndex' = nextIndex, matchIndex' = matchIndex,
      baseLevel' = baseLevel, peerLevels' = peerLevels, levelDiffers' = levelDiffers,
      holdLevel' = holdLevel, nodeMaxLevel' = nodeMaxLevel,
      completedReads' = completedReads, maxCommittedAtReadStart' = maxCommittedAtReadStart, nextReadId' = nextReadId,
      rvReqs' = rvReqs, rvResps' = rvResps, aeReqs' = aeReqs, aeResps' = aeResps,
      snapReqs' = snapReqs,
    }
  }

  action handleInstallSnapshotResp(resp: InstallSnapshotResp): bool = {
    val n = resp.to
    val stepDown = resp.term > currentTerm.get(n)
    val valid = not(stepDown) and role.get(n) == Leader and resp.term == currentTerm.get(n)
    all {
      snapResps.contains(resp),
      role' = if (stepDown) role.set(n, Follower) else role,
      currentTerm' = if (stepDown) currentTerm.set(n, resp.term) else currentTerm,
      votedFor' = if (stepDown) votedFor.set(n, NONE_ID) else votedFor,
      leaderId' = if (stepDown) leaderId.set(n, NONE_ID) else leaderId,
      matchIndex' = if (valid) matchIndex.set(n, matchIndex.get(n).set(resp.from, resp.installedIndex)) else matchIndex,
      nextIndex' = if (valid) nextIndex.set(n, nextIndex.get(n).set(resp.from, resp.installedIndex + 1)) else nextIndex,
      pendingReads' = if (stepDown) pendingReads.set(n, []) else pendingReads,
      noteBefore,
      lastAction' = HandleInstallSnapshotResp({ leader: n, from: resp.from, index: resp.installedIndex, msg: resp }),
      preVotes' = if (stepDown) preVotes.set(n, Set()) else preVotes,
      preVoteTerm' = if (stepDown) preVoteTerm.set(n, 0) else preVoteTerm,
      votesReceived' = votesReceived, heardLeader' = heardLeader,
      snapshotIndex' = snapshotIndex, snapshotTerm' = snapshotTerm, snapshotState' = snapshotState,
      log' = log, commitIndex' = commitIndex, lastApplied' = lastApplied,
      termStartIndex' = termStartIndex, hbRound' = hbRound,
      baseLevel' = baseLevel, peerLevels' = peerLevels, levelDiffers' = levelDiffers,
      holdLevel' = holdLevel, nodeMaxLevel' = nodeMaxLevel,
      featureLevel' = featureLevel, nextJobId' = nextJobId, jobs' = jobs,
      dedupTable' = dedupTable, clientLastActive' = clientLastActive, clientClock' = clientClock,
      completedReads' = completedReads, maxCommittedAtReadStart' = maxCommittedAtReadStart, nextReadId' = nextReadId,
      rvReqs' = rvReqs, rvResps' = rvResps, aeReqs' = aeReqs, aeResps' = aeResps,
      snapReqs' = snapReqs, snapResps' = snapResps,
    }
  }

  // ---------------------------------------------------------------------------
  // ReadIndex, ClientPropose, DropMessage & CrashAndRestart
  // ---------------------------------------------------------------------------

  action startReadIndex(n: NodeId): bool = {
    val rid = nextReadId
    val rnd = hbRound.get(n) + 1
    val rIdx = maxInt(commitIndex.get(n), termStartIndex.get(n))
    val globalMaxCommit = NODES.fold(0, (acc, m) => maxInt(acc, commitIndex.get(m)))
    val pr = { readId: rid, readIndex: rIdx, roundId: rnd, acks: Set(n) }
    all {
      role.get(n) == Leader,
      hbRound' = hbRound.set(n, rnd),
      pendingReads' = pendingReads.set(n, pendingReads.get(n).append(pr)),
      maxCommittedAtReadStart' = maxCommittedAtReadStart.put(rid, globalMaxCommit),
      nextReadId' = rid + 1,
      noteBefore,
      lastAction' = StartReadIndex({ leader: n, readId: rid, readIndex: rIdx }),
      role' = role, currentTerm' = currentTerm, votedFor' = votedFor, leaderId' = leaderId,
      votesReceived' = votesReceived, preVotes' = preVotes, preVoteTerm' = preVoteTerm, heardLeader' = heardLeader,
      snapshotIndex' = snapshotIndex, snapshotTerm' = snapshotTerm, snapshotState' = snapshotState,
      log' = log, commitIndex' = commitIndex, lastApplied' = lastApplied,
      termStartIndex' = termStartIndex, nextIndex' = nextIndex, matchIndex' = matchIndex,
      baseLevel' = baseLevel, peerLevels' = peerLevels, levelDiffers' = levelDiffers,
      holdLevel' = holdLevel, nodeMaxLevel' = nodeMaxLevel,
      featureLevel' = featureLevel, nextJobId' = nextJobId, jobs' = jobs,
      dedupTable' = dedupTable, clientLastActive' = clientLastActive, clientClock' = clientClock,
      completedReads' = completedReads,
      rvReqs' = rvReqs, rvResps' = rvResps, aeReqs' = aeReqs, aeResps' = aeResps,
      snapReqs' = snapReqs, snapResps' = snapResps,
    }
  }

  action clientPropose(n: NodeId, cid: ClientId, rid: ReqId): bool = {
    val idx = lastIdx(n, snapshotIndex, log) + 1
    val entry = {
      index: idx,
      term: currentTerm.get(n),
      clientId: cid,
      reqId: rid,
      cmd: SubmitScanJob({ paths: ["/etc/ssl"], maxAttempts: 2 }),
    }
    all {
      role.get(n) == Leader,
      log.get(n).length() < MAX_LOG_LEN,
      log' = log.set(n, log.get(n).append(entry)),
      noteBefore,
      lastAction' = ClientPropose({ leader: n, clientId: cid, reqId: rid }),
      role' = role, currentTerm' = currentTerm, votedFor' = votedFor, leaderId' = leaderId,
      votesReceived' = votesReceived, preVotes' = preVotes, preVoteTerm' = preVoteTerm, heardLeader' = heardLeader,
      snapshotIndex' = snapshotIndex, snapshotTerm' = snapshotTerm, snapshotState' = snapshotState,
      commitIndex' = commitIndex, lastApplied' = lastApplied,
      termStartIndex' = termStartIndex, hbRound' = hbRound, nextIndex' = nextIndex, matchIndex' = matchIndex,
      baseLevel' = baseLevel, peerLevels' = peerLevels, levelDiffers' = levelDiffers,
      holdLevel' = holdLevel, nodeMaxLevel' = nodeMaxLevel,
      featureLevel' = featureLevel, nextJobId' = nextJobId, jobs' = jobs,
      dedupTable' = dedupTable, clientLastActive' = clientLastActive, clientClock' = clientClock,
      pendingReads' = pendingReads, completedReads' = completedReads,
      maxCommittedAtReadStart' = maxCommittedAtReadStart, nextReadId' = nextReadId,
      rvReqs' = rvReqs, rvResps' = rvResps, aeReqs' = aeReqs, aeResps' = aeResps,
      snapReqs' = snapReqs, snapResps' = snapResps,
    }
  }

  action dropMessage: bool = all {
    noteBefore,
    any {
      nondet m = rvReqs.oneOf(); all { rvReqs' = rvReqs.exclude(Set(m)), rvResps' = rvResps, aeReqs' = aeReqs, aeResps' = aeResps, snapReqs' = snapReqs, snapResps' = snapResps, lastAction' = DropMessage("rvReq") },
      nondet m = rvResps.oneOf(); all { rvReqs' = rvReqs, rvResps' = rvResps.exclude(Set(m)), aeReqs' = aeReqs, aeResps' = aeResps, snapReqs' = snapReqs, snapResps' = snapResps, lastAction' = DropMessage("rvResp") },
      nondet m = aeReqs.oneOf(); all { rvReqs' = rvReqs, rvResps' = rvResps, aeReqs' = aeReqs.exclude(Set(m)), aeResps' = aeResps, snapReqs' = snapReqs, snapResps' = snapResps, lastAction' = DropMessage("aeReq") },
      nondet m = aeResps.oneOf(); all { rvReqs' = rvReqs, rvResps' = rvResps, aeReqs' = aeReqs, aeResps' = aeResps.exclude(Set(m)), snapReqs' = snapReqs, snapResps' = snapResps, lastAction' = DropMessage("aeResp") },
      nondet m = snapReqs.oneOf(); all { rvReqs' = rvReqs, rvResps' = rvResps, aeReqs' = aeReqs, aeResps' = aeResps, snapReqs' = snapReqs.exclude(Set(m)), snapResps' = snapResps, lastAction' = DropMessage("snapReq") },
      nondet m = snapResps.oneOf(); all { rvReqs' = rvReqs, rvResps' = rvResps, aeReqs' = aeReqs, aeResps' = aeResps, snapReqs' = snapReqs, snapResps' = snapResps.exclude(Set(m)), lastAction' = DropMessage("snapResp") },
    },
    role' = role, currentTerm' = currentTerm, votedFor' = votedFor, leaderId' = leaderId,
    votesReceived' = votesReceived, preVotes' = preVotes, preVoteTerm' = preVoteTerm,
    heardLeader' = heardLeader, snapshotIndex' = snapshotIndex, snapshotTerm' = snapshotTerm,
    snapshotState' = snapshotState, log' = log, commitIndex' = commitIndex, lastApplied' = lastApplied,
    termStartIndex' = termStartIndex, hbRound' = hbRound, nextIndex' = nextIndex, matchIndex' = matchIndex,
    baseLevel' = baseLevel, peerLevels' = peerLevels, levelDiffers' = levelDiffers, holdLevel' = holdLevel,
    nodeMaxLevel' = nodeMaxLevel, featureLevel' = featureLevel, nextJobId' = nextJobId, jobs' = jobs,
    dedupTable' = dedupTable, clientLastActive' = clientLastActive, clientClock' = clientClock,
    pendingReads' = pendingReads, completedReads' = completedReads,
    maxCommittedAtReadStart' = maxCommittedAtReadStart, nextReadId' = nextReadId,
  }

  // Durable state (currentTerm, votedFor, snapshot, log, baseLevel) is restored from WAL/snapshot;
  // volatile state (role, leaderId, votes, preVotes, heardLeader, commitIndex, lastApplied, pendingReads) is reset.
  action crashAndRestart(n: NodeId): bool = {
    val restored = snapshotState.get(n)
    val level = if (restored.featureLevel != NONE_LEVEL) restored.featureLevel else baseLevel.get(n)
    all {
      role' = role.set(n, Follower),
      leaderId' = leaderId.set(n, NONE_ID),
      votesReceived' = votesReceived.set(n, Set()),
      preVotes' = preVotes.set(n, Set()),
      preVoteTerm' = preVoteTerm.set(n, 0),
      heardLeader' = heardLeader.set(n, false),
      commitIndex' = commitIndex.set(n, snapshotIndex.get(n)),
      lastApplied' = lastApplied.set(n, snapshotIndex.get(n)),
      termStartIndex' = termStartIndex.set(n, 0),
      peerLevels' = peerLevels.set(n, NODES.mapBy(_ => 0)),
      levelDiffers' = levelDiffers.set(n, false),
      pendingReads' = pendingReads.set(n, []),
      writeNodeSm(n, { ...restored, featureLevel: level }),
      noteBefore,
      lastAction' = CrashAndRestart(n),
      currentTerm' = currentTerm, votedFor' = votedFor,
      snapshotIndex' = snapshotIndex, snapshotTerm' = snapshotTerm, snapshotState' = snapshotState,
      log' = log, hbRound' = hbRound, nextIndex' = nextIndex, matchIndex' = matchIndex,
      baseLevel' = baseLevel.set(n, level), holdLevel' = holdLevel, nodeMaxLevel' = nodeMaxLevel,
      completedReads' = completedReads, maxCommittedAtReadStart' = maxCommittedAtReadStart, nextReadId' = nextReadId,
      rvReqs' = rvReqs, rvResps' = rvResps, aeReqs' = aeReqs, aeResps' = aeResps,
      snapReqs' = snapReqs, snapResps' = snapResps,
    }
  }

  // ---------------------------------------------------------------------------
  // Next-state relation
  // ---------------------------------------------------------------------------

  action step = any {
    nondet n = NODES.oneOf(); expireLeaderPatience(n),
    nondet n = NODES.oneOf(); startPreVote(n),
    nondet req = rvReqs.oneOf(); if (req.preVote) handlePreVoteReq(req) else handleVoteReq(req),
    nondet resp = rvResps.oneOf(); if (resp.preVote) handlePreVoteResp(resp) else handleVoteResp(resp),
    nondet n = NODES.oneOf(); broadcastAppendEntries(n),
    nondet req = aeReqs.oneOf(); handleAppendEntries(req),
    nondet resp = aeResps.oneOf(); handleAppendResp(resp),
    nondet n = NODES.oneOf(); maybeRaiseLevel(n),
    nondet n = NODES.oneOf(); nondet h = Set(true, false).oneOf(); toggleHoldLevel(n, h),
    nondet n = NODES.oneOf(); nondet l = Set(3, 4).oneOf(); upgradeNodeBinary(n, l),
    nondet n = NODES.oneOf(); takeSnapshot(n),
    nondet l = NODES.oneOf(); nondet t = NODES.oneOf(); sendInstallSnapshot(l, t),
    nondet req = snapReqs.oneOf(); handleInstallSnapshot(req),
    nondet resp = snapResps.oneOf(); handleInstallSnapshotResp(resp),
    nondet n = NODES.oneOf(); startReadIndex(n),
    nondet n = NODES.oneOf(); nondet c = CLIENTS.oneOf(); nondet r = Set(1, 2, 3).oneOf(); clientPropose(n, c, r),
    dropMessage,
    nondet n = NODES.oneOf(); crashAndRestart(n),
  }

  // A mostly healthy cluster. Random steps rarely get as far as an upgrade, or a snapshot that a
  // peer needs, within the length of a trace.
  action guidedStep = {
    val leaders = NODES.filter(n => role.get(n) == Leader)
    if (leaders.size() == 0) any {
      nondet n = NODES.oneOf(); all { preVotes.get(n) == Set(), role.get(n) != Candidate, startPreVote(n) },
      nondet req = rvReqs.filter(r => r.term > currentTerm.get(r.target)).oneOf();
        if (req.preVote) handlePreVoteReq(req) else handleVoteReq(req),
      nondet resp = rvResps.filter(r => r.voteGranted).oneOf();
        if (resp.preVote) handlePreVoteResp(resp) else handleVoteResp(resp),
      nondet n = NODES.oneOf(); expireLeaderPatience(n),
    } else any {
      nondet n = leaders.oneOf(); broadcastAppendEntries(n),
      nondet req = aeReqs.filter(r => r.roundId >= hbRound.get(r.leaderId)).oneOf(); handleAppendEntries(req),
      nondet req = aeReqs.filter(r => r.roundId >= hbRound.get(r.leaderId)).oneOf(); handleAppendEntries(req),
      nondet resp = aeResps.filter(r => r.roundId >= hbRound.get(r.to)).oneOf(); handleAppendResp(resp),
      nondet resp = aeResps.filter(r => r.roundId >= hbRound.get(r.to)).oneOf(); handleAppendResp(resp),
      nondet n = leaders.oneOf(); maybeRaiseLevel(n),
      nondet n = leaders.oneOf(); nondet c = CLIENTS.oneOf(); nondet r = Set(1, 2).oneOf(); clientPropose(n, c, r),
      nondet n = NODES.oneOf(); upgradeNodeBinary(n, MAX_LEVEL),
      nondet n = NODES.oneOf(); takeSnapshot(n),
      nondet l = leaders.oneOf(); nondet t = NODES.oneOf(); sendInstallSnapshot(l, t),
      nondet req = snapReqs.oneOf(); handleInstallSnapshot(req),
      nondet resp = snapResps.oneOf(); handleInstallSnapshotResp(resp),
      nondet n = leaders.oneOf(); startReadIndex(n),
      step,
    }
  }

  // ---------------------------------------------------------------------------
  // Safety invariants
  // ---------------------------------------------------------------------------

  // At most one leader per term.
  val electionSafety: bool =
    NODES.forall(a => NODES.forall(b =>
      (role.get(a) == Leader and role.get(b) == Leader and currentTerm.get(a) == currentTerm.get(b))
        implies a == b
    ))

  // Two logs with an entry sharing (index, term) agree on its command.
  val logMatching: bool =
    NODES.forall(a => NODES.forall(b =>
      logMatches(log.get(a), log.get(b))
    ))

  // A leader has every entry that a node of the same or an earlier term knows to be committed.
  val leaderCompleteness: bool =
    NODES.forall(l => role.get(l) == Leader implies
      NODES.forall(f => currentTerm.get(l) >= currentTerm.get(f) implies and {
        commitIndex.get(f) <= lastIdx(l, snapshotIndex, log),
        log.get(f).select(e =>
          e.index <= commitIndex.get(f) and e.index > snapshotIndex.get(l)
            and termAtIndex(l, e.index, snapshotIndex, snapshotTerm, log) != e.term
        ).length() == 0,
      })
    )

  // Two nodes that both know an index to be committed have the same entry there.
  val committedAgreement: bool =
    NODES.forall(a => NODES.forall(b =>
      log.get(a).select(e =>
        e.index <= commitIndex.get(a) and e.index <= commitIndex.get(b) and e.index > snapshotIndex.get(b)
          and termAtIndex(b, e.index, snapshotIndex, snapshotTerm, log) != e.term
      ).length() == 0
    ))

  // Nodes that have applied the same index have the same state.
  val stateMachineAgreement: bool =
    NODES.forall(a => NODES.forall(b =>
      (lastApplied.get(a) == lastApplied.get(b) and lastApplied.get(a) > 0)
        implies nodeSm(a) == nodeSm(b)
    ))

  // Applying entries never lowers the level. Only a restart does, by going back to a snapshot.
  val featureLevelMonotonic: bool =
    NODES.forall(n => and {
      featureLevel.get(n) <= MAX_LEVEL,
      baseLevel.get(n) != NONE_LEVEL implies featureLevel.get(n) >= baseLevel.get(n),
      lastApplied.get(n) >= before.applied.get(n) implies
        (featureLevel.get(n) >= before.level.get(n) or lastAction == CrashAndRestart(n)),
    })

  // No log has an entry, and no node a level, that some node's version does not know.
  val featureLevelAllPeerGate: bool =
    NODES.forall(n => NODES.forall(p => and {
      featureLevel.get(n) <= nodeMaxLevel.get(p),
      log.get(n).foldl(true, (acc, e) =>
        acc and match e.cmd {
          | SetFeatureLevel(lvl) => lvl <= nodeMaxLevel.get(p)
          | _ => true
        }
      ),
    }))

  // Nodes at the same applied index agree on featureLevel (lockstep transition).
  val featureLevelLockstep: bool =
    NODES.forall(a => NODES.forall(b =>
      (lastApplied.get(a) == lastApplied.get(b) and featureLevel.get(a) != NONE_LEVEL and featureLevel.get(b) != NONE_LEVEL)
        implies featureLevel.get(a) == featureLevel.get(b)
    ))

  // Every completed ReadIndex read observes state at least as fresh as commitIndex when the read started.
  val readIndexLinearizability: bool =
    completedReads.foldl(true, (acc, r) =>
      acc and r.appliedIndex >= r.readIndex and r.readIndex >= r.maxCommittedAtStart
    )

  // Asking for pre-votes and answering changes no node's term or vote, and a node that hears a leader
  // refuses. No other step lowers a term, and a vote only changes with it.
  val preVoteDisruptionFreedom: bool = and {
    match lastAction {
      | StartPreVote(_) => currentTerm == before.term and votedFor == before.votedFor
      | HandlePreVoteReq(a) => and {
          currentTerm == before.term,
          votedFor == before.votedFor,
          role == before.role,
          a.granted implies not(before.heardLeader.get(a.target) or before.role.get(a.target) == Leader),
        }
      | _ => true
    },
    NODES.forall(n => and {
      currentTerm.get(n) >= before.term.get(n),
      (currentTerm.get(n) == before.term.get(n) and before.votedFor.get(n) != NONE_ID)
        implies votedFor.get(n) == before.votedFor.get(n),
    }),
  }

  // At feature level V4, dedup table size stays bounded by MAX_CLIENTS after applying a command.
  val boundedDedupConsistency: bool =
    NODES.forall(n =>
      effectiveLevel(featureLevel.get(n)) >= 4 implies dedupTable.get(n).keys().size() <= MAX_CLIENTS
    )

  // A request of a remembered client is carried out once: applying an entry neither forgets a later
  // request of that client nor replaces its outcome, which would name another job.
  val windowedExactOnce: bool =
    NODES.forall(n => and {
      clientLastActive.get(n).keys().subseteq(dedupTable.get(n).keys()),
      lastApplied.get(n) == before.applied.get(n) + 1 implies
        dedupTable.get(n).keys().intersect(before.dedup.get(n).keys()).forall(c => {
          val old = before.dedup.get(n).get(c)
          val new = dedupTable.get(n).get(c)
          new.reqId > old.reqId or new == old
        }),
    })

  val allSafetyInvariants: bool =
    electionSafety
      and logMatching
      and leaderCompleteness
      and committedAgreement
      and stateMachineAgreement
      and featureLevelMonotonic
      and featureLevelAllPeerGate
      and featureLevelLockstep
      and readIndexLinearizability
      and preVoteDisruptionFreedom
      and boundedDedupConsistency
      and windowedExactOnce

  // ---------------------------------------------------------------------------
  // Temporal / liveness properties & witness runs
  // ---------------------------------------------------------------------------

  temporal eventuallyHasLeader: bool = eventually(NODES.exists(n => role.get(n) == Leader))

  // Reachability witnesses (check with `quint run --invariant=...` expecting violation)
  val witnessLeaderElected: bool = not(NODES.exists(n => role.get(n) == Leader))
  val witnessLevelV4: bool = not(NODES.exists(n => featureLevel.get(n) == 4))
  val witnessSnapshotTaken: bool = not(NODES.exists(n => snapshotIndex.get(n) > 0))
  val witnessReadCompleted: bool = completedReads.length() == 0
  val witnessSnapshotInstalled: bool = match lastAction {
    | HandleInstallSnapshot(a) => lastApplied.get(a.target) == before.applied.get(a.target)
    | _ => true
  }
  val witnessClientForgotten: bool =
    NODES.forall(n => before.dedup.get(n).keys().subseteq(dedupTable.get(n).keys()) or lastAction == CrashAndRestart(n))
}
