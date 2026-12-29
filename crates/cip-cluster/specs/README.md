# `cip-cluster` Quint Specification

This directory contains the formal Quint model for `cip-cluster` (`RaftCore` +
`Wal` + `ClusterStateMachine`), covering:

- Raft consensus and leader election (`NoOp` at `term_start_index`)
- Pre-vote disruption freedom
- Linearizable `ReadIndex` quorum reads
- Log compaction (`take_snapshot`) and `InstallSnapshot` (stale rejection, tail preservation, unknown feature level rejection)
- Rolling feature-level upgrades (`V0..V4`), `hold_level`, all-peer gate, `base_level` adoption, and `commit_level` drift detection
- V4 client deduplication forgetting (`max_clients = 3`, `clients_kept = 2`), retry hit non-refresh, and `(last_active = 0, client_id)` lexicographic tie-breaking

Quint only simulates the model here, which can find errors but does not prove that there are none.
Simulation has not been seen to notice a leader that commits entries of an earlier term by counting
copies, which takes a rare order of events. The invariants do not cover which clients are forgotten
first. The replay compares that with the code.

## Files

- `cip_cluster.qnt` — the model. `step` takes any step at random. `guidedStep` keeps the cluster mostly
  healthy, so that upgrades, snapshots and forgotten clients come up within a short trace.
- `gen_traces.ps1`, `gen_traces.sh` — check the model by simulation and make new traces
- `pick_traces.mjs` — picks a few of those traces that together show every kind of step

## Safety Invariants

- `electionSafety`
- `logMatching`
- `leaderCompleteness`
- `committedAgreement`
- `stateMachineAgreement`
- `featureLevelMonotonic`
- `featureLevelAllPeerGate`
- `featureLevelLockstep`
- `readIndexLinearizability`
- `preVoteDisruptionFreedom`
- `boundedDedupConsistency`
- `windowedExactOnce`

The `witness...` values are the opposite: simulation should find a violation of each, which shows that
the model gets that far.

```bash
quint run cip_cluster.qnt --step=guidedStep --invariant=witnessLevelV4
```

## Traces

`cargo test -p cip-cluster` runs two kinds of traces on the real `RaftCore` + `Wal` +
`ClusterStateMachine`:

- `tests/traces/quint` holds traces that Quint made. After each step, the state of every node has to be
  that of the model, and each message in the model must be one that a node has sent
  (`src/quint_replay.rs`). Nodes of earlier versions are only imitated: the code always has the latest.
- `tests/traces/*.itf.json` are scenarios written by hand in the same format. They have some steps that
  the model does not, and check chosen variables only (`src/raft_replay.rs`).

After changing the model, make new traces. This needs [Quint](https://quint-lang.org) and Node.js:

```powershell
npm i -g @informalsystems/quint
.\crates\cip-cluster\specs\gen_traces.ps1
```

On Linux and macOS, run `./crates/cip-cluster/specs/gen_traces.sh`.

These tests make new traces each time and replay them. `QUINT` can name the program, and `QUINT_TRACES`
sets how many traces to make (default 20):

```powershell
cargo test -p cip-cluster --locked -- --ignored live_quint
```
