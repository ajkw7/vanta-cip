# Vanta CIP Distributed Benchmarks

Measured on a live 3-node Raft cluster over loopback TCP with durable `wal.log` + `sync_data()` enabled on every entry and hard-state update.

## Reproduce

```sh
cargo run --release --offline -p cip-cluster --bin cip-bench
```

## Results

| Workload | Ops | Throughput (ops/s) | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---:|---:|---:|---:|---:|
| Committed `MergeTwin` writes (3-node Raft + WAL fsync) | 100 | 86.1 | 8.23 | 16.61 | 120.96 |
| Linearizable `ReadIndex` reads (quorum heartbeat) | 200 | 477.1 | 1.53 | 2.77 | 17.97 |

- **Leader failover time (kill -> first committed write on new leader):** 1345.15 ms
- **Configuration:** 3 nodes (`election_timeout = 120..220 ms`, `heartbeat_interval = 35 ms`, `snapshot_threshold = 120`) on Windows 11 local loopback TCP.
- **Notes:** Write latency is dominated by synchronous `File::sync_data()` on each WAL append across the quorum; `ReadIndex` reads require zero disk writes and resolve in 1 RTT of quorum heartbeats.
