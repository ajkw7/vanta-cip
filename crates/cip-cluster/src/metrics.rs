#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Atomic cluster metrics and Prometheus text exposition.

use std::fmt::{Display, Write};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::raft::NodeStatus;

const LATENCY_BUCKET_BOUNDS_MS: [u64; 10] = [1, 2, 5, 10, 25, 50, 100, 250, 500, 1000];

/// Counts a failure and logs it. A failure that keeps repeating is logged ever more
/// rarely, at every power of two.
pub(crate) fn record_failure(counter: &AtomicU64, what: &str, err: &dyn Display) {
    let count = counter.fetch_add(1, Ordering::Relaxed).saturating_add(1);
    if count.is_power_of_two() {
        eprintln!("cip-cluster: {what}: {err} (failure {count})");
    }
}

/// Lock-free atomic counters and proposal latency histogram for a Raft node.
#[derive(Debug)]
pub struct ClusterMetrics {
    pub proposals_total: AtomicU64,
    pub proposals_failed_total: AtomicU64,
    pub linearizable_reads_total: AtomicU64,
    pub elections_started_total: AtomicU64,
    pub snapshots_taken_total: AtomicU64,
    pub wal_syncs_total: AtomicU64,
    pub truncated_tails_total: AtomicU64,
    pub wal_failures_total: AtomicU64,
    pub snapshot_failures_total: AtomicU64,
    pub snapshot_send_failures_total: AtomicU64,
    pub feature_level_failures_total: AtomicU64,
    pub proposal_latency_sum_ms: AtomicU64,
    pub proposal_latency_count: AtomicU64,
    pub latency_buckets: [AtomicU64; 11],
}

impl Default for ClusterMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ClusterMetrics {
    pub fn new() -> Self {
        Self {
            proposals_total: AtomicU64::new(0),
            proposals_failed_total: AtomicU64::new(0),
            linearizable_reads_total: AtomicU64::new(0),
            elections_started_total: AtomicU64::new(0),
            snapshots_taken_total: AtomicU64::new(0),
            wal_syncs_total: AtomicU64::new(0),
            truncated_tails_total: AtomicU64::new(0),
            wal_failures_total: AtomicU64::new(0),
            snapshot_failures_total: AtomicU64::new(0),
            snapshot_send_failures_total: AtomicU64::new(0),
            feature_level_failures_total: AtomicU64::new(0),
            proposal_latency_sum_ms: AtomicU64::new(0),
            proposal_latency_count: AtomicU64::new(0),
            latency_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    pub fn observe_proposal_latency_ms(&self, ms: u64) {
        self.proposal_latency_sum_ms
            .fetch_add(ms, Ordering::Relaxed);
        self.proposal_latency_count.fetch_add(1, Ordering::Relaxed);
        for (idx, bound) in LATENCY_BUCKET_BOUNDS_MS.iter().enumerate() {
            if ms <= *bound {
                if let Some(bucket) = self.latency_buckets.get(idx) {
                    bucket.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        if let Some(inf_bucket) = self.latency_buckets.get(10) {
            inf_bucket.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn render_prometheus(&self, status: &NodeStatus) -> String {
        let mut out = String::with_capacity(2048);
        let role_num: u64 = match status.role {
            crate::raft::Role::Follower => 0,
            crate::raft::Role::Candidate => 1,
            crate::raft::Role::Leader => 2,
        };

        let _ = writeln!(
            out,
            "# HELP cip_raft_term Current Raft term.\n# TYPE cip_raft_term gauge\ncip_raft_term{{node=\"{}\"}} {}",
            status.node_id, status.current_term
        );
        let _ = writeln!(
            out,
            "# HELP cip_raft_role Current Raft role (0=follower,1=candidate,2=leader).\n# TYPE cip_raft_role gauge\ncip_raft_role{{node=\"{}\"}} {}",
            status.node_id, role_num
        );
        let _ = writeln!(
            out,
            "# HELP cip_raft_commit_index Highest committed Raft log index.\n# TYPE cip_raft_commit_index gauge\ncip_raft_commit_index{{node=\"{}\"}} {}",
            status.node_id, status.commit_index
        );
        let _ = writeln!(
            out,
            "# HELP cip_raft_last_applied Highest applied Raft log index.\n# TYPE cip_raft_last_applied gauge\ncip_raft_last_applied{{node=\"{}\"}} {}",
            status.node_id, status.last_applied
        );
        let _ = writeln!(
            out,
            "# HELP cip_raft_proposals_total Total client proposals received.\n# TYPE cip_raft_proposals_total counter\ncip_raft_proposals_total{{node=\"{}\"}} {}",
            status.node_id,
            self.proposals_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP cip_raft_proposals_failed_total Total client proposals failed.\n# TYPE cip_raft_proposals_failed_total counter\ncip_raft_proposals_failed_total{{node=\"{}\"}} {}",
            status.node_id,
            self.proposals_failed_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP cip_raft_linearizable_reads_total Total linearizable ReadIndex reads.\n# TYPE cip_raft_linearizable_reads_total counter\ncip_raft_linearizable_reads_total{{node=\"{}\"}} {}",
            status.node_id,
            self.linearizable_reads_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP cip_raft_elections_started_total Total elections started by this node.\n# TYPE cip_raft_elections_started_total counter\ncip_raft_elections_started_total{{node=\"{}\"}} {}",
            status.node_id,
            self.elections_started_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP cip_raft_snapshots_taken_total Total snapshots compacted.\n# TYPE cip_raft_snapshots_taken_total counter\ncip_raft_snapshots_taken_total{{node=\"{}\"}} {}",
            status.node_id,
            self.snapshots_taken_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP cip_wal_syncs_total Total WAL fsync/sync_data operations.\n# TYPE cip_wal_syncs_total counter\ncip_wal_syncs_total{{node=\"{}\"}} {}",
            status.node_id,
            self.wal_syncs_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP cip_wal_truncated_tails_total Torn trailing WAL frames truncated on recovery.\n# TYPE cip_wal_truncated_tails_total counter\ncip_wal_truncated_tails_total{{node=\"{}\"}} {}",
            status.node_id,
            self.truncated_tails_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP cip_wal_failures_total WAL records that could not be stored durably.\n# TYPE cip_wal_failures_total counter\ncip_wal_failures_total{{node=\"{}\"}} {}",
            status.node_id,
            self.wal_failures_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP cip_raft_snapshot_failures_total Snapshots that could not be written, read or installed.\n# TYPE cip_raft_snapshot_failures_total counter\ncip_raft_snapshot_failures_total{{node=\"{}\"}} {}",
            status.node_id,
            self.snapshot_failures_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP cip_raft_snapshot_send_failures_total Snapshots that could not be delivered to a peer.\n# TYPE cip_raft_snapshot_send_failures_total counter\ncip_raft_snapshot_send_failures_total{{node=\"{}\"}} {}",
            status.node_id,
            self.snapshot_send_failures_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP cip_raft_feature_level_failures_total Messages that showed that nodes disagree on, or did not state, the feature level.\n# TYPE cip_raft_feature_level_failures_total counter\ncip_raft_feature_level_failures_total{{node=\"{}\"}} {}",
            status.node_id,
            self.feature_level_failures_total.load(Ordering::Relaxed)
        );
        if let Some(level) = status.feature_level {
            let _ = writeln!(
                out,
                "# HELP cip_raft_feature_level Feature level that commands are applied by.\n# TYPE cip_raft_feature_level gauge\ncip_raft_feature_level{{node=\"{}\"}} {level}",
                status.node_id
            );
        }
        let _ = writeln!(
            out,
            "# HELP cip_raft_proposal_duration_ms Proposal commit latency in milliseconds.\n# TYPE cip_raft_proposal_duration_ms histogram"
        );
        for (idx, bound) in LATENCY_BUCKET_BOUNDS_MS.iter().enumerate() {
            let val = self
                .latency_buckets
                .get(idx)
                .map(|b| b.load(Ordering::Relaxed))
                .unwrap_or(0);
            let _ = writeln!(
                out,
                "cip_raft_proposal_duration_ms_bucket{{node=\"{}\",le=\"{}\"}} {}",
                status.node_id, bound, val
            );
        }
        let inf = self
            .latency_buckets
            .get(10)
            .map(|b| b.load(Ordering::Relaxed))
            .unwrap_or(0);
        let _ = writeln!(
            out,
            "cip_raft_proposal_duration_ms_bucket{{node=\"{}\",le=\"+Inf\"}} {}",
            status.node_id, inf
        );
        let _ = writeln!(
            out,
            "cip_raft_proposal_duration_ms_sum{{node=\"{}\"}} {}",
            status.node_id,
            self.proposal_latency_sum_ms.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "cip_raft_proposal_duration_ms_count{{node=\"{}\"}} {}",
            status.node_id,
            self.proposal_latency_count.load(Ordering::Relaxed)
        );
        out
    }
}
