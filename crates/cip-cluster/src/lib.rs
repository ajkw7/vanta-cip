#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Distributed Raft consensus, durable WAL/snapshots, fenced scan-job leases,
//! Prometheus metrics, and fault-injection testing for Vanta CIP.

pub mod client;
pub mod crc32;
pub mod error;
pub mod feature_level;
pub mod http;
#[cfg(test)]
mod itf;
pub mod metrics;
pub mod raft;
mod renumber;
pub mod state_machine;
pub mod transport;
pub mod wal;

pub use client::ClusterClient;
pub use error::ClusterError;
pub use feature_level::FeatureLevel;
pub use metrics::ClusterMetrics;
pub use raft::{NodeStatus, RaftConfig, RaftHandle, RaftNode, Role};
pub use state_machine::{
    ClientRequest, ClusterCommand, ClusterStateMachine, CommandOutcome, JobStatus, ScanJob,
};
pub use transport::{SimNetwork, TcpRpcServer, TcpTransport};
pub use wal::{LogEntry, SnapshotFile, StateBytes, Wal, WalRecord};
