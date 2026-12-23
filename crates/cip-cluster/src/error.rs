#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned by cluster storage, consensus, transport, and client calls.
#[derive(Debug, Error, Clone, Serialize, Deserialize)]
pub enum ClusterError {
    #[error("not the cluster leader (hint: {leader_hint:?})")]
    NotLeader { leader_hint: Option<u64> },

    /// The request was not refused, but may never be applied: another leader decides.
    /// Repeating it with the same client and request ID gives the outcome, and never
    /// applies it twice. A request without IDs could be applied twice.
    #[error("the outcome of the request is unknown: {0}")]
    OutcomeUnknown(String),

    #[error("quorum unavailable")]
    QuorumUnavailable,

    #[error("wal or snapshot corruption: {0}")]
    Corruption(String),

    #[error("i/o error: {0}")]
    Io(String),

    #[error("serialization error: {0}")]
    Serde(String),

    #[error("transport error: {0}")]
    Transport(String),

    #[error("rpc timeout")]
    Timeout,

    #[error("node shut down")]
    Shutdown,

    #[error("invalid configuration: {0}")]
    Config(String),
}

impl From<std::io::Error> for ClusterError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

impl From<serde_json::Error> for ClusterError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serde(err.to_string())
    }
}
