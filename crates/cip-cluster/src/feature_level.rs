//! Feature levels: which rules the nodes of a cluster apply commands by, and which
//! forms they store and send states in.
//!
//! Replicas stay equal only if every one of them applies each entry of the log by the
//! same rules. The level is therefore part of the replicated state, and it is raised by
//! an entry of the log ([`ClusterCommand::SetFeatureLevel`]), so that all nodes switch
//! at the same index. The leader appends that entry once every peer has said that it
//! knows the level. Versions from before there were levels say nothing, which counts as
//! not knowing it. They cannot read the entry either, nor the states saved after it, so
//! one that comes back later is stopped instead of drifting apart.
//!
//! [`ClusterCommand::SetFeatureLevel`]: crate::state_machine::ClusterCommand::SetFeatureLevel

use serde::{Deserialize, Serialize};

/// Stored and sent as a number. A level that this version does not know cannot be read,
/// so a node never applies commands by rules that it lacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub enum FeatureLevel {
    /// The first release: jobs whose workers crash are tried without limit, a completed
    /// job without a delta records no events, and certificates have no `x509` details.
    /// States are arrays of numbers.
    V0,
    /// Jobs whose workers crash stop at the attempt limit, events are always recorded,
    /// and certificates are told apart by fingerprint. States are text. The second
    /// release always worked like this, but did not record a level.
    V1,
    /// Nodes of scan results get IDs of the replicated state, and the leader's clock instead
    /// of the workers' decides when leases end.
    V2,
    /// Only the newest finished jobs, events and statistics are kept.
    V3,
    /// Only the last requests of the clients that were active most recently are kept.
    V4,
}

impl FeatureLevel {
    pub const LATEST: Self = Self::V4;
}

impl From<FeatureLevel> for u32 {
    fn from(level: FeatureLevel) -> Self {
        match level {
            FeatureLevel::V0 => 0,
            FeatureLevel::V1 => 1,
            FeatureLevel::V2 => 2,
            FeatureLevel::V3 => 3,
            FeatureLevel::V4 => 4,
        }
    }
}

impl TryFrom<u32> for FeatureLevel {
    type Error = String;

    fn try_from(number: u32) -> Result<Self, Self::Error> {
        match number {
            0 => Ok(Self::V0),
            1 => Ok(Self::V1),
            2 => Ok(Self::V2),
            3 => Ok(Self::V3),
            4 => Ok(Self::V4),
            _ => Err(format!(
                "feature level {number} is newer than this version, which knows levels up to {}",
                u32::from(Self::LATEST)
            )),
        }
    }
}
