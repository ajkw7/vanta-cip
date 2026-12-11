#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Digital twin domain model, shared by every other crate.
//!
//! Graph shape: `Organization -> Network -> System -> Application ->
//! Service -> Certificate -> Key -> Algorithm`, with `TrustRelationship`
//! edges layered across certificates and keys.

use std::collections::HashMap;
use std::time::SystemTime;

/// Opaque identifier for any node in the digital twin graph.
pub type NodeId = node_id::Uuid;

mod node_id {
    use std::fmt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(1);

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub struct Uuid(u64);

    impl Uuid {
        pub fn new() -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            debug_assert!(
                id != 0,
                "counter wrapped around u64::MAX; node ids are no longer unique"
            );
            Self(id)
        }
    }

    impl Default for Uuid {
        fn default() -> Self {
            Self::new()
        }
    }

    impl fmt::Display for Uuid {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{:016x}", self.0)
        }
    }
}

/// Point-in-time risk score for a node, 0 (no risk) to 100 (critical).
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct RiskScore(pub f32);

/// Compliance status against whatever policy set is active for the org.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComplianceStatus {
    Compliant,
    NonCompliant(Vec<String>),
    Unknown,
}

/// A single historical version of a node's configuration, used by the
/// monitoring engine's change log.
#[derive(Debug, Clone)]
pub struct HistoryEntry<T> {
    pub observed_at: SystemTime,
    pub value: T,
}

/// Common metadata every digital-twin object exposes.
#[derive(Debug, Clone)]
pub struct NodeMeta {
    pub id: NodeId,
    pub label: String,
    pub risk_score: Option<RiskScore>,
    pub compliance: ComplianceStatus,
}

impl NodeMeta {
    pub fn new(label: impl Into<String>) -> Self {
        Self {
            id: NodeId::new(),
            label: label.into(),
            risk_score: None,
            compliance: ComplianceStatus::Unknown,
        }
    }
}

/// Top-level tenant boundary.
#[derive(Debug, Clone)]
pub struct Organization {
    pub meta: NodeMeta,
}

/// A network segment (VPC, VLAN, on-prem range, ...) within an organization.
#[derive(Debug, Clone)]
pub struct Network {
    pub meta: NodeMeta,
    pub organization_id: NodeId,
    pub cidr: Option<String>,
}

/// A discovered host / VM / container / cluster node.
#[derive(Debug, Clone)]
pub struct System {
    pub meta: NodeMeta,
    pub network_id: NodeId,
    pub hostname: Option<String>,
    pub addresses: Vec<String>,
}

/// A deployed application running on one or more systems.
#[derive(Debug, Clone)]
pub struct Application {
    pub meta: NodeMeta,
    pub system_id: NodeId,
}

/// A network-facing service: TLS endpoint, SSH server, VPN gateway, API, ...
#[derive(Debug, Clone)]
pub struct Service {
    pub meta: NodeMeta,
    pub application_id: NodeId,
    pub port: Option<u16>,
    pub protocol: ServiceProtocol,
    /// Negotiated TLS version (e.g. "TLSv1.3"), set by a live handshake
    /// discovery module; `None` for services discovered from static files.
    pub negotiated_protocol_version: Option<String>,
    pub negotiated_cipher_suite: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceProtocol {
    Tls,
    Ssh,
    Vpn,
    Api,
    Other(String),
}

/// An X.509 (or future PQC) certificate observed on a service, or read
/// directly from a file with no associated live service.
#[derive(Debug, Clone)]
pub struct Certificate {
    pub meta: NodeMeta,
    pub service_id: Option<NodeId>,
    pub subject: String,
    pub issuer: String,
    pub not_before: SystemTime,
    pub not_after: SystemTime,
    pub key_id: Option<NodeId>,
    pub signature_algorithm_id: Option<NodeId>,
}

/// A cryptographic key material reference (never the raw key itself).
#[derive(Debug, Clone)]
pub struct Key {
    pub meta: NodeMeta,
    pub algorithm_id: NodeId,
    pub size_bits: Option<u32>,
}

/// A cryptographic algorithm (cipher, KEX, signature, hash, ...).
#[derive(Debug, Clone)]
pub struct Algorithm {
    pub meta: NodeMeta,
    pub family: AlgorithmFamily,
    pub post_quantum: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlgorithmFamily {
    SymmetricCipher,
    KeyExchange,
    Signature,
    Hash,
    Kdf,
}

/// Directed trust edge between two nodes (e.g. certificate -> issuing CA).
#[derive(Debug, Clone)]
pub struct TrustRelationship {
    pub from: NodeId,
    pub to: NodeId,
    pub kind: TrustKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustKind {
    Issues,
    Signs,
    Chains,
}

/// The live digital twin: an in-memory graph of cryptographic assets and
/// their relationships.
#[derive(Debug, Default)]
pub struct DigitalTwin {
    pub organizations: HashMap<NodeId, Organization>,
    pub networks: HashMap<NodeId, Network>,
    pub systems: HashMap<NodeId, System>,
    pub applications: HashMap<NodeId, Application>,
    pub services: HashMap<NodeId, Service>,
    pub certificates: HashMap<NodeId, Certificate>,
    pub keys: HashMap<NodeId, Key>,
    pub algorithms: HashMap<NodeId, Algorithm>,
    pub trust_relationships: Vec<TrustRelationship>,
}

impl DigitalTwin {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_twin_has_no_nodes() {
        let twin = DigitalTwin::new();
        assert!(twin.organizations.is_empty());
        assert!(twin.certificates.is_empty());
    }

    #[test]
    fn node_ids_are_unique() {
        let a = NodeMeta::new("a");
        let b = NodeMeta::new("b");
        assert_ne!(a.id, b.id);
    }
}
