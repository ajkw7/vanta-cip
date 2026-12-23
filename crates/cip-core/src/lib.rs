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

use serde::{Deserialize, Serialize};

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

        pub fn from_raw(raw: u64) -> Self {
            Self(raw)
        }

        pub fn as_u64(self) -> u64 {
            self.0
        }

        pub fn advance_counter_past(raw: u64) {
            COUNTER.fetch_max(raw.saturating_add(1), Ordering::Relaxed);
        }
    }

    impl serde::Serialize for Uuid {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&format!("{:016x}", self.0))
        }
    }

    impl<'de> serde::Deserialize<'de> for Uuid {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let s = String::deserialize(deserializer)?;
            let raw = u64::from_str_radix(&s, 16).map_err(serde::de::Error::custom)?;
            Ok(Self(raw))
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
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct RiskScore(pub f32);

/// Compliance status against whatever policy set is active for the org.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ComplianceStatus {
    Compliant,
    NonCompliant(Vec<String>),
    Unknown,
}

/// A single historical version of a node's configuration, used by the
/// monitoring engine's change log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry<T> {
    pub observed_at: SystemTime,
    pub value: T,
}

/// Common metadata every digital-twin object exposes.
#[derive(Debug, Clone, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Organization {
    pub meta: NodeMeta,
}

/// A network segment (VPC, VLAN, on-prem range, ...) within an organization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Network {
    pub meta: NodeMeta,
    pub organization_id: NodeId,
    pub cidr: Option<String>,
}

/// A discovered host / VM / container / cluster node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct System {
    pub meta: NodeMeta,
    pub network_id: NodeId,
    pub hostname: Option<String>,
    pub addresses: Vec<String>,
}

/// A deployed application running on one or more systems.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Application {
    pub meta: NodeMeta,
    pub system_id: NodeId,
}

/// A network-facing service: TLS endpoint, SSH server, VPN gateway, API, ...
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Service {
    pub meta: NodeMeta,
    pub application_id: NodeId,
    pub port: Option<u16>,
    pub protocol: ServiceProtocol,
    /// Negotiated TLS version (e.g. "TLSv1.3"), set by a live handshake
    /// discovery module; `None` for services discovered from static files.
    pub negotiated_protocol_version: Option<String>,
    pub negotiated_cipher_suite: Option<String>,
    /// Whether the certificate served in a live handshake passed validation;
    /// `None` when no handshake checked it.
    #[serde(default)]
    pub certificate_validation: Option<CertificateValidation>,
}

/// Result of checking a served certificate against the public roots, the host
/// name, and the current time. Kept apart from policy compliance and risk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CertificateValidation {
    Trusted,
    Untrusted(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServiceProtocol {
    Tls,
    Ssh,
    Vpn,
    Api,
    Other(String),
}

/// An X.509 (or future PQC) certificate observed on a service, or read
/// directly from a file with no associated live service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Certificate {
    pub meta: NodeMeta,
    pub service_id: Option<NodeId>,
    pub subject: String,
    pub issuer: String,
    pub not_before: SystemTime,
    pub not_after: SystemTime,
    pub key_id: Option<NodeId>,
    pub signature_algorithm_id: Option<NodeId>,
    /// Empty for records made before these fields existed.
    #[serde(default)]
    pub x509: X509Details,
}

/// What tells one X.509 certificate from another with the same names.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct X509Details {
    /// SHA-256 of the DER encoding, in lower-case hex.
    pub fingerprint_sha256: Option<String>,
    /// The serial number bytes in lower-case hex.
    pub serial: Option<String>,
    /// Such as `DNS:example.com` or `IP:192.0.2.1`.
    pub subject_alt_names: Vec<String>,
    /// `None` when the issuer was not seen or its algorithm is not supported.
    pub issuer_signature: Option<IssuerSignature>,
    /// `None` when not checked.
    pub revocation: Option<RevocationStatus>,
    /// Whether BasicConstraints marks this certificate as a CA.
    pub is_ca: bool,
    /// Extra services that share this certificate beyond `Certificate::service_id`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_service_ids: Vec<NodeId>,
    /// The encoded certificate, for checks during the scan that found it. It is
    /// not saved.
    #[serde(skip)]
    pub der: Vec<u8>,
}

/// Whether the key of a certificate's issuer made its signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IssuerSignature {
    Valid,
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RevocationStatus {
    Good,
    /// When, and why if the issuer said so.
    Revoked(String),
    /// Why there was no answer that can be relied on.
    Unknown(String),
}

/// See [`Certificate::identity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CertificateIdentity<'a> {
    Fingerprint(&'a str),
    Names { subject: &'a str, issuer: &'a str },
}

impl Certificate {
    /// All services linked to this certificate, primary first, deduplicated.
    pub fn all_service_ids(&self) -> Vec<NodeId> {
        let mut out = Vec::with_capacity(1 + self.x509.additional_service_ids.len());
        if let Some(id) = self.service_id {
            out.push(id);
        }
        for &id in &self.x509.additional_service_ids {
            if !out.contains(&id) {
                out.push(id);
            }
        }
        out
    }

    /// Associates `id` with this certificate without losing existing service links.
    pub fn add_service_id(&mut self, id: NodeId) {
        if self.service_id.is_none() {
            self.service_id = Some(id);
            return;
        }
        if self.service_id == Some(id) || self.x509.additional_service_ids.contains(&id) {
            return;
        }
        self.x509.additional_service_ids.push(id);
    }

    /// The fingerprint, or the subject and issuer when it was not recorded.
    pub fn identity(&self) -> CertificateIdentity<'_> {
        match &self.x509.fingerprint_sha256 {
            Some(fingerprint) => CertificateIdentity::Fingerprint(fingerprint),
            None => CertificateIdentity::Names {
                subject: &self.subject,
                issuer: &self.issuer,
            },
        }
    }

    /// Whether `older`, which has no fingerprint, describes this certificate.
    /// A renewal has the same names but another validity period.
    pub fn completes(&self, older: &Certificate) -> bool {
        self.x509.fingerprint_sha256.is_some()
            && older.x509.fingerprint_sha256.is_none()
            && self.subject == older.subject
            && self.issuer == older.issuer
            && self.not_before == older.not_before
            && self.not_after == older.not_after
    }
}

/// A cryptographic key material reference (never the raw key itself).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Key {
    pub meta: NodeMeta,
    pub algorithm_id: NodeId,
    pub size_bits: Option<u32>,
}

/// A cryptographic algorithm (cipher, KEX, signature, hash, ...).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Algorithm {
    pub meta: NodeMeta,
    pub family: AlgorithmFamily,
    pub post_quantum: bool,
}

impl Algorithm {
    /// Whether only its object identifier is known, so nothing can be said about its strength.
    /// Older versions recorded "unknown" for these.
    pub fn is_unrecognized(&self) -> bool {
        let label = self.meta.label.as_str();
        let is_oid = label.contains('.') && label.chars().all(|c| c.is_ascii_digit() || c == '.');
        is_oid || label == "unknown"
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlgorithmFamily {
    SymmetricCipher,
    KeyExchange,
    Signature,
    Hash,
    Kdf,
}

/// Directed trust edge between two nodes (e.g. certificate -> issuing CA).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustRelationship {
    pub from: NodeId,
    pub to: NodeId,
    pub kind: TrustKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TrustKind {
    Issues,
    Signs,
    Chains,
}

/// The live digital twin: an in-memory graph of cryptographic assets and
/// their relationships.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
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

    /// Advances the global `NodeId` counter past every ID present in this twin
    /// so deserializing/restoring a twin never collides with newly minted IDs.
    pub fn advance_id_counter(&self) {
        let max_id = self
            .organizations
            .keys()
            .chain(self.networks.keys())
            .chain(self.systems.keys())
            .chain(self.applications.keys())
            .chain(self.services.keys())
            .chain(self.certificates.keys())
            .chain(self.keys.keys())
            .chain(self.algorithms.keys())
            .map(|id| id.as_u64())
            .max();
        if let Some(max) = max_id {
            NodeId::advance_counter_past(max);
        }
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

    #[test]
    fn digital_twin_json_roundtrip_and_counter_advance() {
        let mut twin = DigitalTwin::new();
        let algo = Algorithm {
            meta: NodeMeta::new("RSA-2048"),
            family: AlgorithmFamily::Signature,
            post_quantum: false,
        };
        let algo_id = algo.meta.id;
        twin.algorithms.insert(algo_id, algo);

        let cert = Certificate {
            meta: NodeMeta::new("example.com"),
            service_id: None,
            subject: "CN=example.com".to_string(),
            issuer: "CN=CA".to_string(),
            not_before: SystemTime::UNIX_EPOCH,
            not_after: SystemTime::UNIX_EPOCH,
            key_id: None,
            signature_algorithm_id: Some(algo_id),
            x509: Default::default(),
        };
        twin.certificates.insert(cert.meta.id, cert);

        let json = serde_json::to_string(&twin).unwrap();
        let mut restored: DigitalTwin = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.certificates.len(), 1);
        assert_eq!(restored.algorithms.len(), 1);

        let high_id = NodeId::from_raw(10_000);
        let high_cert = Certificate {
            meta: NodeMeta {
                id: high_id,
                label: "high".to_string(),
                risk_score: Some(RiskScore(42.0)),
                compliance: ComplianceStatus::Compliant,
            },
            service_id: None,
            subject: "CN=high".to_string(),
            issuer: "CN=CA".to_string(),
            not_before: SystemTime::UNIX_EPOCH,
            not_after: SystemTime::UNIX_EPOCH,
            key_id: None,
            signature_algorithm_id: None,
            x509: Default::default(),
        };
        restored.certificates.insert(high_id, high_cert);
        restored.advance_id_counter();

        let next = NodeId::new();
        assert!(next.as_u64() > high_id.as_u64());
    }

    #[test]
    fn certificates_saved_without_x509_details_still_load() {
        let json = r#"{
            "meta": {"id": "0000000000000001", "label": "CN=old", "risk_score": null,
                     "compliance": "Unknown"},
            "service_id": null,
            "subject": "CN=old",
            "issuer": "CN=ca",
            "not_before": {"secs_since_epoch": 0, "nanos_since_epoch": 0},
            "not_after": {"secs_since_epoch": 1, "nanos_since_epoch": 0},
            "key_id": null,
            "signature_algorithm_id": null
        }"#;
        let old: Certificate = serde_json::from_str(json).unwrap();
        assert_eq!(old.x509, X509Details::default());
        assert_eq!(
            old.identity(),
            CertificateIdentity::Names {
                subject: "CN=old",
                issuer: "CN=ca"
            }
        );
    }
}
