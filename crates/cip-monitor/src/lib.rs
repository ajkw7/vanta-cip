#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Continuous monitoring: an in-memory change-event log, twin-to-twin
//! diffing, and certificate identity deduplication.

use std::collections::{HashMap, HashSet};
use std::time::SystemTime;

use cip_core::{Certificate, CertificateIdentity, DigitalTwin, NodeId, Service};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChangeKind {
    CertificateIssued,
    CertificateExpiring,
    CertificateReplaced,
    TlsConfigChanged,
    CipherSuiteChanged,
    AlgorithmUpgraded,
    AlgorithmDowngraded,
    KeyRotated,
    TrustChainChanged,
    ServiceAppeared,
    ServiceRemoved,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeEvent {
    pub node: NodeId,
    pub kind: ChangeKind,
    pub observed_at: SystemTime,
    pub detail: String,
}

/// Append-only in-memory change log.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct MonitoringEngine {
    events: Vec<ChangeEvent>,
}

impl MonitoringEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&mut self, event: ChangeEvent) {
        self.events.push(event);
    }

    pub fn history_for(&self, node: NodeId) -> Vec<&ChangeEvent> {
        self.events.iter().filter(|e| e.node == node).collect()
    }

    /// Forgets all but the last `count` events.
    pub fn keep_newest(&mut self, count: usize) {
        let surplus = self.events.len().saturating_sub(count);
        self.events.drain(..surplus);
    }

    pub fn events(&self) -> &[ChangeEvent] {
        &self.events
    }
}

fn index_certificates(twin: &DigitalTwin) -> HashMap<CertificateIdentity<'_>, &Certificate> {
    twin.certificates
        .values()
        .map(|c| (c.identity(), c))
        .collect()
}

fn index_services(twin: &DigitalTwin) -> HashMap<&str, &Service> {
    twin.services
        .values()
        .map(|s| (s.meta.label.as_str(), s))
        .collect()
}

/// Compares two digital twin snapshots and derives the change events
/// between them.
pub fn diff_twins(before: &DigitalTwin, after: &DigitalTwin) -> Vec<ChangeEvent> {
    let now = SystemTime::now();
    let mut events = Vec::new();
    diff_certificates(before, after, now, &mut events);
    diff_services(before, after, now, &mut events);
    events
}

fn diff_certificates(
    before: &DigitalTwin,
    after: &DigitalTwin,
    now: SystemTime,
    events: &mut Vec<ChangeEvent>,
) {
    let mut gone = index_certificates(before);
    let mut unmatched = Vec::new();
    for (identity, new_cert) in index_certificates(after) {
        match gone.remove(&identity) {
            Some(old_cert) => {
                diff_matched_certificate(before, after, old_cert, new_cert, now, events)
            }
            None => unmatched.push(new_cert),
        }
    }

    // A new certificate with the names of one that is gone replaced it.
    unmatched.sort_by_key(|c| (c.not_after, c.meta.id));
    for new_cert in unmatched {
        let replaced = gone
            .values()
            .filter(|old| old.subject == new_cert.subject && old.issuer == new_cert.issuer)
            .max_by_key(|old| (new_cert.completes(old), old.not_after, old.meta.id))
            .map(|old| old.identity());
        match replaced.and_then(|identity| gone.remove(&identity)) {
            Some(old_cert) => {
                diff_matched_certificate(before, after, old_cert, new_cert, now, events)
            }
            None => events.push(issued_event(new_cert, now)),
        }
    }
    for old_cert in gone.values() {
        events.push(removed_event(old_cert, now));
    }
}

fn diff_services(
    before: &DigitalTwin,
    after: &DigitalTwin,
    now: SystemTime,
    events: &mut Vec<ChangeEvent>,
) {
    let before_by_label = index_services(before);
    let after_by_label = index_services(after);

    for (label, new_svc) in &after_by_label {
        match before_by_label.get(label) {
            None => events.push(ChangeEvent {
                node: new_svc.meta.id,
                kind: ChangeKind::ServiceAppeared,
                observed_at: now,
                detail: format!("newly observed service {label}"),
            }),
            Some(old_svc) => diff_matched_service(old_svc, new_svc, now, events),
        }
    }
    for (label, old_svc) in &before_by_label {
        if !after_by_label.contains_key(label) {
            events.push(ChangeEvent {
                node: old_svc.meta.id,
                kind: ChangeKind::ServiceRemoved,
                observed_at: now,
                detail: format!("service {label} is no longer present"),
            });
        }
    }
}

fn diff_matched_service(
    old_svc: &Service,
    new_svc: &Service,
    now: SystemTime,
    events: &mut Vec<ChangeEvent>,
) {
    if old_svc.negotiated_protocol_version != new_svc.negotiated_protocol_version {
        events.push(ChangeEvent {
            node: new_svc.meta.id,
            kind: ChangeKind::TlsConfigChanged,
            observed_at: now,
            detail: format!(
                "TLS version for {} changed: {:?} -> {:?}",
                new_svc.meta.label,
                old_svc.negotiated_protocol_version,
                new_svc.negotiated_protocol_version
            ),
        });
    }
    if old_svc.negotiated_cipher_suite != new_svc.negotiated_cipher_suite {
        events.push(ChangeEvent {
            node: new_svc.meta.id,
            kind: ChangeKind::CipherSuiteChanged,
            observed_at: now,
            detail: format!(
                "cipher suite for {} changed: {:?} -> {:?}",
                new_svc.meta.label,
                old_svc.negotiated_cipher_suite,
                new_svc.negotiated_cipher_suite
            ),
        });
    }
}

/// Collapses records of the same certificate (see [`Certificate::identity`])
/// to the most recently inserted node and prunes unreferenced keys and
/// algorithms. Trust edges move to the node that is kept.
pub fn dedupe_certificates_by_identity(twin: &mut DigitalTwin) {
    let replaced = replaced_certificates(twin);
    if replaced.is_empty() {
        return;
    }
    let mut merged_services: Vec<(NodeId, NodeId)> = Vec::new();
    for (&removed_id, &kept_id) in &replaced {
        if let Some(removed) = twin.certificates.get(&removed_id) {
            for svc_id in removed.all_service_ids() {
                merged_services.push((kept_id, svc_id));
            }
        }
    }
    merged_services.sort_unstable();
    for id in replaced.keys() {
        twin.certificates.remove(id);
    }
    for (kept_id, svc_id) in merged_services {
        if let Some(kept) = twin.certificates.get_mut(&kept_id) {
            kept.add_service_id(svc_id);
        }
    }
    let mut seen = HashSet::new();
    twin.trust_relationships.retain_mut(|edge| {
        let (from, to) = (edge.from, edge.to);
        edge.from = replaced.get(&from).copied().unwrap_or(from);
        edge.to = replaced.get(&to).copied().unwrap_or(to);
        // Two records of one certificate can have been linked to each other.
        let collapsed = edge.from == edge.to && from != to;
        !collapsed && seen.insert((edge.from, edge.to, edge.kind.clone()))
    });
    prune_unreferenced_keys_and_algorithms(twin);
    debug_assert!(
        twin.certificates
            .values()
            .map(|c| c.identity())
            .collect::<HashSet<_>>()
            .len()
            == twin.certificates.len(),
        "each identity must map to exactly one certificate after dedup"
    );
}

/// The nodes that repeat another certificate, with the node to keep instead.
fn replaced_certificates(twin: &DigitalTwin) -> HashMap<NodeId, NodeId> {
    let mut latest: HashMap<CertificateIdentity<'_>, &Certificate> = HashMap::new();
    for cert in twin.certificates.values() {
        latest
            .entry(cert.identity())
            .and_modify(|existing| {
                if cert.meta.id > existing.meta.id {
                    *existing = cert;
                }
            })
            .or_insert(cert);
    }
    // Drop records without a fingerprint once the same certificate has one.
    let mut completed: HashMap<NodeId, NodeId> = HashMap::new();
    for cert in latest.values() {
        let names = CertificateIdentity::Names {
            subject: &cert.subject,
            issuer: &cert.issuer,
        };
        if let Some(old) = latest.get(&names).filter(|old| cert.completes(old)) {
            // Every replica must choose the same one if several match.
            completed
                .entry(old.meta.id)
                .and_modify(|id| *id = (*id).max(cert.meta.id))
                .or_insert(cert.meta.id);
        }
    }
    twin.certificates
        .values()
        .filter_map(|cert| {
            let kept = latest.get(&cert.identity())?.meta.id;
            let kept = completed.get(&kept).copied().unwrap_or(kept);
            (kept != cert.meta.id).then_some((cert.meta.id, kept))
        })
        .collect()
}

fn prune_unreferenced_keys_and_algorithms(twin: &mut DigitalTwin) {
    let referenced_keys: HashSet<NodeId> = twin
        .certificates
        .values()
        .filter_map(|c| c.key_id)
        .collect();
    let mut referenced_algorithms: HashSet<NodeId> = twin
        .certificates
        .values()
        .filter_map(|c| c.signature_algorithm_id)
        .collect();
    referenced_algorithms.extend(
        twin.keys
            .values()
            .filter(|k| referenced_keys.contains(&k.meta.id))
            .map(|k| k.algorithm_id),
    );

    twin.keys.retain(|id, _| referenced_keys.contains(id));
    twin.algorithms
        .retain(|id, _| referenced_algorithms.contains(id));
}

fn issued_event(cert: &Certificate, now: SystemTime) -> ChangeEvent {
    ChangeEvent {
        node: cert.meta.id,
        kind: ChangeKind::CertificateIssued,
        observed_at: now,
        detail: format!("newly observed certificate for {}", cert.subject),
    }
}

fn removed_event(cert: &Certificate, now: SystemTime) -> ChangeEvent {
    ChangeEvent {
        node: cert.meta.id,
        kind: ChangeKind::ServiceRemoved,
        observed_at: now,
        detail: format!("certificate for {} is no longer present", cert.subject),
    }
}

fn estimated_security_bits(algo_name: &str, key_bits: u32) -> u32 {
    let lower = algo_name.to_lowercase();
    if lower.contains("ml-dsa")
        || lower.contains("mldsa")
        || lower.contains("ml-kem")
        || lower.contains("mlkem")
        || lower.contains("kyber")
        || lower.contains("dilithium")
    {
        return 192;
    }
    if lower.contains("ec")
        || lower.contains("ed25519")
        || lower.contains("ed448")
        || lower.contains("x25519")
        || lower.contains("x448")
    {
        return key_bits / 2;
    }
    match key_bits {
        0..=1023 => 64,
        1024..=2047 => 80,
        2048..=3071 => 112,
        3072..=4095 => 128,
        _ => 152,
    }
}

fn key_info(twin: &DigitalTwin, cert: &Certificate) -> Option<(String, u32)> {
    let key = cert.key_id.and_then(|id| twin.keys.get(&id))?;
    let bits = key.size_bits?;
    let algo = twin
        .algorithms
        .get(&key.algorithm_id)
        .map(|a| a.meta.label.clone())
        .unwrap_or_default();
    Some((algo, bits))
}

fn signature_rank(label: &str) -> u8 {
    let lower = label.to_lowercase();
    if lower.contains("md5") || lower.contains("sha1") {
        0
    } else if ["ml-dsa", "mldsa", "dilithium", "slh-dsa", "falcon"]
        .iter()
        .any(|name| lower.contains(name))
    {
        3
    } else if ["sha384", "sha512", "sha3-384", "sha3-512"]
        .iter()
        .any(|name| lower.contains(name))
    {
        2
    } else {
        1
    }
}

fn diff_matched_certificate(
    before: &DigitalTwin,
    after: &DigitalTwin,
    old_cert: &Certificate,
    new_cert: &Certificate,
    now: SystemTime,
    events: &mut Vec<ChangeEvent>,
) {
    // The same certificate. Only what this version calls its algorithms may differ from what
    // an earlier one recorded.
    let fingerprint = &new_cert.x509.fingerprint_sha256;
    if fingerprint.is_some() && *fingerprint == old_cert.x509.fingerprint_sha256 {
        return;
    }
    if old_cert.not_after != new_cert.not_after {
        events.push(ChangeEvent {
            node: new_cert.meta.id,
            kind: ChangeKind::CertificateReplaced,
            observed_at: now,
            detail: format!(
                "certificate for {} was reissued with a new validity period",
                new_cert.subject
            ),
        });
    }

    diff_signature_algorithm(before, after, old_cert, new_cert, now, events);

    let Some((old_algo, old_bits)) = key_info(before, old_cert) else {
        return;
    };
    let Some((new_algo, new_bits)) = key_info(after, new_cert) else {
        return;
    };
    if old_algo == new_algo && old_bits == new_bits {
        return;
    }

    events.push(ChangeEvent {
        node: new_cert.meta.id,
        kind: ChangeKind::KeyRotated,
        observed_at: now,
        detail: format!(
            "key for {} changed: {old_algo} ({old_bits}b) -> {new_algo} ({new_bits}b)",
            new_cert.subject
        ),
    });

    let old_sec = estimated_security_bits(&old_algo, old_bits);
    let new_sec = estimated_security_bits(&new_algo, new_bits);
    if new_sec != old_sec {
        let (kind, direction) = if new_sec > old_sec {
            (ChangeKind::AlgorithmUpgraded, "increased")
        } else {
            (ChangeKind::AlgorithmDowngraded, "decreased")
        };
        events.push(ChangeEvent {
            node: new_cert.meta.id,
            kind,
            observed_at: now,
            detail: format!(
                "effective key strength for {} {direction} (~{old_sec} -> ~{new_sec} bits)",
                new_cert.subject
            ),
        });
    }
}

fn diff_signature_algorithm(
    before: &DigitalTwin,
    after: &DigitalTwin,
    old_cert: &Certificate,
    new_cert: &Certificate,
    now: SystemTime,
    events: &mut Vec<ChangeEvent>,
) {
    let old_sig = old_cert
        .signature_algorithm_id
        .and_then(|id| before.algorithms.get(&id))
        .map(|a| a.meta.label.as_str());
    let new_sig = new_cert
        .signature_algorithm_id
        .and_then(|id| after.algorithms.get(&id))
        .map(|a| a.meta.label.as_str());
    let (Some(old_sig), Some(new_sig)) = (old_sig, new_sig) else {
        return;
    };
    if old_sig == new_sig {
        return;
    }
    let old_rank = signature_rank(old_sig);
    let new_rank = signature_rank(new_sig);
    if new_rank != old_rank {
        let kind = if new_rank > old_rank {
            ChangeKind::AlgorithmUpgraded
        } else {
            ChangeKind::AlgorithmDowngraded
        };
        events.push(ChangeEvent {
            node: new_cert.meta.id,
            kind,
            observed_at: now,
            detail: format!(
                "signature algorithm for {} changed: {old_sig} -> {new_sig}",
                new_cert.subject
            ),
        });
    }
}

#[cfg(test)]
mod diff_tests {
    use super::*;
    use cip_core::{Algorithm, AlgorithmFamily, Key, NodeMeta, ServiceProtocol};
    use std::time::Duration;

    fn cert(subject: &str, not_after_secs: u64) -> Certificate {
        Certificate {
            meta: NodeMeta::new(subject),
            service_id: None,
            subject: subject.into(),
            issuer: "CN=ca".into(),
            not_before: SystemTime::now(),
            not_after: SystemTime::UNIX_EPOCH + Duration::from_secs(not_after_secs),
            key_id: None,
            signature_algorithm_id: None,
            x509: Default::default(),
        }
    }

    fn insert_cert_with_key(twin: &mut DigitalTwin, subject: &str, algo_label: &str, bits: u32) {
        let algo = Algorithm {
            meta: NodeMeta::new(algo_label),
            family: AlgorithmFamily::Signature,
            post_quantum: false,
        };
        let algo_id = algo.meta.id;
        let key = Key {
            meta: NodeMeta::new(algo_label),
            algorithm_id: algo_id,
            size_bits: Some(bits),
        };
        let key_id = key.meta.id;
        let mut c = cert(subject, 5000);
        c.key_id = Some(key_id);
        twin.algorithms.insert(algo_id, algo);
        twin.keys.insert(key_id, key);
        twin.certificates.insert(c.meta.id, c);
    }

    #[test]
    fn detects_new_and_removed_certificates() {
        let mut before = DigitalTwin::new();
        let removed = cert("CN=old", 1000);
        before.certificates.insert(removed.meta.id, removed);

        let mut after = DigitalTwin::new();
        let added = cert("CN=new", 2000);
        after.certificates.insert(added.meta.id, added);

        let events = diff_twins(&before, &after);
        assert!(events
            .iter()
            .any(|e| matches!(e.kind, ChangeKind::CertificateIssued)));
        assert!(events
            .iter()
            .any(|e| matches!(e.kind, ChangeKind::ServiceRemoved)));
    }

    #[test]
    fn detects_reissued_certificate_with_same_identity() {
        let mut before = DigitalTwin::new();
        let old_cert = cert("CN=example", 1000);
        before.certificates.insert(old_cert.meta.id, old_cert);

        let mut after = DigitalTwin::new();
        let new_cert = cert("CN=example", 5000);
        after.certificates.insert(new_cert.meta.id, new_cert);

        let events = diff_twins(&before, &after);
        assert!(events
            .iter()
            .any(|e| matches!(e.kind, ChangeKind::CertificateReplaced)));
    }

    #[test]
    fn certificates_with_the_same_names_are_told_apart_by_fingerprint() {
        let with_print = |fingerprint: &str, not_after| {
            let mut c = cert("CN=example", not_after);
            c.x509.fingerprint_sha256 = Some(fingerprint.to_string());
            c
        };
        let twin = |certs: Vec<Certificate>| {
            let mut twin = DigitalTwin::new();
            twin.certificates
                .extend(certs.into_iter().map(|c| (c.meta.id, c)));
            twin
        };
        let kinds = |before: &DigitalTwin, after: &DigitalTwin| {
            let mut kinds: Vec<_> = diff_twins(before, after)
                .into_iter()
                .map(|e| format!("{:?}", e.kind))
                .collect();
            kinds.sort();
            kinds
        };
        let both = twin(vec![with_print("aa", 1000), with_print("bb", 2000)]);
        let one = twin(vec![with_print("aa", 1000)]);
        assert!(kinds(&both, &both.clone()).is_empty());
        assert_eq!(kinds(&one, &both), ["CertificateIssued"]);
        assert_eq!(kinds(&both, &one), ["ServiceRemoved"]);
        let renewed = twin(vec![with_print("aa", 1000), with_print("cc", 3000)]);
        assert_eq!(kinds(&both, &renewed), ["CertificateReplaced"]);
    }

    #[test]
    fn another_name_for_the_same_algorithm_is_no_change() {
        let twin = |label: &str, fingerprint: &str| {
            let mut twin = DigitalTwin::new();
            insert_cert_with_key(&mut twin, "CN=svc", "id-ecPublicKey", 256);
            let algorithm = Algorithm {
                meta: NodeMeta::new(label),
                family: AlgorithmFamily::Signature,
                post_quantum: false,
            };
            let cert = twin.certificates.values_mut().next().unwrap();
            cert.signature_algorithm_id = Some(algorithm.meta.id);
            cert.x509.fingerprint_sha256 = Some(fingerprint.to_string());
            twin.algorithms.insert(algorithm.meta.id, algorithm);
            twin
        };
        // An earlier version had no name for it.
        let before = twin("unknown", "aa");
        assert!(diff_twins(&before, &twin("ecdsa-with-SHA1", "aa")).is_empty());
        assert!(!diff_twins(&before, &twin("ecdsa-with-SHA1", "bb")).is_empty());
    }

    #[test]
    fn rsa_2048_to_ecdsa_256_is_classified_as_upgrade() {
        let mut before = DigitalTwin::new();
        insert_cert_with_key(&mut before, "CN=svc", "rsaEncryption", 2048);

        let mut after = DigitalTwin::new();
        insert_cert_with_key(&mut after, "CN=svc", "id-ecPublicKey", 256);

        let events = diff_twins(&before, &after);
        assert!(events
            .iter()
            .any(|e| matches!(e.kind, ChangeKind::KeyRotated)));
        assert!(events
            .iter()
            .any(|e| matches!(e.kind, ChangeKind::AlgorithmUpgraded)));
        assert!(!events
            .iter()
            .any(|e| matches!(e.kind, ChangeKind::AlgorithmDowngraded)));
    }

    #[test]
    fn detects_service_tls_and_cipher_drift() {
        let mut before = DigitalTwin::new();
        let svc1 = Service {
            meta: NodeMeta::new("api.example:443"),
            application_id: NodeMeta::new("app").id,
            port: Some(443),
            protocol: ServiceProtocol::Tls,
            negotiated_protocol_version: Some("TLSv1_3".into()),
            negotiated_cipher_suite: Some("TLS13_AES_256_GCM_SHA384".into()),
            certificate_validation: None,
        };
        before.services.insert(svc1.meta.id, svc1);

        let mut after = DigitalTwin::new();
        let svc2 = Service {
            meta: NodeMeta::new("api.example:443"),
            application_id: NodeMeta::new("app").id,
            port: Some(443),
            protocol: ServiceProtocol::Tls,
            negotiated_protocol_version: Some("TLSv1_2".into()),
            negotiated_cipher_suite: Some("TLS_RSA_WITH_AES_128_GCM_SHA256".into()),
            certificate_validation: None,
        };
        after.services.insert(svc2.meta.id, svc2);

        let events = diff_twins(&before, &after);
        assert!(events
            .iter()
            .any(|e| matches!(e.kind, ChangeKind::TlsConfigChanged)));
        assert!(events
            .iter()
            .any(|e| matches!(e.kind, ChangeKind::CipherSuiteChanged)));
    }
}

#[cfg(test)]
mod dedupe_tests {
    use super::*;
    use cip_core::{Algorithm, AlgorithmFamily, Key, NodeMeta, TrustKind, TrustRelationship};

    fn cert_with_key(subject: &str, issuer: &str) -> (Certificate, Key, Algorithm) {
        let algorithm = Algorithm {
            meta: NodeMeta::new("RSA"),
            family: AlgorithmFamily::KeyExchange,
            post_quantum: false,
        };
        let key = Key {
            meta: NodeMeta::new("RSA key"),
            algorithm_id: algorithm.meta.id,
            size_bits: Some(2048),
        };
        let cert = Certificate {
            meta: NodeMeta::new(subject),
            service_id: None,
            subject: subject.to_string(),
            issuer: issuer.to_string(),
            not_before: SystemTime::now(),
            not_after: SystemTime::now(),
            key_id: Some(key.meta.id),
            signature_algorithm_id: None,
            x509: Default::default(),
        };
        (cert, key, algorithm)
    }

    fn insert(twin: &mut DigitalTwin, subject: &str, issuer: &str) -> NodeId {
        let (cert, key, algorithm) = cert_with_key(subject, issuer);
        let id = cert.meta.id;
        twin.algorithms.insert(algorithm.meta.id, algorithm);
        twin.keys.insert(key.meta.id, key);
        twin.certificates.insert(id, cert);
        id
    }

    #[test]
    fn repeated_scans_of_the_same_certificate_collapse_to_one() {
        let mut twin = DigitalTwin::new();
        let first_id = insert(&mut twin, "CN=example", "CN=ca");
        let ca_id = insert(&mut twin, "CN=ca", "CN=ca");
        twin.trust_relationships.push(TrustRelationship {
            from: first_id,
            to: ca_id,
            kind: TrustKind::Chains,
        });
        let mut last_id = first_id;
        for _ in 0..4 {
            last_id = insert(&mut twin, "CN=example", "CN=ca");
        }
        assert_eq!(twin.certificates.len(), 6);

        dedupe_certificates_by_identity(&mut twin);

        assert_eq!(twin.certificates.len(), 2);
        assert_eq!(twin.keys.len(), 2, "stale keys must be pruned too");
        assert_eq!(
            twin.algorithms.len(),
            2,
            "stale algorithms must be pruned too"
        );
        let edges: Vec<_> = twin
            .trust_relationships
            .iter()
            .map(|edge| (edge.from, edge.to))
            .collect();
        assert_eq!(
            edges,
            [(last_id, ca_id)],
            "trust edges must move from pruned nodes to the kept one"
        );
    }

    #[test]
    fn dedup_keeps_the_most_recently_discovered_node() {
        let mut twin = DigitalTwin::new();
        let first_id = insert(&mut twin, "CN=example", "CN=ca");
        insert(&mut twin, "CN=example", "CN=ca");

        dedupe_certificates_by_identity(&mut twin);

        assert_eq!(twin.certificates.len(), 1);
        assert!(
            !twin.certificates.contains_key(&first_id),
            "the older duplicate must be the one removed"
        );
    }

    #[test]
    fn dedup_uses_fingerprints_and_completes_records_without_one() {
        let mut twin = DigitalTwin::new();
        let old = insert(&mut twin, "CN=example", "CN=ca");
        let validity = twin.certificates[&old].not_after;
        let mut add = |fingerprint: &str, days: u64| {
            let id = insert(&mut twin, "CN=example", "CN=ca");
            let not_before = twin.certificates[&old].not_before;
            let cert = twin.certificates.get_mut(&id).unwrap();
            cert.x509.fingerprint_sha256 = Some(fingerprint.to_string());
            cert.not_before = not_before;
            cert.not_after = validity + std::time::Duration::from_secs(days * 86_400);
            id
        };
        add("aa", 0);
        let same = add("aa", 0);
        let renewed = add("bb", 90);

        dedupe_certificates_by_identity(&mut twin);

        let mut left: Vec<_> = twin.certificates.keys().copied().collect();
        left.sort();
        assert_eq!(left, [same, renewed]);
    }

    #[test]
    fn targets_that_share_an_intermediate_keep_their_trust_edges() {
        let mut twin = DigitalTwin::new();
        // Each target sends its own leaf with the same intermediate and root.
        // The second is scanned twice.
        let mut kept = NodeId::default();
        for leaf in ["CN=a", "CN=b", "CN=b"] {
            let leaf = insert(&mut twin, leaf, "CN=intermediate");
            let intermediate = insert(&mut twin, "CN=intermediate", "CN=root");
            let root = insert(&mut twin, "CN=root", "CN=root");
            for (from, to) in [(leaf, intermediate), (intermediate, root)] {
                twin.trust_relationships.push(TrustRelationship {
                    from,
                    to,
                    kind: TrustKind::Chains,
                });
            }
            kept = intermediate;
        }

        dedupe_certificates_by_identity(&mut twin);

        assert_eq!(twin.certificates.len(), 4);
        assert!(twin.certificates.contains_key(&kept));
        let subject = |id| twin.certificates[id].subject.as_str();
        let mut edges: Vec<_> = twin
            .trust_relationships
            .iter()
            .map(|edge| (subject(&edge.from), subject(&edge.to)))
            .collect();
        edges.sort_unstable();
        assert_eq!(
            edges,
            [
                ("CN=a", "CN=intermediate"),
                ("CN=b", "CN=intermediate"),
                ("CN=intermediate", "CN=root"),
            ]
        );
    }

    #[test]
    fn different_identities_are_left_alone() {
        let mut twin = DigitalTwin::new();
        insert(&mut twin, "CN=a", "CN=ca");
        insert(&mut twin, "CN=b", "CN=ca");

        dedupe_certificates_by_identity(&mut twin);

        assert_eq!(twin.certificates.len(), 2);
        assert_eq!(twin.keys.len(), 2);
        assert_eq!(twin.algorithms.len(), 2);
    }

    #[test]
    fn shared_certificate_keeps_all_service_links() {
        let mut twin = DigitalTwin::new();
        let svc_a = NodeMeta::new("svc-a").id;
        let svc_b = NodeMeta::new("svc-b").id;
        let id_a = insert(&mut twin, "CN=shared", "CN=ca");
        let id_b = insert(&mut twin, "CN=shared", "CN=ca");
        twin.certificates.get_mut(&id_a).unwrap().service_id = Some(svc_a);
        twin.certificates.get_mut(&id_b).unwrap().service_id = Some(svc_b);

        dedupe_certificates_by_identity(&mut twin);

        assert_eq!(twin.certificates.len(), 1);
        let kept = twin.certificates.values().next().unwrap();
        let mut services = kept.all_service_ids();
        services.sort_unstable();
        let mut expected = vec![svc_a, svc_b];
        expected.sort_unstable();
        assert_eq!(services, expected);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cip_core::NodeMeta;

    #[test]
    fn records_and_filters_by_node() {
        let mut engine = MonitoringEngine::new();
        let node = NodeMeta::new("svc").id;
        engine.record(ChangeEvent {
            node,
            kind: ChangeKind::ServiceAppeared,
            observed_at: SystemTime::now(),
            detail: "first seen".into(),
        });
        assert_eq!(engine.history_for(node).len(), 1);
    }
}
