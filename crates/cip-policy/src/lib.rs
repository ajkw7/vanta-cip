#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Policy engine: evaluates certificates and live TLS services in the
//! digital twin against a configurable [`Policy`] and writes
//! [`ComplianceStatus`] back onto each node's metadata.

use std::time::SystemTime;

use cip_core::{ComplianceStatus, DigitalTwin, NodeId};

const PROTOCOL_ORDER: &[&str] = &["SSLV3", "TLSV1_0", "TLSV1_1", "TLSV1_2", "TLSV1_3"];

#[derive(Debug, Clone)]
pub struct Policy {
    pub name: String,
    pub min_rsa_bits: u32,
    pub min_ec_bits: u32,
    pub max_cert_validity_days: u64,
    pub reject_expired: bool,
    pub forbidden_signature_markers: Vec<String>,
    /// Minimum TLS protocol version (`"SSLv3"`, `"TLSv1_0"`, `"TLSv1_1"`,
    /// `"TLSv1_2"`, `"TLSv1_3"`, or dot-separated forms); `None` skips the check.
    pub min_tls_version: Option<String>,
    /// Case-insensitive substrings that fail a negotiated cipher suite.
    pub forbidden_cipher_markers: Vec<String>,
    pub require_post_quantum_signature: bool,
}

impl Policy {
    /// Conservative modern baseline aligned with CA/Browser Forum validity
    /// and NIST minimum key sizes, without requiring post-quantum signatures.
    pub fn baseline() -> Self {
        Self {
            name: "baseline".to_string(),
            min_rsa_bits: 2048,
            min_ec_bits: 224,
            max_cert_validity_days: 398,
            reject_expired: true,
            forbidden_signature_markers: vec!["sha1".to_string(), "md5".to_string()],
            min_tls_version: Some("TLSv1_2".to_string()),
            forbidden_cipher_markers: vec![
                "RC4".to_string(),
                "3DES".to_string(),
                "NULL".to_string(),
                "EXPORT".to_string(),
            ],
            require_post_quantum_signature: false,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ComplianceReport {
    pub compliant: usize,
    pub non_compliant: usize,
    /// `(node, violation messages)` for every non-compliant node.
    pub violations: Vec<(NodeId, Vec<String>)>,
}

pub struct PolicyEngine {
    policy: Policy,
}

impl PolicyEngine {
    pub fn new(policy: Policy) -> Self {
        Self { policy }
    }

    /// Evaluates every certificate and service in `twin`, writes
    /// `ComplianceStatus` back onto each, and returns the rollup.
    pub fn evaluate(&self, twin: &mut DigitalTwin) -> ComplianceReport {
        let mut report = ComplianceReport::default();
        let cert_ids: Vec<NodeId> = twin.certificates.keys().copied().collect();
        for id in cert_ids {
            let violations = self.evaluate_certificate(twin, id);
            record(twin, &mut report, id, violations, |twin, id, status| {
                if let Some(cert) = twin.certificates.get_mut(id) {
                    cert.meta.compliance = status;
                }
            });
        }
        let service_ids: Vec<NodeId> = twin.services.keys().copied().collect();
        for id in service_ids {
            let violations = self.evaluate_service(twin, id);
            record(twin, &mut report, id, violations, |twin, id, status| {
                if let Some(service) = twin.services.get_mut(id) {
                    service.meta.compliance = status;
                }
            });
        }
        debug_assert_eq!(
            report.compliant + report.non_compliant,
            report_evaluated_count(twin),
            "every evaluated node must land in exactly one bucket"
        );
        report
    }

    fn evaluate_certificate(&self, twin: &DigitalTwin, id: NodeId) -> Vec<String> {
        let mut violations = Vec::new();
        let Some(cert) = twin.certificates.get(&id) else {
            return violations;
        };
        self.check_expiry(cert, &mut violations);
        self.check_key_strength(twin, cert, &mut violations);
        self.check_validity_period(cert, &mut violations);
        self.check_signature_algorithm(twin, cert, &mut violations);
        self.check_post_quantum_signature(twin, cert, &mut violations);
        self.check_algorithms_are_known(twin, cert, &mut violations);
        violations
    }

    /// The minimum sizes and forbidden markers say nothing about an unknown algorithm.
    fn check_algorithms_are_known(
        &self,
        twin: &DigitalTwin,
        cert: &cip_core::Certificate,
        violations: &mut Vec<String>,
    ) {
        let key = cert.key_id.and_then(|id| twin.keys.get(&id));
        for (what, id) in [
            ("key", key.map(|k| k.algorithm_id)),
            ("signature", cert.signature_algorithm_id),
        ] {
            let algorithm = id.and_then(|id| twin.algorithms.get(&id));
            if let Some(algorithm) = algorithm.filter(|a| a.is_unrecognized()) {
                violations.push(format!(
                    "{what} algorithm {} is not known, so the policy cannot allow it",
                    algorithm.meta.label
                ));
            }
        }
    }

    fn check_expiry(&self, cert: &cip_core::Certificate, violations: &mut Vec<String>) {
        if self.policy.reject_expired && cert.not_after < SystemTime::now() {
            violations.push("certificate is expired".to_string());
        }
    }

    fn check_key_strength(
        &self,
        twin: &DigitalTwin,
        cert: &cip_core::Certificate,
        violations: &mut Vec<String>,
    ) {
        let Some(key) = cert.key_id.and_then(|id| twin.keys.get(&id)) else {
            return;
        };
        let Some(bits) = key.size_bits.filter(|b| *b > 0) else {
            return;
        };
        let algo = twin.algorithms.get(&key.algorithm_id);
        if algo.is_some_and(|a| a.post_quantum) {
            return;
        }
        let algo_name = algo.map_or("unknown", |a| a.meta.label.as_str());
        let lower = algo_name.to_lowercase();
        let min_bits = if lower.contains("ec")
            || lower.contains("ed25519")
            || lower.contains("ed448")
            || lower.contains("x25519")
            || lower.contains("x448")
        {
            Some(self.policy.min_ec_bits)
        } else if lower.contains("rsa") || lower.contains("dsa") {
            Some(self.policy.min_rsa_bits)
        } else {
            None
        };
        let Some(min_bits) = min_bits else {
            return;
        };
        if bits < min_bits {
            violations.push(format!(
                "{bits}-bit {algo_name} key is below the policy minimum of {min_bits} bits"
            ));
        }
    }

    fn check_validity_period(&self, cert: &cip_core::Certificate, violations: &mut Vec<String>) {
        // CA/Browser Forum 398-day max validity applies to leaf certificates, not CAs.
        if cert.x509.is_ca {
            return;
        }
        let Ok(span) = cert.not_after.duration_since(cert.not_before) else {
            return;
        };
        let days = span.as_secs() / (24 * 60 * 60);
        if days > self.policy.max_cert_validity_days {
            violations.push(format!(
                "certificate validity period of {days} day(s) exceeds the policy maximum of {} day(s)",
                self.policy.max_cert_validity_days
            ));
        }
    }

    fn check_signature_algorithm(
        &self,
        twin: &DigitalTwin,
        cert: &cip_core::Certificate,
        violations: &mut Vec<String>,
    ) {
        let Some(sig_algo) = cert
            .signature_algorithm_id
            .and_then(|id| twin.algorithms.get(&id))
        else {
            return;
        };
        let lower = sig_algo.meta.label.to_lowercase();
        for marker in &self.policy.forbidden_signature_markers {
            if lower.contains(&marker.to_lowercase()) {
                violations.push(format!(
                    "signature algorithm {} uses forbidden marker '{marker}'",
                    sig_algo.meta.label
                ));
            }
        }
    }

    fn check_post_quantum_signature(
        &self,
        twin: &DigitalTwin,
        cert: &cip_core::Certificate,
        violations: &mut Vec<String>,
    ) {
        if !self.policy.require_post_quantum_signature {
            return;
        }
        let is_pq = cert
            .signature_algorithm_id
            .and_then(|id| twin.algorithms.get(&id))
            .is_some_and(|a| a.post_quantum);
        if !is_pq {
            violations.push(
                "signature algorithm is not post-quantum, but policy requires it".to_string(),
            );
        }
    }

    fn evaluate_service(&self, twin: &DigitalTwin, id: NodeId) -> Vec<String> {
        let mut violations = Vec::new();
        let Some(service) = twin.services.get(&id) else {
            return violations;
        };
        self.check_protocol_version(service, &mut violations);
        self.check_cipher_suite(service, &mut violations);
        violations
    }

    fn check_protocol_version(&self, service: &cip_core::Service, violations: &mut Vec<String>) {
        let (Some(min_version), Some(negotiated)) = (
            &self.policy.min_tls_version,
            &service.negotiated_protocol_version,
        ) else {
            return;
        };
        let (Some(min_rank), Some(actual_rank)) =
            (protocol_rank(min_version), protocol_rank(negotiated))
        else {
            return;
        };
        if actual_rank < min_rank {
            violations.push(format!(
                "negotiated protocol {negotiated} is below the policy minimum of {min_version}"
            ));
        }
    }

    fn check_cipher_suite(&self, service: &cip_core::Service, violations: &mut Vec<String>) {
        let Some(suite) = &service.negotiated_cipher_suite else {
            return;
        };
        let upper = suite.to_uppercase();
        for marker in &self.policy.forbidden_cipher_markers {
            if upper.contains(&marker.to_uppercase()) {
                violations.push(format!(
                    "negotiated cipher suite {suite} contains forbidden marker '{marker}'"
                ));
            }
        }
    }
}

fn protocol_rank(version: &str) -> Option<usize> {
    let normalized = version.replace(['.', ' '], "_").to_uppercase();
    PROTOCOL_ORDER.iter().position(|v| normalized.contains(v))
}

fn record(
    twin: &mut DigitalTwin,
    report: &mut ComplianceReport,
    id: NodeId,
    violations: Vec<String>,
    write_status: impl FnOnce(&mut DigitalTwin, &NodeId, ComplianceStatus),
) {
    let evaluated_before = report.compliant + report.non_compliant;
    if violations.is_empty() {
        report.compliant += 1;
        write_status(twin, &id, ComplianceStatus::Compliant);
    } else {
        report.non_compliant += 1;
        report.violations.push((id, violations.clone()));
        write_status(twin, &id, ComplianceStatus::NonCompliant(violations));
    }
    debug_assert_eq!(
        report.compliant + report.non_compliant,
        evaluated_before + 1,
        "record must add exactly one node to the compliant/non-compliant totals"
    );
}

fn report_evaluated_count(twin: &DigitalTwin) -> usize {
    twin.certificates.len() + twin.services.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cip_core::{Algorithm, AlgorithmFamily, Certificate, NodeMeta};
    use cip_discovery_x509::X509FileDiscovery;
    use cip_plugin::DiscoveryModule;
    use std::path::PathBuf;
    use std::time::Duration;

    #[test]
    fn weak_fixture_is_non_compliant_strong_fixture_is_compliant() {
        let mut twin = DigitalTwin::new();
        X509FileDiscovery::new(vec![
            PathBuf::from("../../testdata/weak.pem"),
            PathBuf::from("../../testdata/strong.pem"),
        ])
        .discover(&mut twin)
        .unwrap();

        let report = PolicyEngine::new(Policy::baseline()).evaluate(&mut twin);
        assert_eq!(report.non_compliant, 1);
        assert_eq!(report.compliant, 1);

        let statuses: Vec<_> = twin
            .certificates
            .values()
            .map(|c| c.meta.compliance.clone())
            .collect();
        assert!(statuses
            .iter()
            .any(|s| matches!(s, ComplianceStatus::Compliant)));
        assert!(statuses
            .iter()
            .any(|s| matches!(s, ComplianceStatus::NonCompliant(_))));
    }

    #[test]
    fn expired_and_sha1_certificates_are_rejected_even_with_short_validity() {
        let mut twin = DigitalTwin::new();
        let now = SystemTime::now();
        let sig_algo = Algorithm {
            meta: NodeMeta::new("sha1WithRSAEncryption"),
            family: AlgorithmFamily::Signature,
            post_quantum: false,
        };
        let sig_id = sig_algo.meta.id;
        let cert = Certificate {
            meta: NodeMeta::new("CN=expired-sha1"),
            service_id: None,
            subject: "CN=expired-sha1".to_string(),
            issuer: "CN=ca".to_string(),
            not_before: now - Duration::from_secs(86_400 * 10),
            not_after: now - Duration::from_secs(86_400),
            key_id: None,
            signature_algorithm_id: Some(sig_id),
            x509: Default::default(),
        };
        twin.algorithms.insert(sig_id, sig_algo);
        twin.certificates.insert(cert.meta.id, cert);

        let report = PolicyEngine::new(Policy::baseline()).evaluate(&mut twin);
        assert_eq!(report.non_compliant, 1);
        let (_, violations) = &report.violations[0];
        assert!(violations.iter().any(|v| v.contains("expired")));
        assert!(violations.iter().any(|v| v.contains("sha1")));
    }

    #[test]
    fn an_unknown_signature_algorithm_is_not_compliant() {
        for (label, compliant) in [("ML-DSA-65", 1), ("1.2.3.4", 0), ("unknown", 0)] {
            let mut twin = DigitalTwin::new();
            let algorithm = Algorithm {
                meta: NodeMeta::new(label),
                family: AlgorithmFamily::Signature,
                post_quantum: false,
            };
            let now = SystemTime::now();
            let cert = Certificate {
                meta: NodeMeta::new("CN=a"),
                service_id: None,
                subject: "CN=a".to_string(),
                issuer: "CN=ca".to_string(),
                not_before: now,
                not_after: now + Duration::from_secs(86_400),
                key_id: None,
                signature_algorithm_id: Some(algorithm.meta.id),
                x509: Default::default(),
            };
            twin.algorithms.insert(algorithm.meta.id, algorithm);
            twin.certificates.insert(cert.meta.id, cert);
            let report = PolicyEngine::new(Policy::baseline()).evaluate(&mut twin);
            assert_eq!(report.compliant, compliant, "{label}");
        }
    }

    #[test]
    fn empty_twin_produces_an_empty_report() {
        let mut twin = DigitalTwin::new();
        let report = PolicyEngine::new(Policy::baseline()).evaluate(&mut twin);
        assert_eq!(report.compliant, 0);
        assert_eq!(report.non_compliant, 0);
    }

    #[test]
    fn a_weak_tls_service_fails_protocol_and_cipher_checks() {
        let mut twin = DigitalTwin::new();
        let service = cip_core::Service {
            meta: cip_core::NodeMeta::new("weak-svc"),
            application_id: cip_core::NodeMeta::new("app").id,
            port: Some(443),
            protocol: cip_core::ServiceProtocol::Tls,
            negotiated_protocol_version: Some("TLSv1.0".to_string()),
            negotiated_cipher_suite: Some("TLS_RSA_WITH_RC4_128_SHA".to_string()),
            certificate_validation: None,
        };
        let id = service.meta.id;
        twin.services.insert(id, service);

        let report = PolicyEngine::new(Policy::baseline()).evaluate(&mut twin);
        assert_eq!(report.non_compliant, 1);
        let (_, violations) = &report.violations[0];
        assert!(violations
            .iter()
            .any(|v| v.contains("below the policy minimum")));
        assert!(violations.iter().any(|v| v.contains("forbidden marker")));
    }

    #[test]
    fn tls12_dot_notation_meets_baseline() {
        assert!(protocol_rank("TLSv1.2") >= protocol_rank("TLSv1_2"));
    }

    #[test]
    fn ca_certificate_is_exempt_from_max_validity_period() {
        let mut twin = DigitalTwin::new();
        let now = SystemTime::now();
        let ca_x509 = cip_core::X509Details {
            is_ca: true,
            ..Default::default()
        };
        let ca_cert = Certificate {
            meta: NodeMeta::new("CN=Root CA"),
            service_id: None,
            subject: "CN=Root CA".to_string(),
            issuer: "CN=Root CA".to_string(),
            not_before: now - Duration::from_secs(86_400 * 30),
            not_after: now + Duration::from_secs(86_400 * 3650),
            key_id: None,
            signature_algorithm_id: None,
            x509: ca_x509,
        };
        let ca_id = ca_cert.meta.id;
        twin.certificates.insert(ca_id, ca_cert);

        let leaf_cert = Certificate {
            meta: NodeMeta::new("CN=leaf.example"),
            service_id: None,
            subject: "CN=leaf.example".to_string(),
            issuer: "CN=Root CA".to_string(),
            not_before: now - Duration::from_secs(86_400 * 30),
            not_after: now + Duration::from_secs(86_400 * 800),
            key_id: None,
            signature_algorithm_id: None,
            x509: cip_core::X509Details::default(),
        };
        let leaf_id = leaf_cert.meta.id;
        twin.certificates.insert(leaf_id, leaf_cert);

        let report = PolicyEngine::new(Policy::baseline()).evaluate(&mut twin);
        assert_eq!(report.compliant, 1);
        assert_eq!(report.non_compliant, 1);
        assert_eq!(
            twin.certificates[&ca_id].meta.compliance,
            ComplianceStatus::Compliant
        );
        assert!(matches!(
            &twin.certificates[&leaf_id].meta.compliance,
            ComplianceStatus::NonCompliant(v) if v.iter().any(|m| m.contains("validity period"))
        ));
    }
}
