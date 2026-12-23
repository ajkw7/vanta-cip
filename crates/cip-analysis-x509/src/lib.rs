#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Certificate posture analysis and risk scoring for `Certificate` nodes.
//! Evaluates expiry, validity start, key length, signature algorithm, and
//! post-quantum readiness.

use std::time::SystemTime;

use cip_core::{Certificate, DigitalTwin, NodeId, RiskScore};
use cip_plugin::{
    AnalysisReport, PluginError, PluginInfo, PluginResult, ProtocolAnalyzer, RiskModel,
};

const MIN_RSA_BITS: u32 = 2048;
const MIN_EC_BITS: u32 = 224;
const EXPIRING_SOON_SECS: u64 = 30 * 24 * 60 * 60;
const MAX_RISK_SCORE: f32 = 100.0;

pub struct CertPostureAnalyzer;

impl PluginInfo for CertPostureAnalyzer {
    fn name(&self) -> &str {
        "cert-posture-analyzer"
    }
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
}

impl ProtocolAnalyzer for CertPostureAnalyzer {
    fn analyze(&self, twin: &DigitalTwin, target: NodeId) -> PluginResult<AnalysisReport> {
        let mut report = AnalysisReport::default();
        for finding in evaluate(twin, target)? {
            match finding.severity {
                Severity::Info => report.findings.push(finding.message),
                Severity::Warning => report.warnings.push(finding.message),
            }
        }
        Ok(report)
    }
}

pub struct CertRiskModel;

impl PluginInfo for CertRiskModel {
    fn name(&self) -> &str {
        "cert-risk-model"
    }
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
}

impl RiskModel for CertRiskModel {
    fn score(&self, twin: &DigitalTwin, target: NodeId) -> PluginResult<RiskScore> {
        let total: f32 = evaluate(twin, target)?.iter().map(|f| f.risk_weight).sum();
        debug_assert!(total >= 0.0, "risk weights must never be negative");
        Ok(RiskScore(total.min(MAX_RISK_SCORE)))
    }

    fn explain(&self, twin: &DigitalTwin, target: NodeId) -> PluginResult<Vec<String>> {
        Ok(evaluate(twin, target)?
            .into_iter()
            .map(|f| f.message)
            .collect())
    }
}

enum Severity {
    Info,
    Warning,
}

struct Finding {
    severity: Severity,
    risk_weight: f32,
    message: String,
}

fn evaluate(twin: &DigitalTwin, target: NodeId) -> PluginResult<Vec<Finding>> {
    let cert = twin
        .certificates
        .get(&target)
        .ok_or_else(|| PluginError(format!("no certificate node {target}")))?;

    let mut findings = Vec::new();
    check_validity_window(cert, &mut findings);
    check_key_strength(twin, cert, &mut findings);
    check_signature_algorithm(twin, cert, &mut findings);
    check_algorithms_are_known(twin, cert, &mut findings);
    check_spiffe_svid(cert, &mut findings);
    Ok(findings)
}

const MAX_SPIFFE_SVID_LIFETIME_SECS: u64 = 7 * 24 * 60 * 60;

fn validate_spiffe_id(id: &str) -> Result<&str, String> {
    if id.len() > 2048 {
        return Err("SPIFFE ID exceeds maximum length of 2048 bytes".to_string());
    }
    let Some(rest) = id.strip_prefix("spiffe://") else {
        return Err(format!("SPIFFE ID '{id}' must start with 'spiffe://'"));
    };
    if rest.contains('?') || rest.contains('#') {
        return Err(format!(
            "SPIFFE ID '{id}' must not contain query strings or fragments"
        ));
    }
    let (trust_domain, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if trust_domain.is_empty()
        || trust_domain.len() > 255
        || !trust_domain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "SPIFFE ID '{id}' has invalid trust domain '{trust_domain}'"
        ));
    }
    if !path.is_empty() {
        if path.ends_with('/') {
            return Err(format!("SPIFFE ID '{id}' must not end with '/'"));
        }
        for segment in path[1..].split('/') {
            if segment.is_empty()
                || segment == "."
                || segment == ".."
                || !segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(format!(
                    "SPIFFE ID '{id}' has invalid path segment '{segment}'"
                ));
            }
        }
    }
    Ok(trust_domain)
}

/// Checks SPIFFE X.509-SVID compliance when a certificate carries a `spiffe://` URI SAN.
fn check_spiffe_svid(cert: &Certificate, findings: &mut Vec<Finding>) {
    let uri_sans: Vec<&str> = cert
        .x509
        .subject_alt_names
        .iter()
        .filter_map(|san| san.strip_prefix("URI:"))
        .collect();
    if !uri_sans.iter().any(|u| u.starts_with("spiffe://")) {
        return;
    }

    let mut had_warning = false;
    if uri_sans.len() > 1 {
        had_warning = true;
        findings.push(Finding {
            severity: Severity::Warning,
            risk_weight: 15.0,
            message: format!(
                "SPIFFE X.509-SVID for {} contains {} URI SANs; spec requires exactly one",
                cert.subject,
                uri_sans.len()
            ),
        });
    }

    let mut valid_td: Option<&str> = None;
    if let Some(first) = uri_sans.first() {
        match validate_spiffe_id(first) {
            Ok(td) => valid_td = Some(td),
            Err(err) => {
                had_warning = true;
                findings.push(Finding {
                    severity: Severity::Warning,
                    risk_weight: 20.0,
                    message: format!("invalid SPIFFE X.509-SVID for {}: {err}", cert.subject),
                });
            }
        }
    }

    if cert.x509.is_ca {
        had_warning = true;
        findings.push(Finding {
            severity: Severity::Warning,
            risk_weight: 25.0,
            message: format!(
                "SPIFFE X.509-SVID for {} must not have CA:TRUE",
                cert.subject
            ),
        });
    }

    if let Ok(lifetime) = cert.not_after.duration_since(cert.not_before) {
        if lifetime.as_secs() > MAX_SPIFFE_SVID_LIFETIME_SECS {
            had_warning = true;
            findings.push(Finding {
                severity: Severity::Warning,
                risk_weight: 10.0,
                message: format!(
                    "SPIFFE X.509-SVID for {} has a lifetime over 7 days",
                    cert.subject
                ),
            });
        }
    }

    if !had_warning {
        if let (Some(id), Some(td)) = (uri_sans.first(), valid_td) {
            findings.push(Finding {
                severity: Severity::Info,
                risk_weight: 0.0,
                message: format!("valid SPIFFE X.509-SVID {id} (trust domain {td})"),
            });
        }
    }
}

/// The other checks find nothing wrong with an algorithm that they do not know.
fn check_algorithms_are_known(twin: &DigitalTwin, cert: &Certificate, findings: &mut Vec<Finding>) {
    let key = cert.key_id.and_then(|id| twin.keys.get(&id));
    for (what, id) in [
        ("key", key.map(|k| k.algorithm_id)),
        ("signature", cert.signature_algorithm_id),
    ] {
        let algorithm = id.and_then(|id| twin.algorithms.get(&id));
        if let Some(algorithm) = algorithm.filter(|a| a.is_unrecognized()) {
            findings.push(Finding {
                severity: Severity::Warning,
                risk_weight: 10.0,
                message: format!(
                    "certificate for {} has a {what} algorithm that cannot be judged: {}",
                    cert.subject, algorithm.meta.label
                ),
            });
        }
    }
}

fn check_validity_window(cert: &Certificate, findings: &mut Vec<Finding>) {
    let now = SystemTime::now();
    if cert.not_before > now {
        findings.push(Finding {
            severity: Severity::Warning,
            risk_weight: 20.0,
            message: format!("certificate for {} is not yet valid", cert.subject),
        });
    }
    match cert.not_after.duration_since(now) {
        Err(_) => findings.push(Finding {
            severity: Severity::Warning,
            risk_weight: 40.0,
            message: format!("certificate for {} expired", cert.subject),
        }),
        Ok(remaining) if remaining.as_secs() < EXPIRING_SOON_SECS => findings.push(Finding {
            severity: Severity::Warning,
            risk_weight: 20.0,
            message: format!(
                "certificate for {} expires within {} days",
                cert.subject,
                remaining.as_secs() / (24 * 60 * 60)
            ),
        }),
        Ok(_) => {}
    }
}

fn min_bits_for_algorithm(algo_name: &str, is_post_quantum: bool) -> Option<u32> {
    if is_post_quantum {
        return None;
    }
    let lower = algo_name.to_lowercase();
    if lower == "unknown" {
        return None;
    }
    let is_ec_family = lower.contains("ec")
        || lower.contains("ed25519")
        || lower.contains("ed448")
        || lower.contains("x25519")
        || lower.contains("x448");
    if is_ec_family {
        Some(MIN_EC_BITS)
    } else if lower.contains("rsa") || lower.contains("dsa") {
        Some(MIN_RSA_BITS)
    } else {
        None
    }
}

fn check_key_strength(twin: &DigitalTwin, cert: &Certificate, findings: &mut Vec<Finding>) {
    let Some(key) = cert.key_id.and_then(|id| twin.keys.get(&id)) else {
        return;
    };
    let Some(bits) = key.size_bits.filter(|&b| b > 0) else {
        return;
    };
    let algo = twin.algorithms.get(&key.algorithm_id);
    let algo_name = algo.map_or("unknown", |a| a.meta.label.as_str());
    let is_pq = algo.is_some_and(|a| a.post_quantum);
    let Some(min_bits) = min_bits_for_algorithm(algo_name, is_pq) else {
        return;
    };
    if bits < min_bits {
        findings.push(Finding {
            severity: Severity::Warning,
            risk_weight: 30.0,
            message: format!(
                "certificate for {} uses a {bits}-bit {algo_name} key, below the {min_bits}-bit minimum",
                cert.subject
            ),
        });
    }
}

fn check_signature_algorithm(twin: &DigitalTwin, cert: &Certificate, findings: &mut Vec<Finding>) {
    let Some(sig_algo) = cert
        .signature_algorithm_id
        .and_then(|id| twin.algorithms.get(&id))
    else {
        return;
    };
    let lower = sig_algo.meta.label.to_lowercase();
    if lower.contains("sha1") || lower.contains("md5") {
        findings.push(Finding {
            severity: Severity::Warning,
            risk_weight: 30.0,
            message: format!(
                "certificate for {} is signed with weak algorithm {}",
                cert.subject, sig_algo.meta.label
            ),
        });
    }
    if !sig_algo.post_quantum {
        findings.push(Finding {
            severity: Severity::Info,
            risk_weight: 0.0,
            message: format!(
                "certificate for {} does not use a post-quantum signature algorithm",
                cert.subject
            ),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cip_core::{Algorithm, AlgorithmFamily, Key, NodeMeta};
    use cip_discovery_x509::X509FileDiscovery;
    use cip_plugin::DiscoveryModule;
    use std::path::PathBuf;
    use std::time::Duration;

    #[test]
    fn weak_cert_scores_higher_than_strong_cert() {
        let mut twin = DigitalTwin::new();
        let module = X509FileDiscovery::new(vec![
            PathBuf::from("../../testdata/weak.pem"),
            PathBuf::from("../../testdata/strong.pem"),
        ]);
        let ids = module.discover(&mut twin).unwrap();
        let model = CertRiskModel;
        let weak_score = model.score(&twin, ids[0]).unwrap();
        let strong_score = model.score(&twin, ids[1]).unwrap();
        assert!(
            weak_score.0 > strong_score.0,
            "weak={} strong={}",
            weak_score.0,
            strong_score.0
        );
    }

    #[test]
    fn not_yet_valid_certificate_is_flagged() {
        let mut twin = DigitalTwin::new();
        let now = SystemTime::now();
        let cert = Certificate {
            meta: NodeMeta::new("CN=future"),
            service_id: None,
            subject: "CN=future".into(),
            issuer: "CN=ca".into(),
            not_before: now + Duration::from_secs(86_400),
            not_after: now + Duration::from_secs(86_400 * 90),
            key_id: None,
            signature_algorithm_id: None,
            x509: Default::default(),
        };
        let id = cert.meta.id;
        twin.certificates.insert(id, cert);

        let score = CertRiskModel.score(&twin, id).unwrap();
        assert!((score.0 - 20.0).abs() < f32::EPSILON);
        let explanation = CertRiskModel.explain(&twin, id).unwrap();
        assert!(explanation.iter().any(|m| m.contains("not yet valid")));
    }

    #[test]
    fn dsa_1024_key_is_flagged_below_2048_minimum() {
        let mut twin = DigitalTwin::new();
        let now = SystemTime::now();
        let algo = Algorithm {
            meta: NodeMeta::new("dsaEncryption"),
            family: AlgorithmFamily::Signature,
            post_quantum: false,
        };
        let algo_id = algo.meta.id;
        let key = Key {
            meta: NodeMeta::new("DSA key"),
            algorithm_id: algo_id,
            size_bits: Some(1024),
        };
        let key_id = key.meta.id;
        let cert = Certificate {
            meta: NodeMeta::new("CN=dsa"),
            service_id: None,
            subject: "CN=dsa".into(),
            issuer: "CN=ca".into(),
            not_before: now - Duration::from_secs(3600),
            not_after: now + Duration::from_secs(86_400 * 90),
            key_id: Some(key_id),
            signature_algorithm_id: None,
            x509: Default::default(),
        };
        let cert_id = cert.meta.id;
        twin.algorithms.insert(algo_id, algo);
        twin.keys.insert(key_id, key);
        twin.certificates.insert(cert_id, cert);

        let score = CertRiskModel.score(&twin, cert_id).unwrap();
        assert!((score.0 - 30.0).abs() < f32::EPSILON);
        let explanation = CertRiskModel.explain(&twin, cert_id).unwrap();
        assert!(explanation.iter().any(|m| m.contains("2048-bit minimum")));
    }

    #[test]
    fn an_unknown_algorithm_is_not_clean() {
        let path = "../cip-discovery-x509/testdata/ecdsa-sha1.pem";
        let mut twin = DigitalTwin::new();
        let found = X509FileDiscovery::new(vec![path.into()]).discover(&mut twin);
        let id = found.unwrap()[0];
        let warnings = |twin: &DigitalTwin| CertPostureAnalyzer.analyze(twin, id).unwrap().warnings;
        let weak = warnings(&twin);
        assert_eq!(weak.len(), 1);
        assert!(weak[0].contains("weak algorithm ecdsa-with-SHA1"));

        let signature = twin.certificates[&id].signature_algorithm_id.unwrap();
        for label in ["1.3.6.1.4.1.2.267.12.4.4", "unknown"] {
            twin.algorithms.get_mut(&signature).unwrap().meta.label = label.to_string();
            let unknown = warnings(&twin);
            assert_eq!(unknown.len(), 1);
            assert!(unknown[0].contains("cannot be judged"), "{}", unknown[0]);
            assert!(CertRiskModel.score(&twin, id).unwrap().0 > 0.0);
        }
    }

    #[test]
    fn unknown_node_id_is_an_error_not_a_panic() {
        let twin = DigitalTwin::new();
        let bogus = cip_core::NodeMeta::new("nonexistent").id;
        assert!(CertRiskModel.score(&twin, bogus).is_err());
    }

    fn svid_cert(sans: Vec<&str>, is_ca: bool, lifetime_secs: u64) -> Certificate {
        let now = SystemTime::now();
        Certificate {
            meta: NodeMeta::new("O=SPIFFE"),
            service_id: None,
            subject: "O=SPIFFE".into(),
            issuer: "CN=spire-ca".into(),
            not_before: now - Duration::from_secs(60),
            not_after: now - Duration::from_secs(60) + Duration::from_secs(lifetime_secs),
            key_id: None,
            signature_algorithm_id: None,
            x509: cip_core::X509Details {
                subject_alt_names: sans.into_iter().map(ToOwned::to_owned).collect(),
                is_ca,
                ..Default::default()
            },
        }
    }

    #[test]
    fn spiffe_svid_compliance_checks() {
        let valid = svid_cert(vec!["URI:spiffe://example.org/ns/default/sa/web"], false, 3600);
        let mut twin = DigitalTwin::new();
        let id = valid.meta.id;
        twin.certificates.insert(id, valid);
        let report = CertPostureAnalyzer.analyze(&twin, id).unwrap();
        assert!(
            !report
                .warnings
                .iter()
                .any(|w| w.contains("SPIFFE X.509-SVID") || w.contains("invalid SPIFFE")),
            "{:?}",
            report.warnings
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.contains("valid SPIFFE X.509-SVID"))
        );

        let multi = svid_cert(
            vec![
                "URI:spiffe://example.org/ns/default/sa/web",
                "URI:https://example.org",
            ],
            false,
            3600,
        );
        let mid = multi.meta.id;
        twin.certificates.insert(mid, multi);
        let report = CertPostureAnalyzer.analyze(&twin, mid).unwrap();
        assert!(report.warnings.iter().any(|w| w.contains("2 URI SANs")));

        let bad_ca_long = svid_cert(
            vec!["URI:spiffe://UPPER.ORG/ns/../bad"],
            true,
            10 * 86_400,
        );
        let bid = bad_ca_long.meta.id;
        twin.certificates.insert(bid, bad_ca_long);
        let report = CertPostureAnalyzer.analyze(&twin, bid).unwrap();
        assert!(report.warnings.iter().any(|w| w.contains("invalid SPIFFE")));
        assert!(report.warnings.iter().any(|w| w.contains("CA:TRUE")));
        assert!(report.warnings.iter().any(|w| w.contains("over 7 days")));
    }
}
