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
    Ok(findings)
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
    fn unknown_node_id_is_an_error_not_a_panic() {
        let twin = DigitalTwin::new();
        let bogus = cip_core::NodeMeta::new("nonexistent").id;
        assert!(CertRiskModel.score(&twin, bogus).is_err());
    }
}
