#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Trust-chain analysis: walks `Chains` trust edges from leaf toward root,
//! flagging incomplete chains, expired issuers, and mismatched issuer/subject links.

use std::time::SystemTime;

use cip_core::{
    Certificate, DigitalTwin, IssuerSignature, NodeId, RevocationStatus, RiskScore, TrustKind,
};
use cip_plugin::{
    AnalysisReport, PluginError, PluginInfo, PluginResult, ProtocolAnalyzer, RiskModel,
};

const MAX_CHAIN_DEPTH: usize = 10;
const MAX_RISK_SCORE: f32 = 100.0;

pub struct TrustChainAnalyzer;

impl PluginInfo for TrustChainAnalyzer {
    fn name(&self) -> &str {
        "trust-chain-analyzer"
    }
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
}

impl ProtocolAnalyzer for TrustChainAnalyzer {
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

pub struct TrustChainRiskModel;

impl PluginInfo for TrustChainRiskModel {
    fn name(&self) -> &str {
        "trust-chain-risk-model"
    }
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
}

impl RiskModel for TrustChainRiskModel {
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
    let leaf = twin
        .certificates
        .get(&target)
        .ok_or_else(|| PluginError(format!("no certificate node {target}")))?;

    let chain = walk_chain(twin, target);
    let mut findings = Vec::new();
    check_signature_and_revocation(leaf, &mut findings);
    check_completeness(leaf, &chain, &mut findings);
    check_expiry(twin, &chain, &mut findings);
    check_linkage(twin, &chain, &mut findings);
    Ok(findings)
}

/// Follows `Chains` edges from `leaf` toward the root, bounded by
/// [`MAX_CHAIN_DEPTH`] and a cycle guard.
fn walk_chain(twin: &DigitalTwin, leaf: NodeId) -> Vec<NodeId> {
    let mut chain = vec![leaf];
    let mut current = leaf;
    for _ in 0..MAX_CHAIN_DEPTH {
        let next = twin
            .trust_relationships
            .iter()
            .find(|edge| edge.from == current && edge.kind == TrustKind::Chains)
            .map(|edge| edge.to);
        let Some(next) = next else { break };
        if chain.contains(&next) {
            break;
        }
        chain.push(next);
        current = next;
    }
    chain
}

fn check_signature_and_revocation(cert: &Certificate, findings: &mut Vec<Finding>) {
    let mut warn = |message| {
        findings.push(Finding {
            severity: Severity::Warning,
            risk_weight: MAX_RISK_SCORE,
            message,
        });
    };
    if cert.x509.issuer_signature == Some(IssuerSignature::Invalid) {
        warn(format!(
            "{} was not signed by its issuer {}",
            cert.subject, cert.issuer
        ));
    }
    if let Some(RevocationStatus::Revoked(details)) = &cert.x509.revocation {
        warn(format!("{} was revoked {details}", cert.subject));
    }
}

fn check_completeness(leaf: &Certificate, chain: &[NodeId], findings: &mut Vec<Finding>) {
    if chain.len() < 2 {
        findings.push(Finding {
            severity: Severity::Info,
            risk_weight: 0.0,
            message: format!(
                "no trust chain recorded for {}; issuer relationship unknown to the twin",
                leaf.subject
            ),
        });
    }
}

fn check_expiry(twin: &DigitalTwin, chain: &[NodeId], findings: &mut Vec<Finding>) {
    let now = SystemTime::now();
    // Skip leaf (position 0); leaf expiry is scored by cip-analysis-x509.
    for &id in chain.iter().skip(1) {
        let Some(cert) = twin.certificates.get(&id) else {
            continue;
        };
        if cert.not_after < now {
            findings.push(Finding {
                severity: Severity::Warning,
                risk_weight: 40.0,
                message: format!(
                    "issuer certificate for {} in the chain has expired",
                    cert.subject
                ),
            });
        }
    }
}

fn check_linkage(twin: &DigitalTwin, chain: &[NodeId], findings: &mut Vec<Finding>) {
    for pair in chain.windows(2) {
        let [from, to] = pair else { continue };
        let (Some(from_cert), Some(to_cert)) =
            (twin.certificates.get(from), twin.certificates.get(to))
        else {
            continue;
        };
        if !issuer_matches_subject(&from_cert.issuer, &to_cert.subject) {
            findings.push(Finding {
                severity: Severity::Warning,
                risk_weight: 30.0,
                message: format!(
                    "chain link is inconsistent: {} names issuer '{}', but the next certificate's subject is '{}'",
                    from_cert.subject, from_cert.issuer, to_cert.subject
                ),
            });
        }
    }
}

fn issuer_matches_subject(issuer: &str, subject: &str) -> bool {
    issuer.trim().eq_ignore_ascii_case(subject.trim())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cip_discovery_tls::{TlsHandshakeDiscovery, TlsTarget};
    use cip_plugin::DiscoveryModule;
    use std::time::Duration;

    fn cert(subject: &str, issuer: &str, not_after: SystemTime) -> Certificate {
        Certificate {
            meta: cip_core::NodeMeta::new(subject),
            service_id: None,
            subject: subject.to_string(),
            issuer: issuer.to_string(),
            not_before: SystemTime::now() - Duration::from_secs(3600),
            not_after,
            key_id: None,
            signature_algorithm_id: None,
            x509: Default::default(),
        }
    }

    #[test]
    #[ignore = "requires outbound network access"]
    fn a_real_chain_from_example_com_is_complete_and_well_linked() {
        let mut twin = DigitalTwin::new();
        let ids = TlsHandshakeDiscovery::new(vec![TlsTarget::new("example.com", 443)])
            .discover(&mut twin)
            .expect("live handshake should succeed");
        let leaf_id = ids[0];

        let explanation = TrustChainRiskModel.explain(&twin, leaf_id).unwrap();
        assert!(
            !explanation
                .iter()
                .any(|m| m.contains("no trust chain recorded")),
            "expected a real multi-certificate chain, got: {explanation:?}"
        );
    }

    #[test]
    fn valid_two_cert_chain_scores_zero_with_no_warnings() {
        let mut twin = DigitalTwin::new();
        let future = SystemTime::now() + Duration::from_secs(86_400);
        let leaf = cert("CN=leaf", "CN=ca", future);
        let ca = cert("CN=ca", "CN=ca", future);
        let leaf_id = leaf.meta.id;
        let ca_id = ca.meta.id;
        twin.certificates.insert(leaf_id, leaf);
        twin.certificates.insert(ca_id, ca);
        twin.trust_relationships.push(cip_core::TrustRelationship {
            from: leaf_id,
            to: ca_id,
            kind: TrustKind::Chains,
        });

        let score = TrustChainRiskModel.score(&twin, leaf_id).unwrap();
        assert!((score.0 - 0.0).abs() < f32::EPSILON);
        let report = TrustChainAnalyzer.analyze(&twin, leaf_id).unwrap();
        assert!(report.warnings.is_empty());
    }

    #[test]
    fn revoked_and_wrongly_signed_certificates_score_the_maximum() {
        let future = SystemTime::now() + Duration::from_secs(86_400);
        let mut revoked = cert("CN=leaf", "CN=ca", future);
        revoked.x509.revocation = Some(RevocationStatus::Revoked("today".to_string()));
        let mut forged = cert("CN=leaf", "CN=ca", future);
        forged.x509.issuer_signature = Some(IssuerSignature::Invalid);
        for bad in [revoked, forged] {
            let id = bad.meta.id;
            let mut twin = DigitalTwin::new();
            twin.certificates.insert(id, bad);
            let score = TrustChainRiskModel.score(&twin, id).unwrap();
            assert!((score.0 - MAX_RISK_SCORE).abs() < f32::EPSILON);
        }
    }

    #[test]
    fn expired_intermediate_ca_is_flagged() {
        let mut twin = DigitalTwin::new();
        let future = SystemTime::now() + Duration::from_secs(86_400);
        let past = SystemTime::now() - Duration::from_secs(86_400);
        let leaf = cert("CN=leaf", "CN=ca", future);
        let ca = cert("CN=ca", "CN=ca", past);
        let leaf_id = leaf.meta.id;
        let ca_id = ca.meta.id;
        twin.certificates.insert(leaf_id, leaf);
        twin.certificates.insert(ca_id, ca);
        twin.trust_relationships.push(cip_core::TrustRelationship {
            from: leaf_id,
            to: ca_id,
            kind: TrustKind::Chains,
        });

        let score = TrustChainRiskModel.score(&twin, leaf_id).unwrap();
        assert!(score.0 >= 40.0);
    }

    #[test]
    fn cyclic_chain_terminates_cleanly() {
        let mut twin = DigitalTwin::new();
        let future = SystemTime::now() + Duration::from_secs(86_400);
        let a = cert("CN=a", "CN=b", future);
        let b = cert("CN=b", "CN=a", future);
        let a_id = a.meta.id;
        let b_id = b.meta.id;
        twin.certificates.insert(a_id, a);
        twin.certificates.insert(b_id, b);
        twin.trust_relationships.push(cip_core::TrustRelationship {
            from: a_id,
            to: b_id,
            kind: TrustKind::Chains,
        });
        twin.trust_relationships.push(cip_core::TrustRelationship {
            from: b_id,
            to: a_id,
            kind: TrustKind::Chains,
        });

        let chain = walk_chain(&twin, a_id);
        assert_eq!(chain, vec![a_id, b_id]);
    }

    #[test]
    fn a_lone_certificate_with_no_chain_edges_is_flagged_informational_only() {
        let mut twin = DigitalTwin::new();
        let c = cert(
            "CN=lone",
            "CN=some-ca",
            SystemTime::now() + Duration::from_secs(3600),
        );
        let id = c.meta.id;
        twin.certificates.insert(id, c);

        let score = TrustChainRiskModel.score(&twin, id).unwrap();
        assert!((score.0 - 0.0).abs() < f32::EPSILON, "score={}", score.0);
        let explanation = TrustChainRiskModel.explain(&twin, id).unwrap();
        assert!(explanation
            .iter()
            .any(|m| m.contains("no trust chain recorded")));
    }

    #[test]
    fn a_broken_link_is_flagged() {
        let mut twin = DigitalTwin::new();
        let future = SystemTime::now() + Duration::from_secs(3600);
        let leaf = cert("CN=leaf", "CN=expected-ca", future);
        let wrong_issuer = cert("CN=unrelated-ca", "CN=unrelated-ca", future);
        let leaf_id = leaf.meta.id;
        let issuer_id = wrong_issuer.meta.id;
        twin.certificates.insert(leaf_id, leaf);
        twin.certificates.insert(issuer_id, wrong_issuer);
        twin.trust_relationships.push(cip_core::TrustRelationship {
            from: leaf_id,
            to: issuer_id,
            kind: TrustKind::Chains,
        });

        let explanation = TrustChainRiskModel.explain(&twin, leaf_id).unwrap();
        assert!(explanation.iter().any(|m| m.contains("inconsistent")));
    }

    #[test]
    fn unknown_node_id_is_an_error_not_a_panic() {
        let twin = DigitalTwin::new();
        let bogus = cip_core::NodeMeta::new("nonexistent").id;
        assert!(TrustChainRiskModel.score(&twin, bogus).is_err());
    }
}
