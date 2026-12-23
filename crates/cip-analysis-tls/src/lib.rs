#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! TLS posture analysis and risk scoring for `Service` nodes. Evaluates
//! negotiated protocol version, cipher suite AEAD usage, and forward secrecy.

use cip_core::{DigitalTwin, NodeId, RiskScore, Service};
use cip_plugin::{
    AnalysisReport, PluginError, PluginInfo, PluginResult, ProtocolAnalyzer, RiskModel,
};

const MAX_RISK_SCORE: f32 = 100.0;
const WEAK_PROTOCOL_MARKERS: &[&str] = &["SSLV3", "TLSV1_0", "TLSV1_1"];
const CRITICALLY_WEAK_CIPHER_MARKERS: &[&str] = &["3DES", "RC4", "NULL", "EXPORT", "DES"];
const AEAD_CIPHER_MARKERS: &[&str] = &["GCM", "POLY1305", "CCM"];

pub struct TlsPostureAnalyzer;

impl PluginInfo for TlsPostureAnalyzer {
    fn name(&self) -> &str {
        "tls-posture-analyzer"
    }
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
}

impl ProtocolAnalyzer for TlsPostureAnalyzer {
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

pub struct TlsRiskModel;

impl PluginInfo for TlsRiskModel {
    fn name(&self) -> &str {
        "tls-risk-model"
    }
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
}

impl RiskModel for TlsRiskModel {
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
    let service = twin
        .services
        .get(&target)
        .ok_or_else(|| PluginError(format!("no service node {target}")))?;

    let mut findings = Vec::new();
    check_protocol_version(service, &mut findings);
    check_cipher_suite(service, &mut findings);
    Ok(findings)
}

fn normalize_protocol(version: &str) -> String {
    version.replace(['.', ' '], "_").to_uppercase()
}

fn check_protocol_version(service: &Service, findings: &mut Vec<Finding>) {
    let Some(version) = &service.negotiated_protocol_version else {
        return;
    };
    let normalized = normalize_protocol(version);
    if WEAK_PROTOCOL_MARKERS.iter().any(|m| normalized.contains(m)) {
        findings.push(Finding {
            severity: Severity::Warning,
            risk_weight: 40.0,
            message: format!(
                "{} negotiated deprecated protocol version {version}",
                service.meta.label
            ),
        });
    } else if normalized.contains("TLSV1_3") {
        findings.push(Finding {
            severity: Severity::Info,
            risk_weight: 0.0,
            message: format!("{} negotiated TLS 1.3", service.meta.label),
        });
    }
}

fn check_cipher_suite(service: &Service, findings: &mut Vec<Finding>) {
    let Some(suite) = &service.negotiated_cipher_suite else {
        return;
    };
    let upper = suite.to_uppercase();
    if CRITICALLY_WEAK_CIPHER_MARKERS
        .iter()
        .any(|m| upper.contains(m))
    {
        findings.push(Finding {
            severity: Severity::Warning,
            risk_weight: 50.0,
            message: format!(
                "{} negotiated critically weak cipher suite {suite}",
                service.meta.label
            ),
        });
    } else if !AEAD_CIPHER_MARKERS.iter().any(|m| upper.contains(m)) {
        findings.push(Finding {
            severity: Severity::Warning,
            risk_weight: 30.0,
            message: format!(
                "{} negotiated non-AEAD cipher suite {suite}",
                service.meta.label
            ),
        });
    }

    if upper.starts_with("TLS_RSA_WITH_") {
        findings.push(Finding {
            severity: Severity::Warning,
            risk_weight: 20.0,
            message: format!(
                "{} cipher suite {suite} lacks perfect forward secrecy",
                service.meta.label
            ),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cip_discovery_tls::{TlsHandshakeDiscovery, TlsTarget};
    use cip_plugin::DiscoveryModule;

    fn service_with(version: &str, suite: &str) -> (DigitalTwin, NodeId) {
        let mut twin = DigitalTwin::new();
        let service = Service {
            meta: cip_core::NodeMeta::new("svc"),
            application_id: cip_core::NodeMeta::new("app").id,
            port: Some(443),
            protocol: cip_core::ServiceProtocol::Tls,
            negotiated_protocol_version: Some(version.to_string()),
            negotiated_cipher_suite: Some(suite.to_string()),
            certificate_validation: None,
        };
        let id = service.meta.id;
        twin.services.insert(id, service);
        (twin, id)
    }

    #[test]
    #[ignore = "requires outbound network access"]
    fn a_real_tls13_handshake_scores_zero_and_is_flagged_modern() {
        let mut twin = DigitalTwin::new();
        let ids = TlsHandshakeDiscovery::new(vec![TlsTarget::new("example.com", 443)])
            .discover(&mut twin)
            .expect("live handshake should succeed");
        let cert = twin
            .certificates
            .get(&ids[0])
            .expect("discovered certificate");
        let service_id = cert.service_id.expect("certificate has a service");

        let score = TlsRiskModel.score(&twin, service_id).unwrap();
        let explanation = TlsRiskModel.explain(&twin, service_id).unwrap();
        assert!(explanation.iter().any(|m| m.contains("TLS 1.3")));
        if twin
            .services
            .get(&service_id)
            .and_then(|s| s.negotiated_protocol_version.as_deref())
            == Some("TLSv1_3")
        {
            assert!((score.0 - 0.0).abs() < f32::EPSILON, "score={}", score.0);
        }
    }

    #[test]
    fn tls13_aead_scores_zero() {
        let (twin, id) = service_with("TLSv1.3", "TLS13_AES_256_GCM_SHA384");
        let score = TlsRiskModel.score(&twin, id).unwrap();
        assert!((score.0 - 0.0).abs() < f32::EPSILON);
        let explanation = TlsRiskModel.explain(&twin, id).unwrap();
        assert!(explanation.iter().any(|m| m.contains("TLS 1.3")));
    }

    #[test]
    fn tls12_ecdhe_aead_scores_zero() {
        let (twin, id) = service_with("TLSv1_2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384");
        let score = TlsRiskModel.score(&twin, id).unwrap();
        assert!((score.0 - 0.0).abs() < f32::EPSILON);
    }

    #[test]
    fn rsa_key_exchange_lacks_forward_secrecy() {
        let (twin, id) = service_with("TLSv1_2", "TLS_RSA_WITH_AES_128_GCM_SHA256");
        let score = TlsRiskModel.score(&twin, id).unwrap();
        assert!((score.0 - 20.0).abs() < f32::EPSILON);
        let explanation = TlsRiskModel.explain(&twin, id).unwrap();
        assert!(explanation.iter().any(|m| m.contains("forward secrecy")));
    }

    #[test]
    fn synthetic_weak_service_with_dot_notation_is_flagged() {
        let (twin, id) = service_with("TLSv1.0", "TLS_RSA_WITH_RC4_128_SHA");
        let score = TlsRiskModel.score(&twin, id).unwrap();
        assert!(
            score.0 >= 90.0,
            "expected a high risk score, got {}",
            score.0
        );
    }

    #[test]
    fn unknown_node_id_is_an_error_not_a_panic() {
        let twin = DigitalTwin::new();
        let bogus = cip_core::NodeMeta::new("nonexistent").id;
        assert!(TlsRiskModel.score(&twin, bogus).is_err());
    }
}
