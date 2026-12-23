#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Alerting: composes [`Alert`]s from [`cip_predict::Forecast`]s, node
//! `risk_score` / `compliance` metadata, and [`cip_monitor::ChangeEvent`]s
//! into a severity-ranked stream.

use std::time::SystemTime;

use cip_core::{
    Certificate, CertificateValidation, ComplianceStatus, DigitalTwin, IssuerSignature, NodeId,
    RevocationStatus,
};
use cip_monitor::{ChangeEvent, ChangeKind};
use cip_predict::Forecast;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone)]
pub struct Alert {
    pub severity: AlertSeverity,
    pub node: NodeId,
    pub source: &'static str,
    pub message: String,
}

/// Promotes forecasts whose target date has already passed to `Critical`.
pub fn alerts_from_forecasts(forecasts: &[Forecast]) -> Vec<Alert> {
    let now = SystemTime::now();
    let alerts: Vec<Alert> = forecasts
        .iter()
        .map(|forecast| Alert {
            severity: if forecast.predicted_at <= now {
                AlertSeverity::Critical
            } else {
                AlertSeverity::Warning
            },
            node: forecast.node,
            source: "predict",
            message: forecast.detail.clone(),
        })
        .collect();
    debug_assert_eq!(
        alerts.len(),
        forecasts.len(),
        "one alert per forecast, no summarizing or dropping"
    );
    alerts
}

/// Reads `ComplianceStatus` already written onto certificates and services.
pub fn alerts_from_compliance(twin: &DigitalTwin) -> Vec<Alert> {
    let mut alerts = Vec::new();
    for cert in twin.certificates.values() {
        push_compliance_alerts(
            &mut alerts,
            cert.meta.id,
            &cert.subject,
            &cert.meta.compliance,
        );
    }
    for service in twin.services.values() {
        push_compliance_alerts(
            &mut alerts,
            service.meta.id,
            &service.meta.label,
            &service.meta.compliance,
        );
    }
    alerts
}

fn push_compliance_alerts(
    alerts: &mut Vec<Alert>,
    node: NodeId,
    label: &str,
    status: &ComplianceStatus,
) {
    let ComplianceStatus::NonCompliant(violations) = status else {
        return;
    };
    for violation in violations {
        alerts.push(Alert {
            severity: AlertSeverity::Warning,
            node,
            source: "policy",
            message: format!("{label}: {violation}"),
        });
    }
}

/// Reports services whose certificate failed validation in a live handshake, and
/// certificates that are revoked or were not signed by the issuer they name.
pub fn alerts_from_trust(twin: &DigitalTwin) -> Vec<Alert> {
    let mut alerts = Vec::new();
    for service in twin.services.values() {
        if let Some(CertificateValidation::Untrusted(reason)) = &service.certificate_validation {
            alerts.push(Alert {
                severity: AlertSeverity::Warning,
                node: service.meta.id,
                source: "trust",
                message: format!(
                    "{}: served certificate is not trusted: {reason}",
                    service.meta.label
                ),
            });
        }
    }
    let critical = |cert: &Certificate, problem: String| Alert {
        severity: AlertSeverity::Critical,
        node: cert.meta.id,
        source: "trust",
        message: format!(
            "{} (serial {}) {problem}",
            cert.subject,
            cert.x509.serial.as_deref().unwrap_or("unknown")
        ),
    };
    for cert in twin.certificates.values() {
        if cert.x509.issuer_signature == Some(IssuerSignature::Invalid) {
            alerts.push(critical(
                cert,
                format!("was not signed by its issuer {}", cert.issuer),
            ));
        }
        if let Some(RevocationStatus::Revoked(details)) = &cert.x509.revocation {
            alerts.push(critical(cert, format!("was revoked {details}")));
        }
    }
    alerts
}

/// Reads `risk_score` already written onto certificates and services.
pub fn alerts_from_risk(twin: &DigitalTwin, threshold: f32) -> Vec<Alert> {
    let mut alerts = Vec::new();
    for cert in twin.certificates.values() {
        push_risk_alert(
            &mut alerts,
            cert.meta.id,
            &cert.subject,
            cert.meta.risk_score,
            threshold,
        );
    }
    for service in twin.services.values() {
        push_risk_alert(
            &mut alerts,
            service.meta.id,
            &service.meta.label,
            service.meta.risk_score,
            threshold,
        );
    }
    alerts
}

fn push_risk_alert(
    alerts: &mut Vec<Alert>,
    node: NodeId,
    label: &str,
    risk_score: Option<cip_core::RiskScore>,
    threshold: f32,
) {
    debug_assert!(
        (0.0..=100.0).contains(&threshold),
        "risk-alert threshold {threshold} should be a valid risk score"
    );
    let Some(score) = risk_score else { return };
    if score.0 < threshold {
        return;
    }
    let severity = if score.0 >= 80.0 {
        AlertSeverity::Critical
    } else {
        AlertSeverity::Warning
    };
    alerts.push(Alert {
        severity,
        node,
        source: "risk",
        message: format!("{label} risk score {:.0}/100", score.0),
    });
}

/// Not every change event is alert-worthy (a routine `ServiceAppeared`
/// isn't); only kinds that represent a security regression are promoted.
pub fn alerts_from_events(events: &[ChangeEvent]) -> Vec<Alert> {
    let alerts: Vec<Alert> = events.iter().filter_map(event_alert).collect();
    debug_assert!(
        alerts.len() <= events.len(),
        "filtering to alert-worthy kinds must not synthesize more alerts than input events"
    );
    alerts
}

fn event_alert(event: &ChangeEvent) -> Option<Alert> {
    let severity = match event.kind {
        ChangeKind::AlgorithmDowngraded | ChangeKind::TrustChainChanged => AlertSeverity::Critical,
        ChangeKind::CertificateExpiring
        | ChangeKind::CipherSuiteChanged
        | ChangeKind::TlsConfigChanged
        | ChangeKind::ServiceRemoved => AlertSeverity::Warning,
        ChangeKind::CertificateIssued
        | ChangeKind::CertificateReplaced
        | ChangeKind::AlgorithmUpgraded
        | ChangeKind::KeyRotated
        | ChangeKind::ServiceAppeared => return None,
    };
    Some(Alert {
        severity,
        node: event.node,
        source: "monitor",
        message: event.detail.clone(),
    })
}

/// Collects alerts from any number of sources and hands back one
/// severity-ranked (critical first) stream.
#[derive(Debug, Default)]
pub struct AlertEngine {
    alerts: Vec<Alert>,
}

impl AlertEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn ingest(&mut self, mut alerts: Vec<Alert>) {
        self.alerts.append(&mut alerts);
    }

    pub fn into_sorted(mut self) -> Vec<Alert> {
        let count = self.alerts.len();
        self.alerts.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.source.cmp(b.source))
                .then_with(|| a.message.cmp(&b.message))
        });
        debug_assert_eq!(
            self.alerts.len(),
            count,
            "sorting must not change the alert count"
        );
        self.alerts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cip_core::NodeMeta;
    use std::time::Duration;

    #[test]
    fn already_passed_forecast_is_critical_future_one_is_a_warning() {
        let now = SystemTime::now();
        let forecasts = vec![
            Forecast {
                node: NodeMeta::new("expired").id,
                kind: cip_predict::ForecastKind::CertificateExpiration,
                predicted_at: now - Duration::from_secs(3600),
                confidence: 1.0,
                detail: "already expired".to_string(),
            },
            Forecast {
                node: NodeMeta::new("future").id,
                kind: cip_predict::ForecastKind::CertificateExpiration,
                predicted_at: now + Duration::from_secs(3600),
                confidence: 1.0,
                detail: "expires soon".to_string(),
            },
        ];
        let alerts = alerts_from_forecasts(&forecasts);
        assert_eq!(alerts[0].severity, AlertSeverity::Critical);
        assert_eq!(alerts[1].severity, AlertSeverity::Warning);
    }

    #[test]
    fn non_compliant_certificate_produces_one_alert_per_violation() {
        let mut twin = DigitalTwin::new();
        let mut meta = NodeMeta::new("CN=bad");
        meta.compliance = ComplianceStatus::NonCompliant(vec!["v1".to_string(), "v2".to_string()]);
        let cert = Certificate {
            meta,
            service_id: None,
            subject: "CN=bad".to_string(),
            issuer: "CN=ca".to_string(),
            not_before: SystemTime::now(),
            not_after: SystemTime::now(),
            key_id: None,
            signature_algorithm_id: None,
            x509: Default::default(),
        };
        twin.certificates.insert(cert.meta.id, cert);

        let alerts = alerts_from_compliance(&twin);
        assert_eq!(alerts.len(), 2);
        assert!(alerts.iter().all(|a| a.source == "policy"));
    }

    #[test]
    fn high_risk_score_is_critical_below_threshold_is_silent() {
        let mut twin = DigitalTwin::new();
        let mut high = NodeMeta::new("CN=high");
        high.risk_score = Some(cip_core::RiskScore(90.0));
        let mut low = NodeMeta::new("CN=low");
        low.risk_score = Some(cip_core::RiskScore(10.0));
        for meta in [high, low] {
            let cert = Certificate {
                meta,
                service_id: None,
                subject: "cert".to_string(),
                issuer: "CN=ca".to_string(),
                not_before: SystemTime::now(),
                not_after: SystemTime::now(),
                key_id: None,
                signature_algorithm_id: None,
                x509: Default::default(),
            };
            twin.certificates.insert(cert.meta.id, cert);
        }

        let alerts = alerts_from_risk(&twin, 50.0);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, AlertSeverity::Critical);
    }

    #[test]
    fn engine_sorts_critical_before_warning() {
        let mut engine = AlertEngine::new();
        engine.ingest(vec![
            Alert {
                severity: AlertSeverity::Warning,
                node: NodeMeta::new("a").id,
                source: "test",
                message: "warn".to_string(),
            },
            Alert {
                severity: AlertSeverity::Critical,
                node: NodeMeta::new("b").id,
                source: "test",
                message: "crit".to_string(),
            },
        ]);
        let sorted = engine.into_sorted();
        assert_eq!(sorted[0].severity, AlertSeverity::Critical);
        assert_eq!(sorted[1].severity, AlertSeverity::Warning);
    }

    #[test]
    fn algorithm_downgrade_event_is_critical_service_appeared_is_ignored() {
        let events = vec![
            ChangeEvent {
                node: NodeMeta::new("a").id,
                kind: ChangeKind::AlgorithmDowngraded,
                observed_at: SystemTime::now(),
                detail: "downgraded".to_string(),
            },
            ChangeEvent {
                node: NodeMeta::new("b").id,
                kind: ChangeKind::ServiceAppeared,
                observed_at: SystemTime::now(),
                detail: "new service".to_string(),
            },
        ];
        let alerts = alerts_from_events(&events);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, AlertSeverity::Critical);
    }
}
