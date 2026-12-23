#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Predictive intelligence: [`Predictor`]s scan the twin and emit
//! [`Forecast`]s with a target date and confidence, as an early warning
//! before the event happens.

use std::time::SystemTime;

use cip_core::{DigitalTwin, NodeId};

#[derive(Debug, Clone)]
pub enum ForecastKind {
    CertificateExpiration,
    KeyRotationDue,
    ComplianceFailure,
    QuantumMigrationDeadline,
    RisingRisk,
    CapacityShortfall,
}

#[derive(Debug, Clone)]
pub struct Forecast {
    pub node: NodeId,
    pub kind: ForecastKind,
    pub predicted_at: SystemTime,
    pub confidence: f32,
    pub detail: String,
}

pub trait Predictor {
    fn predict(&self, twin: &DigitalTwin) -> Vec<Forecast>;
}

#[derive(Default)]
pub struct PredictiveEngine {
    predictors: Vec<Box<dyn Predictor>>,
}

impl PredictiveEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, predictor: Box<dyn Predictor>) {
        self.predictors.push(predictor);
    }

    pub fn forecast(&self, twin: &DigitalTwin) -> Vec<Forecast> {
        self.predictors
            .iter()
            .flat_map(|p| p.predict(twin))
            .collect()
    }
}

/// Forecasts certificates whose `not_after` falls within `lookahead`
/// (including already-expired ones). Expiry is an exact known fact, not a
/// statistical prediction, so confidence is always `1.0`.
pub struct CertExpiryPredictor {
    pub lookahead: std::time::Duration,
}

impl CertExpiryPredictor {
    pub fn new(lookahead: std::time::Duration) -> Self {
        Self { lookahead }
    }
}

impl Predictor for CertExpiryPredictor {
    fn predict(&self, twin: &DigitalTwin) -> Vec<Forecast> {
        let now = SystemTime::now();
        let horizon = now.checked_add(self.lookahead);
        twin.certificates
            .values()
            .filter(|cert| horizon.is_none_or(|h| cert.not_after <= h))
            .map(|cert| {
                let detail = match cert.not_after.duration_since(now) {
                    Ok(remaining) => format!(
                        "certificate for {} expires in {} day(s) ({})",
                        cert.subject,
                        remaining.as_secs() / (24 * 60 * 60),
                        cert.issuer
                    ),
                    Err(_) => format!(
                        "certificate for {} has already expired ({})",
                        cert.subject, cert.issuer
                    ),
                };
                let confidence = 1.0;
                debug_assert!((0.0..=1.0).contains(&confidence));
                Forecast {
                    node: cert.meta.id,
                    kind: ForecastKind::CertificateExpiration,
                    predicted_at: cert.not_after,
                    confidence,
                    detail,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cip_core::{Certificate, NodeMeta};
    use std::time::Duration;

    fn cert_expiring_in(secs: i64) -> Certificate {
        let not_after = if secs >= 0 {
            SystemTime::now() + Duration::from_secs(secs as u64)
        } else {
            SystemTime::now() - Duration::from_secs((-secs) as u64)
        };
        Certificate {
            meta: NodeMeta::new("test-cert"),
            service_id: None,
            subject: "CN=test".into(),
            issuer: "CN=test-ca".into(),
            not_before: SystemTime::now() - Duration::from_secs(3600),
            not_after,
            key_id: None,
            signature_algorithm_id: None,
            x509: Default::default(),
        }
    }

    #[test]
    fn flags_expired_and_soon_expiring_certs_within_window() {
        let mut twin = DigitalTwin::new();
        let expired = cert_expiring_in(-3600);
        let soon = cert_expiring_in(60 * 60 * 24 * 5);
        let far = cert_expiring_in(60 * 60 * 24 * 400);
        twin.certificates.insert(expired.meta.id, expired.clone());
        twin.certificates.insert(soon.meta.id, soon.clone());
        twin.certificates.insert(far.meta.id, far);

        let predictor = CertExpiryPredictor::new(Duration::from_secs(60 * 60 * 24 * 30));
        let forecasts = predictor.predict(&twin);

        assert_eq!(forecasts.len(), 2);
        assert!(forecasts.iter().any(|f| f.node == expired.meta.id));
        assert!(forecasts.iter().any(|f| f.node == soon.meta.id));
    }
}
