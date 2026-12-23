#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Risk intelligence: runs [`RiskModel`] plugins over a node and averages
//! their scores into one explainable [`RiskScore`], plus [`organization_summary`]
//! for a portfolio-wide rollup of already-scored certificates.

use cip_core::{DigitalTwin, NodeId, RiskScore};
use cip_plugin::{PluginResult, RiskModel};

pub struct RiskEngine {
    models: Vec<Box<dyn RiskModel>>,
}

#[derive(Debug, Clone, Default)]
pub struct ExplainedRisk {
    pub score: RiskScore,
    pub explanation: Vec<String>,
}

impl RiskEngine {
    pub fn new() -> Self {
        Self { models: Vec::new() }
    }

    pub fn register(&mut self, model: Box<dyn RiskModel>) {
        self.models.push(model);
    }

    pub fn assess(&self, twin: &DigitalTwin, target: NodeId) -> PluginResult<ExplainedRisk> {
        let mut total = 0.0;
        let mut explanation = Vec::new();
        for model in &self.models {
            total += model.score(twin, target)?.0;
            explanation.extend(model.explain(twin, target)?);
        }
        let score = if self.models.is_empty() {
            0.0
        } else {
            total / self.models.len() as f32
        };
        debug_assert!(
            (0.0..=100.0).contains(&score),
            "aggregate risk score {score} out of range"
        );
        Ok(ExplainedRisk {
            score: RiskScore(score),
            explanation,
        })
    }
}

impl Default for RiskEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// Portfolio-level rollup of `meta.risk_score` across every certificate.
/// Callers must have already written scores back (e.g. via [`RiskEngine`]).
#[derive(Debug, Clone, Default)]
pub struct OrgRiskSummary {
    pub certificates_scored: usize,
    pub certificates_unscored: usize,
    pub average_score: f32,
    pub max_score: f32,
    /// Certificates scored at or above 70/100.
    pub high_risk_count: usize,
}

const HIGH_RISK_THRESHOLD: f32 = 70.0;

pub fn organization_summary(twin: &DigitalTwin) -> OrgRiskSummary {
    let mut scores = Vec::new();
    let mut unscored = 0usize;
    for cert in twin.certificates.values() {
        match cert.meta.risk_score {
            Some(score) => scores.push(score.0),
            None => unscored += 1,
        }
    }

    let average_score = if scores.is_empty() {
        0.0
    } else {
        scores.iter().sum::<f32>() / scores.len() as f32
    };
    let max_score = scores.iter().cloned().fold(0.0_f32, f32::max);
    let high_risk_count = scores.iter().filter(|s| **s >= HIGH_RISK_THRESHOLD).count();

    OrgRiskSummary {
        certificates_scored: scores.len(),
        certificates_unscored: unscored,
        average_score,
        max_score,
        high_risk_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cip_core::{Certificate, NodeMeta};
    use std::time::SystemTime;

    fn cert_with_score(score: Option<f32>) -> Certificate {
        let mut meta = NodeMeta::new("cert");
        meta.risk_score = score.map(RiskScore);
        Certificate {
            meta,
            service_id: None,
            subject: "CN=test".into(),
            issuer: "CN=ca".into(),
            not_before: SystemTime::now(),
            not_after: SystemTime::now(),
            key_id: None,
            signature_algorithm_id: None,
            x509: Default::default(),
        }
    }

    #[test]
    fn aggregates_scored_and_unscored_certificates() {
        let mut twin = DigitalTwin::new();
        for cert in [
            cert_with_score(Some(90.0)),
            cert_with_score(Some(10.0)),
            cert_with_score(None),
        ] {
            twin.certificates.insert(cert.meta.id, cert);
        }
        let summary = organization_summary(&twin);
        assert_eq!(summary.certificates_scored, 2);
        assert_eq!(summary.certificates_unscored, 1);
        assert_eq!(summary.high_risk_count, 1);
        assert!((summary.average_score - 50.0).abs() < f32::EPSILON);
    }
}
