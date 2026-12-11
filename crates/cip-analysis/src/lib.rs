#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Analysis engine: runs [`ProtocolAnalyzer`] plugins over a node and
//! merges their findings/warnings.

use cip_core::{DigitalTwin, NodeId};
use cip_plugin::{AnalysisReport, PluginResult, ProtocolAnalyzer};

pub struct AnalysisEngine {
    analyzers: Vec<Box<dyn ProtocolAnalyzer>>,
}

impl AnalysisEngine {
    pub fn new() -> Self {
        Self {
            analyzers: Vec::new(),
        }
    }

    pub fn register(&mut self, analyzer: Box<dyn ProtocolAnalyzer>) {
        self.analyzers.push(analyzer);
    }

    /// Runs every registered analyzer against `target` and merges their
    /// reports into one.
    pub fn analyze(&self, twin: &DigitalTwin, target: NodeId) -> PluginResult<AnalysisReport> {
        let mut merged = AnalysisReport::default();
        for analyzer in &self.analyzers {
            let report = analyzer.analyze(twin, target)?;
            merged.findings.extend(report.findings);
            merged.warnings.extend(report.warnings);
        }
        Ok(merged)
    }
}

impl Default for AnalysisEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_engine_produces_empty_report() {
        let engine = AnalysisEngine::new();
        let twin = DigitalTwin::new();
        let target = cip_core::NodeMeta::new("x").id;
        let report = engine.analyze(&twin, target).unwrap();
        assert!(report.findings.is_empty() && report.warnings.is_empty());
    }
}
