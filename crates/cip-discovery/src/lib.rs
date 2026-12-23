#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Discovery engine: owns a registry of [`DiscoveryModule`] plugins and
//! runs them against the [`DigitalTwin`]. Concrete modules live in their
//! own crates and register themselves here.

use cip_core::{DigitalTwin, NodeId};
use cip_plugin::{DiscoveryModule, PluginResult, Skipped};

const MAX_REPORTED: usize = 20;

pub struct DiscoveryEngine {
    modules: Vec<Box<dyn DiscoveryModule>>,
}

impl DiscoveryEngine {
    pub fn new() -> Self {
        Self {
            modules: Vec::new(),
        }
    }

    pub fn register(&mut self, module: Box<dyn DiscoveryModule>) {
        self.modules.push(module);
    }

    /// Runs every registered module once, in registration order.
    pub fn run_all(&self, twin: &mut DigitalTwin) -> PluginResult<Vec<NodeId>> {
        self.run_all_reporting(twin, &mut Vec::new())
    }

    /// Like `run_all`, and adds what the modules left out to `skipped`.
    pub fn run_all_reporting(
        &self,
        twin: &mut DigitalTwin,
        skipped: &mut Vec<Skipped>,
    ) -> PluginResult<Vec<NodeId>> {
        let mut found = Vec::new();
        for module in &self.modules {
            found.extend(module.discover_reporting(twin, skipped)?);
        }
        Ok(found)
    }
}

/// Lines for a log: the first items, failures before others, and how many more there are.
pub fn summarize_skipped(skipped: &[Skipped]) -> Vec<String> {
    let (failures, others): (Vec<_>, Vec<_>) = skipped.iter().partition(|s| s.is_failure);
    let mut lines: Vec<String> = (failures.into_iter().chain(others))
        .take(MAX_REPORTED)
        .map(ToString::to_string)
        .collect();
    let more = skipped.len().saturating_sub(MAX_REPORTED);
    if more > 0 {
        lines.push(format!("and {more} more"));
    }
    lines
}

impl Default for DiscoveryEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_engine_discovers_nothing() {
        let engine = DiscoveryEngine::new();
        let mut twin = DigitalTwin::new();
        assert_eq!(engine.run_all(&mut twin).unwrap().len(), 0);
    }

    #[test]
    fn a_summary_names_failures_first_and_counts_the_rest() {
        let skipped: Vec<Skipped> = (0..30)
            .map(|i| Skipped {
                item: i.to_string(),
                reason: "reason".to_string(),
                is_failure: i == 29,
            })
            .collect();
        let lines = summarize_skipped(&skipped);
        assert_eq!(lines.len(), MAX_REPORTED + 1);
        assert_eq!(lines[0], "29: reason");
        assert_eq!(lines[MAX_REPORTED], "and 10 more");
    }
}
