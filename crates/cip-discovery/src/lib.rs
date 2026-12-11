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
use cip_plugin::{DiscoveryModule, PluginResult};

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
        let mut found = Vec::new();
        for module in &self.modules {
            found.extend(module.discover(twin)?);
        }
        Ok(found)
    }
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
}
