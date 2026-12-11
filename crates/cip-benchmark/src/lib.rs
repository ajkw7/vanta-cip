#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Benchmark engine: runs [`BenchmarkProvider`] plugins against a target
//! algorithm and reports each provider's result.

use cip_core::Algorithm;
use cip_plugin::{BenchmarkProvider, BenchmarkResult, PluginResult};

pub struct BenchmarkEngine {
    providers: Vec<Box<dyn BenchmarkProvider>>,
}

impl BenchmarkEngine {
    pub fn new() -> Self {
        Self {
            providers: Vec::new(),
        }
    }

    pub fn register(&mut self, provider: Box<dyn BenchmarkProvider>) {
        self.providers.push(provider);
    }

    /// One provider erroring out (typically: it doesn't implement this
    /// algorithm) doesn't stop the others.
    pub fn run(&self, algorithm: &Algorithm) -> Vec<(String, PluginResult<BenchmarkResult>)> {
        self.providers
            .iter()
            .map(|p| (p.name().to_string(), p.benchmark(algorithm)))
            .collect()
    }

    /// Like [`Self::run`], filtered to providers that support `algorithm`.
    pub fn run_supported(&self, algorithm: &Algorithm) -> Vec<(String, BenchmarkResult)> {
        self.run(algorithm)
            .into_iter()
            .filter_map(|(name, result)| result.ok().map(|r| (name, r)))
            .collect()
    }
}

impl Default for BenchmarkEngine {
    fn default() -> Self {
        Self::new()
    }
}
