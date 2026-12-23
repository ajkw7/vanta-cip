#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Extension-point traits implemented by discovery, analysis, risk,
//! simulation, benchmark, reporting, and visualization plugins.

use cip_core::{Algorithm, DigitalTwin, NodeId, RiskScore};

#[derive(Debug, Clone)]
pub struct PluginError(pub String);

pub type PluginResult<T> = Result<T, PluginError>;

/// Metadata every plugin must declare so the platform can list, version,
/// and enable/disable it without knowing its concrete type.
pub trait PluginInfo {
    fn name(&self) -> &str;
    fn version(&self) -> &str;
}

/// Discovers cryptographic assets and writes findings into the digital twin.
pub trait DiscoveryModule: PluginInfo {
    fn discover(&self, twin: &mut DigitalTwin) -> PluginResult<Vec<NodeId>>;

    /// Like `discover`, and adds what it left out to `skipped`.
    fn discover_reporting(
        &self,
        twin: &mut DigitalTwin,
        _skipped: &mut Vec<Skipped>,
    ) -> PluginResult<Vec<NodeId>> {
        self.discover(twin)
    }
}

/// Something that a discovery left out, although it did not fail as a whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// For example a path, or a host and port.
    pub item: String,
    pub reason: String,
    /// Whether there may be a certificate that is now missing from the result. False for
    /// files that hold something else.
    pub is_failure: bool,
}

impl std::fmt::Display for Skipped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.item, self.reason)
    }
}

/// Inspects one node's cryptographic configuration.
pub trait ProtocolAnalyzer: PluginInfo {
    fn analyze(&self, twin: &DigitalTwin, target: NodeId) -> PluginResult<AnalysisReport>;
}

#[derive(Debug, Clone, Default)]
pub struct AnalysisReport {
    pub findings: Vec<String>,
    pub warnings: Vec<String>,
}

/// Computes an explainable risk score for a node in the digital twin.
pub trait RiskModel: PluginInfo {
    fn score(&self, twin: &DigitalTwin, target: NodeId) -> PluginResult<RiskScore>;
    fn explain(&self, twin: &DigitalTwin, target: NodeId) -> PluginResult<Vec<String>>;
}

/// Simulates a hypothetical infrastructure change without applying it.
pub trait SimulationEngine: PluginInfo {
    fn simulate(
        &self,
        twin: &DigitalTwin,
        scenario: &SimulationScenario,
    ) -> PluginResult<SimulationOutcome>;
}

#[derive(Debug, Clone)]
pub struct SimulationScenario {
    pub description: String,
    /// Empty means every applicable node in the twin.
    pub affected_nodes: Vec<NodeId>,
    /// Set only for like-for-like algorithm swap scenarios.
    pub from_algorithm: Option<String>,
    pub to_algorithm: Option<String>,
}

impl SimulationScenario {
    pub fn algorithm_swap(from: impl Into<String>, to: impl Into<String>) -> Self {
        let from = from.into();
        let to = to.into();
        Self {
            description: format!("replace {from} with {to}"),
            affected_nodes: Vec::new(),
            from_algorithm: Some(from),
            to_algorithm: Some(to),
        }
    }

    /// A single node (any kind: `Certificate`, `Service`, `Application`,
    /// `System`, `Network`, or `Organization`) going down or becoming
    /// unreachable, for a `cip_simulate::FailureSimulator`.
    pub fn node_failure(node: NodeId, description: impl Into<String>) -> Self {
        Self {
            description: description.into(),
            affected_nodes: vec![node],
            from_algorithm: None,
            to_algorithm: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SimulationOutcome {
    pub compatibility_impact: Option<String>,
    pub performance_impact: Option<String>,
    pub security_improvement: Option<String>,
    pub operational_risk: Option<String>,
    pub rollback_complexity: Option<String>,
}

/// Measures throughput/latency/CPU/memory for an algorithm implementation.
pub trait BenchmarkProvider: PluginInfo {
    fn benchmark(&self, algorithm: &Algorithm) -> PluginResult<BenchmarkResult>;
}

#[derive(Debug, Clone, Default)]
pub struct BenchmarkResult {
    pub throughput_ops_per_sec: Option<f64>,
    pub latency_ns: Option<f64>,
    pub cpu_percent: Option<f64>,
    pub memory_bytes: Option<u64>,
}

/// Turns twin state into an external report (PDF, HTML, JSON, ...).
pub trait ReportGenerator: PluginInfo {
    fn generate(&self, twin: &DigitalTwin) -> PluginResult<Vec<u8>>;
}

/// Produces data for a visualization surface.
pub trait VisualizationPlugin: PluginInfo {
    fn render_data(&self, twin: &DigitalTwin) -> PluginResult<VisualizationData>;
}

#[derive(Debug, Clone, Default)]
pub struct VisualizationData {
    pub json: String,
}
