#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Migration simulator: runs a [`SimulationScenario`] through registered
//! [`SimulationEngine`]s without touching the live digital twin, and
//! collects each engine's estimated impact.

use cip_core::{DigitalTwin, NodeId};
use cip_plugin::{
    PluginError, PluginInfo, PluginResult, SimulationEngine, SimulationOutcome, SimulationScenario,
};

pub struct MigrationSimulator {
    engines: Vec<Box<dyn SimulationEngine>>,
}

impl MigrationSimulator {
    pub fn new() -> Self {
        Self {
            engines: Vec::new(),
        }
    }

    pub fn register(&mut self, engine: Box<dyn SimulationEngine>) {
        self.engines.push(engine);
    }

    pub fn run(
        &self,
        twin: &DigitalTwin,
        scenario: &SimulationScenario,
    ) -> PluginResult<Vec<SimulationOutcome>> {
        self.engines
            .iter()
            .map(|e| e.simulate(twin, scenario))
            .collect()
    }
}

impl Default for MigrationSimulator {
    fn default() -> Self {
        Self::new()
    }
}

/// Estimates the blast radius of swapping one algorithm for another, by
/// counting affected certificates and consulting a small built-in table
/// of algorithm characteristics.
pub struct AlgorithmMigrationSimulator;

impl PluginInfo for AlgorithmMigrationSimulator {
    fn name(&self) -> &str {
        "algorithm-migration-simulator"
    }
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
}

impl SimulationEngine for AlgorithmMigrationSimulator {
    fn simulate(
        &self,
        twin: &DigitalTwin,
        scenario: &SimulationScenario,
    ) -> PluginResult<SimulationOutcome> {
        let (Some(from), Some(to)) = (&scenario.from_algorithm, &scenario.to_algorithm) else {
            return Err(PluginError(
                "AlgorithmMigrationSimulator requires from_algorithm and to_algorithm".into(),
            ));
        };

        let in_scope = scope_size(twin, &scenario.affected_nodes);
        let affected = count_affected(twin, &scenario.affected_nodes, from);
        let from_notes = algorithm_notes(from);
        let to_notes = algorithm_notes(to);

        Ok(SimulationOutcome {
            compatibility_impact: Some(compatibility_impact(from, to, affected, in_scope)),
            performance_impact: Some(performance_impact(from, to, from_notes, to_notes)),
            security_improvement: Some(security_improvement(from, to, from_notes, to_notes)),
            operational_risk: Some(migration_operational_risk(affected)),
            rollback_complexity: Some(rollback_complexity(affected)),
        })
    }
}

fn scope_size(twin: &DigitalTwin, restrict: &[cip_core::NodeId]) -> usize {
    if restrict.is_empty() {
        twin.certificates.len()
    } else {
        restrict.len()
    }
}

fn count_affected(
    twin: &DigitalTwin,
    restrict: &[cip_core::NodeId],
    from_algorithm: &str,
) -> usize {
    twin.certificates
        .values()
        .filter(|cert| restrict.is_empty() || restrict.contains(&cert.meta.id))
        .filter(|cert| uses_algorithm(twin, cert, from_algorithm))
        .count()
}

fn compatibility_impact(from: &str, to: &str, affected: usize, in_scope: usize) -> String {
    format!("{affected} of {in_scope} certificates in scope currently use {from}; each will need to be reissued under {to}")
}

fn performance_impact(
    from: &str,
    to: &str,
    from_notes: Option<AlgorithmNotes>,
    to_notes: Option<AlgorithmNotes>,
) -> String {
    match (from_notes, to_notes) {
        (Some(f), Some(t)) => format!(
            "{from} (relative speed {:.1}x baseline) -> {to} (relative speed {:.1}x baseline)",
            f.relative_speed, t.relative_speed
        ),
        _ => format!(
            "no benchmark data on file for {from} -> {to}; run cip-benchmark before rollout"
        ),
    }
}

fn security_improvement(
    from: &str,
    to: &str,
    from_notes: Option<AlgorithmNotes>,
    to_notes: Option<AlgorithmNotes>,
) -> String {
    let from_is_pq = from_notes.is_some_and(|f| f.post_quantum);
    match to_notes {
        Some(t) if t.post_quantum && !from_is_pq => {
            format!("adds post-quantum resistance ({to} is quantum-safe, {from} is not)")
        }
        Some(t) => format!(
            "classical security level: {to} typical key size {}",
            t.typical_key_bits
        ),
        None => "no security profile on file for the target algorithm".to_string(),
    }
}

fn migration_operational_risk(affected: usize) -> String {
    match affected {
        0 => "none observed: no certificates in scope use the source algorithm".to_string(),
        1..=10 => "low: small number of certificates to reissue".to_string(),
        11..=100 => "medium: coordinate a staged rollout across affected services".to_string(),
        _ => "high: large-scale reissuance, plan a phased migration with rollback checkpoints"
            .to_string(),
    }
}

fn failure_operational_risk(affected: usize) -> String {
    match affected {
        0 => "none observed: nothing in the twin depends on this node".to_string(),
        1..=10 => "low: a handful of certificates/services lose reachability".to_string(),
        11..=100 => "medium: a meaningful slice of services goes dark, failover should be tested"
            .to_string(),
        _ => "high: a large blast radius, this node is a single point of failure worth removing"
            .to_string(),
    }
}

fn rollback_complexity(affected: usize) -> String {
    if affected <= 10 {
        "low: reissue affected certificates back to the original algorithm".to_string()
    } else {
        "moderate: keep the original CA/keys available until the new algorithm is fully validated"
            .to_string()
    }
}

fn uses_algorithm(twin: &DigitalTwin, cert: &cip_core::Certificate, algorithm_name: &str) -> bool {
    let name = algorithm_name.to_lowercase();
    let key_matches = cert
        .key_id
        .and_then(|id| twin.keys.get(&id))
        .and_then(|k| twin.algorithms.get(&k.algorithm_id))
        .map(|a| a.meta.label.to_lowercase().contains(&name))
        .unwrap_or(false);
    let sig_matches = cert
        .signature_algorithm_id
        .and_then(|id| twin.algorithms.get(&id))
        .map(|a| a.meta.label.to_lowercase().contains(&name))
        .unwrap_or(false);
    key_matches || sig_matches
}

#[derive(Debug, Clone, Copy)]
struct AlgorithmNotes {
    /// Rough relative throughput vs. a 2048-bit RSA baseline (1.0), from
    /// widely published benchmark ballparks. Not a substitute for running
    /// `cip-benchmark` against real hardware.
    relative_speed: f64,
    post_quantum: bool,
    typical_key_bits: u32,
}

/// Built-in algorithm profiles for migration estimation.
const ALGORITHM_NOTES_TABLE: &[(&str, AlgorithmNotes)] = &[
    (
        "rsa",
        AlgorithmNotes {
            relative_speed: 1.0,
            post_quantum: false,
            typical_key_bits: 2048,
        },
    ),
    (
        "ecdsa",
        AlgorithmNotes {
            relative_speed: 8.0,
            post_quantum: false,
            typical_key_bits: 256,
        },
    ),
    (
        "ed25519",
        AlgorithmNotes {
            relative_speed: 20.0,
            post_quantum: false,
            typical_key_bits: 256,
        },
    ),
    (
        "x25519",
        AlgorithmNotes {
            relative_speed: 15.0,
            post_quantum: false,
            typical_key_bits: 256,
        },
    ),
    (
        "ml-kem",
        AlgorithmNotes {
            relative_speed: 10.0,
            post_quantum: true,
            typical_key_bits: 800,
        },
    ),
    (
        "mlkem",
        AlgorithmNotes {
            relative_speed: 10.0,
            post_quantum: true,
            typical_key_bits: 800,
        },
    ),
    (
        "kyber",
        AlgorithmNotes {
            relative_speed: 10.0,
            post_quantum: true,
            typical_key_bits: 800,
        },
    ),
    (
        "ml-dsa",
        AlgorithmNotes {
            relative_speed: 5.0,
            post_quantum: true,
            typical_key_bits: 1312,
        },
    ),
    (
        "mldsa",
        AlgorithmNotes {
            relative_speed: 5.0,
            post_quantum: true,
            typical_key_bits: 1312,
        },
    ),
    (
        "dilithium",
        AlgorithmNotes {
            relative_speed: 5.0,
            post_quantum: true,
            typical_key_bits: 1312,
        },
    ),
];

fn algorithm_notes(name: &str) -> Option<AlgorithmNotes> {
    let lower = name.to_lowercase();
    ALGORITHM_NOTES_TABLE
        .iter()
        .find(|(key, _)| lower.contains(key))
        .map(|(_, notes)| *notes)
}

/// Estimates the blast radius of a single node (from `Certificate` up to
/// `Organization`) becoming unavailable.
pub struct FailureSimulator;

impl PluginInfo for FailureSimulator {
    fn name(&self) -> &str {
        "failure-simulator"
    }
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
}

impl SimulationEngine for FailureSimulator {
    fn simulate(
        &self,
        twin: &DigitalTwin,
        scenario: &SimulationScenario,
    ) -> PluginResult<SimulationOutcome> {
        let Some(&failed_node) = scenario.affected_nodes.first() else {
            return Err(PluginError(
                "FailureSimulator requires exactly one affected_nodes entry: the failing node"
                    .into(),
            ));
        };
        let affected = downstream_certificates(twin, failed_node);
        Ok(SimulationOutcome {
            compatibility_impact: Some(format!(
                "{}: {} certificate(s)/service(s) become unreachable",
                scenario.description,
                affected.len()
            )),
            performance_impact: None,
            security_improvement: None,
            operational_risk: Some(failure_operational_risk(affected.len())),
            rollback_complexity: Some(
                "restore or fail over the failed node; no data migration needed".to_string(),
            ),
        })
    }
}

fn services_under_applications(twin: &DigitalTwin, application_ids: &[NodeId]) -> Vec<NodeId> {
    twin.services
        .values()
        .filter(|s| application_ids.contains(&s.application_id))
        .map(|s| s.meta.id)
        .collect()
}

fn applications_under_systems(twin: &DigitalTwin, system_ids: &[NodeId]) -> Vec<NodeId> {
    twin.applications
        .values()
        .filter(|a| system_ids.contains(&a.system_id))
        .map(|a| a.meta.id)
        .collect()
}

fn systems_under_networks(twin: &DigitalTwin, network_ids: &[NodeId]) -> Vec<NodeId> {
    twin.systems
        .values()
        .filter(|s| network_ids.contains(&s.network_id))
        .map(|s| s.meta.id)
        .collect()
}

fn networks_under_organization(twin: &DigitalTwin, organization_id: NodeId) -> Vec<NodeId> {
    twin.networks
        .values()
        .filter(|n| n.organization_id == organization_id)
        .map(|n| n.meta.id)
        .collect()
}

fn certificates_for_services(twin: &DigitalTwin, service_ids: &[NodeId]) -> Vec<NodeId> {
    twin.certificates
        .values()
        .filter(|c| {
            c.all_service_ids()
                .iter()
                .any(|id| service_ids.contains(id))
        })
        .map(|c| c.meta.id)
        .collect()
}

/// Determines what kind of node `node` is by probing each twin map (the
/// twin has no separate node-kind index), then walks downward to the
/// certificates that depend on it.
fn downstream_certificates(twin: &DigitalTwin, node: NodeId) -> Vec<NodeId> {
    if twin.certificates.contains_key(&node) {
        return vec![node];
    }
    let service_ids = if twin.services.contains_key(&node) {
        vec![node]
    } else if twin.applications.contains_key(&node) {
        services_under_applications(twin, &[node])
    } else if twin.systems.contains_key(&node) {
        services_under_applications(twin, &applications_under_systems(twin, &[node]))
    } else if twin.networks.contains_key(&node) {
        let systems = systems_under_networks(twin, &[node]);
        services_under_applications(twin, &applications_under_systems(twin, &systems))
    } else if twin.organizations.contains_key(&node) {
        let networks = networks_under_organization(twin, node);
        let systems = systems_under_networks(twin, &networks);
        services_under_applications(twin, &applications_under_systems(twin, &systems))
    } else {
        return Vec::new();
    };
    certificates_for_services(twin, &service_ids)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cip_core::{Algorithm, AlgorithmFamily, Certificate, Key, NodeMeta};
    use std::time::SystemTime;

    fn twin_with_rsa_cert() -> DigitalTwin {
        let mut twin = DigitalTwin::new();
        let algo = Algorithm {
            meta: NodeMeta::new("RSA"),
            family: AlgorithmFamily::KeyExchange,
            post_quantum: false,
        };
        let algo_id = algo.meta.id;
        let key = Key {
            meta: NodeMeta::new("RSA key"),
            algorithm_id: algo_id,
            size_bits: Some(2048),
        };
        let key_id = key.meta.id;
        let cert = Certificate {
            meta: NodeMeta::new("CN=example"),
            service_id: None,
            subject: "CN=example".into(),
            issuer: "CN=ca".into(),
            not_before: SystemTime::now(),
            not_after: SystemTime::now(),
            key_id: Some(key_id),
            signature_algorithm_id: None,
            x509: Default::default(),
        };
        twin.algorithms.insert(algo_id, algo);
        twin.keys.insert(key_id, key);
        twin.certificates.insert(cert.meta.id, cert);
        twin
    }

    #[test]
    fn counts_affected_certificates_and_flags_pq_upgrade() {
        let twin = twin_with_rsa_cert();
        let sim = AlgorithmMigrationSimulator;
        let scenario = SimulationScenario::algorithm_swap("RSA", "ML-DSA");
        let outcome = sim.simulate(&twin, &scenario).unwrap();
        assert!(outcome.compatibility_impact.unwrap().starts_with("1 of 1"));
        assert!(outcome
            .security_improvement
            .unwrap()
            .contains("post-quantum"));
    }

    fn full_chain_twin() -> (DigitalTwin, cip_core::NodeId, cip_core::NodeId) {
        let mut twin = DigitalTwin::new();
        let system = cip_core::System {
            meta: NodeMeta::new("web-01"),
            network_id: NodeMeta::new("net").id,
            hostname: None,
            addresses: Vec::new(),
        };
        let system_id = system.meta.id;
        let application = cip_core::Application {
            meta: NodeMeta::new("checkout"),
            system_id,
        };
        let application_id = application.meta.id;
        let service = cip_core::Service {
            meta: NodeMeta::new("checkout:443"),
            application_id,
            port: Some(443),
            protocol: cip_core::ServiceProtocol::Tls,
            negotiated_protocol_version: None,
            negotiated_cipher_suite: None,
            certificate_validation: None,
        };
        let service_id = service.meta.id;
        let cert = Certificate {
            meta: NodeMeta::new("CN=checkout"),
            service_id: Some(service_id),
            subject: "CN=checkout".into(),
            issuer: "CN=ca".into(),
            not_before: SystemTime::now(),
            not_after: SystemTime::now(),
            key_id: None,
            signature_algorithm_id: None,
            x509: Default::default(),
        };
        let cert_id = cert.meta.id;
        twin.systems.insert(system_id, system);
        twin.applications.insert(application_id, application);
        twin.services.insert(service_id, service);
        twin.certificates.insert(cert_id, cert);
        (twin, system_id, cert_id)
    }

    #[test]
    fn system_failure_takes_down_the_certificate_beneath_it() {
        let (twin, system_id, _) = full_chain_twin();
        let scenario = SimulationScenario::node_failure(system_id, "web-01 goes down");
        let outcome = FailureSimulator.simulate(&twin, &scenario).unwrap();
        assert!(outcome
            .compatibility_impact
            .unwrap()
            .contains("1 certificate"));
    }

    #[test]
    fn unrelated_certificate_failure_has_no_wider_blast_radius() {
        let (twin, _, cert_id) = full_chain_twin();
        let scenario = SimulationScenario::node_failure(cert_id, "cert revoked");
        let outcome = FailureSimulator.simulate(&twin, &scenario).unwrap();
        assert!(outcome
            .compatibility_impact
            .unwrap()
            .contains("1 certificate"));
    }

    #[test]
    fn empty_affected_nodes_is_an_error() {
        let twin = DigitalTwin::new();
        let scenario = SimulationScenario {
            description: "bad scenario".to_string(),
            affected_nodes: Vec::new(),
            from_algorithm: None,
            to_algorithm: None,
        };
        assert!(FailureSimulator.simulate(&twin, &scenario).is_err());
    }
}
