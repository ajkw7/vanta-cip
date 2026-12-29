#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Dependency mapping and blast-radius queries: given an `Algorithm`, `Key`,
//! or `Certificate` in the digital twin, finds every upstream node along
//! `Certificate -> Service -> Application -> System -> Network -> Organization`.

use std::collections::HashSet;

use cip_core::{Certificate, DigitalTwin, NodeId};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Impact {
    pub kind: &'static str,
    pub id: NodeId,
    pub label: String,
}

/// Every certificate that uses `algorithm_id` (as its key algorithm or its
/// signature algorithm), plus everything upstream of each one.
pub fn blast_radius_of_algorithm(twin: &DigitalTwin, algorithm_id: NodeId) -> Vec<Impact> {
    let mut impacts = Vec::new();
    let mut max_impacts = 0;
    for cert in twin.certificates.values() {
        if uses_algorithm(twin, cert, algorithm_id) {
            max_impacts += 1 + 5 * cert.all_service_ids().len();
            impacts.extend(upward_chain(twin, cert.meta.id));
        }
    }
    let impacts = dedup(impacts);
    debug_assert!(
        impacts.len() <= max_impacts,
        "blast radius can't exceed the certificate and five nodes per service of it"
    );
    impacts
}

/// Every certificate whose key is `key_id`, plus everything upstream.
pub fn blast_radius_of_key(twin: &DigitalTwin, key_id: NodeId) -> Vec<Impact> {
    let mut impacts = Vec::new();
    for cert in twin.certificates.values() {
        if cert.key_id == Some(key_id) {
            impacts.extend(upward_chain(twin, cert.meta.id));
        }
    }
    dedup(impacts)
}

/// Everything upstream of one certificate: its services, and their application,
/// system, network, and organization, wherever the twin has that link.
pub fn blast_radius_of_certificate(twin: &DigitalTwin, certificate_id: NodeId) -> Vec<Impact> {
    dedup(upward_chain(twin, certificate_id))
}

fn uses_algorithm(twin: &DigitalTwin, cert: &Certificate, algorithm_id: NodeId) -> bool {
    let key_matches = cert
        .key_id
        .and_then(|id| twin.keys.get(&id))
        .is_some_and(|k| k.algorithm_id == algorithm_id);
    let sig_matches = cert.signature_algorithm_id == Some(algorithm_id);
    key_matches || sig_matches
}

/// Walks `Certificate -> Service -> Application -> System -> Network ->
/// Organization` for every service of the certificate, each time stopping at the first
/// missing link. Services can share the nodes above them.
fn upward_chain(twin: &DigitalTwin, certificate_id: NodeId) -> Vec<Impact> {
    let mut chain = Vec::with_capacity(6);
    let service_ids = push_certificate(twin, certificate_id, &mut chain);
    for service_id in &service_ids {
        push_service_and_above(twin, *service_id, &mut chain);
    }
    debug_assert!(
        chain.len() <= 1 + 5 * service_ids.len(),
        "the schema defines exactly five levels from service to organization"
    );
    chain
}

fn push_service_and_above(twin: &DigitalTwin, service_id: NodeId, chain: &mut Vec<Impact>) {
    let Some(application_id) = push_service(twin, service_id, chain) else {
        return;
    };
    let Some(system_id) = push_application(twin, application_id, chain) else {
        return;
    };
    push_system_and_above(twin, system_id, chain);
}

fn push_certificate(
    twin: &DigitalTwin,
    certificate_id: NodeId,
    chain: &mut Vec<Impact>,
) -> Vec<NodeId> {
    let Some(cert) = twin.certificates.get(&certificate_id) else {
        return Vec::new();
    };
    chain.push(Impact {
        kind: "certificate",
        id: certificate_id,
        label: cert.subject.clone(),
    });
    cert.all_service_ids()
}

fn push_service(twin: &DigitalTwin, service_id: NodeId, chain: &mut Vec<Impact>) -> Option<NodeId> {
    let service = twin.services.get(&service_id)?;
    chain.push(Impact {
        kind: "service",
        id: service_id,
        label: service.meta.label.clone(),
    });
    Some(service.application_id)
}

fn push_application(
    twin: &DigitalTwin,
    application_id: NodeId,
    chain: &mut Vec<Impact>,
) -> Option<NodeId> {
    let application = twin.applications.get(&application_id)?;
    chain.push(Impact {
        kind: "application",
        id: application_id,
        label: application.meta.label.clone(),
    });
    Some(application.system_id)
}

fn push_system_and_above(twin: &DigitalTwin, system_id: NodeId, chain: &mut Vec<Impact>) {
    let Some(system) = twin.systems.get(&system_id) else {
        return;
    };
    chain.push(Impact {
        kind: "system",
        id: system_id,
        label: system.meta.label.clone(),
    });
    let Some(network) = twin.networks.get(&system.network_id) else {
        return;
    };
    chain.push(Impact {
        kind: "network",
        id: system.network_id,
        label: network.meta.label.clone(),
    });
    if let Some(organization) = twin.organizations.get(&network.organization_id) {
        chain.push(Impact {
            kind: "organization",
            id: network.organization_id,
            label: organization.meta.label.clone(),
        });
    }
}

fn dedup(mut impacts: Vec<Impact>) -> Vec<Impact> {
    let mut seen = HashSet::new();
    impacts.retain(|impact| seen.insert(impact.id));
    debug_assert_eq!(
        impacts.len(),
        impacts.iter().map(|i| i.id).collect::<HashSet<_>>().len(),
        "dedup must leave no duplicate node ids"
    );
    impacts
}

#[cfg(test)]
mod tests {
    use super::*;
    use cip_core::{
        Algorithm, AlgorithmFamily, Application, Key, Network, NodeMeta, Organization, Service,
        ServiceProtocol, System,
    };
    use std::time::SystemTime;

    /// Builds an Organization -> Network -> System -> Application chain
    /// and inserts it, returning the application id to hang a service off.
    fn insert_infrastructure(twin: &mut DigitalTwin) -> NodeId {
        let org = Organization {
            meta: NodeMeta::new("acme"),
        };
        let org_id = org.meta.id;
        let network = Network {
            meta: NodeMeta::new("prod-vpc"),
            organization_id: org_id,
            cidr: None,
        };
        let network_id = network.meta.id;
        let system = System {
            meta: NodeMeta::new("web-01"),
            network_id,
            hostname: None,
            addresses: Vec::new(),
        };
        let system_id = system.meta.id;
        let application = Application {
            meta: NodeMeta::new("checkout"),
            system_id,
        };
        let application_id = application.meta.id;

        twin.organizations.insert(org_id, org);
        twin.networks.insert(network_id, network);
        twin.systems.insert(system_id, system);
        twin.applications.insert(application_id, application);
        application_id
    }

    /// Builds a full Organization -> Network -> System -> Application ->
    /// Service -> Certificate -> Key -> Algorithm chain so the upward walk
    /// has something real to traverse.
    fn full_twin() -> (DigitalTwin, NodeId, NodeId) {
        let mut twin = DigitalTwin::new();
        let application_id = insert_infrastructure(&mut twin);

        let service = Service {
            meta: NodeMeta::new("checkout:443"),
            application_id,
            port: Some(443),
            protocol: ServiceProtocol::Tls,
            negotiated_protocol_version: None,
            negotiated_cipher_suite: None,
            certificate_validation: None,
        };
        let service_id = service.meta.id;
        let algorithm = Algorithm {
            meta: NodeMeta::new("RSA"),
            family: AlgorithmFamily::KeyExchange,
            post_quantum: false,
        };
        let algorithm_id = algorithm.meta.id;
        let key = Key {
            meta: NodeMeta::new("RSA key"),
            algorithm_id,
            size_bits: Some(2048),
        };
        let key_id = key.meta.id;
        let cert = Certificate {
            meta: NodeMeta::new("CN=checkout.acme.example"),
            service_id: Some(service_id),
            subject: "CN=checkout.acme.example".to_string(),
            issuer: "CN=ca".to_string(),
            not_before: SystemTime::now(),
            not_after: SystemTime::now(),
            key_id: Some(key_id),
            signature_algorithm_id: None,
            x509: Default::default(),
        };
        let certificate_id = cert.meta.id;

        twin.services.insert(service_id, service);
        twin.algorithms.insert(algorithm_id, algorithm);
        twin.keys.insert(key_id, key);
        twin.certificates.insert(certificate_id, cert);

        (twin, algorithm_id, key_id)
    }

    #[test]
    fn algorithm_blast_radius_reaches_all_the_way_to_the_organization() {
        let (twin, algorithm_id, _) = full_twin();
        let impacts = blast_radius_of_algorithm(&twin, algorithm_id);
        let kinds: Vec<&str> = impacts.iter().map(|i| i.kind).collect();
        assert_eq!(
            kinds,
            vec![
                "certificate",
                "service",
                "application",
                "system",
                "network",
                "organization"
            ]
        );
    }

    #[test]
    fn key_blast_radius_matches_algorithm_blast_radius_for_this_fixture() {
        let (twin, _, key_id) = full_twin();
        let impacts = blast_radius_of_key(&twin, key_id);
        assert_eq!(impacts.len(), 6);
    }

    #[test]
    fn every_service_of_a_shared_certificate_is_in_the_blast_radius() {
        let (mut twin, _, key_id) = full_twin();
        let mut other = twin.services.values().next().unwrap().clone();
        other.meta = NodeMeta::new("other:443");
        let id = other.meta.id;
        twin.services.insert(id, other);
        for cert in twin.certificates.values_mut() {
            cert.add_service_id(id);
        }
        let impacts = blast_radius_of_key(&twin, key_id);
        assert_eq!(impacts.len(), 7);
        assert!(impacts.iter().any(|i| i.id == id));
    }

    #[test]
    fn unrelated_algorithm_has_no_blast_radius() {
        let (twin, _, _) = full_twin();
        let unrelated = NodeMeta::new("unrelated").id;
        assert!(blast_radius_of_algorithm(&twin, unrelated).is_empty());
    }

    #[test]
    fn certificate_with_no_service_stops_the_chain_at_itself() {
        let mut twin = DigitalTwin::new();
        let cert = Certificate {
            meta: NodeMeta::new("CN=orphan"),
            service_id: None,
            subject: "CN=orphan".to_string(),
            issuer: "CN=ca".to_string(),
            not_before: SystemTime::now(),
            not_after: SystemTime::now(),
            key_id: None,
            signature_algorithm_id: None,
            x509: Default::default(),
        };
        let id = cert.meta.id;
        twin.certificates.insert(id, cert);

        let impacts = blast_radius_of_certificate(&twin, id);
        assert_eq!(impacts.len(), 1);
        assert_eq!(impacts[0].kind, "certificate");
    }
}
