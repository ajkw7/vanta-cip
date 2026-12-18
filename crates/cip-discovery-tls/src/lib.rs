#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Discovers live TLS endpoints by completing a TLS handshake and recording
//! the negotiated protocol version, cipher suite, and peer certificate chain
//! (with `Chains` trust edges) in the digital twin.

use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use cip_core::{
    Application, DigitalTwin, Network, NodeId, NodeMeta, Organization, Service, ServiceProtocol,
    System, TrustKind, TrustRelationship,
};
use cip_discovery_x509::insert_der_certificate;
use cip_plugin::{DiscoveryModule, PluginError, PluginInfo, PluginResult};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const SCAN_NETWORK_LABEL: &str = "ad-hoc-tls-scan";

#[derive(Debug, Clone)]
pub struct TlsTarget {
    pub host: String,
    pub port: u16,
}

impl TlsTarget {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }
}

pub struct TlsHandshakeDiscovery {
    targets: Vec<TlsTarget>,
}

impl TlsHandshakeDiscovery {
    pub fn new(targets: Vec<TlsTarget>) -> Self {
        Self { targets }
    }
}

impl PluginInfo for TlsHandshakeDiscovery {
    fn name(&self) -> &str {
        "tls-handshake-discovery"
    }
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
}

impl DiscoveryModule for TlsHandshakeDiscovery {
    fn discover(&self, twin: &mut DigitalTwin) -> PluginResult<Vec<NodeId>> {
        let network_id = ensure_scan_network(twin);
        let mut found = Vec::with_capacity(self.targets.len());
        let mut errors = Vec::new();
        for target in &self.targets {
            match discover_one(twin, target, network_id) {
                Ok(id) => found.push(id),
                Err(e) => errors.push(format!("{}:{}: {e}", target.host, target.port)),
            }
        }
        // Only fail the batch if every target failed.
        if found.is_empty() && !errors.is_empty() {
            return Err(PluginError(errors.join("; ")));
        }
        Ok(found)
    }
}

/// Ensures a synthetic Organization and Network exist for ad-hoc TLS scans,
/// reusing an existing node with the same label if present.
fn ensure_scan_network(twin: &mut DigitalTwin) -> NodeId {
    if let Some(existing) = twin
        .networks
        .values()
        .find(|n| n.meta.label == SCAN_NETWORK_LABEL)
    {
        return existing.meta.id;
    }

    let organization = Organization {
        meta: NodeMeta::new(SCAN_NETWORK_LABEL),
    };
    let organization_id = organization.meta.id;
    let network = Network {
        meta: NodeMeta::new(SCAN_NETWORK_LABEL),
        organization_id,
        cidr: None,
    };
    let network_id = network.meta.id;
    twin.organizations.insert(organization_id, organization);
    twin.networks.insert(network_id, network);
    network_id
}

fn discover_one(
    twin: &mut DigitalTwin,
    target: &TlsTarget,
    network_id: NodeId,
) -> Result<NodeId, String> {
    let (protocol_version, cipher_suite, chain_der) = handshake(target)?;

    let (_, application_id) = insert_system_and_application(twin, target, network_id);
    let service_id = insert_service(twin, target, application_id, protocol_version, cipher_suite);

    let mut chain_ids = Vec::with_capacity(chain_der.len());
    for (position, der) in chain_der.iter().enumerate() {
        let linked_service = (position == 0).then_some(service_id);
        let certificate_id = insert_der_certificate(twin, der, linked_service)?;
        chain_ids.push(certificate_id);
    }
    link_chain(twin, &chain_ids);

    let leaf_id = *chain_ids
        .first()
        .ok_or_else(|| "empty certificate chain".to_string())?;
    debug_assert!(
        twin.certificates.contains_key(&leaf_id),
        "discover_one must insert the certificate it returns"
    );
    Ok(leaf_id)
}

/// Records a `Chains` trust edge between each adjacent pair in leaf-first order.
fn link_chain(twin: &mut DigitalTwin, chain_ids: &[NodeId]) {
    for pair in chain_ids.windows(2) {
        let [from, to] = pair else {
            continue;
        };
        twin.trust_relationships.push(TrustRelationship {
            from: *from,
            to: *to,
            kind: TrustKind::Chains,
        });
    }
}

fn insert_system_and_application(
    twin: &mut DigitalTwin,
    target: &TlsTarget,
    network_id: NodeId,
) -> (NodeId, NodeId) {
    let system = System {
        meta: NodeMeta::new(target.host.clone()),
        network_id,
        hostname: Some(target.host.clone()),
        addresses: Vec::new(),
    };
    let system_id = system.meta.id;
    let application = Application {
        meta: NodeMeta::new(format!("tls:{}", target.port)),
        system_id,
    };
    let application_id = application.meta.id;
    twin.systems.insert(system_id, system);
    twin.applications.insert(application_id, application);
    (system_id, application_id)
}

fn insert_service(
    twin: &mut DigitalTwin,
    target: &TlsTarget,
    application_id: NodeId,
    protocol_version: String,
    cipher_suite: String,
) -> NodeId {
    let service = Service {
        meta: NodeMeta::new(format!("{}:{}", target.host, target.port)),
        application_id,
        port: Some(target.port),
        protocol: ServiceProtocol::Tls,
        negotiated_protocol_version: Some(protocol_version),
        negotiated_cipher_suite: Some(cipher_suite),
    };
    let service_id = service.meta.id;
    twin.services.insert(service_id, service);
    service_id
}

/// Completes a TLS handshake without sending application data and returns
/// `(protocol_version, cipher_suite, chain_der)` in leaf-first order.
fn handshake(target: &TlsTarget) -> Result<(String, String, Vec<Vec<u8>>), String> {
    let root_store =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let server_name: rustls::pki_types::ServerName = target
        .host
        .clone()
        .try_into()
        .map_err(|e| format!("invalid server name '{}': {e:?}", target.host))?;
    let mut conn =
        rustls::ClientConnection::new(Arc::new(config), server_name).map_err(|e| e.to_string())?;

    let addr = (target.host.as_str(), target.port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or_else(|| format!("could not resolve {}", target.host))?;
    let mut sock = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(CONNECT_TIMEOUT))
        .map_err(|e| e.to_string())?;
    sock.set_write_timeout(Some(CONNECT_TIMEOUT))
        .map_err(|e| e.to_string())?;

    conn.complete_io(&mut sock).map_err(|e| e.to_string())?;

    let protocol_version = conn
        .protocol_version()
        .ok_or_else(|| "handshake did not negotiate a protocol version".to_string())?;
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .ok_or_else(|| "handshake did not negotiate a cipher suite".to_string())?;
    let peer_certs = conn
        .peer_certificates()
        .ok_or_else(|| "server presented no certificate".to_string())?;
    if peer_certs.is_empty() {
        return Err("server presented an empty certificate chain".to_string());
    }
    let chain: Vec<Vec<u8>> = peer_certs.iter().map(|c| c.to_vec()).collect();

    Ok((
        format!("{protocol_version:?}"),
        format!("{:?}", cipher_suite.suite()),
        chain,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ensure_scan_network_is_idempotent() {
        let mut twin = DigitalTwin::new();
        let first = ensure_scan_network(&mut twin);
        let second = ensure_scan_network(&mut twin);
        assert_eq!(first, second);
        assert_eq!(twin.organizations.len(), 1);
        assert_eq!(twin.networks.len(), 1);
    }

    #[test]
    fn link_chain_creates_adjacent_chains_edges() {
        let mut twin = DigitalTwin::new();
        let a = NodeMeta::new("leaf").id;
        let b = NodeMeta::new("intermediate").id;
        let c = NodeMeta::new("root").id;
        link_chain(&mut twin, &[a, b, c]);

        assert_eq!(twin.trust_relationships.len(), 2);
        assert_eq!(twin.trust_relationships[0].from, a);
        assert_eq!(twin.trust_relationships[0].to, b);
        assert_eq!(twin.trust_relationships[1].from, b);
        assert_eq!(twin.trust_relationships[1].to, c);
        assert!(twin
            .trust_relationships
            .iter()
            .all(|e| e.kind == TrustKind::Chains));
    }

    #[test]
    #[ignore = "requires outbound network access"]
    fn handshakes_with_a_real_tls_endpoint_and_records_the_twin() {
        let mut twin = DigitalTwin::new();
        let module = TlsHandshakeDiscovery::new(vec![TlsTarget::new("example.com", 443)]);
        let found = module
            .discover(&mut twin)
            .expect("handshake should succeed");
        assert_eq!(found.len(), 1);
        assert_eq!(twin.services.len(), 1);
        let service = twin.services.values().next().expect("one service");
        assert!(service.negotiated_protocol_version.is_some());
        assert!(service.negotiated_cipher_suite.is_some());
    }

    #[test]
    #[ignore = "requires outbound network access"]
    fn repeated_scans_reuse_the_synthetic_network_instead_of_duplicating_it() {
        let mut twin = DigitalTwin::new();
        let module = TlsHandshakeDiscovery::new(vec![TlsTarget::new("example.com", 443)]);
        module
            .discover(&mut twin)
            .expect("first handshake should succeed");
        module
            .discover(&mut twin)
            .expect("second handshake should succeed");

        assert_eq!(twin.organizations.len(), 1);
        assert_eq!(twin.networks.len(), 1);
        assert_eq!(twin.systems.len(), 2);
    }

    #[test]
    #[ignore = "requires outbound network access"]
    fn records_the_full_chain_with_trust_edges() {
        let mut twin = DigitalTwin::new();
        let module = TlsHandshakeDiscovery::new(vec![TlsTarget::new("example.com", 443)]);
        let found = module
            .discover(&mut twin)
            .expect("handshake should succeed");
        let leaf_id = found[0];

        assert!(twin.certificates.len() >= 2);
        let leaf = &twin.certificates[&leaf_id];
        assert!(leaf.service_id.is_some());

        let non_leaf_with_service: usize = twin
            .certificates
            .values()
            .filter(|c| c.meta.id != leaf_id && c.service_id.is_some())
            .count();
        assert_eq!(non_leaf_with_service, 0);
        assert!(twin
            .trust_relationships
            .iter()
            .any(|edge| edge.from == leaf_id));
    }

    #[test]
    #[ignore = "requires outbound network access"]
    fn one_unreachable_target_does_not_sink_a_batch_with_a_reachable_one() {
        let mut twin = DigitalTwin::new();
        let module = TlsHandshakeDiscovery::new(vec![
            TlsTarget::new("example.com", 443),
            TlsTarget::new("127.0.0.1", 1),
        ]);
        let found = module
            .discover(&mut twin)
            .expect("at least one target reachable");
        assert_eq!(found.len(), 1);
    }

    #[test]
    fn all_targets_unreachable_is_an_error() {
        let mut twin = DigitalTwin::new();
        let module = TlsHandshakeDiscovery::new(vec![TlsTarget::new("127.0.0.1", 1)]);
        assert!(module.discover(&mut twin).is_err());
    }
}
