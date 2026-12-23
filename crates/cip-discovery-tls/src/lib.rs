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
//! (with `Chains` trust edges) in the digital twin. Certificates that fail
//! validation are recorded too, with the reason on the service.

mod address;
mod short_rsa;

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use cip_core::{
    Application, CertificateValidation, DigitalTwin, Network, NodeId, NodeMeta, Organization,
    Service, ServiceProtocol, System, TrustKind, TrustRelationship,
};
use cip_discovery_x509::{insert_der_certificate, record_issuer_signatures};
use cip_plugin::{DiscoveryModule, PluginError, PluginInfo, PluginResult, Skipped};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

pub use address::is_public_address;

/// For a whole target, from the first connection to the end of the handshake. Only the
/// name lookup, which the operating system limits, comes on top.
const TARGET_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ADDRESSES: usize = 8;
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
    public_only: bool,
}

impl TlsHandshakeDiscovery {
    pub fn new(targets: Vec<TlsTarget>) -> Self {
        Self {
            targets,
            public_only: false,
        }
    }

    /// Refuses to connect to loopback, private, link-local, and other
    /// non-public addresses. The check is on the resolved address.
    pub fn public_only(mut self) -> Self {
        self.public_only = true;
        self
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
        self.discover_reporting(twin, &mut Vec::new())
    }

    fn discover_reporting(
        &self,
        twin: &mut DigitalTwin,
        skipped: &mut Vec<Skipped>,
    ) -> PluginResult<Vec<NodeId>> {
        let network_id = ensure_scan_network(twin);
        let mut found = Vec::with_capacity(self.targets.len());
        let mut errors = Vec::new();
        for target in &self.targets {
            match discover_one(twin, target, network_id, self.public_only) {
                Ok(id) => found.push(id),
                Err(reason) => errors.push(Skipped {
                    item: format!("{}:{}", target.host, target.port),
                    reason,
                    is_failure: true,
                }),
            }
        }
        record_issuer_signatures(twin);
        // Only fail the batch if every target failed.
        if found.is_empty() && !errors.is_empty() {
            let errors: Vec<String> = errors.iter().map(ToString::to_string).collect();
            return Err(PluginError(errors.join("; ")));
        }
        skipped.append(&mut errors);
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
    public_only: bool,
) -> Result<NodeId, String> {
    let Handshake {
        protocol_version,
        cipher_suite,
        chain_der,
        validation,
    } = handshake(target, public_only)?;

    let (_, application_id) = insert_system_and_application(twin, target, network_id);
    let service_id = insert_service(
        twin,
        target,
        application_id,
        protocol_version,
        cipher_suite,
        validation,
    );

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
    validation: Option<CertificateValidation>,
) -> NodeId {
    let service = Service {
        meta: NodeMeta::new(format!("{}:{}", target.host, target.port)),
        application_id,
        port: Some(target.port),
        protocol: ServiceProtocol::Tls,
        negotiated_protocol_version: Some(protocol_version),
        negotiated_cipher_suite: Some(cipher_suite),
        certificate_validation: validation,
    };
    let service_id = service.meta.id;
    twin.services.insert(service_id, service);
    service_id
}

/// The addresses to try. Callers connect to exactly these, so a second DNS answer
/// cannot bypass the `public_only` check.
fn resolve(target: &TlsTarget, public_only: bool) -> Result<Vec<SocketAddr>, String> {
    let addrs: Vec<SocketAddr> = (target.host.as_str(), target.port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .collect();
    if addrs.is_empty() {
        return Err(format!("could not resolve {}", target.host));
    }
    allowed_addresses(addrs, public_only)
}

fn allowed_addresses(addrs: Vec<SocketAddr>, public_only: bool) -> Result<Vec<SocketAddr>, String> {
    let mut allowed: Vec<SocketAddr> = Vec::new();
    for addr in addrs {
        let is_allowed = !public_only || is_public_address(addr.ip());
        if is_allowed && !allowed.contains(&addr) && allowed.len() < MAX_ADDRESSES {
            allowed.push(addr);
        }
    }
    if allowed.is_empty() {
        return Err("refusing to connect to a non-public address".to_string());
    }
    Ok(allowed)
}

/// Ends reads and writes at a deadline. A timeout of the socket itself starts again with
/// every byte, so a server could go on for ever.
struct DeadlineStream {
    sock: TcpStream,
    deadline: Instant,
}

impl DeadlineStream {
    fn remaining(&self) -> io::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(timed_out());
        }
        Ok(left)
    }
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "the TLS handshake took too long")
}

/// Unix reports an expired socket timeout as `WouldBlock`.
fn name_timeout(err: io::Error) -> io::Error {
    match err.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => timed_out(),
        _ => err,
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.sock.set_read_timeout(Some(self.remaining()?))?;
        self.sock.read(buf).map_err(name_timeout)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.sock.set_write_timeout(Some(self.remaining()?))?;
        self.sock.write(buf).map_err(name_timeout)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sock.flush()
    }
}

struct Handshake {
    protocol_version: String,
    cipher_suite: String,
    /// Leaf first.
    chain_der: Vec<Vec<u8>>,
    validation: Option<CertificateValidation>,
}

/// Validates like a normal client but lets the handshake finish either way, so
/// expired, self-signed, and private-CA certificates can be inventoried. Only
/// safe because the scanner sends no application data, so this must never be
/// used for other connections. The handshake signature is still enforced: the
/// server must hold the key for what it presents, even one that is too short for
/// a normal client (see [`short_rsa`]).
#[derive(Debug)]
struct RecordingVerifier {
    webpki: Arc<WebPkiServerVerifier>,
    outcome: Mutex<Option<CertificateValidation>>,
}

impl RecordingVerifier {
    /// Decides on a signature that `webpki` rejected. A server that proves it
    /// holds a short RSA key is recorded, never as trusted.
    fn accept_short_rsa(
        &self,
        rejected: rustls::Error,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
        tls13: bool,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let Some(bits) =
            short_rsa::verified_key_bits(cert, dss.scheme, message, dss.signature(), tls13)
        else {
            return Err(rejected);
        };
        let problem = format!("{bits}-bit RSA key is shorter than 2048 bits");
        let mut outcome = self.outcome.lock().unwrap_or_else(PoisonError::into_inner);
        let reason = match outcome.take() {
            Some(CertificateValidation::Untrusted(reason)) => format!("{problem}; {reason}"),
            Some(CertificateValidation::Trusted) | None => problem,
        };
        *outcome = Some(CertificateValidation::Untrusted(reason));
        Ok(HandshakeSignatureValid::assertion())
    }
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let result = self.webpki.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        let outcome = match result {
            Ok(_) => CertificateValidation::Trusted,
            Err(e) => CertificateValidation::Untrusted(untrusted_reason(&e)),
        };
        *self.outcome.lock().unwrap_or_else(PoisonError::into_inner) = Some(outcome);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.webpki
            .verify_tls12_signature(message, cert, dss)
            .or_else(|e| self.accept_short_rsa(e, message, cert, dss, false))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.webpki
            .verify_tls13_signature(message, cert, dss)
            .or_else(|e| self.accept_short_rsa(e, message, cert, dss, true))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.webpki.supported_verify_schemes()
    }
}

/// The same text for as long as the problem is the same. The default text for
/// validity errors counts the seconds, which would make each scan look new.
fn untrusted_reason(error: &rustls::Error) -> String {
    use rustls::CertificateError::{ExpiredContext, NotValidYetContext};
    match error {
        rustls::Error::InvalidCertificate(ExpiredContext { not_after, .. }) => {
            format!(
                "certificate expired: not valid after {} (UNIX)",
                not_after.as_secs()
            )
        }
        rustls::Error::InvalidCertificate(NotValidYetContext { not_before, .. }) => {
            format!(
                "certificate not valid yet: not valid before {} (UNIX)",
                not_before.as_secs()
            )
        }
        other => other.to_string(),
    }
}

/// Completes a TLS handshake without sending application data.
fn handshake(target: &TlsTarget, public_only: bool) -> Result<Handshake, String> {
    // Before the lookup, which a name that cannot be used does not need.
    let server_name: ServerName<'static> = target
        .host
        .clone()
        .try_into()
        .map_err(|e| format!("invalid server name '{}': {e:?}", target.host))?;
    let addrs = resolve(target, public_only)?;
    handshake_with_any(&server_name, &addrs, TARGET_TIMEOUT)
}

/// Tries the addresses in turn until a handshake succeeds. None of them can use up the time
/// of the others.
fn handshake_with_any(
    server_name: &ServerName<'static>,
    addrs: &[SocketAddr],
    timeout: Duration,
) -> Result<Handshake, String> {
    let start = Instant::now();
    let mut errors = Vec::new();
    for (tried, addr) in addrs.iter().enumerate() {
        let remaining = timeout.saturating_sub(start.elapsed());
        let left = u32::try_from(addrs.len().saturating_sub(tried)).unwrap_or(u32::MAX);
        // A server that accepted the connection is likely to answer, so it gets more.
        let (to_connect, to_finish) = match left {
            0 | 1 => (remaining, remaining),
            _ => (remaining / left, remaining / 2),
        };
        match handshake_at(server_name, addr, to_connect, to_finish) {
            Ok(done) => return Ok(done),
            Err(e) if addrs.len() == 1 => return Err(e),
            Err(e) => errors.push(format!("{addr}: {e}")),
        }
    }
    Err(errors.join(", "))
}

fn handshake_at(
    server_name: &ServerName<'static>,
    addr: &SocketAddr,
    to_connect: Duration,
    to_finish: Duration,
) -> Result<Handshake, String> {
    let deadline = Instant::now()
        .checked_add(to_finish)
        .ok_or_else(|| "deadline out of range".to_string())?;
    if to_connect.is_zero() {
        return Err(timed_out().to_string());
    }
    let root_store =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let webpki =
        WebPkiServerVerifier::builder_with_provider(Arc::new(root_store), Arc::clone(&provider))
            .build()
            .map_err(|e| e.to_string())?;
    let verifier = Arc::new(RecordingVerifier {
        webpki,
        outcome: Mutex::new(None),
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    let mut conn = rustls::ClientConnection::new(Arc::new(config), server_name.clone())
        .map_err(|e| e.to_string())?;

    let sock = TcpStream::connect_timeout(addr, to_connect).map_err(|e| e.to_string())?;
    let mut sock = DeadlineStream { sock, deadline };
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
    let chain_der = peer_certs.iter().map(|c| c.to_vec()).collect();
    let validation = verifier
        .outcome
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();

    Ok(Handshake {
        protocol_version: format!("{protocol_version:?}"),
        cipher_suite: format!("{:?}", cipher_suite.suite()),
        chain_der,
        validation,
    })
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

    /// Serves the strong certificate on loopback for one handshake and returns the port.
    fn serve_once(key: rustls::pki_types::PrivateKeyDer<'static>) -> u16 {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let signing_key = provider.key_provider.load_private_key(key).unwrap();
        serve_certificate("strong", signing_key, rustls::ALL_VERSIONS)
    }

    fn serve_certificate(
        name: &str,
        signing_key: Arc<dyn rustls::sign::SigningKey>,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> u16 {
        use rustls::pki_types::pem::PemObject;
        let cert = CertificateDer::from_pem_file(format!("../../testdata/{name}.pem")).unwrap();
        // Built by hand so a key that does not match the certificate can be served.
        let certified = rustls::sign::CertifiedKey::new(vec![cert], signing_key);
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut conn = rustls::ServerConnection::new(Arc::new(config)).unwrap();
            let _ = conn.complete_io(&mut sock);
        });
        port
    }

    /// Signs like an old server: rustls itself refuses RSA keys below 2048 bits.
    #[derive(Debug, Clone)]
    struct RsaServerKey {
        key: rsa::PrivateKey,
        scheme: SignatureScheme,
    }

    impl RsaServerKey {
        fn weak() -> Arc<dyn rustls::sign::SigningKey> {
            use rsa::pkcs8::DecodePrivateKey;
            let key = rsa::PrivateKey::read_pkcs8_pem_file("../../testdata/weak.key");
            Self::signing_with(key.unwrap())
        }

        fn signing_with(key: rsa::PrivateKey) -> Arc<dyn rustls::sign::SigningKey> {
            Arc::new(Self {
                key,
                scheme: SignatureScheme::RSA_PSS_SHA256,
            })
        }
    }

    impl rustls::sign::SigningKey for RsaServerKey {
        fn choose_scheme(
            &self,
            offered: &[SignatureScheme],
        ) -> Option<Box<dyn rustls::sign::Signer>> {
            // PKCS #1 is only offered to servers that negotiated TLS 1.2.
            [
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PSS_SHA256,
            ]
            .into_iter()
            .find(|scheme| offered.contains(scheme))
            .map(|scheme| {
                let key = self.key.clone();
                Box::new(Self { key, scheme }) as Box<dyn rustls::sign::Signer>
            })
        }
        fn algorithm(&self) -> rustls::SignatureAlgorithm {
            rustls::SignatureAlgorithm::RSA
        }
    }

    impl rustls::sign::Signer for RsaServerKey {
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
            use sha2::{Digest, Sha256};
            let digest = Sha256::digest(message);
            let mut rng = rand::rng();
            let signature = if self.scheme == SignatureScheme::RSA_PSS_SHA256 {
                self.key
                    .sign_with_rng(&mut rng, rsa::Pss::<Sha256>::new(), &digest)
            } else {
                self.key.sign(rsa::Pkcs1v15Sign::new::<Sha256>(), &digest)
            };
            Ok(signature.unwrap())
        }
        fn scheme(&self) -> SignatureScheme {
            self.scheme
        }
    }

    #[test]
    fn servers_with_short_rsa_keys_are_recorded_as_untrusted() {
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let port = serve_certificate("weak", RsaServerKey::weak(), &[version]);
            let mut twin = DigitalTwin::new();
            TlsHandshakeDiscovery::new(vec![TlsTarget::new("127.0.0.1", port)])
                .discover(&mut twin)
                .unwrap_or_else(|e| panic!("{version:?}: {}", e.0));
            assert_eq!(twin.keys.values().next().unwrap().size_bits, Some(1024));
            let service = twin.services.values().next().unwrap();
            let Some(CertificateValidation::Untrusted(reason)) = &service.certificate_validation
            else {
                panic!("{:?}", service.certificate_validation);
            };
            assert!(reason.contains("1024-bit RSA key"), "{reason}");
        }
    }

    #[test]
    fn short_rsa_keys_still_have_to_sign_the_handshake() {
        let other = rsa::PrivateKey::new(&mut rand::rng(), 1024).unwrap();
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let port = serve_certificate(
                "weak",
                RsaServerKey::signing_with(other.clone()),
                &[version],
            );
            let mut twin = DigitalTwin::new();
            assert!(
                TlsHandshakeDiscovery::new(vec![TlsTarget::new("127.0.0.1", port)])
                    .discover(&mut twin)
                    .is_err()
            );
            assert!(twin.certificates.is_empty());
        }
    }

    #[test]
    fn validity_errors_read_the_same_in_every_scan() {
        let at = |now| {
            untrusted_reason(&rustls::Error::InvalidCertificate(
                rustls::CertificateError::ExpiredContext {
                    time: UnixTime::since_unix_epoch(Duration::from_secs(now)),
                    not_after: UnixTime::since_unix_epoch(Duration::from_secs(5)),
                },
            ))
        };
        assert_eq!(at(10), at(20));
        assert!(at(10).contains("expired"));
    }

    #[test]
    fn self_signed_certificate_is_recorded_as_untrusted() {
        use rustls::pki_types::{pem::PemObject, PrivateKeyDer};
        let port = serve_once(PrivateKeyDer::from_pem_file("../../testdata/strong.key").unwrap());
        let mut twin = DigitalTwin::new();
        let found = TlsHandshakeDiscovery::new(vec![TlsTarget::new("127.0.0.1", port)])
            .discover(&mut twin)
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(twin.certificates.len(), 1);
        let service = twin.services.values().next().unwrap();
        assert!(service.negotiated_cipher_suite.is_some());
        assert!(
            matches!(
                service.certificate_validation,
                Some(CertificateValidation::Untrusted(_))
            ),
            "{:?}",
            service.certificate_validation
        );
    }

    #[test]
    fn certificate_without_its_private_key_is_not_recorded() {
        // An Ed25519 key in PKCS#8 form, unrelated to the served certificate.
        let mut key = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        key.extend([7u8; 32]);
        let port = serve_once(rustls::pki_types::PrivatePkcs8KeyDer::from(key).into());
        let mut twin = DigitalTwin::new();
        assert!(
            TlsHandshakeDiscovery::new(vec![TlsTarget::new("127.0.0.1", port)])
                .discover(&mut twin)
                .is_err()
        );
        assert!(twin.certificates.is_empty());
    }

    #[test]
    fn public_only_never_connects_to_internal_addresses() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        for host in ["127.0.0.1", "localhost", "::ffff:127.0.0.1"] {
            let err = TlsHandshakeDiscovery::new(vec![TlsTarget::new(host, port)])
                .public_only()
                .discover(&mut DigitalTwin::new())
                .unwrap_err();
            assert!(err.0.contains("non-public"), "{host}: {}", err.0);
        }
        assert!(listener.accept().is_err(), "a connection was made");
    }

    #[test]
    fn a_server_that_sends_a_byte_now_and_then_does_not_hold_the_scan() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            // The start of a long handshake record, whose content never ends.
            let _ = sock.write_all(&[0x16, 3, 3, 0x40, 0]);
            for _ in 0..200 {
                if sock.write_all(&[2]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let start = Instant::now();
        let name = ServerName::try_from("127.0.0.1").unwrap();
        let result = handshake_with_any(&name, &[addr], Duration::from_millis(500));
        let error = result.err().unwrap();
        assert!(error.contains("took too long"), "{error}");
        assert!(start.elapsed() < Duration::from_secs(5));
        server.join().unwrap();
    }

    #[test]
    fn the_next_address_is_tried_when_one_does_not_work() {
        use rustls::pki_types::{pem::PemObject, PrivateKeyDer};
        // Nobody listens on the first, and the second never answers.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let refusing = closed.local_addr().unwrap();
        drop(closed);
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let key = PrivateKeyDer::from_pem_file("../../testdata/strong.key").unwrap();
        let good = SocketAddr::from(([127, 0, 0, 1], serve_once(key)));
        let addrs = [refusing, silent.local_addr().unwrap(), good];
        let name = ServerName::try_from("127.0.0.1").unwrap();
        let done = handshake_with_any(&name, &addrs, Duration::from_secs(8));
        assert_eq!(done.unwrap().chain_der.len(), 1);

        let result = handshake_with_any(&name, &addrs[..2], Duration::from_secs(4));
        let error = result.err().unwrap();
        for addr in &addrs[..2] {
            assert!(error.contains(&addr.to_string()), "{error}");
        }
    }

    #[test]
    fn every_resolved_address_is_checked() {
        let addr = |ip: &str| SocketAddr::new(ip.parse().unwrap(), 443);
        let mixed = ["10.0.0.1", "8.8.8.8", "::1", "169.254.169.254", "1.1.1.1"];
        let mixed: Vec<_> = mixed.into_iter().map(addr).collect();
        assert_eq!(
            allowed_addresses(mixed.clone(), true).unwrap(),
            [addr("8.8.8.8"), addr("1.1.1.1")]
        );
        assert_eq!(allowed_addresses(mixed.clone(), false).unwrap(), mixed);
        assert!(allowed_addresses(vec![addr("127.0.0.1")], true).is_err());
        let many = (0..50).map(|i| addr(&format!("8.8.8.{i}"))).collect();
        assert_eq!(allowed_addresses(many, true).unwrap().len(), MAX_ADDRESSES);
    }

    #[test]
    fn a_failed_target_is_reported_when_others_succeed() {
        use rustls::pki_types::{pem::PemObject, PrivateKeyDer};
        let port = serve_once(PrivateKeyDer::from_pem_file("../../testdata/strong.key").unwrap());
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let refusing = closed.local_addr().unwrap().port();
        drop(closed);
        let targets = [port, refusing].map(|port| TlsTarget::new("127.0.0.1", port));
        let mut skipped = Vec::new();
        let found = TlsHandshakeDiscovery::new(targets.to_vec())
            .discover_reporting(&mut DigitalTwin::new(), &mut skipped)
            .unwrap();
        assert_eq!((found.len(), skipped.len()), (1, 1));
        assert_eq!(skipped[0].item, format!("127.0.0.1:{refusing}"));
        assert!(skipped[0].is_failure);
    }

    #[test]
    fn all_targets_unreachable_is_an_error() {
        let mut twin = DigitalTwin::new();
        let module = TlsHandshakeDiscovery::new(vec![TlsTarget::new("127.0.0.1", 1)]);
        assert!(module.discover(&mut twin).is_err());
    }
}
