#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Discovers X.509 certificates from local files or directory trees and
//! records each as `Certificate`, `Key`, and `Algorithm` nodes in the
//! digital twin.

mod issuer;

use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use cip_core::{
    Algorithm, AlgorithmFamily, Certificate, DigitalTwin, Key, NodeId, NodeMeta, TrustKind,
    TrustRelationship, X509Details,
};
use cip_plugin::{DiscoveryModule, PluginError, PluginInfo, PluginResult, Skipped};
use sha2::{Digest, Sha256};
use x509_parser::asn1_rs::Oid;
use x509_parser::extensions::GeneralName;
use x509_parser::pem::Pem;
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

pub use issuer::{can_check_signature, record_issuer_signatures, IssuerCheck, IssuerIndex};

const MAX_DIRS_VISITED: usize = 10_000;
const MAX_FILES_FOUND: usize = 100_000;
const MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;
const CERT_EXTENSIONS: &[&str] = &["pem", "crt", "cer", "der"];

pub struct X509FileDiscovery {
    paths: Vec<PathBuf>,
}

impl X509FileDiscovery {
    pub fn new(paths: Vec<PathBuf>) -> Self {
        Self { paths }
    }
}

impl PluginInfo for X509FileDiscovery {
    fn name(&self) -> &str {
        "x509-file-discovery"
    }
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
}

impl DiscoveryModule for X509FileDiscovery {
    fn discover(&self, twin: &mut DigitalTwin) -> PluginResult<Vec<NodeId>> {
        let mut found = Vec::with_capacity(self.paths.len());
        for path in &self.paths {
            let ids = discover_file(twin, path)
                .map_err(|e| PluginError(format!("{}: {e}", path.display())))?;
            for &id in &ids {
                debug_assert!(
                    twin.certificates.contains_key(&id),
                    "discover_file must insert every certificate it returns"
                );
            }
            found.extend(ids);
        }
        Ok(found)
    }
}

/// Most paths, or TLS targets, accepted in one scan.
pub const MAX_SCAN_ITEMS: usize = 256;

pub fn check_item_count(count: usize, what: &str) -> Result<(), String> {
    if count > MAX_SCAN_ITEMS {
        return Err(format!("too many {what}: {count} (limit {MAX_SCAN_ITEMS})"));
    }
    Ok(())
}

/// Directories a scan may read from. Paths are compared after resolving `..`
/// and symbolic links. The default allows nothing.
#[derive(Debug, Clone, Default)]
pub struct ScanRoots(Vec<PathBuf>);

impl ScanRoots {
    pub fn new<P: AsRef<Path>>(roots: &[P]) -> Result<Self, String> {
        roots
            .iter()
            .map(|root| {
                let root = root.as_ref();
                fs::canonicalize(root).map_err(|e| format!("{}: {e}", root.display()))
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// Reads `CIP_SCAN_ROOTS` (separated like `PATH`). If it is unset, a process
    /// that is `local_only` may scan its working directory, and any other
    /// process may not scan paths at all.
    pub fn from_env(local_only: bool) -> Result<Self, String> {
        Self::from_setting(std::env::var_os("CIP_SCAN_ROOTS"), local_only)
    }

    fn from_setting(configured: Option<OsString>, local_only: bool) -> Result<Self, String> {
        let roots: Vec<PathBuf> = match configured.filter(|v| !v.is_empty()) {
            Some(raw) => std::env::split_paths(&raw).collect(),
            None if local_only => vec![std::env::current_dir().map_err(|e| e.to_string())?],
            None => Vec::new(),
        };
        Self::new(&roots).map_err(|e| format!("CIP_SCAN_ROOTS: {e}"))
    }

    /// Checks a whole request: how many paths it has, and where each one leads.
    pub fn check<P: AsRef<Path>>(&self, paths: &[P]) -> Result<(), String> {
        check_item_count(paths.len(), "paths")?;
        for path in paths {
            self.resolve(path.as_ref())?;
        }
        Ok(())
    }

    /// Returns the resolved form of `path` if it is inside a root. Missing and
    /// outside paths give the same error, so callers cannot probe for files.
    pub fn resolve(&self, path: &Path) -> Result<PathBuf, String> {
        // Resolving a network path would contact the host it names.
        let network_ok = !is_network_path(path) || self.0.iter().any(|r| is_network_path(r));
        network_ok
            .then(|| fs::canonicalize(path).ok())
            .flatten()
            .filter(|resolved| self.0.iter().any(|root| resolved.starts_with(root)))
            .ok_or_else(|| {
                format!(
                    "{}: not found inside an allowed scan directory (CIP_SCAN_ROOTS)",
                    path.display()
                )
            })
    }
}

fn is_network_path(path: &Path) -> bool {
    use std::path::{Component, Prefix};
    matches!(
        path.components().next(),
        Some(Component::Prefix(p))
            if !matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    )
}

/// Discovers X.509 certificates from a mixed list of file and directory paths.
pub struct X509PathDiscovery {
    paths: Vec<PathBuf>,
    roots: Option<ScanRoots>,
}

impl X509PathDiscovery {
    pub fn new(paths: Vec<PathBuf>) -> Self {
        Self { paths, roots: None }
    }

    /// Fails on requested paths outside `roots`, and skips links that lead out
    /// of them while walking directories.
    pub fn within(mut self, roots: ScanRoots) -> Self {
        self.roots = Some(roots);
        self
    }
}

impl PluginInfo for X509PathDiscovery {
    fn name(&self) -> &str {
        "x509-path-discovery"
    }
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
}

/// Named files must be certificates. In directories, what is none or cannot be read is
/// skipped, so that one such file does not hide all others.
impl DiscoveryModule for X509PathDiscovery {
    fn discover(&self, twin: &mut DigitalTwin) -> PluginResult<Vec<NodeId>> {
        self.discover_reporting(twin, &mut Vec::new())
    }

    fn discover_reporting(
        &self,
        twin: &mut DigitalTwin,
        skipped: &mut Vec<Skipped>,
    ) -> PluginResult<Vec<NodeId>> {
        let mut files = Vec::new();
        let mut found = Vec::new();
        for path in &self.paths {
            let path = match &self.roots {
                Some(roots) => roots.resolve(path).map_err(PluginError)?,
                None => path.clone(),
            };
            if path.is_dir() {
                let ids = discover_directory(twin, &path, self.roots.as_ref(), skipped);
                found.extend(ids.map_err(PluginError)?);
            } else {
                files.push(path);
            }
        }
        if !files.is_empty() {
            found.extend(X509FileDiscovery::new(files).discover(twin)?);
        }
        record_issuer_signatures(twin);
        Ok(found)
    }
}

/// Parses a single DER-encoded X.509 certificate and inserts its `Algorithm`,
/// `Key`, and `Certificate` nodes into `twin`.
pub fn insert_der_certificate(
    twin: &mut DigitalTwin,
    der: &[u8],
    service_id: Option<NodeId>,
) -> Result<NodeId, String> {
    let (_, cert) = parse_x509_certificate(der).map_err(|e| e.to_string())?;

    let key_algorithm = build_key_algorithm(&cert);
    let sig_algorithm = build_signature_algorithm(&cert);
    let key = build_key(&cert, &key_algorithm);

    let key_algorithm_id = key_algorithm.meta.id;
    let sig_algorithm_id = sig_algorithm.meta.id;
    let key_id = key.meta.id;

    let subject = escape_control(&cert.subject().to_string());
    let certificate = Certificate {
        meta: NodeMeta::new(subject.clone()),
        service_id,
        subject,
        issuer: escape_control(&cert.issuer().to_string()),
        not_before: asn1_time_to_system_time(cert.validity().not_before),
        not_after: asn1_time_to_system_time(cert.validity().not_after),
        key_id: Some(key_id),
        signature_algorithm_id: Some(sig_algorithm_id),
        x509: x509_details(&cert, der),
    };
    let certificate_id = certificate.meta.id;

    twin.algorithms.insert(key_algorithm_id, key_algorithm);
    twin.algorithms.insert(sig_algorithm_id, sig_algorithm);
    twin.keys.insert(key_id, key);
    twin.certificates.insert(certificate_id, certificate);

    Ok(certificate_id)
}

/// The modulus and exponent of an RSA certificate, big-endian.
pub fn rsa_public_key(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (_, cert) = parse_x509_certificate(der).ok()?;
    match cert.public_key().parsed().ok()? {
        PublicKey::RSA(key) => Some((key.modulus.to_vec(), key.exponent.to_vec())),
        _ => None,
    }
}

fn x509_details(cert: &X509Certificate<'_>, der: &[u8]) -> X509Details {
    let subject_alt_names = match cert.subject_alternative_name() {
        Ok(Some(names)) => names.value.general_names.iter().map(name_text).collect(),
        Ok(None) | Err(_) => Vec::new(),
    };
    X509Details {
        fingerprint_sha256: Some(to_hex(&Sha256::digest(der))),
        serial: Some(to_hex(cert.raw_serial())),
        subject_alt_names,
        is_ca: cert.is_ca(),
        der: der.to_vec(),
        ..X509Details::default()
    }
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn name_text(name: &GeneralName<'_>) -> String {
    let text = match name {
        GeneralName::DNSName(dns) => format!("DNS:{dns}"),
        GeneralName::RFC822Name(email) => format!("email:{email}"),
        GeneralName::URI(uri) => format!("URI:{uri}"),
        GeneralName::IPAddress(bytes) => {
            if let Ok(v4) = <[u8; 4]>::try_from(*bytes) {
                format!("IP:{}", std::net::Ipv4Addr::from(v4))
            } else if let Ok(v6) = <[u8; 16]>::try_from(*bytes) {
                format!("IP:{}", std::net::Ipv6Addr::from(v6))
            } else {
                format!("IP:{}", to_hex(bytes))
            }
        }
        other => other.to_string(),
    };
    escape_control(&text)
}

/// The names come from the certificate, and PostgreSQL cannot store NUL.
fn escape_control(text: &str) -> String {
    text.chars()
        .flat_map(|c| {
            let escape = c.is_control();
            c.escape_default()
                .filter(move |_| escape)
                .chain((!escape).then_some(c))
        })
        .collect()
}

fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    fs::File::open(path)
        .and_then(|file| file.take(MAX_FILE_BYTES + 1).read_to_end(&mut raw))
        .map_err(|e| e.to_string())?;
    if raw.len() as u64 > MAX_FILE_BYTES {
        return Err(format!("file is larger than {MAX_FILE_BYTES} bytes"));
    }
    Ok(raw)
}

fn discover_file(twin: &mut DigitalTwin, path: &Path) -> Result<Vec<NodeId>, String> {
    let der_blocks = extract_der_blocks(&read_file(path)?)?;
    let mut ids = Vec::with_capacity(der_blocks.len());
    for der in &der_blocks {
        ids.push(insert_der_certificate(twin, der, None)?);
    }
    link_adjacent_issuers(twin, &ids);
    Ok(ids)
}

fn discover_directory(
    twin: &mut DigitalTwin,
    root: &Path,
    roots: Option<&ScanRoots>,
    skipped: &mut Vec<Skipped>,
) -> Result<Vec<NodeId>, String> {
    let mut found = Vec::new();
    for path in collect_cert_paths(root, roots, skipped)? {
        let ids = match read_file(&path) {
            Ok(raw) => discover_readable(twin, &raw).unwrap_or_else(|(ids, reason, is_failure)| {
                skipped.push(skip(&path, reason, is_failure));
                ids
            }),
            Err(reason) => {
                skipped.push(skip(&path, reason, true));
                Vec::new()
            }
        };
        link_adjacent_issuers(twin, &ids);
        found.extend(ids);
    }
    Ok(found)
}

fn skip(path: &Path, reason: String, is_failure: bool) -> Skipped {
    Skipped {
        item: path.display().to_string(),
        reason,
        is_failure,
    }
}

/// Inserts every certificate that can be read. On error it also returns these, the
/// reason, and whether a certificate is missing. Keys and requests often have the same
/// extension, or are in the same file, and nothing is wrong with that.
fn discover_readable(
    twin: &mut DigitalTwin,
    raw: &[u8],
) -> Result<Vec<NodeId>, (Vec<NodeId>, String, bool)> {
    if !has_marker(raw, PEM_MARKER) {
        return match insert_der_certificate(twin, raw, None) {
            Ok(id) => Ok(vec![id]),
            Err(e) => Err((Vec::new(), format!("not a certificate: {e}"), false)),
        };
    }
    let expected: usize = CERT_LABELS
        .iter()
        .map(|label| count_markers(raw, format!("-----BEGIN {label}-----").as_bytes()))
        .sum();
    let mut ids = Vec::new();
    let mut problem = None;
    for item in Pem::iter_from_buffer(raw) {
        let inserted = match item {
            Ok(pem) if is_cert_label(&pem.label) => {
                insert_der_certificate(twin, &pem.contents, None)
            }
            Ok(_) => continue,
            Err(e) => Err(format!("{e:?}")),
        };
        match inserted {
            Ok(id) => ids.push(id),
            Err(e) => problem = problem.or(Some(e)),
        }
    }
    if ids.len() < expected {
        let missing = expected - ids.len();
        let problem = problem.unwrap_or_else(|| "incomplete block".to_string());
        let reason = format!("{missing} of {expected} certificates cannot be read: {problem}");
        return Err((ids, reason, true));
    }
    if ids.is_empty() {
        return Err((ids, NO_CERT_BLOCKS.to_string(), false));
    }
    Ok(ids)
}

fn link_adjacent_issuers(twin: &mut DigitalTwin, ids: &[NodeId]) {
    for pair in ids.windows(2) {
        let [child_id, parent_id] = pair else {
            continue;
        };
        let (Some(child), Some(parent)) = (
            twin.certificates.get(child_id),
            twin.certificates.get(parent_id),
        ) else {
            continue;
        };
        if child
            .issuer
            .trim()
            .eq_ignore_ascii_case(parent.subject.trim())
        {
            twin.trust_relationships.push(TrustRelationship {
                from: *child_id,
                to: *parent_id,
                kind: TrustKind::Chains,
            });
        }
    }
}

const PEM_MARKER: &[u8] = b"-----BEGIN";
const CERT_LABELS: [&str; 2] = ["CERTIFICATE", "X509 CERTIFICATE"];
const NO_CERT_BLOCKS: &str = "PEM file contains no CERTIFICATE blocks";

fn has_marker(raw: &[u8], marker: &[u8]) -> bool {
    raw.windows(marker.len()).any(|w| w == marker)
}

fn count_markers(raw: &[u8], marker: &[u8]) -> usize {
    raw.windows(marker.len()).filter(|w| *w == marker).count()
}

fn is_cert_label(label: &str) -> bool {
    CERT_LABELS.iter().any(|l| label.eq_ignore_ascii_case(l))
}

fn extract_der_blocks(raw: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if has_marker(raw, PEM_MARKER) {
        let mut blocks = Vec::new();
        for item in Pem::iter_from_buffer(raw) {
            let pem = item.map_err(|e| format!("{e:?}"))?;
            if is_cert_label(&pem.label) {
                blocks.push(pem.contents);
            }
        }
        if blocks.is_empty() {
            return Err(NO_CERT_BLOCKS.to_string());
        }
        Ok(blocks)
    } else {
        Ok(vec![raw.to_vec()])
    }
}

/// The names that `oid_registry` lacks, by the last number under `sigAlgs`
/// (2.16.840.1.101.3.4.3), as listed by NIST's Computer Security Objects Register. Falcon
/// has no identifier there yet.
const NIST_SIGNATURES: &[(&str, &str)] = &[
    ("1", "dsa-with-sha224"),
    ("2", "dsa-with-sha256"),
    ("3", "dsa-with-sha384"),
    ("4", "dsa-with-sha512"),
    ("5", "dsa-with-sha3-224"),
    ("6", "dsa-with-sha3-256"),
    ("7", "dsa-with-sha3-384"),
    ("8", "dsa-with-sha3-512"),
    ("9", "ecdsa-with-sha3-224"),
    ("10", "ecdsa-with-sha3-256"),
    ("11", "ecdsa-with-sha3-384"),
    ("12", "ecdsa-with-sha3-512"),
    ("13", "rsassa-pkcs1-v1-5-with-sha3-224"),
    ("14", "rsassa-pkcs1-v1-5-with-sha3-256"),
    ("15", "rsassa-pkcs1-v1-5-with-sha3-384"),
    ("16", "rsassa-pkcs1-v1-5-with-sha3-512"),
    ("17", "ML-DSA-44"),
    ("18", "ML-DSA-65"),
    ("19", "ML-DSA-87"),
    ("20", "SLH-DSA-SHA2-128s"),
    ("21", "SLH-DSA-SHA2-128f"),
    ("22", "SLH-DSA-SHA2-192s"),
    ("23", "SLH-DSA-SHA2-192f"),
    ("24", "SLH-DSA-SHA2-256s"),
    ("25", "SLH-DSA-SHA2-256f"),
    ("26", "SLH-DSA-SHAKE-128s"),
    ("27", "SLH-DSA-SHAKE-128f"),
    ("28", "SLH-DSA-SHAKE-192s"),
    ("29", "SLH-DSA-SHAKE-192f"),
    ("30", "SLH-DSA-SHAKE-256s"),
    ("31", "SLH-DSA-SHAKE-256f"),
    ("32", "HashML-DSA-44-with-SHA512"),
    ("33", "HashML-DSA-65-with-SHA512"),
    ("34", "HashML-DSA-87-with-SHA512"),
    ("35", "HashSLH-DSA-SHA2-128s-with-SHA256"),
    ("36", "HashSLH-DSA-SHA2-128f-with-SHA256"),
    ("37", "HashSLH-DSA-SHA2-192s-with-SHA512"),
    ("38", "HashSLH-DSA-SHA2-192f-with-SHA512"),
    ("39", "HashSLH-DSA-SHA2-256s-with-SHA512"),
    ("40", "HashSLH-DSA-SHA2-256f-with-SHA512"),
    ("41", "HashSLH-DSA-SHAKE-128s-with-SHAKE128"),
    ("42", "HashSLH-DSA-SHAKE-128f-with-SHAKE128"),
    ("43", "HashSLH-DSA-SHAKE-192s-with-SHAKE256"),
    ("44", "HashSLH-DSA-SHAKE-192f-with-SHAKE256"),
    ("45", "HashSLH-DSA-SHAKE-256s-with-SHAKE256"),
    ("46", "HashSLH-DSA-SHAKE-256f-with-SHAKE256"),
];

/// The name of an algorithm, or its object identifier if it has none here.
fn algorithm_name(oid: &Oid<'_>) -> String {
    if let Ok(name) = oid2sn(oid, oid_registry()) {
        return name.to_string();
    }
    let dotted = oid.to_id_string();
    let name = match dotted.as_str() {
        // RFC 3279.
        "1.2.840.10045.4.1" => Some("ecdsa-with-SHA1"),
        // `kems` in the same register.
        "2.16.840.1.101.3.4.4.1" => Some("ML-KEM-512"),
        "2.16.840.1.101.3.4.4.2" => Some("ML-KEM-768"),
        "2.16.840.1.101.3.4.4.3" => Some("ML-KEM-1024"),
        _ => dotted
            .strip_prefix("2.16.840.1.101.3.4.3.")
            .and_then(|last| NIST_SIGNATURES.iter().find(|(number, _)| *number == last))
            .map(|(_, name)| *name),
    };
    name.map_or(dotted, str::to_string)
}

fn classify_key_algorithm_family(name: &str) -> AlgorithmFamily {
    let lower = name.to_lowercase();
    if lower.contains("x25519")
        || lower.contains("x448")
        || lower.contains("dh")
        || lower.contains("ml-kem")
        || lower.contains("mlkem")
        || lower.contains("kyber")
    {
        AlgorithmFamily::KeyExchange
    } else {
        AlgorithmFamily::Signature
    }
}

fn build_key_algorithm(cert: &X509Certificate<'_>) -> Algorithm {
    let name = algorithm_name(&cert.public_key().algorithm.algorithm);
    Algorithm {
        meta: NodeMeta::new(name.clone()),
        family: classify_key_algorithm_family(&name),
        post_quantum: is_post_quantum(&name),
    }
}

fn build_signature_algorithm(cert: &X509Certificate<'_>) -> Algorithm {
    let name = algorithm_name(&cert.signature_algorithm.algorithm);
    Algorithm {
        meta: NodeMeta::new(name.clone()),
        family: AlgorithmFamily::Signature,
        post_quantum: is_post_quantum(&name),
    }
}

fn build_key(cert: &X509Certificate<'_>, key_algorithm: &Algorithm) -> Key {
    let parsed_bits = match cert.public_key().parsed() {
        Ok(PublicKey::RSA(k)) => Some(k.key_size() as u32),
        Ok(PublicKey::EC(k)) => Some(k.key_size() as u32),
        Ok(PublicKey::DSA(k)) => Some((k.len() * 8) as u32),
        Ok(_) | Err(_) => infer_fixed_key_bits(&key_algorithm.meta.label),
    };
    Key {
        meta: NodeMeta::new(format!("{} key", key_algorithm.meta.label)),
        algorithm_id: key_algorithm.meta.id,
        size_bits: parsed_bits.filter(|&b| b > 0),
    }
}

fn infer_fixed_key_bits(algo_name: &str) -> Option<u32> {
    let lower = algo_name.to_lowercase();
    if lower.contains("ed25519") || lower.contains("x25519") {
        Some(256)
    } else if lower.contains("ed448") || lower.contains("x448") {
        Some(448)
    } else {
        None
    }
}

fn asn1_time_to_system_time(t: ASN1Time) -> SystemTime {
    timestamp_to_system_time(t.timestamp())
}

fn timestamp_to_system_time(ts: i64) -> SystemTime {
    if ts >= 0 {
        SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_secs(ts as u64))
            .unwrap_or(SystemTime::UNIX_EPOCH)
    } else {
        SystemTime::UNIX_EPOCH
            .checked_sub(Duration::from_secs(ts.unsigned_abs()))
            .unwrap_or(SystemTime::UNIX_EPOCH)
    }
}

fn is_post_quantum(algorithm_name: &str) -> bool {
    let lower = algorithm_name.to_lowercase();
    [
        "kyber",
        "ml-kem",
        "mlkem",
        "ml-dsa",
        "mldsa",
        "dilithium",
        "slh-dsa",
        "slhdsa",
        "sphincs",
        "falcon",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

/// Walks a directory tree for files with a certificate-like extension.
pub struct X509DirectoryDiscovery {
    root: PathBuf,
}

impl X509DirectoryDiscovery {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }
}

impl PluginInfo for X509DirectoryDiscovery {
    fn name(&self) -> &str {
        "x509-directory-discovery"
    }
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
}

impl DiscoveryModule for X509DirectoryDiscovery {
    fn discover(&self, twin: &mut DigitalTwin) -> PluginResult<Vec<NodeId>> {
        self.discover_reporting(twin, &mut Vec::new())
    }

    fn discover_reporting(
        &self,
        twin: &mut DigitalTwin,
        skipped: &mut Vec<Skipped>,
    ) -> PluginResult<Vec<NodeId>> {
        discover_directory(twin, &self.root, None, skipped).map_err(PluginError)
    }
}

/// Iterative breadth-first walk bounded by [`MAX_DIRS_VISITED`] and [`MAX_FILES_FOUND`].
/// Only `root` itself has to be readable.
fn collect_cert_paths(
    root: &Path,
    roots: Option<&ScanRoots>,
    skipped: &mut Vec<Skipped>,
) -> Result<Vec<PathBuf>, String> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    let mut dirs_visited = 0usize;

    while let Some(dir) = pending.pop() {
        dirs_visited += 1;
        if dirs_visited > MAX_DIRS_VISITED {
            return Err(format!(
                "directory walk exceeded {MAX_DIRS_VISITED} directories"
            ));
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if dirs_visited == 1 => return Err(format!("{}: {e}", dir.display())),
            Err(e) => {
                skipped.push(skip(&dir, e.to_string(), true));
                continue;
            }
        };
        for entry in entries {
            let path = match entry {
                Ok(entry) => entry.path(),
                Err(e) => {
                    skipped.push(skip(&dir, e.to_string(), true));
                    // The same error may come again and again.
                    break;
                }
            };
            if roots.is_some_and(|r| r.resolve(&path).is_err()) {
                if has_cert_extension(&path) {
                    let reason = "a broken link, or one out of the allowed scan directories";
                    skipped.push(skip(&path, reason.to_string(), false));
                }
                continue;
            }
            if path.is_dir() {
                pending.push(path);
            } else if has_cert_extension(&path) {
                if found.len() >= MAX_FILES_FOUND {
                    return Err(format!("directory walk exceeded {MAX_FILES_FOUND} files"));
                }
                found.push(path);
            }
        }
    }
    Ok(found)
}

fn has_cert_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| CERT_EXTENSIONS.contains(&ext.to_lowercase().as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cip-x509-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_directory_scan_skips_and_reports_what_it_cannot_use() {
        let dir = scratch_dir("skip");
        let weak = fs::read_to_string("../../testdata/weak.pem").unwrap();
        let strong = fs::read_to_string("../../testdata/strong.pem").unwrap();
        let key = fs::read_to_string("../../testdata/weak.key").unwrap();
        // Its headers are no base64, but it is no certificate either.
        let old_key = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nAAAA\n\
                       -----END RSA PRIVATE KEY-----\n";
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("sub").join("good.pem"), &weak).unwrap();
        fs::write(dir.join("with-key.pem"), format!("{old_key}{strong}")).unwrap();
        fs::write(dir.join("key.pem"), &key).unwrap();
        fs::write(dir.join("notes.crt"), "not a certificate").unwrap();
        fs::write(dir.join("empty.der"), "").unwrap();
        let broken = strong.replacen("MII", "!!!", 1);
        assert_ne!(broken, strong);
        fs::write(dir.join("partly.pem"), format!("{broken}{weak}")).unwrap();
        fs::write(dir.join("cut.pem"), &weak[..weak.len() / 2]).unwrap();
        fs::File::create(dir.join("large.cer"))
            .unwrap()
            .set_len(MAX_FILE_BYTES + 1)
            .unwrap();

        let modules: [Box<dyn DiscoveryModule>; 2] = [
            Box::new(X509PathDiscovery::new(vec![dir.clone()])),
            Box::new(X509DirectoryDiscovery::new(dir.clone())),
        ];
        for module in modules {
            let mut twin = DigitalTwin::new();
            let mut skipped = Vec::new();
            let found = module.discover_reporting(&mut twin, &mut skipped).unwrap();
            assert_eq!(found.len(), 3);
            assert_eq!(twin.certificates.len(), 3);
            let mut names: Vec<_> = skipped
                .iter()
                .map(|s| {
                    let name = Path::new(&s.item).file_name().unwrap().to_str().unwrap();
                    (name, s.is_failure)
                })
                .collect();
            names.sort_unstable();
            let expected = [
                ("cut.pem", true),
                ("empty.der", false),
                ("key.pem", false),
                ("large.cer", true),
                ("notes.crt", false),
                ("partly.pem", true),
            ];
            assert_eq!(names, expected, "{skipped:?}");
        }

        // Whoever names a file wants that one.
        for name in ["key.pem", "notes.crt", "partly.pem", "cut.pem", "gone.pem"] {
            let module = X509PathDiscovery::new(vec![dir.clone(), dir.join(name)]);
            let err = module.discover(&mut DigitalTwin::new()).unwrap_err();
            assert!(err.0.contains(name), "{}", err.0);
        }
        let _ = fs::remove_dir_all(&dir);
        assert!(X509DirectoryDiscovery::new(dir)
            .discover(&mut DigitalTwin::new())
            .is_err());
    }

    #[test]
    fn algorithms_that_the_registry_lacks_have_names() {
        // Made with OpenSSL 4.1, whose names for them are the same.
        for (file, key_name, signature_name, post_quantum) in [
            ("ml-dsa-65.pem", "ML-DSA-65", "ML-DSA-65", true),
            (
                "slh-dsa-sha2-128s.pem",
                "SLH-DSA-SHA2-128s",
                "SLH-DSA-SHA2-128s",
                true,
            ),
            ("ecdsa-sha1.pem", "id-ecPublicKey", "ecdsa-with-SHA1", false),
        ] {
            let mut twin = DigitalTwin::new();
            let path = Path::new("testdata").join(file);
            let found = X509FileDiscovery::new(vec![path]).discover(&mut twin);
            let cert = &twin.certificates[&found.unwrap()[0]];
            let key = &twin.algorithms[&twin.keys[&cert.key_id.unwrap()].algorithm_id];
            let signature = &twin.algorithms[&cert.signature_algorithm_id.unwrap()];
            assert_eq!(key.meta.label, key_name);
            assert_eq!(signature.meta.label, signature_name);
            for algorithm in [key, signature] {
                assert_eq!(algorithm.post_quantum, post_quantum, "{file}");
                assert!(!algorithm.is_unrecognized());
            }
        }
        let kem = Oid::from(&[2, 16, 840, 1, 101, 3, 4, 4, 2]).unwrap();
        assert_eq!(algorithm_name(&kem), "ML-KEM-768");
        assert!(is_post_quantum("ML-KEM-768"));
        let family = classify_key_algorithm_family("ML-KEM-768");
        assert_eq!(family, AlgorithmFamily::KeyExchange);
        for (number, name) in NIST_SIGNATURES {
            let last = number.parse().unwrap();
            let oid = Oid::from(&[2, 16, 840, 1, 101, 3, 4, 3, last]).unwrap();
            assert_eq!(algorithm_name(&oid), *name);
            assert_eq!(is_post_quantum(name), last >= 17, "{name}");
        }
    }

    #[test]
    fn an_algorithm_without_a_name_keeps_its_identifier() {
        let pem = fs::read("testdata/ecdsa-sha1.pem").unwrap();
        let mut der = extract_der_blocks(&pem).unwrap().remove(0);
        // Another last number in both places that name the signature algorithm.
        let known = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01];
        let mut replaced = 0;
        for at in 0..der.len() - known.len() {
            if der[at..].starts_with(&known) {
                der[at + known.len() - 1] = 0x7f;
                replaced += 1;
            }
        }
        assert_eq!(replaced, 2);
        let mut twin = DigitalTwin::new();
        let id = insert_der_certificate(&mut twin, &der, None).unwrap();
        let signature = twin.certificates[&id].signature_algorithm_id.unwrap();
        let algorithm = &twin.algorithms[&signature];
        assert_eq!(algorithm.meta.label, "1.2.840.10045.4.127");
        assert!(algorithm.is_unrecognized() && !algorithm.post_quantum);
    }

    #[test]
    fn scan_roots_confine_requested_paths() {
        let dir = scratch_dir("roots");
        let inside = dir.join("inside");
        fs::create_dir_all(&inside).unwrap();
        fs::copy("../../testdata/weak.pem", inside.join("ok.pem")).unwrap();
        fs::copy("../../testdata/strong.pem", dir.join("secret.pem")).unwrap();
        let roots = ScanRoots::new(&[&inside]).unwrap();
        let scan = |path: PathBuf, roots: &ScanRoots| {
            X509PathDiscovery::new(vec![path])
                .within(roots.clone())
                .discover(&mut DigitalTwin::new())
        };

        assert_eq!(scan(inside.clone(), &roots).unwrap().len(), 1);
        assert_eq!(scan(inside.join("ok.pem"), &roots).unwrap().len(), 1);
        for outside in [
            dir.join("secret.pem"),
            inside.join("..").join("secret.pem"),
            inside.join("..").join("missing.pem"),
            dir.clone(),
        ] {
            let err = scan(outside.clone(), &roots).unwrap_err();
            assert!(err.0.contains("not found inside"), "{}", err.0);
        }
        assert!(scan(inside.join("ok.pem"), &ScanRoots::default()).is_err());
        assert!(ScanRoots::new(&[dir.join("missing")]).is_err());

        // Creating links needs a privilege on Windows, so this part may not run there.
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(dir.join("secret.pem"), inside.join("link.pem"));
        #[cfg(windows)]
        let linked =
            std::os::windows::fs::symlink_file(dir.join("secret.pem"), inside.join("link.pem"));
        if linked.is_ok() {
            assert_eq!(scan(inside.clone(), &roots).unwrap().len(), 1);
            assert!(scan(inside.join("link.pem"), &roots).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unset_scan_roots_allow_only_local_processes_the_working_directory() {
        let manifest = [Path::new("Cargo.toml")];
        assert!(ScanRoots::from_setting(None, true)
            .unwrap()
            .check(&manifest)
            .is_ok());
        for unset in [None, Some(OsString::new())] {
            let roots = ScanRoots::from_setting(unset, false).unwrap();
            assert!(roots.check(&manifest).is_err());
        }
        let configured = ScanRoots::from_setting(Some("../../testdata".into()), true).unwrap();
        assert!(configured.check(&manifest).is_err());
        assert!(configured.check(&["../../testdata/weak.pem"]).is_ok());
        let many = vec!["../../testdata/weak.pem"; MAX_SCAN_ITEMS + 1];
        assert!(configured
            .check(&many)
            .unwrap_err()
            .contains("too many paths"));
    }

    #[test]
    fn oversized_files_are_rejected() {
        let dir = scratch_dir("size");
        let path = dir.join("big.pem");
        fs::File::create(&path)
            .unwrap()
            .set_len(MAX_FILE_BYTES + 1)
            .unwrap();
        let err = X509FileDiscovery::new(vec![path])
            .discover(&mut DigitalTwin::new())
            .unwrap_err();
        assert!(err.0.contains("larger than"), "{}", err.0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn discovers_weak_and_strong_fixtures() {
        let mut twin = DigitalTwin::new();
        let module = X509FileDiscovery::new(vec![
            PathBuf::from("../../testdata/weak.pem"),
            PathBuf::from("../../testdata/strong.pem"),
        ]);
        let found = module
            .discover(&mut twin)
            .expect("discovery should succeed");
        assert_eq!(found.len(), 2);
        assert_eq!(twin.certificates.len(), 2);
        assert_eq!(twin.keys.len(), 2);
    }

    #[test]
    fn directory_discovery_finds_all_cert_files_under_testdata() {
        let mut twin = DigitalTwin::new();
        let module = X509DirectoryDiscovery::new(PathBuf::from("../../testdata"));
        let found = module
            .discover(&mut twin)
            .expect("directory discovery should succeed");
        assert!(
            found.len() >= 2,
            "expected at least the weak and strong fixtures, found {}",
            found.len()
        );
    }

    #[test]
    fn nested_subdirectories_are_found_without_recursion() {
        let dir = std::env::temp_dir().join(format!("cip-test-nested-{}", std::process::id()));
        let nested = dir.join("a").join("b");
        fs::create_dir_all(&nested).unwrap();
        fs::copy("../../testdata/weak.pem", nested.join("weak.pem")).unwrap();

        let mut twin = DigitalTwin::new();
        let found = X509DirectoryDiscovery::new(dir.clone())
            .discover(&mut twin)
            .unwrap();
        assert_eq!(found.len(), 1);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn multi_cert_pem_bundle_with_leading_comments_discovers_all_certs_and_links_chain() {
        let weak_pem = fs::read_to_string("../../testdata/weak.pem").unwrap();
        let strong_pem = fs::read_to_string("../../testdata/strong.pem").unwrap();
        let bundle =
            format!("# OpenSSL Bag Attributes\nsubject=O=Legacy Corp\n{weak_pem}\n{strong_pem}");

        let dir = std::env::temp_dir().join(format!("cip-test-bundle-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let bundle_path = dir.join("bundle.pem");
        fs::write(&bundle_path, bundle).unwrap();

        let mut twin = DigitalTwin::new();
        let found = X509FileDiscovery::new(vec![bundle_path])
            .discover(&mut twin)
            .unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(twin.certificates.len(), 2);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn path_discovery_handles_mixed_files_and_directories() {
        let mut twin = DigitalTwin::new();
        let found = X509PathDiscovery::new(vec![
            PathBuf::from("../../testdata/weak.pem"),
            PathBuf::from("../../testdata"),
        ])
        .discover(&mut twin)
        .unwrap();
        assert!(found.len() >= 3);
    }

    #[test]
    fn fingerprint_serial_and_names_are_recorded() {
        let mut twin = DigitalTwin::new();
        let found = X509FileDiscovery::new(vec![
            PathBuf::from("testdata/leaf.pem"),
            PathBuf::from("testdata/renewed.pem"),
        ])
        .discover(&mut twin)
        .unwrap();
        let [leaf, renewed] = [&twin.certificates[&found[0]], &twin.certificates[&found[1]]];
        assert_eq!(
            (&leaf.subject, &leaf.issuer),
            (&renewed.subject, &renewed.issuer)
        );
        // From `openssl x509 -fingerprint -sha256`.
        assert_eq!(
            leaf.x509.fingerprint_sha256.as_deref(),
            Some("20f0368c74e42095d7575135d91956fcd9694cb25ff6c5a5e18a04ded5d479ae")
        );
        assert_eq!(leaf.x509.serial.as_deref(), Some("0a01"));
        assert_eq!(
            leaf.x509.subject_alt_names,
            ["DNS:leaf.cip.test", "DNS:www.cip.test", "IP:192.0.2.7"]
        );
        assert_ne!(leaf.identity(), renewed.identity());
    }

    #[test]
    fn control_characters_in_names_are_escaped() {
        assert_eq!(
            name_text(&GeneralName::DNSName("a\0b.test\n")),
            "DNS:a\\u{0}b.test\\n"
        );

        let pem = fs::read("../../testdata/weak.pem").unwrap();
        let mut der = extract_der_blocks(&pem).unwrap().remove(0);
        let name = b"Legacy Corp";
        for at in 0..der.len() - name.len() {
            if der[at..].starts_with(name) {
                der[at + 6] = 0;
            }
        }
        let mut twin = DigitalTwin::new();
        let id = insert_der_certificate(&mut twin, &der, None).unwrap();
        let cert = &twin.certificates[&id];
        for text in [&cert.subject, &cert.issuer, &cert.meta.label] {
            assert_eq!(text, "O=Legacy\\u{0}Corp");
        }
    }

    #[test]
    fn unknown_key_algorithm_leaves_size_bits_none() {
        assert_eq!(infer_fixed_key_bits("Ed25519"), Some(256));
        assert_eq!(infer_fixed_key_bits("Ed448"), Some(448));
        assert_eq!(infer_fixed_key_bits("unknown"), None);
    }

    #[test]
    fn extreme_timestamps_do_not_panic() {
        let _ = timestamp_to_system_time(i64::MIN);
        let _ = timestamp_to_system_time(i64::MAX);
        let _ = timestamp_to_system_time(-100_000_000_000);
    }
}
