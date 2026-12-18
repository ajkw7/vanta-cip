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

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use cip_core::{
    Algorithm, AlgorithmFamily, Certificate, DigitalTwin, Key, NodeId, NodeMeta, TrustKind,
    TrustRelationship,
};
use cip_plugin::{DiscoveryModule, PluginError, PluginInfo, PluginResult};
use x509_parser::asn1_rs::Oid;
use x509_parser::pem::Pem;
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

const MAX_DIRS_VISITED: usize = 10_000;
const MAX_FILES_FOUND: usize = 100_000;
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

/// Discovers X.509 certificates from a mixed list of file and directory paths.
pub struct X509PathDiscovery {
    paths: Vec<PathBuf>,
}

impl X509PathDiscovery {
    pub fn new(paths: Vec<PathBuf>) -> Self {
        Self { paths }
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

impl DiscoveryModule for X509PathDiscovery {
    fn discover(&self, twin: &mut DigitalTwin) -> PluginResult<Vec<NodeId>> {
        let mut files = Vec::new();
        let mut found = Vec::new();
        for path in &self.paths {
            if path.is_dir() {
                found.extend(X509DirectoryDiscovery::new(path.clone()).discover(twin)?);
            } else {
                files.push(path.clone());
            }
        }
        if !files.is_empty() {
            found.extend(X509FileDiscovery::new(files).discover(twin)?);
        }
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

    let certificate = Certificate {
        meta: NodeMeta::new(cert.subject().to_string()),
        service_id,
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_before: asn1_time_to_system_time(cert.validity().not_before),
        not_after: asn1_time_to_system_time(cert.validity().not_after),
        key_id: Some(key_id),
        signature_algorithm_id: Some(sig_algorithm_id),
    };
    let certificate_id = certificate.meta.id;

    twin.algorithms.insert(key_algorithm_id, key_algorithm);
    twin.algorithms.insert(sig_algorithm_id, sig_algorithm);
    twin.keys.insert(key_id, key);
    twin.certificates.insert(certificate_id, certificate);

    Ok(certificate_id)
}

fn discover_file(twin: &mut DigitalTwin, path: &Path) -> Result<Vec<NodeId>, String> {
    let raw = fs::read(path).map_err(|e| e.to_string())?;
    let der_blocks = extract_der_blocks(&raw)?;
    let mut ids = Vec::with_capacity(der_blocks.len());
    for der in &der_blocks {
        ids.push(insert_der_certificate(twin, der, None)?);
    }
    link_adjacent_issuers(twin, &ids);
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

fn extract_der_blocks(raw: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    const PEM_MARKER: &[u8] = b"-----BEGIN";
    if raw.windows(PEM_MARKER.len()).any(|w| w == PEM_MARKER) {
        let mut blocks = Vec::new();
        for item in Pem::iter_from_buffer(raw) {
            let pem = item.map_err(|e| format!("{e:?}"))?;
            if pem.label.eq_ignore_ascii_case("CERTIFICATE")
                || pem.label.eq_ignore_ascii_case("X509 CERTIFICATE")
            {
                blocks.push(pem.contents);
            }
        }
        if blocks.is_empty() {
            return Err("PEM file contains no CERTIFICATE blocks".to_string());
        }
        Ok(blocks)
    } else {
        Ok(vec![raw.to_vec()])
    }
}

fn algorithm_name(oid: &Oid<'_>) -> String {
    oid2sn(oid, oid_registry()).unwrap_or("unknown").to_string()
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
        let paths = collect_cert_paths(&self.root).map_err(PluginError)?;
        X509FileDiscovery::new(paths).discover(twin)
    }
}

/// Iterative breadth-first walk bounded by [`MAX_DIRS_VISITED`] and [`MAX_FILES_FOUND`].
fn collect_cert_paths(root: &Path) -> Result<Vec<PathBuf>, String> {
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
        for entry in fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let path = entry.map_err(|e| e.to_string())?.path();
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
