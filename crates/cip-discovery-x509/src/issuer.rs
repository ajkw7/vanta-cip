//! Finds the certificate that issued another one, by checking its signature.

use std::collections::HashMap;

use cip_core::{DigitalTwin, IssuerSignature};
use x509_parser::error::X509Error;
use x509_parser::extensions::ParsedExtension;
use x509_parser::oid_registry::{OID_PKCS1_SHA1WITHRSA, OID_SHA1_WITH_RSA};
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;
use x509_parser::x509::{AlgorithmIdentifier, SubjectPublicKeyInfo};

/// More certificates with one subject than this are not all tried.
const MAX_CANDIDATES: usize = 8;

/// The certificates of a scan by subject name.
pub struct IssuerIndex<'a>(HashMap<Vec<u8>, Vec<&'a [u8]>>);

pub enum IssuerCheck<'a> {
    /// The DER encoding of the issuer.
    Valid(&'a [u8]),
    /// Every certificate with the issuer's name and key id has another key than
    /// the one that signed.
    Invalid,
    /// The issuer is not in the index, or cannot be checked.
    Unknown,
}

impl<'a> IssuerIndex<'a> {
    pub fn new(twin: &'a DigitalTwin) -> Self {
        let mut by_subject: HashMap<Vec<u8>, Vec<&[u8]>> = HashMap::new();
        for cert in twin.certificates.values() {
            let der = cert.x509.der.as_slice();
            if let Ok((_, parsed)) = parse_x509_certificate(der) {
                by_subject
                    .entry(parsed.subject().as_raw().to_vec())
                    .or_default()
                    .push(der);
            }
        }
        Self(by_subject)
    }

    pub fn check(&self, der: &[u8]) -> IssuerCheck<'a> {
        let Ok((_, cert)) = parse_x509_certificate(der) else {
            return IssuerCheck::Unknown;
        };
        let candidates = self
            .0
            .get(cert.issuer().as_raw())
            .map(Vec::as_slice)
            .unwrap_or_default();
        // One that was not tried may be the issuer. So may another certificate
        // with the same name when a certificate names itself as issuer.
        let mut all_tried =
            candidates.len() <= MAX_CANDIDATES && cert.issuer().as_raw() != cert.subject().as_raw();
        let mut mismatch = false;
        for &candidate in candidates.iter().take(MAX_CANDIDATES) {
            let Ok((_, issuer)) = parse_x509_certificate(candidate) else {
                continue;
            };
            if names_other_key(&cert, &issuer) {
                continue;
            }
            // Neither a certificate that may not issue others nor a signature
            // that can be forged vouches for anything.
            if (candidate != der && !may_issue(&issuer))
                || !can_check_signature(issuer.public_key(), &cert.signature_algorithm)
            {
                all_tried = false;
                continue;
            }
            match cert.verify_signature(Some(issuer.public_key())) {
                Ok(()) => return IssuerCheck::Valid(candidate),
                Err(X509Error::SignatureVerificationError) => {
                    mismatch = true;
                }
                Err(_) => all_tried = false,
            }
        }
        if mismatch && all_tried {
            IssuerCheck::Invalid
        } else {
            IssuerCheck::Unknown
        }
    }
}

/// Whether the certificate says that its issuer has another key.
fn names_other_key(cert: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> bool {
    let wanted = cert
        .iter_extensions()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::AuthorityKeyIdentifier(id) => id.key_identifier.as_ref(),
            _ => None,
        });
    let actual = issuer
        .iter_extensions()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(id) => Some(id),
            _ => None,
        });
    matches!((wanted, actual), (Some(w), Some(a)) if w.0 != a.0)
}

fn may_issue(issuer: &X509Certificate<'_>) -> bool {
    issuer.is_ca()
        && issuer
            .key_usage()
            .is_ok_and(|usage| usage.is_none_or(|u| u.value.key_cert_sign()))
}

/// Whether a signature with this key and algorithm proves anything. SHA-1 and
/// RSA keys below 2048 bits do not. The verifier accepts such keys together with
/// SHA-1, and otherwise reports them as if the signature were bad.
pub fn can_check_signature(
    key: &SubjectPublicKeyInfo<'_>,
    algorithm: &AlgorithmIdentifier<'_>,
) -> bool {
    if [OID_PKCS1_SHA1WITHRSA, OID_SHA1_WITH_RSA].contains(&algorithm.algorithm) {
        return false;
    }
    match key.parsed() {
        Ok(PublicKey::RSA(key)) => (2048..=8192).contains(&key.key_size()),
        Ok(_) => true,
        Err(_) => false,
    }
}

/// Records on each certificate whether its issuer in the twin signed it.
pub fn record_issuer_signatures(twin: &mut DigitalTwin) {
    let index = IssuerIndex::new(twin);
    let results: Vec<_> = twin
        .certificates
        .values()
        .filter_map(|cert| {
            let signature = match index.check(&cert.x509.der) {
                IssuerCheck::Valid(_) => IssuerSignature::Valid,
                IssuerCheck::Invalid => IssuerSignature::Invalid,
                IssuerCheck::Unknown => return None,
            };
            Some((cert.meta.id, signature))
        })
        .collect();
    for (id, signature) in results {
        if let Some(cert) = twin.certificates.get_mut(&id) {
            cert.x509.issuer_signature = Some(signature);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::X509PathDiscovery;
    use cip_plugin::DiscoveryModule;

    fn signatures(names: &[&str]) -> Vec<Option<IssuerSignature>> {
        let mut twin = DigitalTwin::new();
        let paths = names
            .iter()
            .map(|name| format!("testdata/{name}.pem").into())
            .collect();
        let ids = X509PathDiscovery::new(paths).discover(&mut twin).unwrap();
        ids.iter()
            .map(|id| twin.certificates[id].x509.issuer_signature)
            .collect()
    }

    #[test]
    fn signatures_are_checked_against_the_issuer() {
        use IssuerSignature::{Invalid, Valid};
        assert_eq!(
            signatures(&["leaf", "forged", "ca"]),
            [Some(Valid), Some(Invalid), Some(Valid)]
        );
        // Without the issuer there is nothing to check against.
        assert_eq!(signatures(&["leaf", "forged"]), [None, None]);
        // Anyone could forge a signature made with SHA-1 and a 1024-bit key.
        assert_eq!(signatures(&["../../../testdata/weak"]), [None]);
        // The leaf really signed this one, but it is not an authority.
        assert_eq!(
            signatures(&["by-leaf", "leaf", "ca"]),
            [None, Some(Valid), Some(Valid)]
        );
    }
}
