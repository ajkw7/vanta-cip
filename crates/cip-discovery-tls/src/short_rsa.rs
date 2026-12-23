//! Checks handshake signatures made with RSA keys below 2048 bits, which rustls
//! refuses. For inventory only: such a server must not be sent any data.

use cip_discovery_x509::rsa_public_key;
use rsa::traits::PublicKeyParts;
use rsa::{BoxedUint, Pkcs1v15Sign, Pss, PublicKey};
use rustls::SignatureScheme;
use sha2::{Digest, Sha256, Sha384, Sha512};

const NORMAL_MIN_BITS: usize = 2048;

/// The size of the certificate's RSA key, if it is short and made `signature`.
pub(crate) fn verified_key_bits(
    cert: &[u8],
    scheme: SignatureScheme,
    message: &[u8],
    signature: &[u8],
    tls13: bool,
) -> Option<usize> {
    let (modulus, exponent) = rsa_public_key(cert)?;
    // `PublicKey::new` refuses keys below 1024 bits, which are the ones to report.
    let key = PublicKey::new_with_size_limits(
        BoxedUint::from_be_slice_vartime(&modulus),
        BoxedUint::from_be_slice_vartime(&exponent),
        1..=NORMAL_MIN_BITS - 1,
    )
    .ok()?;
    let bits = usize::try_from(key.n().bit_width_vartime()).ok()?;
    let sha256 = Sha256::digest(message);
    let sha384 = Sha384::digest(message);
    let sha512 = Sha512::digest(message);
    let verified = match scheme {
        SignatureScheme::RSA_PSS_SHA256 => key.verify(Pss::<Sha256>::new(), &sha256, signature),
        SignatureScheme::RSA_PSS_SHA384 => key.verify(Pss::<Sha384>::new(), &sha384, signature),
        SignatureScheme::RSA_PSS_SHA512 => key.verify(Pss::<Sha512>::new(), &sha512, signature),
        // TLS 1.3 does not allow PKCS #1 in the handshake.
        _ if tls13 => return None,
        SignatureScheme::RSA_PKCS1_SHA256 => {
            key.verify(Pkcs1v15Sign::new::<Sha256>(), &sha256, signature)
        }
        SignatureScheme::RSA_PKCS1_SHA384 => {
            key.verify(Pkcs1v15Sign::new::<Sha384>(), &sha384, signature)
        }
        SignatureScheme::RSA_PKCS1_SHA512 => {
            key.verify(Pkcs1v15Sign::new::<Sha512>(), &sha512, signature)
        }
        _ => return None,
    };
    verified.ok().map(|()| bits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{pem::PemObject, CertificateDer};

    /// A throwaway self-signed certificate with a 512-bit RSA key.
    const CERT_512: &str = "\
-----BEGIN CERTIFICATE-----
MIIBWDCCAQKgAwIBAgIUFiMdEGapUyGxvGHMKZFEBqoCRPYwDQYJKoZIhvcNAQEL
BQAwETEPMA0GA1UEAwwGcnNhNTEyMB4XDTI2MTIyNjA3MDM0NVoXDTM2MTIyMzA3
MDM0NVowETEPMA0GA1UEAwwGcnNhNTEyMFwwDQYJKoZIhvcNAQEBBQADSwAwSAJB
ALT7Mkytu8lbqccrOBOyyYV3aESKSsQjdu/lhbvzMZXXK+a8E8pS9RR8xORq9QGd
T65MDUWNOgagCv8wFCI3HSsCAwEAAaMyMDAwHQYDVR0OBBYEFKr1kvc6AiZKvb2i
VSLDLXJ9zZPmMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADQQAyGkHM
3hj6LVd9M3KMhe1JNaFA9SqAGQuqxhx847Oj1VFFVETXbrbnB6Emrk/S5wtneiD2
aahWZF9Tc8opFXEd
-----END CERTIFICATE-----
";

    #[test]
    fn keys_below_1024_bits_are_still_measured() {
        let cert = CertificateDer::from_pem_slice(CERT_512.as_bytes()).unwrap();
        // The certificate signs itself: its body is the message, and the
        // signature is the last 64 bytes.
        let (body, signature) = (&cert[4..266], &cert[cert.len() - 64..]);
        let scheme = SignatureScheme::RSA_PKCS1_SHA256;
        assert_eq!(
            verified_key_bits(&cert, scheme, body, signature, false),
            Some(512)
        );
        assert_eq!(
            verified_key_bits(&cert, scheme, b"other", signature, false),
            None
        );
    }
}
