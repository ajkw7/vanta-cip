//! The parts of OCSP (RFC 6960) needed to ask about one certificate.

use cip_core::RevocationStatus;
use sha1::{Digest, Sha1};
use x509_parser::asn1_rs::BitString;
use x509_parser::prelude::*;
use x509_parser::verify::verify_signature;
use x509_parser::x509::AlgorithmIdentifier;

use cip_discovery_x509::can_check_signature;

use super::{is_current, revoked_details, CLOCK_SKEW_SECS};

/// For how long an answer is used at most, whatever end date it has. "Good"
/// answers without a nonce have a shorter limit, `max_age_without_nonce`.
pub(super) const MAX_AGE_SECS: i64 = 30 * 24 * 60 * 60;

pub(super) const OUT_OF_DATE: &str = "OCSP response is out of date";

const TOO_OLD_WITHOUT_NONCE: &str =
    "OCSP response without a nonce is older than CIP_REVOCATION_NO_NONCE_MAX_AGE_HOURS allows";

const SEQUENCE: u8 = 0x30;
const OCTET_STRING: u8 = 0x04;
const INTEGER: u8 = 0x02;
const ENUMERATED: u8 = 0x0a;
const OID: u8 = 0x06;
/// AlgorithmIdentifier for SHA-1, which RFC 5019 requires in requests. It only
/// selects the issuer here; the answer is signed.
const SHA1_ALGORITHM: &[u8] = &[
    0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00,
];
/// id-pkix-ocsp-nonce.
const NONCE: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02];
/// id-pkix-ocsp-nocheck.
const NO_CHECK: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x05];
/// id-pkix-ocsp-basic.
const BASIC_RESPONSE: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];

/// The certificate being asked about, as OCSP names it.
pub(super) struct CertId {
    issuer_name_hash: Vec<u8>,
    issuer_key_hash: Vec<u8>,
    serial: Vec<u8>,
}

impl CertId {
    pub(super) fn new(cert: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> Self {
        Self {
            issuer_name_hash: Sha1::digest(issuer.subject().as_raw()).to_vec(),
            issuer_key_hash: Sha1::digest(&issuer.public_key().subject_public_key.data).to_vec(),
            serial: cert.raw_serial().to_vec(),
        }
    }

    /// A responder may repeat `nonce` in its answer to show that it is new.
    pub(super) fn request(&self, nonce: Option<&[u8]>) -> Vec<u8> {
        let id = [
            SHA1_ALGORITHM.to_vec(),
            encode(OCTET_STRING, &self.issuer_name_hash),
            encode(OCTET_STRING, &self.issuer_key_hash),
            encode(INTEGER, &self.serial),
        ]
        .concat();
        // requestList > Request > CertID
        let list = (0..3).fold(id, |inner, _| encode(SEQUENCE, &inner));
        let extensions = nonce.map_or_else(Vec::new, |nonce| {
            let nonce = encode(OCTET_STRING, &encode(OCTET_STRING, nonce));
            let extension = encode(SEQUENCE, &[encode(OID, NONCE), nonce].concat());
            encode(0xa2, &encode(SEQUENCE, &extension))
        });
        // OCSPRequest > TBSRequest
        encode(SEQUENCE, &encode(SEQUENCE, &[list, extensions].concat()))
    }

    fn matches(&self, id: &[u8]) -> Option<bool> {
        let mut id = Reader(id);
        id.take(SEQUENCE)?;
        Some(
            id.take(OCTET_STRING)?.content == self.issuer_name_hash
                && id.take(OCTET_STRING)?.content == self.issuer_key_hash
                && id.take(INTEGER)?.content == self.serial,
        )
    }
}

fn encode(tag: u8, content: &[u8]) -> Vec<u8> {
    let length = content.len().to_be_bytes();
    let length: Vec<u8> = length.into_iter().skip_while(|b| *b == 0).collect();
    let mut out = vec![tag];
    match length.as_slice() {
        [] => out.push(0),
        [short] if *short < 0x80 => out.push(*short),
        long => {
            out.push(0x80 | long.len() as u8);
            out.extend(long);
        }
    }
    out.extend(content);
    out
}

struct Element<'a> {
    /// With the tag and length.
    raw: &'a [u8],
    content: &'a [u8],
}

/// Reads DER elements one after another.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn tag(&self) -> Option<u8> {
        self.0.first().copied()
    }

    fn next(&mut self) -> Option<Element<'a>> {
        let (_, after_tag) = self.0.split_first()?;
        let (&first, mut rest) = after_tag.split_first()?;
        let length = if first < 0x80 {
            usize::from(first)
        } else {
            let (bytes, after) = rest.split_at_checked(usize::from(first & 0x7f))?;
            if bytes.is_empty() || bytes.len() > 4 {
                return None;
            }
            rest = after;
            bytes.iter().fold(0usize, |n, b| (n << 8) | usize::from(*b))
        };
        let (content, remaining) = rest.split_at_checked(length)?;
        let (raw, _) = self.0.split_at_checked(self.0.len() - remaining.len())?;
        self.0 = remaining;
        Some(Element { raw, content })
    }

    fn take(&mut self, tag: u8) -> Option<Element<'a>> {
        (self.tag()? == tag).then(|| self.next())?
    }
}

#[derive(Debug, PartialEq)]
pub(super) struct Answer {
    pub(super) status: RevocationStatus,
    /// The answer is out of date. Only a revocation that cannot end, so not a
    /// hold, is returned then: it is no current answer, but it contradicts "good".
    pub(super) expired: bool,
    /// The certificate of a responder that `issuer` appointed. The answer counts
    /// only if this one is not revoked. `None` if there is nothing to check.
    pub(super) unchecked_responder: Option<Vec<u8>>,
}

/// Whether the responder answered malformedRequest or unauthorized, as some do
/// to any request with a nonce.
pub(super) fn is_refusal(response: &[u8]) -> bool {
    Reader(response)
        .take(SEQUENCE)
        .and_then(|outer| Reader(outer.content).take(ENUMERATED))
        .is_some_and(|status| matches!(status.content, [1 | 6]))
}

/// Reads the answer about `id`. Any answer that `issuer` did not vouch for, that
/// is out of date, or that repeats another nonce is an error, except for
/// [`Answer::expired`] revocations. So is a "good" one without a nonce that is
/// older than `max_age_without_nonce` seconds.
pub(super) fn read_response(
    response: &[u8],
    id: &CertId,
    issuer: &X509Certificate<'_>,
    nonce: &[u8],
    max_age_without_nonce: i64,
    now: i64,
) -> Result<Answer, String> {
    let malformed = || "malformed OCSP response".to_string();
    let mut outer = Reader(
        Reader(response)
            .take(SEQUENCE)
            .ok_or_else(malformed)?
            .content,
    );
    let status = outer.take(ENUMERATED).ok_or_else(malformed)?.content;
    if status != [0] {
        return Err(format!("OCSP responder refused with status {status:?}"));
    }
    let basic = basic_response(&mut outer).ok_or_else(malformed)?;
    let mut basic = Reader(basic);
    let signed = basic.take(SEQUENCE).ok_or_else(malformed)?;
    let algorithm = basic.take(SEQUENCE).ok_or_else(malformed)?.raw;
    let signature = basic.next().ok_or_else(malformed)?.raw;
    let responder = basic
        .take(0xa0)
        .and_then(|certs| Reader(certs.content).take(SEQUENCE))
        .and_then(|certs| Reader(certs.content).take(SEQUENCE))
        .map(|cert| cert.raw);
    let responder = check_signature(signed.raw, algorithm, signature, responder, issuer, now)?;
    let (status, expired) = find_answer(signed.content, id, nonce, max_age_without_nonce, now)
        .ok_or_else(malformed)??;
    Ok(Answer {
        status,
        expired,
        unchecked_responder: responder.map(<[u8]>::to_vec),
    })
}

fn basic_response<'a>(outer: &mut Reader<'a>) -> Option<&'a [u8]> {
    let mut bytes = Reader(Reader(outer.take(0xa0)?.content).take(SEQUENCE)?.content);
    if bytes.take(OID)?.content != BASIC_RESPONSE {
        return None;
    }
    let basic = bytes.take(OCTET_STRING)?.content;
    Some(Reader(basic).take(SEQUENCE)?.content)
}

/// Accepts the issuer's own signature, or that of a responder whose certificate
/// the issuer signed for this purpose. Returns the responder's certificate if its
/// own revocation has to be checked, which the issuer can declare unnecessary.
fn check_signature<'a>(
    signed: &[u8],
    algorithm: &[u8],
    signature: &[u8],
    responder: Option<&'a [u8]>,
    issuer: &X509Certificate<'_>,
    now: i64,
) -> Result<Option<&'a [u8]>, String> {
    let untrusted = || "OCSP response is not signed by the issuer".to_string();
    let (_, algorithm) = AlgorithmIdentifier::from_der(algorithm).map_err(|_| untrusted())?;
    let (_, signature) = BitString::from_der(signature).map_err(|_| untrusted())?;
    let signed_by = |cert: &X509Certificate<'_>| {
        can_check_signature(cert.public_key(), &algorithm)
            && verify_signature(cert.public_key(), &algorithm, &signature, signed).is_ok()
    };
    if signed_by(issuer) {
        return Ok(None);
    }
    let responder_der = responder.ok_or_else(untrusted)?;
    let (_, responder) = parse_x509_certificate(responder_der).map_err(|_| untrusted())?;
    let may_sign = responder
        .extended_key_usage()
        .ok()
        .flatten()
        .is_some_and(|usage| usage.value.ocsp_signing);
    let valid_now = responder.validity().not_before.timestamp() <= now
        && now <= responder.validity().not_after.timestamp();
    let from_issuer = responder.issuer().as_raw() == issuer.subject().as_raw()
        && can_check_signature(issuer.public_key(), &responder.signature_algorithm)
        && responder
            .verify_signature(Some(issuer.public_key()))
            .is_ok();
    if !(may_sign && valid_now && from_issuer && signed_by(&responder)) {
        return Err(untrusted());
    }
    let no_check = responder
        .iter_extensions()
        .any(|extension| extension.oid.as_bytes() == NO_CHECK);
    Ok((!no_check).then_some(responder_der))
}

/// The status and whether it is out of date. `None` if the response is malformed.
fn find_answer(
    response_data: &[u8],
    id: &CertId,
    nonce: &[u8],
    max_age_without_nonce: i64,
    now: i64,
) -> Option<Result<(RevocationStatus, bool), String>> {
    let mut data = Reader(response_data);
    // Skips the optional version, then the responder's id and the time of signing.
    // Ages count from thisUpdate instead, when the status was known to be right:
    // signing old knowledge again does not make it newer.
    if data.tag()? == 0xa0 {
        data.next()?;
    }
    data.next()?;
    data.next()?;
    let mut answers = Reader(data.take(SEQUENCE)?.content);
    let max_age = max_age_without_nonce.min(MAX_AGE_SECS);
    let mut has_nonce = false;
    if data.tag().is_some() {
        let extensions = Reader(data.take(0xa1)?.content).take(SEQUENCE)?;
        match find_nonce(extensions.content, nonce)? {
            Nonce::Other => return Some(Err("OCSP response answers another request".to_string())),
            Nonce::Repeated => has_nonce = true,
            Nonce::Missing => {}
        }
    }
    while let Some(answer) = answers.next() {
        let mut answer = Reader(answer.content);
        if !id.matches(answer.take(SEQUENCE)?.content)? {
            continue;
        }
        let status_tag = answer.tag()?;
        let status = answer.next()?;
        let this_update = time(answer.next()?.raw)?;
        let next_update = match answer.take(0xa0) {
            Some(next) => Some(time(next.content)?),
            None => None,
        };
        let expired = !is_current(this_update, next_update, now, MAX_AGE_SECS);
        // Answers from the future are not used for anything.
        let started = this_update <= now.saturating_add(CLOCK_SKEW_SECS);
        if expired && !(started && status_tag == 0xa1) {
            return Some(Err(OUT_OF_DATE.to_string()));
        }
        return match status_tag {
            0x80 if !has_nonce && !is_current(this_update, next_update, now, max_age) => {
                Some(Err(TOO_OLD_WITHOUT_NONCE.to_string()))
            }
            0x80 => Some(Ok((RevocationStatus::Good, false))),
            // An old "revoked" still counts without a nonce. Refusing it could let
            // an older CRL call the certificate good, and few revocations end.
            0xa1 => {
                let mut info = Reader(status.content);
                let at = time(info.next()?.raw)?;
                let reason = info
                    .take(0xa0)
                    .and_then(|r| Reader(r.content).take(ENUMERATED))
                    .and_then(|r| r.content.first().copied())
                    .map(ReasonCode);
                if expired && reason == Some(ReasonCode::CertificateHold) {
                    return Some(Err(OUT_OF_DATE.to_string()));
                }
                let details = revoked_details(at, reason);
                Some(Ok((RevocationStatus::Revoked(details), expired)))
            }
            _ => Some(Err("OCSP responder does not know the certificate".into())),
        };
    }
    Some(Err("OCSP response is about other certificates".to_string()))
}

enum Nonce {
    Repeated,
    /// At least one nonce is not the one that was sent.
    Other,
    /// The responder ignores nonces.
    Missing,
}

/// Compares every nonce in the extensions with `nonce`. The result is `None` if
/// the extensions are malformed.
fn find_nonce(extensions: &[u8], nonce: &[u8]) -> Option<Nonce> {
    let mut extensions = Reader(extensions);
    let mut found = Nonce::Missing;
    while extensions.tag().is_some() {
        let mut extension = Reader(extensions.take(SEQUENCE)?.content);
        if extension.take(OID)?.content != NONCE {
            continue;
        }
        // Skips the optional mark that the extension is critical.
        if extension.tag()? != OCTET_STRING {
            extension.next()?;
        }
        if extension.take(OCTET_STRING)?.content != encode(OCTET_STRING, nonce) {
            return Some(Nonce::Other);
        }
        found = Nonce::Repeated;
    }
    Some(found)
}

fn time(raw: &[u8]) -> Option<i64> {
    ASN1Time::from_der(raw).ok().map(|(_, t)| t.timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::revocation::tests::{fixture, NOW};

    /// The nonce that `ocsp-nonce.der` repeats.
    const SENT: [u8; 16] = [
        0x9d, 0xcc, 0x18, 0x42, 0x5c, 0x7b, 0x95, 0xe0, 0x8b, 0x14, 0x09, 0x3e, 0x73, 0xf5, 0xfa,
        0x0d,
    ];

    fn answer(cert: &str, response: &[u8], now: i64) -> Result<Answer, String> {
        answer_to(&SENT, cert, response, now)
    }

    fn answer_to(nonce: &[u8], cert: &str, response: &[u8], now: i64) -> Result<Answer, String> {
        let (cert, issuer) = (fixture(cert), fixture("ca.pem"));
        let (_, cert) = parse_x509_certificate(&cert).unwrap();
        let (_, issuer) = parse_x509_certificate(&issuer).unwrap();
        let id = CertId::new(&cert, &issuer);
        read_response(response, &id, &issuer, nonce, MAX_AGE_SECS, now)
    }

    const DAY: i64 = 24 * 60 * 60;
    /// thisUpdate of `ocsp-good.der`, `ocsp-revoked.der` and `ocsp-nonce.der`.
    const GOOD_AT: i64 = 1_798_037_379;
    const REVOKED_AT: i64 = 1_798_037_380;
    const NONCE_AT: i64 = 1_798_097_002;
    /// thisUpdate of `list-ocsp-revoked.der` and `list-ocsp-hold.der`.
    const LIST_REVOKED_AT: i64 = 1_798_118_087;
    const LIST_HOLD_AT: i64 = 1_798_118_087;

    fn limited(cert: &str, name: &str, max_age: i64, now: i64) -> Result<RevocationStatus, String> {
        let (cert, issuer) = (fixture(cert), fixture("ca.pem"));
        let (_, cert) = parse_x509_certificate(&cert).unwrap();
        let (_, issuer) = parse_x509_certificate(&issuer).unwrap();
        let id = CertId::new(&cert, &issuer);
        read_response(&fixture(name), &id, &issuer, &SENT, max_age, now).and_then(|a| {
            if a.expired {
                assert!(matches!(a.status, RevocationStatus::Revoked(_)));
                return Err(OUT_OF_DATE.to_string());
            }
            Ok(a.status)
        })
    }

    #[test]
    fn only_final_revocations_outlive_their_end_date() {
        let read = |name: &str, now| {
            let (cert, issuer) = (fixture("list-leaf.pem"), fixture("list-ca.pem"));
            let (_, cert) = parse_x509_certificate(&cert).unwrap();
            let (_, issuer) = parse_x509_certificate(&issuer).unwrap();
            let id = CertId::new(&cert, &issuer);
            read_response(&fixture(name), &id, &issuer, &SENT, MAX_AGE_SECS, now)
        };
        // Both answers last for an hour.
        for (name, at, is_final) in [
            ("list-ocsp-revoked.der", LIST_REVOKED_AT, true),
            ("list-ocsp-hold.der", LIST_HOLD_AT, false),
        ] {
            let last = at + 3600 + CLOCK_SKEW_SECS;
            let answer = read(name, last).unwrap();
            assert!(matches!(answer.status, RevocationStatus::Revoked(_)));
            assert!(!answer.expired);
            for now in [last + 1, at + 2 * MAX_AGE_SECS] {
                let answer = read(name, now);
                if is_final {
                    let answer = answer.unwrap();
                    assert!(matches!(answer.status, RevocationStatus::Revoked(_)));
                    assert!(answer.expired);
                } else {
                    assert_eq!(answer, Err(OUT_OF_DATE.to_string()));
                }
            }
            // One from the future is not even an old revocation.
            assert!(read(name, at - CLOCK_SKEW_SECS).is_ok());
            let early = read(name, at - CLOCK_SKEW_SECS - 1);
            assert_eq!(early, Err(OUT_OF_DATE.to_string()));
        }
    }

    #[test]
    fn good_answers_without_a_nonce_have_their_own_limit() {
        for max_age in [DAY, 10 * DAY] {
            let last = GOOD_AT + max_age + CLOCK_SKEW_SECS;
            let read = |now| limited("leaf.pem", "ocsp-good.der", max_age, now);
            assert_eq!(read(last), Ok(RevocationStatus::Good));
            assert_eq!(read(last + 1), Err(TOO_OLD_WITHOUT_NONCE.to_string()));
            // Both limits have passed, so the answer is simply out of date.
            let err = read(GOOD_AT + MAX_AGE_SECS + CLOCK_SKEW_SECS + 1).unwrap_err();
            assert!(err.contains("out of date"), "{err}");
        }
    }

    #[test]
    fn the_limit_without_a_nonce_never_extends_the_general_one() {
        let last = GOOD_AT + MAX_AGE_SECS + CLOCK_SKEW_SECS;
        for max_age in [MAX_AGE_SECS, MAX_AGE_SECS + DAY, i64::MAX] {
            let read = |now| limited("leaf.pem", "ocsp-good.der", max_age, now);
            assert_eq!(read(last), Ok(RevocationStatus::Good));
            assert!(read(last + 1).unwrap_err().contains("out of date"));
        }
    }

    #[test]
    fn a_repeated_nonce_exempts_only_from_the_shorter_limit() {
        let last = NONCE_AT + MAX_AGE_SECS + CLOCK_SKEW_SECS;
        let read = |now| limited("leaf.pem", "ocsp-nonce.der", 1, now);
        assert_eq!(read(last), Ok(RevocationStatus::Good));
        assert!(read(last + 1).unwrap_err().contains("out of date"));
        // Another nonce is refused at any age.
        for now in [NONCE_AT, last] {
            let err = answer_to(&[7; 16], "leaf.pem", &fixture("ocsp-nonce.der"), now);
            assert!(err.unwrap_err().contains("another request"));
        }
    }

    #[test]
    fn an_old_revocation_counts_without_a_nonce() {
        let last = REVOKED_AT + MAX_AGE_SECS + CLOCK_SKEW_SECS;
        let read = |now| limited("revoked.pem", "ocsp-revoked.der", 1, now);
        assert!(matches!(read(last), Ok(RevocationStatus::Revoked(_))));
        assert!(read(last + 1).unwrap_err().contains("out of date"));
    }

    #[test]
    fn only_clear_refusals_are_asked_again() {
        for status in 0..=7 {
            let refused = is_refusal(&[SEQUENCE, 3, ENUMERATED, 1, status]);
            assert_eq!(refused, status == 1 || status == 6, "{status}");
        }
        for other in [&b""[..], b"<html>", &[SEQUENCE, 3, ENUMERATED, 1]] {
            assert!(!is_refusal(other));
        }
        assert!(!is_refusal(&fixture("ocsp-good.der")));
    }

    #[test]
    fn request_matches_the_one_openssl_makes() {
        let (cert, issuer) = (fixture("leaf.pem"), fixture("ca.pem"));
        let (_, cert) = parse_x509_certificate(&cert).unwrap();
        let (_, issuer) = parse_x509_certificate(&issuer).unwrap();
        assert_eq!(
            hex::encode(CertId::new(&cert, &issuer).request(Some(&SENT))),
            "30683066303f303d303b300906052b0e03021a050004146271adc94f08e3\
             669f1ac9509c3c7ca81f7b624d04148d2f07619aec72ffb9a008172382ec\
             9fdec56b5f02020a01a2233021301f06092b060105050730010204120410\
             9dcc18425c7b95e08b14093e73f5fa0d"
        );
    }

    #[test]
    fn signed_answers_are_read() {
        // The issuer signed both. This responder ignores the nonce.
        let good = answer("leaf.pem", &fixture("ocsp-good.der"), NOW).unwrap();
        assert_eq!(good.status, RevocationStatus::Good);
        assert_eq!(good.unchecked_responder, None);
        let revoked = answer("revoked.pem", &fixture("ocsp-revoked.der"), NOW).unwrap();
        assert_eq!(
            revoked.status,
            RevocationStatus::Revoked("on 2025-01-01 (KeyCompromise)".to_string())
        );
    }

    #[test]
    fn appointed_responders_are_checked_unless_the_issuer_says_no() {
        for (name, cert, to_check) in [
            ("ocsp-responder-nocheck.der", "leaf.pem", false),
            ("ocsp-responder-crl.der", "leaf.pem", true),
            ("ocsp-delegated.der", "revoked.pem", true),
        ] {
            let answer = answer(cert, &fixture(name), NOW).unwrap();
            assert_eq!(answer.unchecked_responder.is_some(), to_check, "{name}");
        }
    }

    #[test]
    fn a_repeated_nonce_has_to_be_the_one_that_was_sent() {
        let response = fixture("ocsp-nonce.der");
        assert!(answer_to(&SENT, "leaf.pem", &response, NOW).is_ok());
        for other in [&[7; 16][..], &SENT[..15], &[]] {
            let err = answer_to(other, "leaf.pem", &response, NOW).unwrap_err();
            assert!(err.contains("another request"), "{err}");
        }
    }

    #[test]
    fn answers_that_prove_nothing_are_refused() {
        let forged = answer("revoked.pem", &fixture("ocsp-forged.der"), NOW);
        assert!(forged.unwrap_err().contains("not signed"));
        let other = answer("leaf.pem", &fixture("ocsp-revoked.der"), NOW);
        assert!(other.unwrap_err().contains("other certificates"));
        // The CA issued the signer's certificate, but not for signing answers.
        let leaf = answer("revoked.pem", &fixture("ocsp-by-leaf.der"), NOW);
        assert!(leaf.unwrap_err().contains("not signed"));
        // The answer's own end date is in 2125.
        for now in [0, NOW + MAX_AGE_SECS] {
            assert!(answer("leaf.pem", &fixture("ocsp-good.der"), now).is_err());
        }
    }

    #[test]
    fn damaged_answers_are_errors() {
        let whole = fixture("ocsp-nonce.der");
        for length in 0..whole.len() {
            assert!(answer("leaf.pem", &whole[..length], NOW).is_err());
        }
        for position in 0..whole.len() {
            let mut damaged = whole.clone();
            damaged[position] ^= 0x01;
            // Some bytes, such as an unused certificate, do not matter.
            let _ = answer("leaf.pem", &damaged, NOW);
        }
    }
}
