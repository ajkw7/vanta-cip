//! Looks a certificate up in a certificate revocation list (RFC 5280).

use cip_core::RevocationStatus;
use x509_parser::extensions::{DistributionPointName, GeneralName, ParsedExtension};
use x509_parser::prelude::*;

use cip_discovery_x509::can_check_signature;

use super::{is_current, revoked_details};

/// For how long a list is used at most, whatever end date it has. Offline
/// authorities issue one a year. "Good" has a shorter limit, [`MaxAge`].
pub(super) const MAX_AGE_SECS: i64 = 400 * 24 * 60 * 60;

/// How many seconds old a list may be to show that a certificate is good. Lists
/// carry no nonce, so an older one could be a replay from before a revocation.
#[derive(Debug, Clone, Copy)]
pub(super) struct MaxAge {
    /// For certificates of authorities, often covered by an offline authority.
    pub(super) ca: i64,
    pub(super) end_entity: i64,
}

#[derive(Debug, PartialEq)]
pub(super) struct Reading {
    pub(super) status: RevocationStatus,
    /// When the list was issued.
    pub(super) this_update: i64,
}

/// Reads what the list downloaded from `url` says about a certificate. A list
/// that `issuer_der` did not sign, that does not cover the certificate, or that
/// is out of date, is an error. So is one older than `max_age` allows, unless it
/// names the certificate: an old revocation still counts.
pub(super) fn read_list(
    list: &[u8],
    cert_der: &[u8],
    issuer_der: &[u8],
    url: &str,
    max_age: MaxAge,
    now: i64,
) -> Result<Reading, String> {
    let (_, cert) = parse_x509_certificate(cert_der).map_err(|e| e.to_string())?;
    let (_, issuer) = parse_x509_certificate(issuer_der).map_err(|e| e.to_string())?;
    let (_, list) = parse_x509_crl(list).map_err(|_| "malformed CRL".to_string())?;
    if list.issuer().as_raw() != issuer.subject().as_raw()
        || !can_check_signature(issuer.public_key(), &list.signature_algorithm)
        || list.verify_signature(issuer.public_key()).is_err()
    {
        return Err("CRL is not signed by the issuer".to_string());
    }
    let next_update = list.next_update().map(|t| t.timestamp());
    let this_update = list.last_update().timestamp();
    if !is_current(this_update, next_update, now, MAX_AGE_SECS) {
        return Err("CRL is out of date".to_string());
    }
    check_scope(&list, cert.is_ca(), url)?;

    let entry = list
        .iter_revoked_certificates()
        .find(|entry| entry.raw_serial() == cert.raw_serial());
    let Some(entry) = entry else {
        let (max_age, setting) = if cert.is_ca() {
            (max_age.ca, "CIP_REVOCATION_CA_CRL_MAX_AGE_HOURS")
        } else {
            (max_age.end_entity, "CIP_REVOCATION_CRL_MAX_AGE_HOURS")
        };
        if !is_current(this_update, next_update, now, max_age.min(MAX_AGE_SECS)) {
            return Err(format!("CRL is older than {setting} allows"));
        }
        return Ok(Reading {
            status: RevocationStatus::Good,
            this_update,
        });
    };
    let at = entry.revocation_date.timestamp();
    let reason = entry.reason_code().map(|(_, reason)| reason);
    Ok(Reading {
        status: RevocationStatus::Revoked(revoked_details(at, reason)),
        this_update,
    })
}

/// A list can cover only part of an authority's certificates. Being absent from
/// such a list means nothing unless it is the part this certificate belongs to.
fn check_scope(list: &CertificateRevocationList<'_>, is_ca: bool, url: &str) -> Result<(), String> {
    let partial = || Err("CRL does not cover the certificate".to_string());
    for extension in list.extensions() {
        match extension.parsed_extension() {
            ParsedExtension::IssuingDistributionPoint(scope) => {
                let from_url = match &scope.distribution_point {
                    None => true,
                    Some(DistributionPointName::FullName(names)) => names
                        .iter()
                        .any(|name| matches!(name, GeneralName::URI(uri) if *uri == url)),
                    Some(DistributionPointName::NameRelativeToCRLIssuer(_)) => false,
                };
                if !from_url
                    || scope.indirect_crl
                    || scope.only_some_reasons.is_some()
                    || scope.only_contains_attribute_certs
                    || (scope.only_contains_user_certs && is_ca)
                    || (scope.only_contains_ca_certs && !is_ca)
                {
                    return partial();
                }
            }
            // Such as a list of changes to another list.
            _ if extension.critical => return partial(),
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::revocation::tests::{fixture, NOW};
    use crate::revocation::CLOCK_SKEW_SECS;

    const DAY: i64 = 24 * 60 * 60;
    /// No limit besides the general one.
    const LONGEST: MaxAge = MaxAge {
        ca: MAX_AGE_SECS,
        end_entity: MAX_AGE_SECS,
    };
    /// thisUpdate of `list-old.crl` and `list-revoked.crl`. Both end in 2125.
    const ISSUED: i64 = NOW - 4 * DAY;

    fn listed(
        list: &str,
        cert: &str,
        max_age: MaxAge,
        now: i64,
    ) -> Result<RevocationStatus, String> {
        read_list(
            &fixture(list),
            &fixture(cert),
            &fixture("list-ca.pem"),
            "http://revocation.test/list.crl",
            max_age,
            now,
        )
        .map(|reading| {
            assert_eq!(reading.this_update, ISSUED);
            reading.status
        })
    }

    #[test]
    fn good_has_a_limit_for_each_kind_of_certificate() {
        let max_age = MaxAge {
            ca: 30 * DAY,
            end_entity: 10 * DAY,
        };
        for (cert, days, setting) in [
            ("list-sub.pem", 30, "CIP_REVOCATION_CA_CRL_MAX_AGE_HOURS"),
            ("list-leaf.pem", 10, "CIP_REVOCATION_CRL_MAX_AGE_HOURS"),
        ] {
            let last = ISSUED + days * DAY + CLOCK_SKEW_SECS;
            let read = |now| listed("list-old.crl", cert, max_age, now);
            assert_eq!(read(last), Ok(RevocationStatus::Good), "{cert}");
            let err = read(last + 1).unwrap_err();
            assert_eq!(err, format!("CRL is older than {setting} allows"));
        }
    }

    #[test]
    fn revoked_counts_until_the_general_limit() {
        let max_age = MaxAge {
            ca: 1,
            end_entity: 1,
        };
        let last = ISSUED + MAX_AGE_SECS + CLOCK_SKEW_SECS;
        for cert in ["list-sub.pem", "list-leaf.pem"] {
            let read = |now| listed("list-revoked.crl", cert, max_age, now);
            for now in [NOW, last] {
                assert!(matches!(read(now), Ok(RevocationStatus::Revoked(_))));
            }
            assert!(read(last + 1).unwrap_err().contains("out of date"));
        }
    }

    #[test]
    fn the_limits_for_good_never_extend_the_general_one() {
        let last = ISSUED + MAX_AGE_SECS + CLOCK_SKEW_SECS;
        let max_age = MaxAge {
            ca: i64::MAX,
            end_entity: i64::MAX,
        };
        for cert in ["list-sub.pem", "list-leaf.pem"] {
            let read = |now| listed("list-old.crl", cert, max_age, now);
            assert_eq!(read(last), Ok(RevocationStatus::Good));
            assert!(read(last + 1).unwrap_err().contains("out of date"));
        }
    }

    #[test]
    fn lists_are_only_used_while_they_are_current() {
        let read = |now| {
            read_list(
                &fixture("ca.crl"),
                &fixture("crl-revoked.pem"),
                &fixture("ca.pem"),
                "http://revocation.test/ca.crl",
                LONGEST,
                now,
            )
            .map(|reading| reading.status)
        };
        assert!(matches!(read(NOW), Ok(RevocationStatus::Revoked(_))));
        for now in [0, NOW + MAX_AGE_SECS] {
            assert!(read(now).unwrap_err().contains("out of date"));
        }
    }

    #[test]
    fn partial_lists_only_count_for_the_certificates_they_cover() {
        let read = |url| {
            read_list(
                &fixture("partial.crl"),
                &fixture("leaf.pem"),
                &fixture("ca.pem"),
                url,
                LONGEST,
                NOW,
            )
            .map(|reading| reading.status)
        };
        assert_eq!(
            read("http://revocation.test/ca.crl"),
            Ok(RevocationStatus::Good)
        );
        let err = read("http://revocation.test/other.crl").unwrap_err();
        assert!(err.contains("does not cover"), "{err}");
    }
}
