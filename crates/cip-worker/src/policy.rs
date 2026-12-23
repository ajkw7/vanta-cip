//! Limits on what a tenant's scans and webhooks may reach from this server.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use cip_discovery_tls::{is_public_address, TlsTarget};
use cip_discovery_x509::{check_item_count, ScanRoots};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::parse_tls_target;
use crate::revocation::{
    parse_max_ca_crl_hours, parse_max_crl_hours, parse_max_crl_hours_by_issuer,
    parse_max_hours_without_nonce, RevocationPolicy,
};

/// The default denies everything internal: no private addresses, no local paths.
#[derive(Debug, Clone, Default)]
pub struct ScanPolicy {
    pub allow_private_targets: bool,
    pub scan_roots: ScanRoots,
    pub revocation: RevocationPolicy,
}

impl ScanPolicy {
    /// Reads `CIP_ALLOW_PRIVATE_TARGETS` and `CIP_SCAN_ROOTS` (separated like
    /// `PATH`). With no roots set, a server bound to loopback may scan its
    /// working directory; any other bind may not scan paths at all. Also reads
    /// `CIP_REVOCATION_CHECKS`, `CIP_REVOCATION_ALLOW_PRIVATE`,
    /// `CIP_REVOCATION_NO_NONCE_MAX_AGE_HOURS`, `CIP_REVOCATION_CRL_MAX_AGE_HOURS`,
    /// `CIP_REVOCATION_CRL_MAX_AGE_HOURS_BY_ISSUER` and
    /// `CIP_REVOCATION_CA_CRL_MAX_AGE_HOURS`.
    pub fn from_env(bind_addr: &str) -> Result<Self, String> {
        let is_on = |name| {
            std::env::var(name).is_ok_and(|v| {
                matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
            })
        };
        let text = |name| std::env::var_os(name).map(|v| v.to_string_lossy().into_owned());
        let max_age = text("CIP_REVOCATION_NO_NONCE_MAX_AGE_HOURS");
        let max_crl_age = text("CIP_REVOCATION_CRL_MAX_AGE_HOURS");
        let issuer_crl_ages = text("CIP_REVOCATION_CRL_MAX_AGE_HOURS_BY_ISSUER");
        let max_ca_crl_age = text("CIP_REVOCATION_CA_CRL_MAX_AGE_HOURS");
        Ok(Self {
            allow_private_targets: is_on("CIP_ALLOW_PRIVATE_TARGETS"),
            scan_roots: ScanRoots::from_env(is_loopback_bind(bind_addr))?,
            revocation: RevocationPolicy {
                enabled: is_on("CIP_REVOCATION_CHECKS"),
                allow_private: is_on("CIP_REVOCATION_ALLOW_PRIVATE"),
                max_hours_without_nonce: parse_max_hours_without_nonce(max_age.as_deref())?,
                max_crl_hours: parse_max_crl_hours(max_crl_age.as_deref())?,
                max_ca_crl_hours: parse_max_ca_crl_hours(max_ca_crl_age.as_deref())?,
                max_crl_hours_by_issuer: parse_max_crl_hours_by_issuer(issuer_crl_ages.as_deref())?,
            },
        })
    }

    /// Parses targets and rejects internal IP literals. Host names are checked
    /// when they are resolved, just before connecting.
    pub fn check_targets(&self, specs: &[String]) -> Result<Vec<TlsTarget>, String> {
        check_item_count(specs.len(), "targets")?;
        specs
            .iter()
            .map(|spec| {
                let target = parse_tls_target(spec)?;
                match target.host.parse::<IpAddr>() {
                    Ok(ip) if !self.allows(ip) => Err(blocked(spec)),
                    _ => Ok(target),
                }
            })
            .collect()
    }

    pub fn check_paths<P: AsRef<Path>>(&self, paths: &[P]) -> Result<(), String> {
        self.scan_roots.check(paths)
    }

    pub fn check_webhook_url(&self, raw: &str) -> Result<(), String> {
        let url = reqwest::Url::parse(raw).map_err(|e| format!("invalid webhook URL: {e}"))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err("webhook URL must use http or https".to_string());
        }
        let host = url.host_str().unwrap_or_default();
        let literal = host.trim_start_matches('[').trim_end_matches(']');
        match literal.parse::<IpAddr>() {
            Ok(ip) if !self.allows(ip) => Err(blocked(host)),
            _ => Ok(()),
        }
    }

    /// Client for webhook delivery. Unless private targets are allowed, it only
    /// connects to public addresses, and uses no redirects or proxy because
    /// either could reach an address that was never checked here.
    pub fn http_client(&self) -> Result<reqwest::Client, reqwest::Error> {
        let builder = outbound_client(self.allow_private_targets);
        if self.allow_private_targets {
            return builder.build();
        }
        builder
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
    }

    fn allows(&self, ip: IpAddr) -> bool {
        self.allow_private_targets || is_public_address(ip)
    }
}

/// A client that finds only public addresses for host names, unless
/// `allow_private`. Callers check IP addresses in URLs themselves.
pub(crate) fn outbound_client(allow_private: bool) -> reqwest::ClientBuilder {
    let builder = reqwest::Client::builder();
    if allow_private {
        builder
    } else {
        builder.dns_resolver(Arc::new(PublicOnlyResolver))
    }
}

/// Whether a server listening on `bind_addr` is reachable from this machine only.
pub fn is_loopback_bind(bind_addr: &str) -> bool {
    bind_addr == "localhost" || bind_addr.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn blocked(what: &str) -> String {
    format!("{what} is not a public address (CIP_ALLOW_PRIVATE_TARGETS=true allows internal hosts)")
}

struct PublicOnlyResolver;

impl Resolve for PublicOnlyResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let public: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|addr| is_public_address(addr.ip()))
                .collect();
            if public.is_empty() {
                return Err(blocked(name.as_str()).into());
            }
            let addrs: Addrs = Box::new(public.into_iter());
            Ok(addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cip_discovery_x509::MAX_SCAN_ITEMS;

    fn specs(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn internal_targets_need_the_opt_in() {
        let policy = ScanPolicy::default();
        for spec in [
            "127.0.0.1:443",
            "169.254.169.254",
            "[::1]:8443",
            "10.0.0.5:22",
        ] {
            assert!(policy.check_targets(&specs(&[spec])).is_err(), "{spec}");
        }
        let ok = policy
            .check_targets(&specs(&["example.com", "1.1.1.1:853"]))
            .unwrap();
        assert_eq!(ok.len(), 2);

        let open = ScanPolicy {
            allow_private_targets: true,
            ..ScanPolicy::default()
        };
        assert!(open.check_targets(&specs(&["10.0.0.5:22"])).is_ok());
    }

    #[test]
    fn scan_size_is_capped() {
        let policy = ScanPolicy::default();
        let many = vec!["example.com".to_string(); MAX_SCAN_ITEMS + 1];
        assert!(policy.check_targets(&many).is_err());
        assert!(policy.check_targets(&many[1..]).is_ok());
    }

    #[test]
    fn webhook_urls_are_checked() {
        let policy = ScanPolicy::default();
        for url in [
            "http://127.0.0.1/hook",
            "http://2130706433/hook",
            "http://[::ffff:10.0.0.1]/hook",
            "http://169.254.169.254/latest/meta-data",
            "file:///etc/passwd",
            "not a url",
        ] {
            assert!(policy.check_webhook_url(url).is_err(), "{url}");
        }
        assert!(policy
            .check_webhook_url("https://hooks.example.com/x")
            .is_ok());
    }

    #[test]
    fn only_loopback_binds_default_to_the_working_directory() {
        assert!(is_loopback_bind("127.0.0.1"));
        assert!(is_loopback_bind("::1"));
        assert!(is_loopback_bind("localhost"));
        assert!(!is_loopback_bind("0.0.0.0"));
        assert!(!is_loopback_bind("192.168.1.10"));
    }
}
