//! Asks certificate authorities whether scanned certificates were revoked, by
//! OCSP and then by CRL.
//!
//! The addresses come from inside the certificates, so whoever made one chooses
//! what this server connects to. Requests go to public addresses only, follow no
//! redirects, and are limited in number, size and time.

mod crl;
mod ocsp;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use chrono::DateTime;
use cip_core::{DigitalTwin, NodeId, RevocationStatus};
use cip_discovery_tls::is_public_address;
use cip_discovery_x509::{IssuerCheck, IssuerIndex};
use cip_storage::TwinStore;
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, OnceCell, Semaphore, SemaphorePermit};
use x509_parser::extensions::{DistributionPointName, GeneralName, ParsedExtension};
use x509_parser::oid_registry::OID_PKIX_ACCESS_DESCRIPTOR_OCSP;
use x509_parser::prelude::*;

use ocsp::{Answer, CertId};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const SCAN_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_OCSP_BYTES: usize = 64 * 1024;
const MAX_CRL_BYTES: usize = 10 * 1024 * 1024;
/// For all answers of one scan together.
const MAX_SCAN_BYTES: usize = 64 * 1024 * 1024;
const MAX_SCAN_REQUESTS: usize = 200;
const MAX_URLS_PER_KIND: usize = 2;
const CONCURRENCY: usize = 8;
/// Allowed difference between this clock and the authority's.
const CLOCK_SKEW_SECS: i64 = 300;
/// For how long an answer without an end date is used.
const DEFAULT_LIFETIME_SECS: i64 = 7 * 24 * 60 * 60;

/// Public authorities may sign answers in advance for up to ten days (CA/Browser
/// Forum Baseline Requirements, 4.9.10), and few of them repeat a nonce.
const DEFAULT_MAX_HOURS_WITHOUT_NONCE: u32 = 10 * 24;

/// The same requirements (4.9.7) let public authorities use a CRL for at most ten
/// days if it covers end-entity certificates, and for twelve months if it covers
/// certificates of authorities.
const DEFAULT_MAX_CRL_HOURS: u32 = 10 * 24;
const DEFAULT_MAX_CA_CRL_HOURS: u32 = 366 * 24;

/// How much older than the newest known CRL of its source a CRL may be to show
/// that a certificate is good. Servers of a delivery network can differ by about
/// one issue, and busy authorities issue at least daily.
const MAX_CRL_LAG_SECS: i64 = 24 * 60 * 60;

/// Whether to check for revocation, and what the checks may connect to. The
/// default is not to check: it tells authorities which certificates are scanned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationPolicy {
    pub enabled: bool,
    /// For private authorities. Separate from scanning private targets, because
    /// here the scanned certificate chooses the address.
    pub allow_private: bool,
    /// How old a "good" OCSP answer that does not repeat the nonce may be: it
    /// could be a replay from before a revocation. This only shortens the other
    /// limits on an answer.
    pub max_hours_without_nonce: u32,
    /// How old a CRL may be to show that an end-entity certificate is good. It
    /// has no nonce, so it could be a replay too. This only shortens the other
    /// limits on a CRL, and does not affect the certificates it lists.
    pub max_crl_hours: u32,
    /// The same for certificates of authorities.
    pub max_ca_crl_hours: u32,
    /// Replaces `max_crl_hours` for the authorities whose certificates have these
    /// SHA-256 fingerprints, in lower-case hex. Not names, which anyone can use.
    pub max_crl_hours_by_issuer: HashMap<String, u32>,
}

impl Default for RevocationPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_private: false,
            max_hours_without_nonce: DEFAULT_MAX_HOURS_WITHOUT_NONCE,
            max_crl_hours: DEFAULT_MAX_CRL_HOURS,
            max_ca_crl_hours: DEFAULT_MAX_CA_CRL_HOURS,
            max_crl_hours_by_issuer: HashMap::new(),
        }
    }
}

/// Reads `CIP_REVOCATION_NO_NONCE_MAX_AGE_HOURS`, up to the limit for all OCSP
/// answers.
pub(crate) fn parse_max_hours_without_nonce(value: Option<&str>) -> Result<u32, String> {
    let name = "CIP_REVOCATION_NO_NONCE_MAX_AGE_HOURS";
    let default = DEFAULT_MAX_HOURS_WITHOUT_NONCE;
    parse_hours(name, value, default, ocsp::MAX_AGE_SECS)
}

/// Reads `CIP_REVOCATION_CRL_MAX_AGE_HOURS`, up to the limit for all CRLs.
pub(crate) fn parse_max_crl_hours(value: Option<&str>) -> Result<u32, String> {
    let name = "CIP_REVOCATION_CRL_MAX_AGE_HOURS";
    parse_hours(name, value, DEFAULT_MAX_CRL_HOURS, crl::MAX_AGE_SECS)
}

/// Reads `CIP_REVOCATION_CA_CRL_MAX_AGE_HOURS`, up to the limit for all CRLs.
pub(crate) fn parse_max_ca_crl_hours(value: Option<&str>) -> Result<u32, String> {
    let name = "CIP_REVOCATION_CA_CRL_MAX_AGE_HOURS";
    parse_hours(name, value, DEFAULT_MAX_CA_CRL_HOURS, crl::MAX_AGE_SECS)
}

/// Reads `CIP_REVOCATION_CRL_MAX_AGE_HOURS_BY_ISSUER`: `fingerprint=hours`, separated
/// by commas. Fingerprints may have colons, as OpenSSL prints them.
pub(crate) fn parse_max_crl_hours_by_issuer(
    value: Option<&str>,
) -> Result<HashMap<String, u32>, String> {
    let name = "CIP_REVOCATION_CRL_MAX_AGE_HOURS_BY_ISSUER";
    let mut limits = HashMap::new();
    let entries = value.unwrap_or_default().split(',').map(str::trim);
    for entry in entries.filter(|entry| !entry.is_empty()) {
        let (fingerprint, hours) = entry
            .split_once('=')
            .filter(|(_, hours)| !hours.trim().is_empty())
            .ok_or_else(|| format!("{name} needs fingerprint=hours, not '{entry}'"))?;
        let fingerprint = fingerprint.trim().replace(':', "").to_ascii_lowercase();
        if fingerprint.len() != 64 || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "{name} needs the SHA-256 fingerprint of a CA certificate, not '{entry}'"
            ));
        }
        let hours = parse_hours(name, Some(hours), DEFAULT_MAX_CRL_HOURS, crl::MAX_AGE_SECS)?;
        if limits.insert(fingerprint, hours).is_some() {
            return Err(format!("{name} names a certificate twice: '{entry}'"));
        }
    }
    Ok(limits)
}

/// Unset or empty means the default, and anything but whole hours up to
/// `max_secs` is an error.
fn parse_hours(
    name: &str,
    value: Option<&str>,
    default: u32,
    max_secs: i64,
) -> Result<u32, String> {
    let value = value.unwrap_or_default().trim();
    if value.is_empty() {
        return Ok(default);
    }
    let most = max_secs / 3600;
    value
        .parse()
        .ok()
        .filter(|hours| (1..=most).contains(&i64::from(*hours)))
        .ok_or_else(|| format!("{name} must be a whole number from 1 to {most}, not '{value}'"))
}

/// Records the status of every certificate that names an OCSP responder or CRL.
/// `store` remembers the CRLs seen.
pub(crate) async fn check_revocation(
    twin: &mut DigitalTwin,
    policy: &RevocationPolicy,
    store: &Arc<dyn TwinStore>,
) {
    if !policy.enabled {
        return;
    }
    let client = match crate::policy::outbound_client(policy.allow_private)
        .timeout(REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
    {
        Ok(client) => client,
        Err(e) => {
            tracing::error!("revocation checks are not possible: {e}");
            return;
        }
    };
    let fetcher = Fetcher::new(client, policy.clone(), Arc::clone(store));
    check_with(twin, &fetcher, chrono::Utc::now().timestamp()).await;
}

async fn check_with(twin: &mut DigitalTwin, fetcher: &Fetcher, now: i64) {
    let jobs = jobs(twin);
    let mut statuses: HashMap<NodeId, RevocationStatus> = jobs
        .iter()
        .map(|job| {
            let reason = "the checks of this scan took too long".to_string();
            (job.id, RevocationStatus::Unknown(reason))
        })
        .collect();
    let mut answers = futures_util::stream::iter(jobs)
        .map(|job| async move { (job.id, check_one(&job, fetcher, now).await) })
        .buffer_unordered(CONCURRENCY);
    let collect = async {
        while let Some((id, status)) = answers.next().await {
            statuses.insert(id, status);
        }
    };
    let _ = tokio::time::timeout(SCAN_TIMEOUT, collect).await;
    drop(answers);
    for (id, status) in statuses {
        if let Some(cert) = twin.certificates.get_mut(&id) {
            cert.x509.revocation = Some(status);
        }
    }
}

struct Job {
    id: NodeId,
    der: Vec<u8>,
    /// `None` if the scan did not find a certificate that signed this one.
    issuer: Option<Vec<u8>>,
    ocsp_urls: Vec<String>,
    crl_urls: Vec<String>,
}

fn jobs(twin: &DigitalTwin) -> Vec<Job> {
    let index = IssuerIndex::new(twin);
    twin.certificates
        .values()
        .filter_map(|cert| {
            let der = cert.x509.der.as_slice();
            let (_, parsed) = parse_x509_certificate(der).ok()?;
            let (ocsp_urls, crl_urls) = revocation_urls(&parsed);
            if ocsp_urls.is_empty() && crl_urls.is_empty() {
                return None;
            }
            let issuer = match index.check(der) {
                IssuerCheck::Valid(issuer) => Some(issuer.to_vec()),
                IssuerCheck::Invalid | IssuerCheck::Unknown => None,
            };
            Some(Job {
                id: cert.meta.id,
                der: der.to_vec(),
                issuer,
                ocsp_urls,
                crl_urls,
            })
        })
        .collect()
}

fn revocation_urls(cert: &X509Certificate<'_>) -> (Vec<String>, Vec<String>) {
    let (mut ocsp, mut crl) = (Vec::new(), Vec::new());
    for extension in cert.iter_extensions() {
        match extension.parsed_extension() {
            ParsedExtension::AuthorityInfoAccess(access) => ocsp.extend(
                access
                    .iter()
                    .filter(|d| d.access_method == OID_PKIX_ACCESS_DESCRIPTOR_OCSP)
                    .filter_map(|d| http_url(&d.access_location)),
            ),
            ParsedExtension::CRLDistributionPoints(points) => {
                for point in points.iter() {
                    // A CRL from another issuer, or for some reasons only, is
                    // not an answer that can be used here.
                    if point.crl_issuer.is_some() || point.reasons.is_some() {
                        continue;
                    }
                    if let Some(DistributionPointName::FullName(names)) = &point.distribution_point
                    {
                        crl.extend(names.iter().filter_map(http_url));
                    }
                }
            }
            _ => {}
        }
    }
    ocsp.truncate(MAX_URLS_PER_KIND);
    crl.truncate(MAX_URLS_PER_KIND);
    (ocsp, crl)
}

fn http_url(name: &GeneralName<'_>) -> Option<String> {
    match name {
        GeneralName::URI(uri) if uri.starts_with("http://") || uri.starts_with("https://") => {
            Some(uri.to_string())
        }
        _ => None,
    }
}

async fn check_one(job: &Job, fetcher: &Fetcher, now: i64) -> RevocationStatus {
    let Some(issuer_der) = &job.issuer else {
        return RevocationStatus::Unknown("the issuer's certificate was not found".to_string());
    };
    let mut problems = Vec::new();
    // Set by an old answer saying "revoked", which is final. After it, no source
    // can show that the certificate is good, but one can confirm the revocation.
    let mut was_revoked = false;
    for url in &job.ocsp_urls {
        let problem = match ask_responder(job, issuer_der, url, fetcher, now).await {
            Ok(Answer {
                status: RevocationStatus::Revoked(details),
                expired: true,
                ..
            }) => {
                was_revoked = true;
                format!(
                    "{}, but says that the certificate was revoked {details}",
                    ocsp::OUT_OF_DATE
                )
            }
            Ok(answer) if was_revoked && answer.status == RevocationStatus::Good => continue,
            Ok(answer) => return answer.status,
            Err(e) => e,
        };
        // Not in the result if another address or the CRL answers.
        tracing::info!(certificate = ?job.id, "OCSP answer not used: {problem}");
        problems.push(problem);
    }
    match ask_lists(&job.der, issuer_der, &job.crl_urls, fetcher, now).await {
        Ok(RevocationStatus::Good) if was_revoked => {}
        Ok(status) => return status,
        Err(e) => problems.extend(e),
    }
    problems.dedup();
    RevocationStatus::Unknown(problems.join("; "))
}

/// Looks a certificate up in the first of its CRLs that can be used.
async fn ask_lists(
    der: &[u8],
    issuer_der: &[u8],
    urls: &[String],
    fetcher: &Fetcher,
    now: i64,
) -> Result<RevocationStatus, Vec<String>> {
    let hours = |hours: u32| i64::from(hours) * 3600;
    let policy = &fetcher.policy;
    let issuer = hex::encode(Sha256::digest(issuer_der));
    let own_limit = policy.max_crl_hours_by_issuer.get(&issuer);
    let max_age = crl::MaxAge {
        ca: hours(policy.max_ca_crl_hours),
        end_entity: hours(*own_limit.unwrap_or(&policy.max_crl_hours)),
    };
    let mut problems = Vec::new();
    for url in urls {
        let answer = match fetcher.crl(url).await {
            Ok(list) => {
                let (cert, issuer, url) = (der.to_vec(), issuer_der.to_vec(), url.clone());
                // Reading a long list takes a while.
                tokio::task::spawn_blocking(move || {
                    crl::read_list(&list, &cert, &issuer, &url, max_age, now)
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string()))
            }
            Err(e) => Err(e),
        };
        let answer = match answer {
            Ok(reading) => check_history(reading, issuer_der, urls, fetcher).await,
            Err(e) => Err(e),
        };
        match answer {
            Ok(status) => return Ok(status),
            Err(e) => {
                // The fingerprint is what a limit for this authority alone needs.
                tracing::info!(issuer_sha256 = %issuer, "CRL not used: {e}");
                problems.push(e);
            }
        }
    }
    Err(problems)
}

/// Remembers a list that was read, and refuses to conclude "good" from one that
/// is much older than another from the same source. A certificate it lists is
/// revoked in any case.
///
/// Only the time of issue is compared. CRL numbers would add nothing: a replayed
/// list has an older time too, and an authority that restarts its numbers would
/// be refused for as long as they are lower.
async fn check_history(
    reading: crl::Reading,
    issuer_der: &[u8],
    urls: &[String],
    fetcher: &Fetcher,
) -> Result<RevocationStatus, String> {
    let newest = match (
        list_source(issuer_der, urls),
        DateTime::from_timestamp(reading.this_update, 0),
    ) {
        (Ok(source), Some(at)) => fetcher
            .store
            .record_crl(&source, at)
            .await
            .map_err(|e| e.to_string()),
        (Err(e), _) => Err(e),
        (_, None) => Err("invalid time".to_string()),
    };
    if reading.status != RevocationStatus::Good {
        return Ok(reading.status);
    }
    match newest {
        Ok(newest) if is_rolled_back(reading.this_update, newest.timestamp()) => {
            Err("CRL is older than one seen before".to_string())
        }
        Ok(_) => Ok(reading.status),
        Err(e) => {
            tracing::error!("CRL could not be compared with earlier ones: {e}");
            Err("CRL could not be compared with earlier ones".to_string())
        }
    }
}

fn is_rolled_back(this_update: i64, newest: i64) -> bool {
    this_update < newest.saturating_sub(MAX_CRL_LAG_SECS + CLOCK_SKEW_SECS)
}

/// Identifies the lists that a certificate names. The key is part of it, so that
/// others with the authority's name, or its next key, have a history of their own.
/// All addresses are, because they offer the same list: blocking the first must
/// not make an old list from the second look new.
fn list_source(issuer_der: &[u8], urls: &[String]) -> Result<String, String> {
    let (_, issuer) = parse_x509_certificate(issuer_der).map_err(|e| e.to_string())?;
    let mut hash = Sha256::new();
    let parts = [issuer.subject().as_raw(), issuer.public_key().raw];
    for part in parts.into_iter().chain(urls.iter().map(String::as_bytes)) {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    Ok(hex::encode(hash.finalize()))
}

/// Asks an OCSP responder. If the issuer appointed the responder without exempting
/// it from checks, its answer counts only if a CRL shows that the responder's own
/// certificate is not revoked: with a stolen key anyone could answer "good".
async fn ask_responder(
    job: &Job,
    issuer_der: &[u8],
    url: &str,
    fetcher: &Fetcher,
    now: i64,
) -> Result<Answer, String> {
    let nonce: [u8; 32] = rand::random();
    let (request, without_nonce) = {
        let (_, cert) = parse_x509_certificate(&job.der).map_err(|e| e.to_string())?;
        let (_, issuer) = parse_x509_certificate(issuer_der).map_err(|e| e.to_string())?;
        let id = CertId::new(&cert, &issuer);
        (id.request(Some(&nonce)), id.request(None))
    };
    let mut response = fetcher.fetch(url, Some(request), MAX_OCSP_BYTES).await?;
    // Refusals are not signed, so anyone on the way can cause this. It gains them
    // nothing: the answer has the same limits as one that ignores the nonce.
    if ocsp::is_refusal(&response) {
        response = fetcher
            .fetch(url, Some(without_nonce), MAX_OCSP_BYTES)
            .await?;
    }
    let answer = {
        let (_, cert) = parse_x509_certificate(&job.der).map_err(|e| e.to_string())?;
        let (_, issuer) = parse_x509_certificate(issuer_der).map_err(|e| e.to_string())?;
        ocsp::read_response(
            &response,
            &CertId::new(&cert, &issuer),
            &issuer,
            &nonce,
            i64::from(fetcher.policy.max_hours_without_nonce) * 3600,
            now,
        )?
    };
    let Some(responder) = &answer.unchecked_responder else {
        return Ok(answer);
    };
    let (_, lists) = {
        let (_, responder) = parse_x509_certificate(responder).map_err(|e| e.to_string())?;
        revocation_urls(&responder)
    };
    match ask_lists(responder, issuer_der, &lists, fetcher, now).await {
        Ok(RevocationStatus::Good) => Ok(answer),
        Ok(_) => Err("the OCSP responder's own certificate was revoked".to_string()),
        Err(problems) => Err(format!(
            "the OCSP responder's own certificate could not be checked {problems:?}"
        )),
    }
}

fn is_current(this_update: i64, next_update: Option<i64>, now: i64, max_age: i64) -> bool {
    let until = next_update
        .unwrap_or(this_update.saturating_add(DEFAULT_LIFETIME_SECS))
        .min(this_update.saturating_add(max_age));
    this_update <= now.saturating_add(CLOCK_SKEW_SECS)
        && now <= until.saturating_add(CLOCK_SKEW_SECS)
}

fn revoked_details(at: i64, reason: Option<ReasonCode>) -> String {
    let day = DateTime::from_timestamp(at, 0)
        .map(|t| t.format("on %Y-%m-%d").to_string())
        .unwrap_or_else(|| "at an unknown time".to_string());
    match reason {
        Some(reason) => format!("{day} ({reason})"),
        None => day,
    }
}

type SharedList = Arc<OnceCell<Result<Arc<Vec<u8>>, String>>>;

/// Downloads within the limits of one scan.
struct Fetcher {
    client: reqwest::Client,
    policy: RevocationPolicy,
    store: Arc<dyn TwinStore>,
    requests_left: Semaphore,
    bytes_left: Semaphore,
    lists: Mutex<HashMap<String, SharedList>>,
}

impl Fetcher {
    fn new(client: reqwest::Client, policy: RevocationPolicy, store: Arc<dyn TwinStore>) -> Self {
        Self {
            client,
            policy,
            store,
            requests_left: Semaphore::new(MAX_SCAN_REQUESTS),
            bytes_left: Semaphore::new(MAX_SCAN_BYTES),
            lists: Mutex::default(),
        }
    }

    /// Certificates of one authority share a CRL, so each is fetched once.
    async fn crl(&self, url: &str) -> Result<Arc<Vec<u8>>, String> {
        let cell = {
            let mut lists = self.lists.lock().await;
            Arc::clone(lists.entry(url.to_string()).or_default())
        };
        cell.get_or_init(|| async { self.fetch(url, None, MAX_CRL_BYTES).await.map(Arc::new) })
            .await
            .clone()
    }

    async fn fetch(
        &self,
        url: &str,
        ocsp_request: Option<Vec<u8>>,
        max_bytes: usize,
    ) -> Result<Vec<u8>, String> {
        let url = reqwest::Url::parse(url).map_err(|_| "invalid address".to_string())?;
        let host = url.host_str().unwrap_or_default().to_string();
        // An IP address in a URL never reaches the client's resolver.
        let literal = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = literal.parse::<IpAddr>() {
            if !self.policy.allow_private && !is_public_address(ip) {
                return Err(format!("{host} is not a public address"));
            }
        }
        if !take(&self.requests_left, 1) {
            return Err("too many revocation requests in one scan".to_string());
        }
        let request = match ocsp_request {
            Some(body) => self
                .client
                .post(url)
                .header("Content-Type", "application/ocsp-request")
                .body(body),
            None => self.client.get(url),
        };
        // The error text can name internal addresses, so only the kind is kept.
        let failed = |e: reqwest::Error| {
            let what = if e.is_timeout() {
                "did not answer in time"
            } else {
                "could not be reached"
            };
            format!("{host} {what}")
        };
        let mut response = request.send().await.map_err(failed)?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(format!("{host} answered {}", response.status().as_u16()));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(failed)? {
            if body.len() + chunk.len() > max_bytes || !take(&self.bytes_left, chunk.len()) {
                return Err(format!("the answer of {host} is too large"));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}

fn take(left: &Semaphore, amount: usize) -> bool {
    u32::try_from(amount)
        .ok()
        .and_then(|n| left.try_acquire_many(n).ok())
        .map(SemaphorePermit::forget)
        .is_some()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use axum::body::Bytes;
    use axum::http::{StatusCode, Uri};
    use axum::Router;
    use cip_discovery_x509::X509PathDiscovery;
    use cip_plugin::DiscoveryModule;
    use cip_storage::MemoryStore;

    /// 2027-01-01, after the test files were made.
    pub(crate) const NOW: i64 = 1_798_761_600;
    const DIR: &str = "../cip-discovery-x509/testdata";

    /// The content of a test file, as DER.
    pub(crate) fn fixture(name: &str) -> Vec<u8> {
        let raw = std::fs::read(format!("{DIR}/{name}")).unwrap();
        if name.ends_with(".pem") {
            x509_parser::pem::parse_x509_pem(&raw).unwrap().1.contents
        } else {
            raw
        }
    }

    fn scan(names: &[&str]) -> DigitalTwin {
        let paths = names
            .iter()
            .map(|n| format!("{DIR}/{n}.pem").into())
            .collect();
        let mut twin = DigitalTwin::new();
        X509PathDiscovery::new(paths).discover(&mut twin).unwrap();
        twin
    }

    fn status(twin: &DigitalTwin, subject: &str) -> Option<RevocationStatus> {
        let cert = twin.certificates.values().find(|c| c.subject == subject);
        cert.unwrap().x509.revocation.clone()
    }

    /// Reaches `http://revocation.test` through a local proxy.
    async fn fetcher(app: Router) -> Fetcher {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::http(proxy).unwrap())
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        Fetcher::new(
            client,
            RevocationPolicy::default(),
            Arc::new(MemoryStore::new()),
        )
    }

    fn authority(ocsp: StatusCode, list: &'static str) -> Router {
        Router::new().fallback(move |uri: Uri, body: Bytes| async move {
            match uri.path() {
                // The serial number 0a03 as DER.
                "/ocsp" if ocsp == StatusCode::OK && contains(&body, &[2, 2, 0x0a, 0x03]) => {
                    (ocsp, fixture("ocsp-revoked.der"))
                }
                "/ocsp" => (ocsp, fixture("ocsp-good.der")),
                "/ca.crl" => (StatusCode::OK, fixture(list)),
                _ => (StatusCode::NOT_FOUND, Vec::new()),
            }
        })
    }

    #[tokio::test]
    async fn status_comes_from_ocsp_and_then_from_the_crl() {
        for ocsp in [StatusCode::OK, StatusCode::BAD_GATEWAY] {
            let mut twin = scan(&["ca", "leaf", "revoked", "crl-revoked"]);
            let fetcher = fetcher(authority(ocsp, "ca.crl")).await;
            check_with(&mut twin, &fetcher, NOW).await;
            assert_eq!(
                status(&twin, "CN=leaf.cip.test"),
                Some(RevocationStatus::Good)
            );
            assert_eq!(
                status(&twin, "CN=revoked.cip.test"),
                Some(RevocationStatus::Revoked(
                    "on 2025-01-01 (KeyCompromise)".to_string()
                ))
            );
            assert_eq!(
                status(&twin, "CN=crl.cip.test"),
                Some(RevocationStatus::Revoked("on 2025-01-01".to_string()))
            );
            // It names no address to ask.
            assert_eq!(status(&twin, "CN=CIP Test CA"), None);
        }
    }

    #[tokio::test]
    async fn answers_nobody_vouches_for_are_not_used() {
        let mut twin = scan(&["ca", "crl-revoked"]);
        let fetcher = fetcher(authority(StatusCode::OK, "forged.crl")).await;
        check_with(&mut twin, &fetcher, NOW).await;
        let Some(RevocationStatus::Unknown(reason)) = status(&twin, "CN=crl.cip.test") else {
            panic!();
        };
        assert!(reason.contains("not signed"), "{reason}");

        // Without the issuer no answer could be checked, so nothing is asked.
        let mut twin = scan(&["leaf"]);
        check_with(&mut twin, &fetcher, NOW).await;
        let Some(RevocationStatus::Unknown(reason)) = status(&twin, "CN=leaf.cip.test") else {
            panic!();
        };
        assert!(reason.contains("issuer"), "{reason}");
    }

    /// 11 days after the test answers, which is too old for one without a nonce.
    const LATER: i64 = NOW + 3 * 24 * 60 * 60;

    #[tokio::test]
    async fn old_answers_without_a_nonce_leave_it_to_the_crl() {
        let mut twin = scan(&["ca", "leaf", "revoked"]);
        let later = fetcher(authority(StatusCode::OK, "forged.crl")).await;
        check_with(&mut twin, &later, LATER).await;
        let Some(RevocationStatus::Unknown(reason)) = status(&twin, "CN=leaf.cip.test") else {
            panic!();
        };
        assert!(reason.contains("without a nonce"), "{reason}");
        // The CRL would not help, but the old answer is enough.
        let revoked = status(&twin, "CN=revoked.cip.test");
        assert!(matches!(revoked, Some(RevocationStatus::Revoked(_))));

        // A usable CRL decides instead. This one is as old as the answer.
        let mut twin = scan(&["ca", "leaf"]);
        let mut later = fetcher(authority(StatusCode::OK, "ca.crl")).await;
        later.policy.max_crl_hours = 12 * 24;
        check_with(&mut twin, &later, LATER).await;
        assert_eq!(
            status(&twin, "CN=leaf.cip.test"),
            Some(RevocationStatus::Good)
        );

        // So does a longer limit.
        let mut twin = scan(&["ca", "leaf"]);
        let mut patient = fetcher(authority(StatusCode::OK, "forged.crl")).await;
        patient.policy.max_hours_without_nonce = 12 * 24;
        check_with(&mut twin, &patient, LATER).await;
        assert_eq!(
            status(&twin, "CN=leaf.cip.test"),
            Some(RevocationStatus::Good)
        );
    }

    #[tokio::test]
    async fn refused_nonces_are_left_out_once() {
        // The status, whether all requests are refused, and the requests expected.
        for (refusal, always, expected) in
            [(1, false, 2), (6, false, 2), (1, true, 2), (2, true, 1)]
        {
            let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let count = Arc::clone(&requests);
            let app = Router::new().fallback(move |body: Bytes| async move {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // id-pkix-ocsp-nonce.
                let nonce = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02];
                if always || contains(&body, &nonce) {
                    vec![0x30, 3, 0x0a, 1, refusal]
                } else {
                    fixture("ocsp-good.der")
                }
            });
            let fetcher = fetcher(app).await;
            let mut job = jobs(&scan(&["ca", "leaf"])).pop().unwrap();
            job.crl_urls.clear();
            let now = check_one(&job, &fetcher, NOW).await;
            assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), expected);
            let later = check_one(&job, &fetcher, LATER).await;
            let problem = if always {
                assert!(matches!(now, RevocationStatus::Unknown(_)), "{now:?}");
                "refused"
            } else {
                assert_eq!(now, RevocationStatus::Good);
                "without a nonce"
            };
            assert!(
                matches!(&later, RevocationStatus::Unknown(e) if e.contains(problem)),
                "{later:?}"
            );
        }
    }

    #[test]
    fn the_age_limit_is_whole_hours_within_the_general_limit() {
        for (value, hours) in [
            (None, 240),
            (Some(""), 240),
            (Some("1"), 1),
            (Some(" 48 "), 48),
            (Some("720"), 720),
        ] {
            assert_eq!(parse_max_hours_without_nonce(value), Ok(hours), "{value:?}");
        }
        for value in ["0", "-1", "721", "99999999999999999999", "1.5", "10d", "no"] {
            let err = parse_max_hours_without_nonce(Some(value)).unwrap_err();
            assert!(err.contains("from 1 to 720"), "{err}");
        }
        assert_eq!(RevocationPolicy::default().max_hours_without_nonce, 240);
    }

    #[test]
    fn crl_age_limits_are_whole_hours_within_the_general_limit() {
        type Parse = fn(Option<&str>) -> Result<u32, String>;
        let settings: [(Parse, &str, u32); 2] = [
            (parse_max_crl_hours, "CIP_REVOCATION_CRL_MAX_AGE_HOURS", 240),
            (
                parse_max_ca_crl_hours,
                "CIP_REVOCATION_CA_CRL_MAX_AGE_HOURS",
                8784,
            ),
        ];
        for (parse, name, default) in settings {
            for (value, hours) in [
                (None, default),
                (Some(" "), default),
                (Some("1"), 1),
                (Some(" 48 "), 48),
                (Some("9600"), 9600),
            ] {
                assert_eq!(parse(value), Ok(hours), "{name} {value:?}");
            }
            for value in ["0", "-1", "9601", "1.5", "10d", "no"] {
                let err = parse(Some(value)).unwrap_err();
                assert!(
                    err.contains(name) && err.contains("from 1 to 9600"),
                    "{err}"
                );
            }
        }
        let policy = RevocationPolicy::default();
        assert_eq!((policy.max_crl_hours, policy.max_ca_crl_hours), (240, 8784));
    }

    #[test]
    fn limits_for_single_issuers_name_their_certificates() {
        let (a, b) = ("ab".repeat(32), "0C".repeat(32));
        let colons = vec!["0C"; 32].join(":");
        let parse = |value: &str| parse_max_crl_hours_by_issuer(Some(value));
        let expected = HashMap::from([(a.clone(), 720), (b.to_ascii_lowercase(), 9600)]);
        assert_eq!(parse(&format!("{a}=720, {b}=9600,")), Ok(expected.clone()));
        assert_eq!(parse(&format!("{colons} = 9600,{a}=720")), Ok(expected));
        for unset in [None, Some(""), Some(" ")] {
            assert_eq!(parse_max_crl_hours_by_issuer(unset), Ok(HashMap::new()));
        }
        for value in [
            "720".to_string(),
            a.clone(),
            format!("{a}="),
            format!("{a}=0"),
            format!("{a}=9601"),
            format!("{a}=30d"),
            "CN=Internal CA=720".to_string(),
            format!("{}=720", &a[2..]),
            format!("{b}=720,{colons}=9600"),
        ] {
            let err = parse(&value).unwrap_err();
            assert!(err.contains("MAX_AGE_HOURS_BY_ISSUER"), "{value}: {err}");
        }
    }

    #[tokio::test]
    async fn a_limit_for_one_issuer_leaves_the_others_alone() {
        let day = 24 * 60 * 60;
        // The list was issued four days before NOW, and the general limit is ten.
        let later = NOW + 16 * day;
        for (ca, cert, days, good) in [
            ("list-ca.pem", "list-leaf", 20, true),
            ("list-ca.pem", "list-leaf", 19, false),
            // Another authority's limit, and one that is not for end entities.
            ("ca.pem", "list-leaf", 400, false),
            ("list-ca.pem", "list-sub", 1, true),
        ] {
            let mut fetcher = fetcher(list_authority(None, "list-old.crl")).await;
            let fingerprint = hex::encode(Sha256::digest(fixture(ca)));
            fetcher.policy.max_crl_hours_by_issuer = HashMap::from([(fingerprint, days * 24)]);
            let status = check_one(&job("list-ca", cert), &fetcher, later).await;
            if good {
                assert_eq!(status, RevocationStatus::Good, "{cert} {days}");
            } else {
                assert!(is_unknown(&status, "MAX_AGE_HOURS"), "{status:?}");
            }
        }
    }

    /// Serves `ocsp` if there is one, and `list` at any other address.
    fn list_authority(ocsp: Option<&'static str>, list: &'static str) -> Router {
        Router::new().fallback(move |uri: Uri| async move {
            match (uri.path(), ocsp) {
                ("/ocsp", Some(ocsp)) => (StatusCode::OK, fixture(ocsp)),
                ("/ocsp", None) => (StatusCode::BAD_GATEWAY, Vec::new()),
                _ => (StatusCode::OK, fixture(list)),
            }
        })
    }

    fn job(ca: &str, cert: &str) -> Job {
        let twin = scan(&[ca, cert]);
        let der = fixture(&format!("{cert}.pem"));
        jobs(&twin).into_iter().find(|job| job.der == der).unwrap()
    }

    fn is_unknown(status: &RevocationStatus, problem: &str) -> bool {
        matches!(status, RevocationStatus::Unknown(e) if e.contains(problem))
    }

    #[tokio::test]
    async fn each_kind_of_certificate_has_its_limit_for_lists() {
        let day = 24 * 60 * 60;
        // The list was issued four days before NOW.
        let fetcher = fetcher(list_authority(None, "list-old.crl")).await;
        for (cert, days) in [("list-sub", 366), ("list-leaf", 10)] {
            let job = job("list-ca", cert);
            let last = NOW + (days - 4) * day + CLOCK_SKEW_SECS;
            let status = check_one(&job, &fetcher, last).await;
            assert_eq!(status, RevocationStatus::Good, "{cert}");
            let status = check_one(&job, &fetcher, last + 1).await;
            assert!(is_unknown(&status, "MAX_AGE_HOURS"), "{status:?}");
        }
    }

    #[tokio::test]
    async fn lists_older_than_a_known_one_only_revoke() {
        // Issued two days before `list-new.crl`: `list-old.crl`, `list-revoked.crl`.
        for cert in ["list-sub", "list-leaf"] {
            let store: Arc<dyn TwinStore> = Arc::new(MemoryStore::new());
            let job = job("list-ca", cert);
            for (list, expected) in [
                ("list-old.crl", "good"),
                ("list-new.crl", "good"),
                ("list-old.crl", "older"),
                ("list-revoked.crl", "revoked"),
                ("list-new.crl", "good"),
            ] {
                let mut fetcher = fetcher(list_authority(None, list)).await;
                fetcher.store = Arc::clone(&store);
                let status = check_one(&job, &fetcher, NOW).await;
                let as_expected = match expected {
                    "good" => status == RevocationStatus::Good,
                    "revoked" => matches!(status, RevocationStatus::Revoked(_)),
                    _ => is_unknown(&status, "older than one seen before"),
                };
                assert!(as_expected, "{cert} {list}: {status:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_second_address_shares_the_history_of_the_first() {
        let store: Arc<dyn TwinStore> = Arc::new(MemoryStore::new());
        let mut job = job("list-ca", "list-leaf");
        job.crl_urls.push("http://revocation.test/b.crl".into());
        for (first, second, good) in [
            (Some("list-new.crl"), "list-old.crl", true),
            // Someone blocks the first address and replays at the second.
            (None, "list-old.crl", false),
            // An old list at the first address does not hide a new one.
            (Some("list-old.crl"), "list-new.crl", true),
        ] {
            let app = Router::new().fallback(move |uri: Uri| async move {
                match (uri.path(), first) {
                    ("/list.crl", Some(list)) => (StatusCode::OK, fixture(list)),
                    ("/b.crl", _) => (StatusCode::OK, fixture(second)),
                    _ => (StatusCode::BAD_GATEWAY, Vec::new()),
                }
            });
            let mut fetcher = fetcher(app).await;
            fetcher.store = Arc::clone(&store);
            let status = check_one(&job, &fetcher, NOW).await;
            if good {
                assert_eq!(status, RevocationStatus::Good);
            } else {
                assert!(is_unknown(&status, "older than one seen before"));
            }
        }
    }

    #[tokio::test]
    async fn lists_of_others_are_not_remembered() {
        let store: Arc<dyn TwinStore> = Arc::new(MemoryStore::new());
        let mut job = job("ca", "leaf");
        job.ocsp_urls.clear();
        // A newer list by another authority, then the right one.
        for (list, good) in [("list-new.crl", false), ("ca.crl", true)] {
            let mut fetcher = fetcher(list_authority(None, list)).await;
            fetcher.store = Arc::clone(&store);
            let status = check_one(&job, &fetcher, NOW).await;
            assert_eq!(status == RevocationStatus::Good, good, "{status:?}");
        }
    }

    #[test]
    fn lists_may_lag_by_a_day() {
        let oldest = NOW - MAX_CRL_LAG_SECS - CLOCK_SKEW_SECS;
        assert!(!is_rolled_back(NOW + 1, NOW));
        assert!(!is_rolled_back(oldest, NOW));
        assert!(is_rolled_back(oldest - 1, NOW));
    }

    #[test]
    fn a_source_is_an_authority_key_and_addresses() {
        let urls = |list: &[&str]| -> Vec<String> { list.iter().map(|u| u.to_string()).collect() };
        let (ca, other) = (fixture("ca.pem"), fixture("list-ca.pem"));
        let source = |der: &[u8], list: &[&str]| list_source(der, &urls(list)).unwrap();
        assert_eq!(source(&ca, &["a", "b"]), source(&ca, &["a", "b"]));
        for (der, list) in [(&other, &["a", "b"][..]), (&ca, &["a"]), (&ca, &["ab"])] {
            assert_ne!(source(der, list), source(&ca, &["a", "b"]));
        }
    }

    #[tokio::test]
    async fn an_old_final_revocation_rules_out_good() {
        // Both OCSP answers ended a week before NOW.
        for (ocsp, list, expected) in [
            ("list-ocsp-revoked.der", "list-new.crl", "unknown"),
            ("list-ocsp-revoked.der", "list-revoked.crl", "revoked"),
            ("list-ocsp-hold.der", "list-new.crl", "good"),
        ] {
            let fetcher = fetcher(list_authority(Some(ocsp), list)).await;
            let status = check_one(&job("list-ca", "list-leaf"), &fetcher, NOW).await;
            let as_expected = match expected {
                "good" => status == RevocationStatus::Good,
                "revoked" => matches!(status, RevocationStatus::Revoked(_)),
                _ => is_unknown(&status, "was revoked on 2025-01-01"),
            };
            assert!(as_expected, "{ocsp} {list}: {status:?}");
        }
    }

    #[test]
    fn an_age_limit_never_extends_the_end_date() {
        let (skew, day) = (CLOCK_SKEW_SECS, 24 * 60 * 60);
        for (next_update, max_age, last) in [
            (Some(NOW + day), 10 * day, NOW + day),
            (Some(NOW + 20 * day), 10 * day, NOW + 10 * day),
            (None, 10 * day, NOW + DEFAULT_LIFETIME_SECS),
            (None, day, NOW + day),
        ] {
            assert!(is_current(NOW, next_update, last + skew, max_age));
            assert!(!is_current(NOW, next_update, last + skew + 1, max_age));
        }
    }

    fn contains(bytes: &[u8], part: &[u8]) -> bool {
        bytes.windows(part.len()).any(|window| window == part)
    }

    #[tokio::test]
    async fn answers_of_revoked_or_unchecked_responders_are_not_used() {
        for (response, list, expected) in [
            ("ocsp-responder-nocheck.der", None, None),
            ("ocsp-responder-crl.der", Some("ca.crl"), None),
            // The CRL lists the serial number of this responder.
            (
                "ocsp-responder-revoked.der",
                Some("ca.crl"),
                Some("revoked"),
            ),
            ("ocsp-responder-crl.der", None, Some("could not be checked")),
            (
                "ocsp-responder-crl.der",
                Some("forged.crl"),
                Some("could not be checked"),
            ),
            // The answer to someone else's request.
            ("ocsp-nonce.der", None, Some("another request")),
        ] {
            let app = Router::new().fallback(move |uri: Uri| async move {
                match (uri.path(), list) {
                    ("/ocsp", _) => (StatusCode::OK, fixture(response)),
                    ("/ca.crl", Some(list)) => (StatusCode::OK, fixture(list)),
                    _ => (StatusCode::NOT_FOUND, Vec::new()),
                }
            });
            let fetcher = fetcher(app).await;
            let mut job = jobs(&scan(&["ca", "leaf"])).pop().unwrap();
            // Only the responder's certificate names a CRL.
            job.crl_urls.clear();
            let status = check_one(&job, &fetcher, NOW).await;
            match expected {
                None => assert_eq!(status, RevocationStatus::Good, "{response}"),
                Some(problem) => assert!(
                    matches!(&status, RevocationStatus::Unknown(e) if e.contains(problem)),
                    "{response}: {status:?}"
                ),
            }
        }
    }

    #[tokio::test]
    async fn requests_never_reach_internal_addresses() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let client = crate::policy::outbound_client(false)
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .unwrap();
        let store = Arc::new(MemoryStore::new());
        let fetcher = Fetcher::new(client, RevocationPolicy::default(), store);
        for host in ["127.0.0.1", "localhost", "2130706433", "[::ffff:127.0.0.1]"] {
            let url = format!("http://{host}:{port}/ca.crl");
            assert!(fetcher.fetch(&url, None, 100).await.is_err(), "{host}");
        }
        let accepted = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(accepted.is_err(), "a request reached loopback");
    }

    #[tokio::test]
    async fn size_number_and_redirects_are_limited() {
        let app = Router::new().fallback(|uri: Uri| async move {
            if uri.path() == "/moved" {
                let to = [("Location", "http://revocation.test/ca.crl")];
                return (StatusCode::FOUND, to, Vec::new());
            }
            (StatusCode::OK, [("Location", "")], vec![0u8; 1000])
        });
        let mut fetcher = fetcher(app).await;
        let url = "http://revocation.test/ca.crl";
        assert_eq!(fetcher.fetch(url, None, 1000).await.unwrap().len(), 1000);
        let err = fetcher.fetch(url, None, 999).await.unwrap_err();
        assert!(err.contains("too large"), "{err}");
        let moved = fetcher.fetch("http://revocation.test/moved", None, 1000);
        assert!(moved.await.unwrap_err().contains("302"));
        fetcher.requests_left = Semaphore::new(1);
        // The second use of the same list needs no request.
        assert!(fetcher.crl(url).await.is_ok());
        assert!(fetcher.crl(url).await.is_ok());
        let err = fetcher.fetch(url, None, 1000).await.unwrap_err();
        assert!(err.contains("too many"), "{err}");
    }
}
