//! Snapshot model (the JSON `cip export` writes) plus the filtering, sorting
//! and formatting rules of the dashboard. Kept free of UI code so it can be
//! unit-tested.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Snapshot {
    #[serde(default)]
    pub certificates: Vec<Certificate>,
    #[serde(default)]
    pub services: Vec<Service>,
    #[serde(default)]
    pub alerts: Vec<Alert>,
    #[serde(default)]
    pub generated_at: Option<i64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Certificate {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub issuer: String,
    pub key_algorithm: Option<String>,
    pub key_bits: Option<u32>,
    pub signature_algorithm: Option<String>,
    pub not_after: Option<i64>,
    pub risk_score: Option<f64>,
    #[serde(default = "yes")]
    pub compliant: bool,
    #[serde(default)]
    pub post_quantum: bool,
    #[serde(default)]
    pub violations: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Service {
    #[serde(default)]
    pub label: String,
    pub protocol_version: Option<String>,
    pub cipher_suite: Option<String>,
    pub risk_score: Option<f64>,
    #[serde(default = "yes")]
    pub compliant: bool,
    #[serde(default)]
    pub violations: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Alert {
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub message: String,
}

fn yes() -> bool {
    true
}

pub fn parse(text: &str) -> Result<Snapshot, String> {
    serde_json::from_str(text).map_err(|e| e.to_string())
}

// --- filters -------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filter {
    All,
    Violations,
    HighRisk,
    Expired,
}

pub const FILTERS: [(Filter, &str); 4] = [
    (Filter::All, "All"),
    (Filter::Violations, "Violations"),
    (Filter::HighRisk, "High Risk (≥70)"),
    (Filter::Expired, "Expired"),
];

pub fn is_expired(not_after: Option<i64>, now: i64) -> bool {
    not_after.is_some_and(|t| t < now)
}

fn high_risk(score: Option<f64>) -> bool {
    score.is_some_and(|s| s >= 70.0)
}

impl Certificate {
    fn haystack(&self) -> String {
        [
            self.id.as_str(),
            &self.subject,
            &self.issuer,
            self.key_algorithm.as_deref().unwrap_or(""),
            &self.key_bits.map(|b| b.to_string()).unwrap_or_default(),
            self.signature_algorithm.as_deref().unwrap_or(""),
            &self.violations.join(" "),
        ]
        .join(" ")
        .to_lowercase()
    }

    pub fn matches(&self, filter: Filter, query: &str, now: i64) -> bool {
        let filter_ok = match filter {
            Filter::All => true,
            Filter::Violations => !self.compliant,
            Filter::HighRisk => high_risk(self.risk_score),
            Filter::Expired => is_expired(self.not_after, now),
        };
        filter_ok && (query.is_empty() || self.haystack().contains(query))
    }
}

impl Service {
    fn haystack(&self) -> String {
        [
            self.label.as_str(),
            self.protocol_version.as_deref().unwrap_or(""),
            self.cipher_suite.as_deref().unwrap_or(""),
            &self.violations.join(" "),
        ]
        .join(" ")
        .to_lowercase()
    }

    pub fn matches(&self, filter: Filter, query: &str) -> bool {
        let filter_ok = match filter {
            Filter::All => true,
            Filter::Violations => !self.compliant,
            Filter::HighRisk => high_risk(self.risk_score),
            // Only certificates expire.
            Filter::Expired => false,
        };
        filter_ok && (query.is_empty() || self.haystack().contains(query))
    }
}

impl Alert {
    pub fn matches(&self, query: &str) -> bool {
        query.is_empty()
            || format!("{} {} {}", self.severity, self.source, self.message)
                .to_lowercase()
                .contains(query)
    }
}

// --- sorting ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertKey {
    Subject,
    Issuer,
    Key,
    Signature,
    Expires,
    Risk,
    Compliance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceKey {
    Endpoint,
    Protocol,
    Cipher,
    Risk,
    Compliance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertKey {
    Severity,
    Source,
    Message,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sort<K> {
    pub key: K,
    pub ascending: bool,
}

impl<K: PartialEq + Copy> Sort<K> {
    /// Clicking the active column flips direction; a new column starts descending.
    pub fn toggle(self, key: K) -> Self {
        if self.key == key {
            Self {
                key,
                ascending: !self.ascending,
            }
        } else {
            Self {
                key,
                ascending: false,
            }
        }
    }

    pub fn arrow(&self, key: K) -> &'static str {
        match (self.key == key, self.ascending) {
            (false, _) => "",
            (true, true) => " ▲",
            (true, false) => " ▼",
        }
    }
}

/// Missing values sort below everything, like `-Infinity` in the old viewer.
fn opt_cmp<T: PartialOrd>(a: Option<T>, b: Option<T>) -> Ordering {
    match (a, b) {
        (Some(a), Some(b)) => a.partial_cmp(&b).unwrap_or(Ordering::Equal),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => Ordering::Equal,
    }
}

fn directed(ordering: Ordering, ascending: bool) -> Ordering {
    if ascending {
        ordering
    } else {
        ordering.reverse()
    }
}

pub fn severity_rank(severity: &str) -> u8 {
    match severity {
        "Critical" => 3,
        "Warning" => 2,
        _ => 1,
    }
}

pub fn sort_certs(rows: &mut [&Certificate], sort: Sort<CertKey>) {
    rows.sort_by(|a, b| {
        let o = match sort.key {
            CertKey::Subject => a.subject.cmp(&b.subject),
            CertKey::Issuer => a.issuer.cmp(&b.issuer),
            CertKey::Key => opt_cmp(a.key_algorithm.as_ref(), b.key_algorithm.as_ref()),
            CertKey::Signature => opt_cmp(
                a.signature_algorithm.as_ref(),
                b.signature_algorithm.as_ref(),
            ),
            CertKey::Expires => opt_cmp(a.not_after, b.not_after),
            CertKey::Risk => opt_cmp(a.risk_score, b.risk_score),
            CertKey::Compliance => a.compliant.cmp(&b.compliant),
        };
        directed(o, sort.ascending)
    });
}

pub fn sort_services(rows: &mut [&Service], sort: Sort<ServiceKey>) {
    rows.sort_by(|a, b| {
        let o = match sort.key {
            ServiceKey::Endpoint => a.label.cmp(&b.label),
            ServiceKey::Protocol => {
                opt_cmp(a.protocol_version.as_ref(), b.protocol_version.as_ref())
            }
            ServiceKey::Cipher => opt_cmp(a.cipher_suite.as_ref(), b.cipher_suite.as_ref()),
            ServiceKey::Risk => opt_cmp(a.risk_score, b.risk_score),
            ServiceKey::Compliance => a.compliant.cmp(&b.compliant),
        };
        directed(o, sort.ascending)
    });
}

pub fn sort_alerts(rows: &mut [&Alert], sort: Sort<AlertKey>) {
    rows.sort_by(|a, b| {
        let o = match sort.key {
            AlertKey::Severity => severity_rank(&a.severity).cmp(&severity_rank(&b.severity)),
            AlertKey::Source => a.source.cmp(&b.source),
            AlertKey::Message => a.message.cmp(&b.message),
        };
        directed(o, sort.ascending)
    });
}

// --- summary ----------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct Metrics {
    pub average_risk: f64,
    pub high_risk: usize,
    pub violations: usize,
    pub pq_ready: usize,
    pub certificates: usize,
}

impl Snapshot {
    pub fn metrics(&self) -> Metrics {
        let scored: Vec<f64> = self
            .certificates
            .iter()
            .filter_map(|c| c.risk_score)
            .collect();
        let average_risk = if scored.is_empty() {
            0.0
        } else {
            scored.iter().sum::<f64>() / scored.len() as f64
        };
        Metrics {
            average_risk,
            high_risk: scored.iter().filter(|s| **s >= 70.0).count(),
            violations: self.certificates.iter().filter(|c| !c.compliant).count()
                + self.services.iter().filter(|s| !s.compliant).count(),
            pq_ready: self.certificates.iter().filter(|c| c.post_quantum).count(),
            certificates: self.certificates.len(),
        }
    }

    /// "Key algorithms: a (n), b (m)" and "Signatures: ..." lines.
    pub fn distribution(&self) -> [(String, String); 2] {
        let mut keys: BTreeMap<String, usize> = BTreeMap::new();
        let mut sigs: BTreeMap<String, usize> = BTreeMap::new();
        for c in &self.certificates {
            *keys
                .entry(c.key_algorithm.clone().unwrap_or_else(|| "unknown".into()))
                .or_default() += 1;
            *sigs
                .entry(
                    c.signature_algorithm
                        .clone()
                        .unwrap_or_else(|| "unknown".into()),
                )
                .or_default() += 1;
        }
        let join = |m: BTreeMap<String, usize>| {
            m.into_iter()
                .map(|(k, n)| format!("{k} ({n})"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        [
            ("Key algorithms".into(), join(keys)),
            ("Signatures".into(), join(sigs)),
        ]
    }
}

// --- dates ---------------------------------------------------------------------------

/// Unix seconds → `YYYY-MM-DD` (UTC), via Howard Hinnant's civil-from-days.
pub fn format_date(unix_seconds: Option<i64>) -> String {
    let Some(secs) = unix_seconds else {
        return "-".into();
    };
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

pub fn relative_expiry(not_after: Option<i64>, now: i64) -> Option<String> {
    let t = not_after?;
    let days = t.saturating_sub(now).div_euclid(86_400);
    Some(if days < 0 {
        format!("expired {}d ago", days.saturating_neg())
    } else {
        format!("{days}d left")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = include_str!("../../../dashboard/twin.json");

    #[test]
    fn bundled_sample_parses() {
        let snap = parse(SAMPLE).unwrap();
        assert_eq!(snap.certificates.len(), 2);
        assert!(snap.services.is_empty());
        assert!(!snap.alerts.is_empty());
        let m = snap.metrics();
        assert_eq!(m.certificates, 2);
        assert!((m.average_risk - 50.0).abs() < 1e-9);
        assert_eq!(m.high_risk, 1);
    }

    #[test]
    fn dates_format_in_utc() {
        assert_eq!(format_date(Some(0)), "1970-01-01");
        assert_eq!(format_date(Some(1_577_923_200)), "2020-01-02");
        assert_eq!(format_date(Some(951_782_400)), "2000-02-29");
        assert_eq!(format_date(None), "-");
        assert_eq!(relative_expiry(Some(86_400 * 10), 0).unwrap(), "10d left");
        assert_eq!(
            relative_expiry(Some(0), 86_400 * 3).unwrap(),
            "expired 3d ago"
        );
        assert!(relative_expiry(Some(i64::MIN), 1_800_000_000).is_some());
        assert!(relative_expiry(Some(i64::MAX), -1_800_000_000).is_some());
    }

    #[test]
    fn filters_and_query() {
        let snap = parse(SAMPLE).unwrap();
        let now = 1_800_000_000;
        let count = |f: Filter, q: &str| {
            snap.certificates
                .iter()
                .filter(|c| c.matches(f, q, now))
                .count()
        };
        assert_eq!(count(Filter::All, ""), 2);
        assert_eq!(count(Filter::Violations, ""), 1);
        assert_eq!(count(Filter::HighRisk, ""), 1);
        assert!(count(Filter::Expired, "") >= 1);
        assert_eq!(count(Filter::All, "legacy corp"), 1);
        let svc = Service {
            label: "a:443".into(),
            compliant: true,
            ..Service::default()
        };
        assert!(!svc.matches(Filter::Expired, ""));
    }

    #[test]
    fn sorting_puts_missing_values_last_when_descending() {
        let a = Certificate {
            subject: "a".into(),
            risk_score: Some(10.0),
            ..Certificate::default()
        };
        let b = Certificate {
            subject: "b".into(),
            risk_score: None,
            ..Certificate::default()
        };
        let c = Certificate {
            subject: "c".into(),
            risk_score: Some(90.0),
            ..Certificate::default()
        };
        let mut rows = vec![&a, &b, &c];
        sort_certs(
            &mut rows,
            Sort {
                key: CertKey::Risk,
                ascending: false,
            },
        );
        assert_eq!(
            rows.iter().map(|r| r.subject.as_str()).collect::<String>(),
            "cab"
        );
        let sort = Sort {
            key: CertKey::Risk,
            ascending: false,
        };
        assert_eq!(
            sort.toggle(CertKey::Risk),
            Sort {
                key: CertKey::Risk,
                ascending: true
            }
        );
        assert_eq!(
            sort.toggle(CertKey::Subject),
            Sort {
                key: CertKey::Subject,
                ascending: false
            }
        );
    }

    #[test]
    fn alerts_sort_by_severity_rank() {
        let w = Alert {
            severity: "Warning".into(),
            ..Alert::default()
        };
        let c = Alert {
            severity: "Critical".into(),
            ..Alert::default()
        };
        let i = Alert {
            severity: "Info".into(),
            ..Alert::default()
        };
        let mut rows = vec![&w, &i, &c];
        sort_alerts(
            &mut rows,
            Sort {
                key: AlertKey::Severity,
                ascending: false,
            },
        );
        assert_eq!(
            rows.iter().map(|a| a.severity.as_str()).collect::<Vec<_>>(),
            ["Critical", "Warning", "Info"]
        );
    }
}
