use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Operator,
    Admin,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "viewer" => Some(Self::Viewer),
            "operator" => Some(Self::Operator),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tenant {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub is_demo: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: Uuid,
    pub email: String,
    pub password_hash: String,
    pub display_name: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantMembership {
    pub tenant_id: Uuid,
    pub tenant_slug: String,
    pub user_id: Uuid,
    pub role: Role,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKeyRecord {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub key_prefix: String,
    pub key_hash: String,
    pub role: Role,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredCertificate {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub service_id: Option<Uuid>,
    pub service_label: Option<String>,
    pub subject: String,
    pub issuer: String,
    pub key_algorithm: Option<String>,
    pub key_bits: Option<i32>,
    pub signature_algorithm: Option<String>,
    pub post_quantum: bool,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub risk_score: Option<f32>,
    pub compliant: bool,
    pub violations: Vec<String>,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredService {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub label: String,
    pub host: String,
    pub port: Option<i32>,
    pub protocol: String,
    pub protocol_version: Option<String>,
    pub cipher_suite: Option<String>,
    pub risk_score: Option<f32>,
    pub compliant: bool,
    pub violations: Vec<String>,
    pub last_scanned_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredTrustEdge {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub from_cert_id: Uuid,
    pub to_cert_id: Uuid,
    pub from_subject: String,
    pub from_issuer: String,
    pub to_subject: String,
    pub to_issuer: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredAlert {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub fingerprint: String,
    pub severity: String,
    pub source: String,
    pub subject_label: String,
    pub message: String,
    pub status: String,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub acknowledged_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredChangeEvent {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub kind: String,
    pub node_label: String,
    pub detail: String,
    pub observed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoredRiskSummary {
    pub certificates_scored: usize,
    pub certificates_unscored: usize,
    pub average_score: f32,
    pub max_score: f32,
    pub high_risk_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSchedule {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub target_host: String,
    pub target_port: i32,
    pub interval_secs: i32,
    pub enabled: bool,
    pub next_run_at: DateTime<Utc>,
    pub last_run_at: Option<DateTime<Utc>>,
    pub last_status: Option<String>,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateScheduleInput {
    pub name: String,
    pub target_host: String,
    pub target_port: i32,
    pub interval_secs: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanJobKind {
    TlsTargets,
    X509Paths,
}

impl ScanJobKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TlsTargets => "tls_targets",
            Self::X509Paths => "x509_paths",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "tls_targets" => Some(Self::TlsTargets),
            "x509_paths" => Some(Self::X509Paths),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanJobStatus {
    Queued,
    Running,
    Succeeded,
    Failed,
}

impl ScanJobStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "queued" => Some(Self::Queued),
            "running" => Some(Self::Running),
            "succeeded" => Some(Self::Succeeded),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanJob {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub schedule_id: Option<Uuid>,
    pub kind: String,
    pub targets: Vec<String>,
    pub status: String,
    pub attempts: i32,
    pub scanned_count: i32,
    pub error: Option<String>,
    pub traceparent: Option<String>,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertWebhook {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub url: String,
    pub min_severity: String,
    pub secret_hmac: String,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateWebhookInput {
    pub name: String,
    pub url: String,
    pub min_severity: String,
    pub secret_hmac: String,
}

#[derive(Debug, Clone, Default)]
pub struct CertFilter {
    pub query: Option<String>,
    pub high_risk_only: bool,
    pub violations_only: bool,
    pub expired_only: bool,
}

#[derive(Debug, Clone, Default)]
pub struct UpsertTwinResult {
    pub certificates_upserted: usize,
    pub services_upserted: usize,
    pub alerts: Vec<StoredAlert>,
    pub change_events: Vec<StoredChangeEvent>,
}
