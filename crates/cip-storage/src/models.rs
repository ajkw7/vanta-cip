use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::trait_def::StorageError;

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
pub struct OidcIdentity {
    pub id: Uuid,
    pub user_id: Uuid,
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPasskey {
    pub id: Uuid,
    pub user_id: Uuid,
    pub credential_id: Vec<u8>,
    pub public_key_cose: Vec<u8>,
    pub algorithm: i32,
    pub sign_count: i64,
    pub label: String,
    pub transports: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct CreatePasskeyInput {
    pub user_id: Uuid,
    pub credential_id: Vec<u8>,
    pub public_key_cose: Vec<u8>,
    pub algorithm: i32,
    pub sign_count: i64,
    pub label: String,
    pub transports: Vec<String>,
}

/// How a user proved who they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    Password,
    Oidc,
    Passkey,
    RecoveryCode,
}

impl AuthMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Oidc => "oidc",
            Self::Passkey => "passkey",
            Self::RecoveryCode => "recovery_code",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "password" => Some(Self::Password),
            "oidc" => Some(Self::Oidc),
            "passkey" => Some(Self::Passkey),
            "recovery_code" => Some(Self::RecoveryCode),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryCodeStatus {
    pub total: usize,
    pub remaining: usize,
    pub created_at: Option<DateTime<Utc>>,
}

/// A login that lasts until `expires_at` or until the user signs out.
#[derive(Debug, Clone)]
pub struct UserSession {
    pub id: Uuid,
    pub user_id: Uuid,
    pub tenant_id: Uuid,
    pub auth_method: AuthMethod,
    pub authenticated_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct CreateSessionInput {
    /// SHA-256 of the secret in the session cookie.
    pub secret_hash: String,
    pub user_id: Uuid,
    pub tenant_id: Uuid,
    pub auth_method: AuthMethod,
    pub ttl_secs: i64,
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
    #[serde(skip_serializing, default)]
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
    /// Other services that serve the same certificate.
    #[serde(default)]
    pub additional_service_ids: Vec<Uuid>,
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
    /// SHA-256 of the DER encoding, in lower-case hex. `None` for certificates
    /// stored before fingerprints were recorded and not seen since.
    #[serde(default)]
    pub fingerprint_sha256: Option<String>,
    /// The serial number bytes in lower-case hex.
    #[serde(default)]
    pub serial: Option<String>,
    /// Such as `DNS:example.com` or `IP:192.0.2.1`.
    #[serde(default)]
    pub subject_alt_names: Vec<String>,
    /// `"valid"` or `"invalid"`; `None` when the issuer was not seen or its
    /// algorithm is not supported.
    #[serde(default)]
    pub issuer_signature: Option<String>,
    /// `"good"`, `"revoked: <details>"` or `"unknown: <reason>"`; `None` when
    /// not checked.
    #[serde(default)]
    pub revocation_status: Option<String>,
    #[serde(default)]
    pub revocation_checked_at: Option<DateTime<Utc>>,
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
    /// `"trusted"`, `"untrusted: <reason>"`, or `None` when not checked.
    pub certificate_validation: Option<String>,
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

/// Severities allowed by the `CHECK` constraints on `alerts` and `alert_webhooks`.
pub const ALERT_SEVERITIES: [&str; 3] = ["Info", "Warning", "Critical"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertWebhook {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub url: String,
    pub min_severity: String,
    #[serde(skip_serializing, default)]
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

impl CreateWebhookInput {
    /// Both stores call this, so the in-memory one rejects what the database would.
    pub fn validate(&self) -> Result<(), StorageError> {
        if !ALERT_SEVERITIES.contains(&self.min_severity.as_str()) {
            return Err(StorageError::InvalidInput(format!(
                "min_severity must be one of {}",
                ALERT_SEVERITIES.join(", ")
            )));
        }
        Ok(())
    }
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
    /// All alerts touched by this scan (including unchanged ones).
    pub alerts: Vec<StoredAlert>,
    /// Only alerts that are new, reopened from resolved, or changed severity.
    pub emitted_alerts: Vec<StoredAlert>,
    pub change_events: Vec<StoredChangeEvent>,
}

/// Durable outbox entry for publishing an alert event to the broker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxAlert {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub alert_id: Uuid,
    pub alert: StoredAlert,
    pub attempts: i32,
    pub max_attempts: i32,
}

/// Durable outbox entry for delivering a webhook payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxWebhook {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub webhook_id: Uuid,
    pub webhook_url: String,
    pub secret_hmac: String,
    pub payload: serde_json::Value,
    pub attempts: i32,
    pub max_attempts: i32,
}

/// Which part of a list to return. The default is all of it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Page {
    pub limit: Option<usize>,
    pub offset: usize,
}

/// Part of a list, with the number of items in the whole list.
#[derive(Debug, Clone)]
pub struct Paged<T> {
    pub items: Vec<T>,
    pub total: usize,
}

/// Largest `limit` a client may ask for.
pub const MAX_PAGE_SIZE: usize = 500;

impl Page {
    /// Checks the paging arguments of a client. `default_limit` applies when it
    /// did not give a limit.
    pub fn request(
        limit: Option<usize>,
        offset: Option<usize>,
        default_limit: Option<usize>,
    ) -> Result<Self, String> {
        if limit.is_some_and(|n| n == 0 || n > MAX_PAGE_SIZE) {
            return Err(format!("limit must be between 1 and {MAX_PAGE_SIZE}"));
        }
        Ok(Self {
            limit: limit.or(default_limit),
            offset: offset.unwrap_or(0),
        })
    }

    pub fn of<T>(self, items: Vec<T>) -> Paged<T> {
        Paged {
            total: items.len(),
            items: items
                .into_iter()
                .skip(self.offset)
                .take(self.limit.unwrap_or(usize::MAX))
                .collect(),
        }
    }
}
