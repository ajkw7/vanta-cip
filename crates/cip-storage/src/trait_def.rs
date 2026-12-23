use async_trait::async_trait;
use chrono::{DateTime, Utc};
use cip_core::DigitalTwin;
use thiserror::Error;
use uuid::Uuid;

use crate::models::{
    AlertWebhook, ApiKeyRecord, CertFilter, CreatePasskeyInput, CreateScheduleInput,
    CreateSessionInput, CreateWebhookInput, OidcIdentity, OutboxAlert, OutboxWebhook, Page, Paged,
    RecoveryCodeStatus, Role, ScanJob, ScanJobKind, ScanSchedule, StoredAlert, StoredCertificate,
    StoredChangeEvent, StoredPasskey, StoredRiskSummary, StoredService, StoredTrustEdge, Tenant,
    TenantMembership, UpsertTwinResult, User, UserSession,
};

/// How long a claimed outbox entry belongs to the worker that claimed it.
pub const OUTBOX_LEASE_SECS: i64 = 300;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("migration error: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

#[async_trait]
pub trait TwinStore: Send + Sync {
    async fn health_check(&self) -> Result<(), StorageError>;

    async fn ensure_demo_tenant(&self) -> Result<Tenant, StorageError>;
    async fn get_tenant_by_id(&self, tenant_id: Uuid) -> Result<Option<Tenant>, StorageError>;
    async fn get_tenant_by_slug(&self, slug: &str) -> Result<Option<Tenant>, StorageError>;
    async fn create_tenant(
        &self,
        slug: &str,
        name: &str,
        is_demo: bool,
    ) -> Result<Tenant, StorageError>;

    async fn find_user_by_email(&self, email: &str) -> Result<Option<User>, StorageError>;
    async fn find_user_by_id(&self, user_id: Uuid) -> Result<Option<User>, StorageError>;
    async fn create_user(
        &self,
        email: &str,
        password_hash: &str,
        display_name: &str,
    ) -> Result<User, StorageError>;

    async fn find_oidc_identity(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<OidcIdentity>, StorageError>;
    async fn link_oidc_identity(
        &self,
        user_id: Uuid,
        issuer: &str,
        subject: &str,
        email: Option<&str>,
    ) -> Result<OidcIdentity, StorageError>;
    /// Creates a passwordless account for a new SSO identity, or gives the identity
    /// the account that has its email; all or nothing. The provider must have
    /// verified `email`. An account that someone can already sign in to, by
    /// password, passkey or another identity of `issuer`, is a
    /// [`StorageError::Conflict`]: it may belong to whoever took the address first.
    async fn create_or_claim_sso_user(
        &self,
        issuer: &str,
        subject: &str,
        email: &str,
        display_name: &str,
    ) -> Result<User, StorageError>;

    async fn create_passkey(
        &self,
        input: CreatePasskeyInput,
    ) -> Result<StoredPasskey, StorageError>;
    async fn find_passkey_by_credential_id(
        &self,
        credential_id: &[u8],
    ) -> Result<Option<StoredPasskey>, StorageError>;
    async fn list_passkeys_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<StoredPasskey>, StorageError>;
    /// Records a login with the passkey. Returns `false`, and changes nothing, if
    /// the stored count is in use (above 0) and `sign_count` is not higher, or if
    /// there is no such passkey.
    async fn update_passkey_sign_count(
        &self,
        passkey_id: Uuid,
        sign_count: i64,
    ) -> Result<bool, StorageError>;
    async fn delete_passkey(&self, user_id: Uuid, passkey_id: Uuid) -> Result<bool, StorageError>;

    /// Replaces all recovery codes for `user_id` with `code_hashes`.
    async fn replace_recovery_codes(
        &self,
        user_id: Uuid,
        code_hashes: &[String],
    ) -> Result<RecoveryCodeStatus, StorageError>;
    /// Returns how many recovery codes `user_id` has in total and unused.
    async fn recovery_code_status(&self, user_id: Uuid)
        -> Result<RecoveryCodeStatus, StorageError>;
    /// Marks a matching unused recovery code for `user_id` as used. Returns
    /// `true` only once per code.
    async fn consume_recovery_code(
        &self,
        user_id: Uuid,
        code_hash: &str,
    ) -> Result<bool, StorageError>;

    /// Uses up the login token `token_id`, and forgets those that have expired.
    /// Returns `true` only once per token, also if several processes call this at
    /// once, and never after `expires_at`: its record may be gone by then.
    async fn redeem_login(
        &self,
        token_id: &[u8],
        expires_at: DateTime<Utc>,
    ) -> Result<bool, StorageError>;

    /// Starts a session, and removes sessions that have expired.
    async fn create_session(&self, input: CreateSessionInput) -> Result<UserSession, StorageError>;
    /// Finds a session that has not expired.
    async fn find_session(&self, session_id: Uuid) -> Result<Option<UserSession>, StorageError>;
    /// Like [`Self::find_session`], by the hash of the cookie's secret.
    async fn find_session_by_secret_hash(
        &self,
        secret_hash: &str,
    ) -> Result<Option<UserSession>, StorageError>;
    async fn delete_session(&self, session_id: Uuid) -> Result<bool, StorageError>;
    /// Ends all sessions of a user, in every tenant, and returns how many there were.
    async fn delete_sessions_for_user(&self, user_id: Uuid) -> Result<u64, StorageError>;

    /// Create a tenant and its first administrator, or neither.
    async fn register_tenant(
        &self,
        slug: &str,
        name: &str,
        email: &str,
        password_hash: &str,
        display_name: &str,
    ) -> Result<(Tenant, User), StorageError>;

    async fn upsert_membership(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        role: Role,
    ) -> Result<(), StorageError>;
    async fn list_memberships_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<TenantMembership>, StorageError>;

    async fn create_api_key(
        &self,
        tenant_id: Uuid,
        name: &str,
        key_prefix: &str,
        key_hash: &str,
        role: Role,
    ) -> Result<ApiKeyRecord, StorageError>;
    async fn find_api_key_by_hash(
        &self,
        key_hash: &str,
    ) -> Result<Option<ApiKeyRecord>, StorageError>;
    async fn list_api_keys(&self, tenant_id: Uuid) -> Result<Vec<ApiKeyRecord>, StorageError>;
    async fn revoke_api_key(&self, tenant_id: Uuid, key_id: Uuid) -> Result<bool, StorageError>;
    async fn touch_api_key_last_used(&self, key_id: Uuid) -> Result<(), StorageError>;

    async fn upsert_twin_snapshot(
        &self,
        tenant_id: Uuid,
        twin: &DigitalTwin,
    ) -> Result<UpsertTwinResult, StorageError>;
    async fn load_twin(&self, tenant_id: Uuid) -> Result<DigitalTwin, StorageError>;

    /// Remembers that `source` published a revocation list at `this_update`, and
    /// returns the time of its newest list so far, this one included. The time
    /// never goes back, also if several workers call this at once. Pass only
    /// lists whose signature was checked. Shared by all tenants.
    async fn record_crl(
        &self,
        source: &str,
        this_update: DateTime<Utc>,
    ) -> Result<DateTime<Utc>, StorageError>;

    async fn list_certificates(
        &self,
        tenant_id: Uuid,
        filter: &CertFilter,
    ) -> Result<Vec<StoredCertificate>, StorageError>;
    async fn list_services(&self, tenant_id: Uuid) -> Result<Vec<StoredService>, StorageError>;
    async fn list_trust_edges(&self, tenant_id: Uuid)
        -> Result<Vec<StoredTrustEdge>, StorageError>;
    async fn list_alerts(
        &self,
        tenant_id: Uuid,
        status_filter: Option<&str>,
    ) -> Result<Vec<StoredAlert>, StorageError>;
    /// Returns `false` if there is no such alert. A resolved one is a
    /// [`StorageError::Conflict`]: acknowledged, it would not open again when the
    /// problem returns.
    async fn acknowledge_alert(
        &self,
        tenant_id: Uuid,
        alert_id: Uuid,
    ) -> Result<bool, StorageError>;
    async fn list_change_events(
        &self,
        tenant_id: Uuid,
        limit: usize,
    ) -> Result<Vec<StoredChangeEvent>, StorageError>;

    async fn page_certificates(
        &self,
        tenant_id: Uuid,
        filter: &CertFilter,
        page: Page,
    ) -> Result<Paged<StoredCertificate>, StorageError> {
        Ok(page.of(self.list_certificates(tenant_id, filter).await?))
    }
    async fn page_services(
        &self,
        tenant_id: Uuid,
        page: Page,
    ) -> Result<Paged<StoredService>, StorageError> {
        Ok(page.of(self.list_services(tenant_id).await?))
    }
    async fn page_alerts(
        &self,
        tenant_id: Uuid,
        status_filter: Option<&str>,
        page: Page,
    ) -> Result<Paged<StoredAlert>, StorageError> {
        Ok(page.of(self.list_alerts(tenant_id, status_filter).await?))
    }
    async fn page_change_events(
        &self,
        tenant_id: Uuid,
        page: Page,
    ) -> Result<Paged<StoredChangeEvent>, StorageError> {
        Ok(page.of(self.list_change_events(tenant_id, usize::MAX).await?))
    }
    async fn page_scan_jobs(
        &self,
        tenant_id: Uuid,
        page: Page,
    ) -> Result<Paged<ScanJob>, StorageError> {
        Ok(page.of(self.list_scan_jobs(tenant_id, usize::MAX).await?))
    }

    async fn risk_summary(&self, tenant_id: Uuid) -> Result<StoredRiskSummary, StorageError>;

    async fn create_schedule(
        &self,
        tenant_id: Uuid,
        input: CreateScheduleInput,
    ) -> Result<ScanSchedule, StorageError>;
    async fn list_schedules(&self, tenant_id: Uuid) -> Result<Vec<ScanSchedule>, StorageError>;
    async fn delete_schedule(
        &self,
        tenant_id: Uuid,
        schedule_id: Uuid,
    ) -> Result<bool, StorageError>;
    async fn claim_due_schedules(&self, limit: usize) -> Result<Vec<ScanSchedule>, StorageError>;
    async fn record_schedule_result(
        &self,
        schedule_id: Uuid,
        status: &str,
        error: Option<&str>,
    ) -> Result<(), StorageError>;

    async fn create_scan_job(
        &self,
        tenant_id: Uuid,
        schedule_id: Option<Uuid>,
        kind: ScanJobKind,
        targets: Vec<String>,
        traceparent: Option<String>,
    ) -> Result<ScanJob, StorageError>;
    async fn get_scan_job(
        &self,
        tenant_id: Uuid,
        job_id: Uuid,
    ) -> Result<Option<ScanJob>, StorageError>;
    async fn list_scan_jobs(
        &self,
        tenant_id: Uuid,
        limit: usize,
    ) -> Result<Vec<ScanJob>, StorageError>;
    async fn mark_job_running(&self, job_id: Uuid) -> Result<(), StorageError>;
    async fn mark_job_succeeded(
        &self,
        job_id: Uuid,
        scanned_count: i32,
    ) -> Result<(), StorageError>;
    async fn mark_job_failed(&self, job_id: Uuid, error: &str) -> Result<(), StorageError>;

    async fn create_webhook(
        &self,
        tenant_id: Uuid,
        input: CreateWebhookInput,
    ) -> Result<AlertWebhook, StorageError>;
    async fn list_webhooks(&self, tenant_id: Uuid) -> Result<Vec<AlertWebhook>, StorageError>;
    async fn delete_webhook(&self, tenant_id: Uuid, webhook_id: Uuid)
        -> Result<bool, StorageError>;
    async fn list_enabled_webhooks(
        &self,
        tenant_id: Uuid,
    ) -> Result<Vec<AlertWebhook>, StorageError>;

    /// Reserve entries that are due. Unless they are marked as delivered or for a retry, they are due
    /// again after [`OUTBOX_LEASE_SECS`].
    async fn claim_pending_alert_outbox(
        &self,
        _limit: usize,
    ) -> Result<Vec<OutboxAlert>, StorageError> {
        Ok(Vec::new())
    }
    async fn mark_alert_outbox_delivered(&self, _id: Uuid) -> Result<(), StorageError> {
        Ok(())
    }
    async fn mark_alert_outbox_retry(
        &self,
        _id: Uuid,
        _error: &str,
        _backoff_secs: i64,
    ) -> Result<(), StorageError> {
        Ok(())
    }
    /// Like [`Self::claim_pending_alert_outbox`].
    async fn claim_pending_webhook_outbox(
        &self,
        _limit: usize,
    ) -> Result<Vec<OutboxWebhook>, StorageError> {
        Ok(Vec::new())
    }
    async fn mark_webhook_outbox_delivered(&self, _id: Uuid) -> Result<(), StorageError> {
        Ok(())
    }
    async fn mark_webhook_outbox_retry(
        &self,
        _id: Uuid,
        _error: &str,
        _backoff_secs: i64,
    ) -> Result<(), StorageError> {
        Ok(())
    }

    async fn seed_demo_data(&self, demo_tenant_id: Uuid) -> Result<(), StorageError>;
}
