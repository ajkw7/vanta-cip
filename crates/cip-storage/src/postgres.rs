use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use cip_core::DigitalTwin;
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::helpers::{
    alert_fingerprints_of, alert_severity_rank, build_demo_twin, compliance_to_parts,
    compute_alerts_for_twin, compute_change_events, extract_host_from_label,
    issuer_signature_to_text, merge_service_links, reconstruct_twin, revocation_to_text,
    summarize_risk, system_time_to_utc, validation_to_text,
};
use crate::models::{
    AlertWebhook, ApiKeyRecord, AuthMethod, CertFilter, CreatePasskeyInput, CreateScheduleInput,
    CreateSessionInput, CreateWebhookInput, OidcIdentity, OutboxAlert, OutboxWebhook, Page, Paged,
    RecoveryCodeStatus, Role, ScanJob, ScanJobKind, ScanJobStatus, ScanSchedule, StoredAlert,
    StoredCertificate, StoredChangeEvent, StoredPasskey, StoredRiskSummary, StoredService,
    StoredTrustEdge, Tenant, TenantMembership, UpsertTwinResult, User, UserSession,
};
use crate::trait_def::{StorageError, TwinStore, OUTBOX_LEASE_SECS};

const OUTBOX_MAX_ATTEMPTS: i32 = 8;

/// PostgreSQL-backed [`TwinStore`] using `sqlx::PgPool` and embedded migrations.
#[derive(Clone)]
pub struct PostgresStore {
    pool: PgPool,
}

impl PostgresStore {
    pub async fn connect(database_url: &str) -> Result<Self, StorageError> {
        let pool = PgPoolOptions::new()
            .max_connections(24)
            .connect(database_url)
            .await?;
        let store = Self { pool };
        store.migrate().await?;
        if let Some(role) = store.role_ignoring_rls().await? {
            tracing::warn!(
                "the database role '{role}' is a superuser or has BYPASSRLS, so PostgreSQL does \
                 not enforce row-level security between tenants; connect as an ordinary role \
                 that owns the tables (see \"Database role\" in the README)"
            );
        }
        Ok(store)
    }

    /// The name of the connected role if row-level security does not apply to it.
    async fn role_ignoring_rls(&self) -> Result<Option<String>, StorageError> {
        Ok(sqlx::query_scalar(
            "SELECT rolname::text FROM pg_roles
             WHERE rolname = current_user AND (rolsuper OR rolbypassrls)",
        )
        .fetch_optional(&self.pool)
        .await?)
    }

    pub async fn migrate(&self) -> Result<(), StorageError> {
        sqlx::migrate!("./migrations").run(&self.pool).await?;
        Ok(())
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Starts a transaction scoped to `tenant_id` via a transaction-local GUC
    /// (`is_local = true`) so pooled connections never leak tenant context.
    async fn begin_tenant_tx(
        &self,
        tenant_id: Uuid,
    ) -> Result<Transaction<'_, Postgres>, StorageError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT set_config('app.current_tenant_id', $1, true)")
            .bind(tenant_id.to_string())
            .execute(&mut *tx)
            .await?;
        Ok(tx)
    }

    /// Starts a transaction with the system RLS bypass flag enabled for
    /// cross-tenant worker/auth operations (API key lookup, schedule/outbox claims).
    async fn begin_system_tx(&self) -> Result<Transaction<'_, Postgres>, StorageError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT set_config('app.rls_bypass', 'on', true)")
            .execute(&mut *tx)
            .await?;
        Ok(tx)
    }
}

/// What `row_to_certificate` reads.
const SELECT_CERTIFICATES: &str =
    "SELECT c.id, c.tenant_id, c.service_id, s.label AS service_label,
           c.additional_service_ids,
           c.subject, c.issuer, c.key_algorithm, c.key_bits, c.signature_algorithm,
           c.post_quantum, c.not_before, c.not_after, c.risk_score, c.compliant,
           c.violations, c.fingerprint_sha256, c.serial, c.subject_alt_names,
           c.issuer_signature, c.revocation_status, c.revocation_checked_at,
           c.first_seen_at, c.last_seen_at
    FROM certificates c
    LEFT JOIN services s ON s.id = c.service_id";

/// Whether an update leaves the stored revocation status alone, because the scan
/// did not check or by the rules of `revocation_changes`.
const KEEP_REVOCATION: &str = "EXCLUDED.revocation_status IS NULL
    OR (EXCLUDED.revocation_status LIKE 'unknown:%'
        AND COALESCE(certificates.revocation_status NOT LIKE 'unknown:%', FALSE))
    OR (EXCLUDED.revocation_status = 'good'
        AND COALESCE(certificates.revocation_status LIKE 'revoked:%'
            AND certificates.revocation_status NOT LIKE '%Hold%', FALSE))";

fn map_conflict(err: sqlx::Error) -> StorageError {
    if let sqlx::Error::Database(ref db_err) = err {
        if db_err.code().as_deref() == Some("23505") {
            return StorageError::Conflict(db_err.message().to_string());
        }
    }
    StorageError::Database(err)
}

/// `LIMIT NULL` returns everything.
fn sql_limit(page: Page) -> Option<i64> {
    page.limit.map(|n| i64::try_from(n).unwrap_or(i64::MAX))
}

fn sql_offset(page: Page) -> i64 {
    i64::try_from(page.offset).unwrap_or(i64::MAX)
}

fn is_whole_list(page: Page) -> bool {
    page == Page::default()
}

fn paged<T>(items: Vec<T>, total: i64) -> Paged<T> {
    Paged {
        items,
        total: usize::try_from(total).unwrap_or_default(),
    }
}

fn parse_violations(val: serde_json::Value) -> Vec<String> {
    serde_json::from_value(val).unwrap_or_default()
}

fn parse_targets(val: serde_json::Value) -> Vec<String> {
    serde_json::from_value(val).unwrap_or_default()
}

#[async_trait]
impl TwinStore for PostgresStore {
    async fn health_check(&self) -> Result<(), StorageError> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    async fn ensure_demo_tenant(&self) -> Result<Tenant, StorageError> {
        if let Some(existing) = self.get_tenant_by_slug("demo").await? {
            return Ok(existing);
        }
        let id = Uuid::new_v4();
        let row = sqlx::query(
            r#"
            INSERT INTO tenants (id, slug, name, is_demo)
            VALUES ($1, 'demo', 'Vanta CIP Public Demo', TRUE)
            ON CONFLICT (slug) DO UPDATE SET name = EXCLUDED.name
            RETURNING id, slug, name, is_demo, created_at
            "#,
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await?;
        Ok(row_to_tenant(&row))
    }

    async fn get_tenant_by_id(&self, tenant_id: Uuid) -> Result<Option<Tenant>, StorageError> {
        let row =
            sqlx::query("SELECT id, slug, name, is_demo, created_at FROM tenants WHERE id = $1")
                .bind(tenant_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.as_ref().map(row_to_tenant))
    }

    async fn get_tenant_by_slug(&self, slug: &str) -> Result<Option<Tenant>, StorageError> {
        let row =
            sqlx::query("SELECT id, slug, name, is_demo, created_at FROM tenants WHERE slug = $1")
                .bind(slug)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.as_ref().map(row_to_tenant))
    }

    async fn create_tenant(
        &self,
        slug: &str,
        name: &str,
        is_demo: bool,
    ) -> Result<Tenant, StorageError> {
        let id = Uuid::new_v4();
        let row = sqlx::query(
            r#"
            INSERT INTO tenants (id, slug, name, is_demo)
            VALUES ($1, $2, $3, $4)
            RETURNING id, slug, name, is_demo, created_at
            "#,
        )
        .bind(id)
        .bind(slug)
        .bind(name)
        .bind(is_demo)
        .fetch_one(&self.pool)
        .await
        .map_err(map_conflict)?;
        Ok(row_to_tenant(&row))
    }

    async fn find_user_by_email(&self, email: &str) -> Result<Option<User>, StorageError> {
        let normalized = email.trim().to_ascii_lowercase();
        let row = sqlx::query(
            "SELECT id, email, password_hash, display_name, created_at FROM users WHERE LOWER(email) = $1",
        )
        .bind(normalized)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(row_to_user))
    }

    async fn find_user_by_id(&self, user_id: Uuid) -> Result<Option<User>, StorageError> {
        let row = sqlx::query(
            "SELECT id, email, password_hash, display_name, created_at FROM users WHERE id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(row_to_user))
    }

    async fn create_user(
        &self,
        email: &str,
        password_hash: &str,
        display_name: &str,
    ) -> Result<User, StorageError> {
        let id = Uuid::new_v4();
        let normalized = email.trim().to_ascii_lowercase();
        let nullable_hash = if password_hash.is_empty() {
            None
        } else {
            Some(password_hash)
        };
        let row = sqlx::query(
            r#"
            INSERT INTO users (id, email, password_hash, display_name)
            VALUES ($1, $2, $3, $4)
            RETURNING id, email, password_hash, display_name, created_at
            "#,
        )
        .bind(id)
        .bind(normalized)
        .bind(nullable_hash)
        .bind(display_name)
        .fetch_one(&self.pool)
        .await
        .map_err(map_conflict)?;
        Ok(row_to_user(&row))
    }

    async fn find_oidc_identity(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<OidcIdentity>, StorageError> {
        let row = sqlx::query(
            r#"
            SELECT id, user_id, issuer, subject, email, created_at
            FROM oidc_identities
            WHERE issuer = $1 AND subject = $2
            "#,
        )
        .bind(issuer)
        .bind(subject)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(row_to_oidc_identity))
    }

    async fn link_oidc_identity(
        &self,
        user_id: Uuid,
        issuer: &str,
        subject: &str,
        email: Option<&str>,
    ) -> Result<OidcIdentity, StorageError> {
        let row = sqlx::query(
            r#"
            INSERT INTO oidc_identities (id, user_id, issuer, subject, email)
            VALUES ($1, $2, $3, $4, $5)
            RETURNING id, user_id, issuer, subject, email, created_at
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(user_id)
        .bind(issuer)
        .bind(subject)
        .bind(email)
        .fetch_one(&self.pool)
        .await
        .map_err(map_conflict)?;
        Ok(row_to_oidc_identity(&row))
    }

    async fn create_or_claim_sso_user(
        &self,
        issuer: &str,
        subject: &str,
        email: &str,
        display_name: &str,
    ) -> Result<User, StorageError> {
        let normalized = email.trim().to_ascii_lowercase();
        let mut tx = self.pool.begin().await?;
        let created = sqlx::query(
            r#"
            INSERT INTO users (id, email, password_hash, display_name)
            VALUES ($1, $2, NULL, $3)
            ON CONFLICT (email) DO NOTHING
            RETURNING id, email, password_hash, display_name, created_at
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(&normalized)
        .bind(display_name)
        .fetch_optional(&mut *tx)
        .await?;
        let user = match created {
            Some(row) => row_to_user(&row),
            None => {
                // The lock also keeps passkeys and identities from being added meanwhile.
                let row = sqlx::query(
                    r#"
                    SELECT id, email, password_hash, display_name, created_at
                    FROM users WHERE email = $1 FOR UPDATE
                    "#,
                )
                .bind(&normalized)
                .fetch_one(&mut *tx)
                .await?;
                let user = row_to_user(&row);
                let linked: bool = sqlx::query_scalar(
                    r#"
                    SELECT EXISTS (SELECT 1 FROM user_passkeys WHERE user_id = $1)
                        OR EXISTS (
                            SELECT 1 FROM oidc_identities WHERE user_id = $1 AND issuer = $2
                        )
                    "#,
                )
                .bind(user.id)
                .bind(issuer)
                .fetch_one(&mut *tx)
                .await?;
                if linked || !user.password_hash.is_empty() {
                    return Err(StorageError::Conflict(format!(
                        "user '{normalized}' already has another way to sign in"
                    )));
                }
                user
            }
        };
        sqlx::query(
            r#"
            INSERT INTO oidc_identities (id, user_id, issuer, subject, email)
            VALUES ($1, $2, $3, $4, $5)
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(user.id)
        .bind(issuer)
        .bind(subject)
        .bind(&normalized)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        tx.commit().await?;
        Ok(user)
    }

    async fn create_passkey(
        &self,
        input: CreatePasskeyInput,
    ) -> Result<StoredPasskey, StorageError> {
        let row = sqlx::query(
            r#"
            INSERT INTO user_passkeys
                (id, user_id, credential_id, public_key_cose, algorithm, sign_count, label, transports)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            RETURNING id, user_id, credential_id, public_key_cose, algorithm, sign_count,
                      label, transports, created_at, last_used_at
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(input.user_id)
        .bind(&input.credential_id)
        .bind(&input.public_key_cose)
        .bind(input.algorithm)
        .bind(input.sign_count)
        .bind(&input.label)
        .bind(serde_json::to_value(&input.transports).unwrap_or_default())
        .fetch_one(&self.pool)
        .await
        .map_err(map_conflict)?;
        Ok(row_to_passkey(&row))
    }

    async fn find_passkey_by_credential_id(
        &self,
        credential_id: &[u8],
    ) -> Result<Option<StoredPasskey>, StorageError> {
        let row = sqlx::query(
            r#"
            SELECT id, user_id, credential_id, public_key_cose, algorithm, sign_count,
                   label, transports, created_at, last_used_at
            FROM user_passkeys
            WHERE credential_id = $1
            "#,
        )
        .bind(credential_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(row_to_passkey))
    }

    async fn list_passkeys_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<StoredPasskey>, StorageError> {
        let rows = sqlx::query(
            r#"
            SELECT id, user_id, credential_id, public_key_cose, algorithm, sign_count,
                   label, transports, created_at, last_used_at
            FROM user_passkeys
            WHERE user_id = $1
            ORDER BY created_at ASC
            "#,
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(row_to_passkey).collect())
    }

    async fn update_passkey_sign_count(
        &self,
        passkey_id: Uuid,
        sign_count: i64,
    ) -> Result<bool, StorageError> {
        let res = sqlx::query(
            r#"
            UPDATE user_passkeys SET sign_count = $2, last_used_at = NOW()
            WHERE id = $1 AND (sign_count <= 0 OR sign_count < $2)
            "#,
        )
        .bind(passkey_id)
        .bind(sign_count)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn delete_passkey(&self, user_id: Uuid, passkey_id: Uuid) -> Result<bool, StorageError> {
        let res = sqlx::query("DELETE FROM user_passkeys WHERE id = $1 AND user_id = $2")
            .bind(passkey_id)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn replace_recovery_codes(
        &self,
        user_id: Uuid,
        code_hashes: &[String],
    ) -> Result<RecoveryCodeStatus, StorageError> {
        let now = Utc::now();
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM user_recovery_codes WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        for hash in code_hashes {
            sqlx::query(
                r#"
                INSERT INTO user_recovery_codes (id, user_id, code_hash, created_at)
                VALUES ($1, $2, $3, $4)
                "#,
            )
            .bind(Uuid::new_v4())
            .bind(user_id)
            .bind(hash)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(RecoveryCodeStatus {
            total: code_hashes.len(),
            remaining: code_hashes.len(),
            created_at: (!code_hashes.is_empty()).then_some(now),
        })
    }

    async fn recovery_code_status(
        &self,
        user_id: Uuid,
    ) -> Result<RecoveryCodeStatus, StorageError> {
        let row = sqlx::query(
            r#"
            SELECT
                COUNT(*)::bigint AS total,
                COUNT(*) FILTER (WHERE used_at IS NULL)::bigint AS remaining,
                MAX(created_at) AS created_at
            FROM user_recovery_codes
            WHERE user_id = $1
            "#,
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await?;
        let total = usize::try_from(row.get::<i64, _>("total")).unwrap_or(0);
        let remaining = usize::try_from(row.get::<i64, _>("remaining")).unwrap_or(0);
        let created_at: Option<DateTime<Utc>> = row.get("created_at");
        Ok(RecoveryCodeStatus {
            total,
            remaining,
            created_at,
        })
    }

    async fn consume_recovery_code(
        &self,
        user_id: Uuid,
        code_hash: &str,
    ) -> Result<bool, StorageError> {
        let row = sqlx::query(
            r#"
            UPDATE user_recovery_codes
            SET used_at = NOW()
            WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL
            RETURNING id
            "#,
        )
        .bind(user_id)
        .bind(code_hash)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.is_some())
    }

    async fn redeem_login(
        &self,
        token_id: &[u8],
        expires_at: DateTime<Utc>,
    ) -> Result<bool, StorageError> {
        // The extra minute keeps a record from vanishing under a redemption that
        // began just before the token expired.
        sqlx::query(
            r#"
            DELETE FROM redeemed_logins WHERE token_id IN (
                SELECT token_id FROM redeemed_logins
                WHERE expires_at <= NOW() - INTERVAL '1 minute'
                FOR UPDATE SKIP LOCKED
            )
            "#,
        )
        .execute(&self.pool)
        .await?;
        let res = sqlx::query(
            r#"
            INSERT INTO redeemed_logins (token_id, expires_at)
            SELECT $1, $2 WHERE $2 > NOW()
            ON CONFLICT (token_id) DO NOTHING
            "#,
        )
        .bind(token_id)
        .bind(expires_at)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn create_session(&self, input: CreateSessionInput) -> Result<UserSession, StorageError> {
        sqlx::query("DELETE FROM user_sessions WHERE expires_at <= NOW()")
            .execute(&self.pool)
            .await?;
        let row = sqlx::query(
            r#"
            INSERT INTO user_sessions
                (id, secret_hash, user_id, tenant_id, auth_method, expires_at)
            VALUES ($1, $2, $3, $4, $5, NOW() + make_interval(secs => $6::double precision))
            RETURNING id, user_id, tenant_id, auth_method, authenticated_at, expires_at
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(&input.secret_hash)
        .bind(input.user_id)
        .bind(input.tenant_id)
        .bind(input.auth_method.as_str())
        .bind(input.ttl_secs)
        .fetch_one(&self.pool)
        .await?;
        row_to_session(&row)
    }

    async fn find_session(&self, session_id: Uuid) -> Result<Option<UserSession>, StorageError> {
        let row = sqlx::query(
            r#"
            SELECT id, user_id, tenant_id, auth_method, authenticated_at, expires_at
            FROM user_sessions WHERE id = $1 AND expires_at > NOW()
            "#,
        )
        .bind(session_id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(row_to_session).transpose()
    }

    async fn find_session_by_secret_hash(
        &self,
        secret_hash: &str,
    ) -> Result<Option<UserSession>, StorageError> {
        let row = sqlx::query(
            r#"
            SELECT id, user_id, tenant_id, auth_method, authenticated_at, expires_at
            FROM user_sessions WHERE secret_hash = $1 AND expires_at > NOW()
            "#,
        )
        .bind(secret_hash)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(row_to_session).transpose()
    }

    async fn delete_session(&self, session_id: Uuid) -> Result<bool, StorageError> {
        let res = sqlx::query("DELETE FROM user_sessions WHERE id = $1")
            .bind(session_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn delete_sessions_for_user(&self, user_id: Uuid) -> Result<u64, StorageError> {
        let res = sqlx::query("DELETE FROM user_sessions WHERE user_id = $1")
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    async fn register_tenant(
        &self,
        slug: &str,
        name: &str,
        email: &str,
        password_hash: &str,
        display_name: &str,
    ) -> Result<(Tenant, User), StorageError> {
        let conflict = |err, what: &str| match map_conflict(err) {
            StorageError::Conflict(_) => StorageError::Conflict(format!("{what} already exists")),
            other => other,
        };
        let normalized = email.trim().to_ascii_lowercase();
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            r#"
            INSERT INTO tenants (id, slug, name, is_demo)
            VALUES ($1, $2, $3, FALSE)
            RETURNING id, slug, name, is_demo, created_at
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(slug)
        .bind(name)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| conflict(e, &format!("tenant '{slug}'")))?;
        let tenant = row_to_tenant(&row);
        let row = sqlx::query(
            r#"
            INSERT INTO users (id, email, password_hash, display_name)
            VALUES ($1, $2, $3, $4)
            RETURNING id, email, password_hash, display_name, created_at
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(&normalized)
        .bind(password_hash)
        .bind(display_name)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| conflict(e, &format!("user '{normalized}'")))?;
        let user = row_to_user(&row);
        sqlx::query(
            "INSERT INTO tenant_memberships (tenant_id, user_id, role) VALUES ($1, $2, $3)",
        )
        .bind(tenant.id)
        .bind(user.id)
        .bind(Role::Admin.as_str())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok((tenant, user))
    }

    async fn upsert_membership(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        role: Role,
    ) -> Result<(), StorageError> {
        sqlx::query(
            r#"
            INSERT INTO tenant_memberships (tenant_id, user_id, role)
            VALUES ($1, $2, $3)
            ON CONFLICT (tenant_id, user_id) DO UPDATE SET role = EXCLUDED.role
            "#,
        )
        .bind(tenant_id)
        .bind(user_id)
        .bind(role.as_str())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_memberships_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<TenantMembership>, StorageError> {
        let rows = sqlx::query(
            r#"
            SELECT m.tenant_id, t.slug AS tenant_slug, m.user_id, m.role
            FROM tenant_memberships m
            JOIN tenants t ON t.id = m.tenant_id
            WHERE m.user_id = $1
            ORDER BY t.created_at ASC
            "#,
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .iter()
            .filter_map(|r| {
                let role = Role::parse(r.get("role"))?;
                Some(TenantMembership {
                    tenant_id: r.get("tenant_id"),
                    tenant_slug: r.get("tenant_slug"),
                    user_id: r.get("user_id"),
                    role,
                })
            })
            .collect())
    }

    async fn create_api_key(
        &self,
        tenant_id: Uuid,
        name: &str,
        key_prefix: &str,
        key_hash: &str,
        role: Role,
    ) -> Result<ApiKeyRecord, StorageError> {
        let id = Uuid::new_v4();
        let mut tx = self.begin_tenant_tx(tenant_id).await?;
        let row = sqlx::query(
            r#"
            INSERT INTO api_keys (id, tenant_id, name, key_prefix, key_hash, role)
            VALUES ($1, $2, $3, $4, $5, $6)
            RETURNING id, tenant_id, name, key_prefix, key_hash, role, created_at, last_used_at, revoked_at
            "#,
        )
        .bind(id)
        .bind(tenant_id)
        .bind(name)
        .bind(key_prefix)
        .bind(key_hash)
        .bind(role.as_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_conflict)?;
        tx.commit().await?;
        row_to_api_key(&row)
    }

    async fn find_api_key_by_hash(
        &self,
        key_hash: &str,
    ) -> Result<Option<ApiKeyRecord>, StorageError> {
        let mut tx = self.begin_system_tx().await?;
        let row = sqlx::query(
            r#"
            SELECT id, tenant_id, name, key_prefix, key_hash, role, created_at, last_used_at, revoked_at
            FROM api_keys
            WHERE key_hash = $1 AND revoked_at IS NULL
            "#,
        )
        .bind(key_hash)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        match row {
            Some(r) => Ok(Some(row_to_api_key(&r)?)),
            None => Ok(None),
        }
    }

    async fn list_api_keys(&self, tenant_id: Uuid) -> Result<Vec<ApiKeyRecord>, StorageError> {
        let mut tx = self.begin_tenant_tx(tenant_id).await?;
        let rows = sqlx::query(
            r#"
            SELECT id, tenant_id, name, key_prefix, key_hash, role, created_at, last_used_at, revoked_at
            FROM api_keys
            WHERE tenant_id = $1
            ORDER BY created_at DESC
            "#,
        )
        .bind(tenant_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        rows.iter().map(row_to_api_key).collect()
    }

    async fn revoke_api_key(&self, tenant_id: Uuid, key_id: Uuid) -> Result<bool, StorageError> {
        let mut tx = self.begin_tenant_tx(tenant_id).await?;
        let res = sqlx::query(
            "UPDATE api_keys SET revoked_at = NOW() WHERE id = $1 AND tenant_id = $2 AND revoked_at IS NULL",
        )
        .bind(key_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }

    async fn touch_api_key_last_used(&self, key_id: Uuid) -> Result<(), StorageError> {
        let mut tx = self.begin_system_tx().await?;
        sqlx::query("UPDATE api_keys SET last_used_at = NOW() WHERE id = $1")
            .bind(key_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn upsert_twin_snapshot(
        &self,
        tenant_id: Uuid,
        twin: &DigitalTwin,
    ) -> Result<UpsertTwinResult, StorageError> {
        let mut tx = self.begin_tenant_tx(tenant_id).await?;
        // Serialize concurrent snapshot updates per tenant in a consistent lock
        // order so change detection, alert lifecycle, and upserts cannot race
        // or deadlock.
        let locked_slug: Option<String> =
            sqlx::query_scalar("SELECT slug FROM tenants WHERE id = $1 FOR UPDATE")
                .bind(tenant_id)
                .fetch_optional(&mut *tx)
                .await?;
        let slug = locked_slug.unwrap_or_else(|| "default".to_string());
        let before = load_twin_in_tx(&mut tx, tenant_id, &slug).await?;
        let change_events = compute_change_events(tenant_id, &before, twin);
        let computed_alerts = compute_alerts_for_twin(tenant_id, twin);

        let mut svc_node_to_uuid: HashMap<cip_core::NodeId, Uuid> = HashMap::new();
        let mut services_upserted = 0usize;

        for svc in twin.services.values() {
            let (compliant, violations) = compliance_to_parts(&svc.meta.compliance);
            let host = extract_host_from_label(&svc.meta.label);
            let row = sqlx::query(
                r#"
                INSERT INTO services (
                    id, tenant_id, label, host, port, protocol,
                    protocol_version, cipher_suite, risk_score, compliant, violations,
                    certificate_validation, last_scanned_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, NOW())
                ON CONFLICT (tenant_id, label) DO UPDATE SET
                    host = EXCLUDED.host,
                    port = EXCLUDED.port,
                    protocol = EXCLUDED.protocol,
                    protocol_version = EXCLUDED.protocol_version,
                    cipher_suite = EXCLUDED.cipher_suite,
                    risk_score = EXCLUDED.risk_score,
                    compliant = EXCLUDED.compliant,
                    violations = EXCLUDED.violations,
                    certificate_validation = EXCLUDED.certificate_validation,
                    last_scanned_at = NOW()
                RETURNING id
                "#,
            )
            .bind(Uuid::new_v4())
            .bind(tenant_id)
            .bind(&svc.meta.label)
            .bind(&host)
            .bind(svc.port.map(i32::from))
            .bind(format!("{:?}", svc.protocol))
            .bind(&svc.negotiated_protocol_version)
            .bind(&svc.negotiated_cipher_suite)
            .bind(svc.meta.risk_score.map(|r| r.0))
            .bind(compliant)
            .bind(serde_json::to_value(&violations).unwrap_or_default())
            .bind(svc.certificate_validation.as_ref().map(validation_to_text))
            .fetch_one(&mut *tx)
            .await?;

            let svc_uuid: Uuid = row.get("id");
            svc_node_to_uuid.insert(svc.meta.id, svc_uuid);
            services_upserted += 1;
        }

        let scanned_services: Vec<Uuid> = svc_node_to_uuid.values().copied().collect();
        let mut cert_node_to_uuid: HashMap<cip_core::NodeId, Uuid> = HashMap::new();
        let mut certs_upserted = 0usize;

        for cert in twin.certificates.values() {
            let (compliant, violations) = compliance_to_parts(&cert.meta.compliance);
            let key = cert.key_id.and_then(|id| twin.keys.get(&id));
            let key_algo = key.and_then(|k| twin.algorithms.get(&k.algorithm_id));
            let sig_algo = cert
                .signature_algorithm_id
                .and_then(|id| twin.algorithms.get(&id));
            let post_quantum = key_algo.is_some_and(|a| a.post_quantum)
                || sig_algo.is_some_and(|a| a.post_quantum);
            let served_by: Vec<Uuid> = cert
                .all_service_ids()
                .iter()
                .filter_map(|sid| svc_node_to_uuid.get(sid).copied())
                .collect();

            let not_before = system_time_to_utc(cert.not_before);
            let not_after = system_time_to_utc(cert.not_after);

            // Complete the row of this certificate from before fingerprints were
            // stored, so that the insert below updates it.
            if let Some(fingerprint) = &cert.x509.fingerprint_sha256 {
                sqlx::query(
                    r#"
                    UPDATE certificates SET fingerprint_sha256 = $6
                    WHERE tenant_id = $1 AND subject = $2 AND issuer = $3
                      AND not_before = $4 AND not_after = $5 AND fingerprint_sha256 IS NULL
                      AND NOT EXISTS (
                          SELECT 1 FROM certificates
                          WHERE tenant_id = $1 AND fingerprint_sha256 = $6
                      )
                    "#,
                )
                .bind(tenant_id)
                .bind(&cert.subject)
                .bind(&cert.issuer)
                .bind(not_before)
                .bind(not_after)
                .bind(fingerprint)
                .execute(&mut *tx)
                .await?;
            }

            let conflict_target = match &cert.x509.fingerprint_sha256 {
                Some(_) => "(tenant_id, fingerprint_sha256) WHERE fingerprint_sha256 IS NOT NULL",
                None => "(tenant_id, subject, issuer) WHERE fingerprint_sha256 IS NULL",
            };
            let row = sqlx::query(&format!(
                r#"
                INSERT INTO certificates (
                    id, tenant_id, service_id, subject, issuer,
                    key_algorithm, key_bits, signature_algorithm, post_quantum,
                    not_before, not_after, risk_score, compliant, violations,
                    fingerprint_sha256, serial, subject_alt_names,
                    issuer_signature, revocation_status, revocation_checked_at,
                    first_seen_at, last_seen_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
                        $15, $16, $17, $18, $19, CASE WHEN $19 IS NOT NULL THEN NOW() END,
                        NOW(), NOW())
                ON CONFLICT {conflict_target} DO UPDATE SET
                    key_algorithm = EXCLUDED.key_algorithm,
                    key_bits = EXCLUDED.key_bits,
                    signature_algorithm = EXCLUDED.signature_algorithm,
                    post_quantum = EXCLUDED.post_quantum,
                    not_before = EXCLUDED.not_before,
                    not_after = EXCLUDED.not_after,
                    risk_score = EXCLUDED.risk_score,
                    compliant = EXCLUDED.compliant,
                    violations = EXCLUDED.violations,
                    serial = EXCLUDED.serial,
                    subject_alt_names = EXCLUDED.subject_alt_names,
                    issuer_signature = COALESCE(EXCLUDED.issuer_signature, certificates.issuer_signature),
                    revocation_status = CASE WHEN {KEEP_REVOCATION}
                        THEN certificates.revocation_status ELSE EXCLUDED.revocation_status END,
                    revocation_checked_at = CASE WHEN {KEEP_REVOCATION}
                        THEN certificates.revocation_checked_at ELSE EXCLUDED.revocation_checked_at END,
                    last_seen_at = NOW()
                RETURNING id, service_id, additional_service_ids
                "#,
            ))
            .bind(Uuid::new_v4())
            .bind(tenant_id)
            .bind(served_by.first().copied())
            .bind(&cert.subject)
            .bind(&cert.issuer)
            .bind(key_algo.map(|a| a.meta.label.as_str()))
            .bind(key.and_then(|k| k.size_bits.and_then(|b| i32::try_from(b).ok())))
            .bind(sig_algo.map(|a| a.meta.label.as_str()))
            .bind(post_quantum)
            .bind(not_before)
            .bind(not_after)
            .bind(cert.meta.risk_score.map(|r| r.0))
            .bind(compliant)
            .bind(serde_json::to_value(&violations).unwrap_or_default())
            .bind(&cert.x509.fingerprint_sha256)
            .bind(&cert.x509.serial)
            .bind(serde_json::to_value(&cert.x509.subject_alt_names).unwrap_or_default())
            .bind(cert.x509.issuer_signature.map(issuer_signature_to_text))
            .bind(cert.x509.revocation.as_ref().map(revocation_to_text))
            .fetch_one(&mut *tx)
            .await?;

            let cert_uuid: Uuid = row.get("id");
            let known = row_to_service_links(&row);
            let links = merge_service_links(&served_by, &known, &scanned_services);
            if links != known {
                set_service_links(&mut tx, tenant_id, cert_uuid, &links).await?;
            }
            cert_node_to_uuid.insert(cert.meta.id, cert_uuid);
            certs_upserted += 1;
        }

        // A scanned service no longer serves its other certificates. Unlinking them
        // keeps later scans from reporting the same removal again.
        let scanned_cert_ids: Vec<Uuid> = cert_node_to_uuid.values().copied().collect();
        let to_unlink = sqlx::query(
            r#"
            SELECT id, subject, service_id, additional_service_ids FROM certificates
            WHERE tenant_id = $1
              AND (service_id = ANY($2) OR additional_service_ids && $2)
              AND NOT (id = ANY($3))
            "#,
        )
        .bind(tenant_id)
        .bind(&scanned_services)
        .bind(&scanned_cert_ids)
        .fetch_all(&mut *tx)
        .await?;
        let mut retired: Vec<String> = Vec::with_capacity(to_unlink.len());
        for row in &to_unlink {
            let links = merge_service_links(&[], &row_to_service_links(row), &scanned_services);
            set_service_links(&mut tx, tenant_id, row.get("id"), &links).await?;
            retired.push(row.get("subject"));
        }

        let mut desired_edges: HashSet<(Uuid, Uuid, String)> = HashSet::new();
        for edge in &twin.trust_relationships {
            let (Some(&from_id), Some(&to_id)) = (
                cert_node_to_uuid.get(&edge.from),
                cert_node_to_uuid.get(&edge.to),
            ) else {
                continue;
            };
            let kind = format!("{:?}", edge.kind);
            desired_edges.insert((from_id, to_id, kind.clone()));
            sqlx::query(
                r#"
                INSERT INTO trust_edges (id, tenant_id, from_cert_id, to_cert_id, kind)
                VALUES ($1, $2, $3, $4, $5)
                ON CONFLICT (tenant_id, from_cert_id, to_cert_id, kind) DO NOTHING
                "#,
            )
            .bind(Uuid::new_v4())
            .bind(tenant_id)
            .bind(from_id)
            .bind(to_id)
            .bind(&kind)
            .execute(&mut *tx)
            .await?;
        }

        // Remove stale trust edges whose source certificate was part of this scan.
        if !scanned_cert_ids.is_empty() {
            let existing_edges = sqlx::query(
                r#"
                SELECT id, from_cert_id, to_cert_id, kind
                FROM trust_edges
                WHERE tenant_id = $1 AND from_cert_id = ANY($2)
                "#,
            )
            .bind(tenant_id)
            .bind(&scanned_cert_ids)
            .fetch_all(&mut *tx)
            .await?;
            let stale_edge_ids: Vec<Uuid> = existing_edges
                .into_iter()
                .filter_map(|r| {
                    let from_id: Uuid = r.get("from_cert_id");
                    let to_id: Uuid = r.get("to_cert_id");
                    let kind: String = r.get("kind");
                    if desired_edges.contains(&(from_id, to_id, kind)) {
                        None
                    } else {
                        Some(r.get("id"))
                    }
                })
                .collect();
            if !stale_edge_ids.is_empty() {
                sqlx::query("DELETE FROM trust_edges WHERE tenant_id = $1 AND id = ANY($2)")
                    .bind(tenant_id)
                    .bind(&stale_edge_ids)
                    .execute(&mut *tx)
                    .await?;
            }
        }

        let covered_subjects: Vec<String> = twin
            .certificates
            .values()
            .map(|c| c.subject.clone())
            .chain(twin.services.values().map(|s| s.meta.label.clone()))
            .chain(retired)
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        // What services outside this scan serve under the same names is still there.
        let served_elsewhere = sqlx::query(&format!(
            "{SELECT_CERTIFICATES}
             WHERE c.tenant_id = $1 AND c.service_id IS NOT NULL
               AND c.subject = ANY($2) AND NOT (c.id = ANY($3))"
        ))
        .bind(tenant_id)
        .bind(&covered_subjects)
        .bind(&scanned_cert_ids)
        .fetch_all(&mut *tx)
        .await?;
        let served_elsewhere: Vec<_> = served_elsewhere.iter().map(row_to_certificate).collect();
        let active_fingerprints: Vec<String> = computed_alerts
            .iter()
            .map(|a| a.fingerprint.clone())
            .chain(alert_fingerprints_of(tenant_id, &served_elsewhere))
            .collect();
        if !covered_subjects.is_empty() {
            sqlx::query(
                r#"
                UPDATE alerts
                SET status = 'resolved', last_seen_at = NOW()
                WHERE tenant_id = $1
                  AND status != 'resolved'
                  AND subject_label = ANY($2)
                  AND NOT (fingerprint = ANY($3))
                "#,
            )
            .bind(tenant_id)
            .bind(&covered_subjects)
            .bind(&active_fingerprints)
            .execute(&mut *tx)
            .await?;
        }

        let mut persisted_alerts = Vec::with_capacity(computed_alerts.len());
        let mut emitted_alerts = Vec::new();
        for alert in computed_alerts {
            let existing = sqlx::query(
                "SELECT severity, status FROM alerts WHERE tenant_id = $1 AND fingerprint = $2 FOR UPDATE",
            )
            .bind(tenant_id)
            .bind(&alert.fingerprint)
            .fetch_optional(&mut *tx)
            .await?;
            let is_new_or_changed = match existing {
                None => true,
                Some(row) => {
                    let prev_severity: String = row.get("severity");
                    let prev_status: String = row.get("status");
                    prev_severity != alert.severity || prev_status == "resolved"
                }
            };
            let row = sqlx::query(
                r#"
                INSERT INTO alerts (
                    id, tenant_id, fingerprint, severity, source,
                    subject_label, message, status, first_seen_at, last_seen_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, 'open', NOW(), NOW())
                ON CONFLICT (tenant_id, fingerprint) DO UPDATE SET
                    last_seen_at = NOW(),
                    severity = EXCLUDED.severity,
                    message = EXCLUDED.message,
                    status = CASE WHEN alerts.status = 'resolved' THEN 'open' ELSE alerts.status END,
                    acknowledged_at = CASE WHEN alerts.status = 'resolved' THEN NULL ELSE alerts.acknowledged_at END
                RETURNING id, tenant_id, fingerprint, severity, source, subject_label, message, status,
                          first_seen_at, last_seen_at, acknowledged_at
                "#,
            )
            .bind(alert.id)
            .bind(tenant_id)
            .bind(&alert.fingerprint)
            .bind(&alert.severity)
            .bind(&alert.source)
            .bind(&alert.subject_label)
            .bind(&alert.message)
            .fetch_one(&mut *tx)
            .await?;
            let stored = row_to_alert(&row);
            if is_new_or_changed {
                emitted_alerts.push(stored.clone());
            }
            persisted_alerts.push(stored);
        }

        enqueue_postgres_outbox(&mut tx, tenant_id, &emitted_alerts).await?;

        for ev in &change_events {
            sqlx::query(
                r#"
                INSERT INTO change_events (id, tenant_id, kind, node_label, detail, observed_at)
                VALUES ($1, $2, $3, $4, $5, $6)
                "#,
            )
            .bind(ev.id)
            .bind(tenant_id)
            .bind(&ev.kind)
            .bind(&ev.node_label)
            .bind(&ev.detail)
            .bind(ev.observed_at)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;

        Ok(UpsertTwinResult {
            certificates_upserted: certs_upserted,
            services_upserted,
            alerts: persisted_alerts,
            emitted_alerts,
            change_events,
        })
    }

    async fn load_twin(&self, tenant_id: Uuid) -> Result<DigitalTwin, StorageError> {
        let slug = self
            .get_tenant_by_id(tenant_id)
            .await?
            .map(|t| t.slug)
            .unwrap_or_else(|| "default".to_string());
        let certs = self
            .list_certificates(tenant_id, &CertFilter::default())
            .await?;
        let services = self.list_services(tenant_id).await?;
        let edges = self.list_trust_edges(tenant_id).await?;
        Ok(reconstruct_twin(&slug, &certs, &services, &edges))
    }

    async fn list_certificates(
        &self,
        tenant_id: Uuid,
        filter: &CertFilter,
    ) -> Result<Vec<StoredCertificate>, StorageError> {
        let all = self
            .page_certificates(tenant_id, filter, Page::default())
            .await?;
        Ok(all.items)
    }

    async fn page_certificates(
        &self,
        tenant_id: Uuid,
        filter: &CertFilter,
        page: Page,
    ) -> Result<Paged<StoredCertificate>, StorageError> {
        const MATCHES: &str = r#"
            c.tenant_id = $1
            AND (NOT $2 OR c.risk_score >= 70)
            AND (NOT $3 OR NOT c.compliant)
            AND (NOT $4 OR c.not_after < NOW())
            AND ($5 = '' OR strpos(
                LOWER(CONCAT_WS(' ', c.subject, c.issuer, COALESCE(c.key_algorithm, ''),
                                COALESCE(c.signature_algorithm, ''))),
                LOWER($5)
            ) > 0)
        "#;
        let query = filter.query.as_deref().unwrap_or_default().trim();
        let mut tx = self.begin_tenant_tx(tenant_id).await?;
        let rows = sqlx::query(&format!(
            r#"
            {SELECT_CERTIFICATES}
            WHERE {MATCHES}
            ORDER BY c.subject ASC, c.issuer ASC, c.id ASC
            LIMIT $6 OFFSET $7
            "#
        ))
        .bind(tenant_id)
        .bind(filter.high_risk_only)
        .bind(filter.violations_only)
        .bind(filter.expired_only)
        .bind(query)
        .bind(sql_limit(page))
        .bind(sql_offset(page))
        .fetch_all(&mut *tx)
        .await?;
        let items: Vec<_> = rows.iter().map(row_to_certificate).collect();
        if is_whole_list(page) {
            tx.commit().await?;
            return Ok(page.of(items));
        }
        let total: i64 = sqlx::query_scalar(&format!(
            "SELECT COUNT(*) FROM certificates c WHERE {MATCHES}"
        ))
        .bind(tenant_id)
        .bind(filter.high_risk_only)
        .bind(filter.violations_only)
        .bind(filter.expired_only)
        .bind(query)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(paged(items, total))
    }

    async fn list_services(&self, tenant_id: Uuid) -> Result<Vec<StoredService>, StorageError> {
        let mut tx = self.begin_tenant_tx(tenant_id).await?;
        let rows = sqlx::query(
            r#"
            SELECT id, tenant_id, label, host, port, protocol, protocol_version,
                   cipher_suite, risk_score, compliant, violations, certificate_validation,
                   last_scanned_at
            FROM services
            WHERE tenant_id = $1
            ORDER BY label ASC
            "#,
        )
        .bind(tenant_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.iter().map(row_to_service).collect())
    }

    async fn list_trust_edges(
        &self,
        tenant_id: Uuid,
    ) -> Result<Vec<StoredTrustEdge>, StorageError> {
        let mut tx = self.begin_tenant_tx(tenant_id).await?;
        let rows = sqlx::query(
            r#"
            SELECT e.id, e.tenant_id, e.from_cert_id, e.to_cert_id, e.kind,
                   fc.subject AS from_subject, fc.issuer AS from_issuer,
                   tc.subject AS to_subject, tc.issuer AS to_issuer
            FROM trust_edges e
            JOIN certificates fc ON fc.id = e.from_cert_id
            JOIN certificates tc ON tc.id = e.to_cert_id
            WHERE e.tenant_id = $1
            "#,
        )
        .bind(tenant_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows
            .iter()
            .map(|r| StoredTrustEdge {
                id: r.get("id"),
                tenant_id: r.get("tenant_id"),
                from_cert_id: r.get("from_cert_id"),
                to_cert_id: r.get("to_cert_id"),
                from_subject: r.get("from_subject"),
                from_issuer: r.get("from_issuer"),
                to_subject: r.get("to_subject"),
                to_issuer: r.get("to_issuer"),
                kind: r.get("kind"),
            })
            .collect())
    }

    async fn list_alerts(
        &self,
        tenant_id: Uuid,
        status_filter: Option<&str>,
    ) -> Result<Vec<StoredAlert>, StorageError> {
        let all = self
            .page_alerts(tenant_id, status_filter, Page::default())
            .await?;
        Ok(all.items)
    }

    async fn page_alerts(
        &self,
        tenant_id: Uuid,
        status_filter: Option<&str>,
        page: Page,
    ) -> Result<Paged<StoredAlert>, StorageError> {
        let mut tx = self.begin_tenant_tx(tenant_id).await?;
        let rows = sqlx::query(
            r#"
            SELECT id, tenant_id, fingerprint, severity, source, subject_label, message,
                   status, first_seen_at, last_seen_at, acknowledged_at
            FROM alerts
            WHERE tenant_id = $1 AND ($2::text IS NULL OR status = $2)
            ORDER BY
                CASE severity WHEN 'Critical' THEN 3 WHEN 'Warning' THEN 2 ELSE 1 END DESC,
                last_seen_at DESC, id ASC
            LIMIT $3 OFFSET $4
            "#,
        )
        .bind(tenant_id)
        .bind(status_filter)
        .bind(sql_limit(page))
        .bind(sql_offset(page))
        .fetch_all(&mut *tx)
        .await?;
        let items: Vec<_> = rows.iter().map(row_to_alert).collect();
        if is_whole_list(page) {
            tx.commit().await?;
            return Ok(page.of(items));
        }
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM alerts WHERE tenant_id = $1 AND ($2::text IS NULL OR status = $2)",
        )
        .bind(tenant_id)
        .bind(status_filter)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(paged(items, total))
    }

    async fn acknowledge_alert(
        &self,
        tenant_id: Uuid,
        alert_id: Uuid,
    ) -> Result<bool, StorageError> {
        let mut tx = self.begin_tenant_tx(tenant_id).await?;
        let res = sqlx::query(
            "UPDATE alerts SET status = 'acknowledged', acknowledged_at = COALESCE(acknowledged_at, NOW()) WHERE id = $1 AND tenant_id = $2 AND status <> 'resolved'",
        )
        .bind(alert_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
        let resolved: bool = res.rows_affected() == 0
            && sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM alerts WHERE id = $1 AND tenant_id = $2)",
            )
            .bind(alert_id)
            .bind(tenant_id)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        if resolved {
            return Err(StorageError::Conflict(
                "the alert is already resolved".to_string(),
            ));
        }
        Ok(res.rows_affected() > 0)
    }

    async fn list_change_events(
        &self,
        tenant_id: Uuid,
        limit: usize,
    ) -> Result<Vec<StoredChangeEvent>, StorageError> {
        let page = Page {
            limit: Some(limit),
            offset: 0,
        };
        Ok(self.page_change_events(tenant_id, page).await?.items)
    }

    async fn page_change_events(
        &self,
        tenant_id: Uuid,
        page: Page,
    ) -> Result<Paged<StoredChangeEvent>, StorageError> {
        let mut tx = self.begin_tenant_tx(tenant_id).await?;
        let rows = sqlx::query(
            r#"
            SELECT id, tenant_id, kind, node_label, detail, observed_at
            FROM change_events
            WHERE tenant_id = $1
            ORDER BY observed_at DESC, id ASC
            LIMIT $2 OFFSET $3
            "#,
        )
        .bind(tenant_id)
        .bind(sql_limit(page))
        .bind(sql_offset(page))
        .fetch_all(&mut *tx)
        .await?;
        let items: Vec<_> = rows
            .iter()
            .map(|r| StoredChangeEvent {
                id: r.get("id"),
                tenant_id: r.get("tenant_id"),
                kind: r.get("kind"),
                node_label: r.get("node_label"),
                detail: r.get("detail"),
                observed_at: r.get("observed_at"),
            })
            .collect();
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM change_events WHERE tenant_id = $1")
                .bind(tenant_id)
                .fetch_one(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok(paged(items, total))
    }

    async fn risk_summary(&self, tenant_id: Uuid) -> Result<StoredRiskSummary, StorageError> {
        let certs = self
            .list_certificates(tenant_id, &CertFilter::default())
            .await?;
        Ok(summarize_risk(&certs))
    }

    async fn create_schedule(
        &self,
        tenant_id: Uuid,
        input: CreateScheduleInput,
    ) -> Result<ScanSchedule, StorageError> {
        if input.interval_secs < 60 {
            return Err(StorageError::InvalidInput(
                "interval_secs must be at least 60".to_string(),
            ));
        }
        let mut tx = self.begin_tenant_tx(tenant_id).await?;
        let row = sqlx::query(
            r#"
            INSERT INTO scan_schedules (id, tenant_id, name, target_host, target_port, interval_secs)
            VALUES ($1, $2, $3, $4, $5, $6)
            RETURNING id, tenant_id, name, target_host, target_port, interval_secs, enabled,
                      next_run_at, last_run_at, last_status, last_error, created_at
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(tenant_id)
        .bind(&input.name)
        .bind(&input.target_host)
        .bind(input.target_port)
        .bind(input.interval_secs)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_conflict)?;
        tx.commit().await?;
        Ok(row_to_schedule(&row))
    }

    async fn list_schedules(&self, tenant_id: Uuid) -> Result<Vec<ScanSchedule>, StorageError> {
        let mut tx = self.begin_tenant_tx(tenant_id).await?;
        let rows = sqlx::query(
            r#"
            SELECT id, tenant_id, name, target_host, target_port, interval_secs, enabled,
                   next_run_at, last_run_at, last_status, last_error, created_at
            FROM scan_schedules
            WHERE tenant_id = $1
            ORDER BY created_at ASC
            "#,
        )
        .bind(tenant_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.iter().map(row_to_schedule).collect())
    }

    async fn delete_schedule(
        &self,
        tenant_id: Uuid,
        schedule_id: Uuid,
    ) -> Result<bool, StorageError> {
        let mut tx = self.begin_tenant_tx(tenant_id).await?;
        let res = sqlx::query("DELETE FROM scan_schedules WHERE id = $1 AND tenant_id = $2")
            .bind(schedule_id)
            .bind(tenant_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }

    async fn claim_due_schedules(&self, limit: usize) -> Result<Vec<ScanSchedule>, StorageError> {
        let mut tx = self.begin_system_tx().await?;
        let rows = sqlx::query(
            r#"
            WITH due AS (
                SELECT id
                FROM scan_schedules
                WHERE enabled = TRUE AND next_run_at <= NOW()
                ORDER BY next_run_at ASC
                LIMIT $1
                FOR UPDATE SKIP LOCKED
            )
            UPDATE scan_schedules s
            SET next_run_at = NOW() + make_interval(secs => s.interval_secs)
            FROM due
            WHERE s.id = due.id
            RETURNING s.id, s.tenant_id, s.name, s.target_host, s.target_port, s.interval_secs,
                      s.enabled, s.next_run_at, s.last_run_at, s.last_status, s.last_error, s.created_at
            "#,
        )
        .bind(i64::try_from(limit).unwrap_or(20))
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.iter().map(row_to_schedule).collect())
    }

    async fn record_schedule_result(
        &self,
        schedule_id: Uuid,
        status: &str,
        error: Option<&str>,
    ) -> Result<(), StorageError> {
        let mut tx = self.begin_system_tx().await?;
        sqlx::query(
            "UPDATE scan_schedules SET last_run_at = NOW(), last_status = $2, last_error = $3 WHERE id = $1",
        )
        .bind(schedule_id)
        .bind(status)
        .bind(error)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn create_scan_job(
        &self,
        tenant_id: Uuid,
        schedule_id: Option<Uuid>,
        kind: ScanJobKind,
        targets: Vec<String>,
        traceparent: Option<String>,
    ) -> Result<ScanJob, StorageError> {
        let mut tx = self.begin_tenant_tx(tenant_id).await?;
        let row = sqlx::query(
            r#"
            INSERT INTO scan_jobs (id, tenant_id, schedule_id, kind, targets, status, traceparent)
            VALUES ($1, $2, $3, $4, $5, 'queued', $6)
            RETURNING id, tenant_id, schedule_id, kind, targets, status, attempts, scanned_count,
                      error, traceparent, created_at, started_at, finished_at
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(tenant_id)
        .bind(schedule_id)
        .bind(kind.as_str())
        .bind(serde_json::to_value(&targets).unwrap_or_default())
        .bind(traceparent)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row_to_job(&row))
    }

    async fn get_scan_job(
        &self,
        tenant_id: Uuid,
        job_id: Uuid,
    ) -> Result<Option<ScanJob>, StorageError> {
        let mut tx = self.begin_tenant_tx(tenant_id).await?;
        let row = sqlx::query(
            r#"
            SELECT id, tenant_id, schedule_id, kind, targets, status, attempts, scanned_count,
                   error, traceparent, created_at, started_at, finished_at
            FROM scan_jobs
            WHERE id = $1 AND tenant_id = $2
            "#,
        )
        .bind(job_id)
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row.as_ref().map(row_to_job))
    }

    async fn list_scan_jobs(
        &self,
        tenant_id: Uuid,
        limit: usize,
    ) -> Result<Vec<ScanJob>, StorageError> {
        let page = Page {
            limit: Some(limit),
            offset: 0,
        };
        Ok(self.page_scan_jobs(tenant_id, page).await?.items)
    }

    async fn page_scan_jobs(
        &self,
        tenant_id: Uuid,
        page: Page,
    ) -> Result<Paged<ScanJob>, StorageError> {
        let mut tx = self.begin_tenant_tx(tenant_id).await?;
        let rows = sqlx::query(
            r#"
            SELECT id, tenant_id, schedule_id, kind, targets, status, attempts, scanned_count,
                   error, traceparent, created_at, started_at, finished_at
            FROM scan_jobs
            WHERE tenant_id = $1
            ORDER BY created_at DESC, id ASC
            LIMIT $2 OFFSET $3
            "#,
        )
        .bind(tenant_id)
        .bind(sql_limit(page))
        .bind(sql_offset(page))
        .fetch_all(&mut *tx)
        .await?;
        let items: Vec<_> = rows.iter().map(row_to_job).collect();
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scan_jobs WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(paged(items, total))
    }

    async fn mark_job_running(&self, job_id: Uuid) -> Result<(), StorageError> {
        let mut tx = self.begin_system_tx().await?;
        sqlx::query(
            "UPDATE scan_jobs SET status = $2, attempts = attempts + 1, started_at = COALESCE(started_at, NOW()) WHERE id = $1",
        )
        .bind(job_id)
        .bind(ScanJobStatus::Running.as_str())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn mark_job_succeeded(
        &self,
        job_id: Uuid,
        scanned_count: i32,
    ) -> Result<(), StorageError> {
        let mut tx = self.begin_system_tx().await?;
        sqlx::query(
            "UPDATE scan_jobs SET status = $2, scanned_count = $3, finished_at = NOW(), error = NULL WHERE id = $1",
        )
        .bind(job_id)
        .bind(ScanJobStatus::Succeeded.as_str())
        .bind(scanned_count)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn mark_job_failed(&self, job_id: Uuid, error: &str) -> Result<(), StorageError> {
        let mut tx = self.begin_system_tx().await?;
        sqlx::query(
            "UPDATE scan_jobs SET status = $2, error = $3, finished_at = NOW() WHERE id = $1",
        )
        .bind(job_id)
        .bind(ScanJobStatus::Failed.as_str())
        .bind(error)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn create_webhook(
        &self,
        tenant_id: Uuid,
        input: CreateWebhookInput,
    ) -> Result<AlertWebhook, StorageError> {
        input.validate()?;
        let mut tx = self.begin_tenant_tx(tenant_id).await?;
        let row = sqlx::query(
            r#"
            INSERT INTO alert_webhooks (id, tenant_id, name, url, min_severity, secret_hmac)
            VALUES ($1, $2, $3, $4, $5, $6)
            RETURNING id, tenant_id, name, url, min_severity, secret_hmac, enabled, created_at
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(tenant_id)
        .bind(&input.name)
        .bind(&input.url)
        .bind(&input.min_severity)
        .bind(&input.secret_hmac)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row_to_webhook(&row))
    }

    async fn list_webhooks(&self, tenant_id: Uuid) -> Result<Vec<AlertWebhook>, StorageError> {
        let mut tx = self.begin_tenant_tx(tenant_id).await?;
        let rows = sqlx::query(
            r#"
            SELECT id, tenant_id, name, url, min_severity, secret_hmac, enabled, created_at
            FROM alert_webhooks
            WHERE tenant_id = $1
            ORDER BY created_at ASC
            "#,
        )
        .bind(tenant_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.iter().map(row_to_webhook).collect())
    }

    async fn delete_webhook(
        &self,
        tenant_id: Uuid,
        webhook_id: Uuid,
    ) -> Result<bool, StorageError> {
        let mut tx = self.begin_tenant_tx(tenant_id).await?;
        let res = sqlx::query("DELETE FROM alert_webhooks WHERE id = $1 AND tenant_id = $2")
            .bind(webhook_id)
            .bind(tenant_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_enabled_webhooks(
        &self,
        tenant_id: Uuid,
    ) -> Result<Vec<AlertWebhook>, StorageError> {
        let mut tx = self.begin_tenant_tx(tenant_id).await?;
        let rows = sqlx::query(
            r#"
            SELECT id, tenant_id, name, url, min_severity, secret_hmac, enabled, created_at
            FROM alert_webhooks
            WHERE tenant_id = $1 AND enabled = TRUE
            "#,
        )
        .bind(tenant_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.iter().map(row_to_webhook).collect())
    }

    async fn claim_pending_alert_outbox(
        &self,
        limit: usize,
    ) -> Result<Vec<OutboxAlert>, StorageError> {
        let mut tx = self.begin_system_tx().await?;
        let rows = sqlx::query(
            r#"
            WITH claimed AS (
                UPDATE alert_outbox
                SET next_attempt_at = NOW() + make_interval(secs => $2::double precision)
                WHERE id IN (
                    SELECT id FROM alert_outbox
                    WHERE status = 'pending' AND next_attempt_at <= NOW()
                    ORDER BY created_at ASC
                    LIMIT $1
                    FOR UPDATE SKIP LOCKED
                )
                RETURNING id, tenant_id, alert_id, payload, attempts, max_attempts, created_at
            )
            SELECT * FROM claimed ORDER BY created_at ASC
            "#,
        )
        .bind(i64::try_from(limit).unwrap_or(100))
        .bind(OUTBOX_LEASE_SECS as f64)
        .fetch_all(&mut *tx)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.get("id");
            let payload: serde_json::Value = row.get("payload");
            match serde_json::from_value::<StoredAlert>(payload) {
                Ok(alert) => out.push(OutboxAlert {
                    id,
                    tenant_id: row.get("tenant_id"),
                    alert_id: row.get("alert_id"),
                    alert,
                    attempts: row.get("attempts"),
                    max_attempts: row.get("max_attempts"),
                }),
                // It would come back for ever.
                Err(err) => {
                    sqlx::query(
                        "UPDATE alert_outbox SET status = 'dead_letter', last_error = $2 WHERE id = $1",
                    )
                    .bind(id)
                    .bind(format!("unreadable alert: {err}"))
                    .execute(&mut *tx)
                    .await?;
                }
            }
        }
        tx.commit().await?;
        Ok(out)
    }

    async fn mark_alert_outbox_delivered(&self, id: Uuid) -> Result<(), StorageError> {
        let mut tx = self.begin_system_tx().await?;
        sqlx::query(
            "UPDATE alert_outbox SET status = 'delivered', delivered_at = NOW(), last_error = NULL WHERE id = $1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn mark_alert_outbox_retry(
        &self,
        id: Uuid,
        error: &str,
        backoff_secs: i64,
    ) -> Result<(), StorageError> {
        let mut tx = self.begin_system_tx().await?;
        sqlx::query(
            r#"
            UPDATE alert_outbox
            SET attempts = attempts + 1,
                last_error = $2,
                status = CASE WHEN attempts + 1 >= max_attempts THEN 'dead_letter' ELSE 'pending' END,
                next_attempt_at = NOW() + make_interval(secs => $3::double precision)
            WHERE id = $1
            "#,
        )
        .bind(id)
        .bind(error)
        .bind(backoff_secs.max(1) as f64)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn claim_pending_webhook_outbox(
        &self,
        limit: usize,
    ) -> Result<Vec<OutboxWebhook>, StorageError> {
        let mut tx = self.begin_system_tx().await?;
        let rows = sqlx::query(
            r#"
            WITH claimed AS (
                UPDATE webhook_outbox
                SET next_attempt_at = NOW() + make_interval(secs => $2::double precision)
                WHERE id IN (
                    SELECT o.id FROM webhook_outbox o
                    JOIN alert_webhooks w ON w.id = o.webhook_id
                    WHERE o.status = 'pending' AND o.next_attempt_at <= NOW() AND w.enabled = TRUE
                    ORDER BY o.created_at ASC
                    LIMIT $1
                    FOR UPDATE OF o SKIP LOCKED
                )
                RETURNING id, tenant_id, webhook_id, payload, attempts, max_attempts, created_at
            )
            SELECT c.*, w.url AS webhook_url, w.secret_hmac
            FROM claimed c
            JOIN alert_webhooks w ON w.id = c.webhook_id
            ORDER BY c.created_at ASC
            "#,
        )
        .bind(i64::try_from(limit).unwrap_or(100))
        .bind(OUTBOX_LEASE_SECS as f64)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows
            .into_iter()
            .map(|r| OutboxWebhook {
                id: r.get("id"),
                tenant_id: r.get("tenant_id"),
                webhook_id: r.get("webhook_id"),
                webhook_url: r.get("webhook_url"),
                secret_hmac: r.get("secret_hmac"),
                payload: r.get("payload"),
                attempts: r.get("attempts"),
                max_attempts: r.get("max_attempts"),
            })
            .collect())
    }

    async fn mark_webhook_outbox_delivered(&self, id: Uuid) -> Result<(), StorageError> {
        let mut tx = self.begin_system_tx().await?;
        sqlx::query(
            "UPDATE webhook_outbox SET status = 'delivered', delivered_at = NOW(), last_error = NULL WHERE id = $1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn mark_webhook_outbox_retry(
        &self,
        id: Uuid,
        error: &str,
        backoff_secs: i64,
    ) -> Result<(), StorageError> {
        let mut tx = self.begin_system_tx().await?;
        sqlx::query(
            r#"
            UPDATE webhook_outbox
            SET attempts = attempts + 1,
                last_error = $2,
                status = CASE WHEN attempts + 1 >= max_attempts THEN 'dead_letter' ELSE 'pending' END,
                next_attempt_at = NOW() + make_interval(secs => $3::double precision)
            WHERE id = $1
            "#,
        )
        .bind(id)
        .bind(error)
        .bind(backoff_secs.max(1) as f64)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn record_crl(
        &self,
        source: &str,
        this_update: DateTime<Utc>,
    ) -> Result<DateTime<Utc>, StorageError> {
        // Most calls see a list that is known already, and need no write.
        let known: Option<DateTime<Utc>> =
            sqlx::query_scalar("SELECT this_update FROM crl_history WHERE source = $1")
                .bind(source)
                .fetch_optional(&self.pool)
                .await?;
        if let Some(known) = known.filter(|known| *known >= this_update) {
            return Ok(known);
        }
        let newest = sqlx::query_scalar(
            r#"
            INSERT INTO crl_history (source, this_update)
            VALUES ($1, $2)
            ON CONFLICT (source) DO UPDATE
                SET this_update = GREATEST(crl_history.this_update, EXCLUDED.this_update)
            RETURNING this_update
            "#,
        )
        .bind(source)
        .bind(this_update)
        .fetch_one(&self.pool)
        .await?;
        Ok(newest)
    }

    async fn seed_demo_data(&self, demo_tenant_id: Uuid) -> Result<(), StorageError> {
        let existing = self
            .list_certificates(demo_tenant_id, &CertFilter::default())
            .await?;
        if !existing.is_empty() {
            return Ok(());
        }
        let demo_twin = build_demo_twin();
        self.upsert_twin_snapshot(demo_tenant_id, &demo_twin)
            .await?;

        let schedules = [
            ("Production API Edge", "api.vanta-demo.example", 443, 300),
            ("Identity Provider TLS", "auth.vanta-demo.example", 443, 600),
            (
                "Legacy VPN Gateway",
                "legacy-vpn.vanta-demo.example",
                8443,
                900,
            ),
        ];
        for (name, host, port, interval) in schedules {
            let _ = self
                .create_schedule(
                    demo_tenant_id,
                    CreateScheduleInput {
                        name: name.to_string(),
                        target_host: host.to_string(),
                        target_port: port,
                        interval_secs: interval,
                    },
                )
                .await;
        }
        Ok(())
    }
}

fn row_to_tenant(r: &sqlx::postgres::PgRow) -> Tenant {
    Tenant {
        id: r.get("id"),
        slug: r.get("slug"),
        name: r.get("name"),
        is_demo: r.get("is_demo"),
        created_at: r.get("created_at"),
    }
}

fn row_to_user(r: &sqlx::postgres::PgRow) -> User {
    User {
        id: r.get("id"),
        email: r.get("email"),
        password_hash: r
            .get::<Option<String>, _>("password_hash")
            .unwrap_or_default(),
        display_name: r.get("display_name"),
        created_at: r.get("created_at"),
    }
}

fn row_to_oidc_identity(r: &sqlx::postgres::PgRow) -> OidcIdentity {
    OidcIdentity {
        id: r.get("id"),
        user_id: r.get("user_id"),
        issuer: r.get("issuer"),
        subject: r.get("subject"),
        email: r.get("email"),
        created_at: r.get("created_at"),
    }
}

fn row_to_passkey(r: &sqlx::postgres::PgRow) -> StoredPasskey {
    let transports_val: serde_json::Value = r.get("transports");
    let transports = serde_json::from_value(transports_val).unwrap_or_default();
    StoredPasskey {
        id: r.get("id"),
        user_id: r.get("user_id"),
        credential_id: r.get("credential_id"),
        public_key_cose: r.get("public_key_cose"),
        algorithm: r.get("algorithm"),
        sign_count: r.get("sign_count"),
        label: r.get("label"),
        transports,
        created_at: r.get("created_at"),
        last_used_at: r.get("last_used_at"),
    }
}

fn row_to_session(r: &sqlx::postgres::PgRow) -> Result<UserSession, StorageError> {
    let method: String = r.get("auth_method");
    Ok(UserSession {
        id: r.get("id"),
        user_id: r.get("user_id"),
        tenant_id: r.get("tenant_id"),
        auth_method: AuthMethod::parse(&method).ok_or_else(|| {
            StorageError::InvalidInput(format!("invalid sign-in method '{method}'"))
        })?,
        authenticated_at: r.get("authenticated_at"),
        expires_at: r.get("expires_at"),
    })
}

fn row_to_api_key(r: &sqlx::postgres::PgRow) -> Result<ApiKeyRecord, StorageError> {
    let role_str: String = r.get("role");
    let role = Role::parse(&role_str)
        .ok_or_else(|| StorageError::InvalidInput(format!("invalid role '{role_str}'")))?;
    Ok(ApiKeyRecord {
        id: r.get("id"),
        tenant_id: r.get("tenant_id"),
        name: r.get("name"),
        key_prefix: r.get("key_prefix"),
        key_hash: r.get("key_hash"),
        role,
        created_at: r.get("created_at"),
        last_used_at: r.get("last_used_at"),
        revoked_at: r.get("revoked_at"),
    })
}

fn row_to_service_links(r: &sqlx::postgres::PgRow) -> Vec<Uuid> {
    let first: Option<Uuid> = r.get("service_id");
    let additional: Vec<Uuid> = r.get("additional_service_ids");
    first.into_iter().chain(additional).collect()
}

async fn set_service_links(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    cert_id: Uuid,
    links: &[Uuid],
) -> Result<(), StorageError> {
    sqlx::query(
        r#"
        UPDATE certificates SET service_id = $3, additional_service_ids = $4
        WHERE tenant_id = $1 AND id = $2
        "#,
    )
    .bind(tenant_id)
    .bind(cert_id)
    .bind(links.first().copied())
    .bind(links.get(1..).unwrap_or_default())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn row_to_certificate(r: &sqlx::postgres::PgRow) -> StoredCertificate {
    StoredCertificate {
        id: r.get("id"),
        tenant_id: r.get("tenant_id"),
        service_id: r.get("service_id"),
        service_label: r.get("service_label"),
        additional_service_ids: r.get("additional_service_ids"),
        subject: r.get("subject"),
        issuer: r.get("issuer"),
        key_algorithm: r.get("key_algorithm"),
        key_bits: r.get("key_bits"),
        signature_algorithm: r.get("signature_algorithm"),
        post_quantum: r.get("post_quantum"),
        not_before: r.get("not_before"),
        not_after: r.get("not_after"),
        risk_score: r.get("risk_score"),
        compliant: r.get("compliant"),
        violations: parse_violations(r.get("violations")),
        fingerprint_sha256: r.get("fingerprint_sha256"),
        serial: r.get("serial"),
        subject_alt_names: serde_json::from_value(r.get("subject_alt_names")).unwrap_or_default(),
        issuer_signature: r.get("issuer_signature"),
        revocation_status: r.get("revocation_status"),
        revocation_checked_at: r.get("revocation_checked_at"),
        first_seen_at: r.get("first_seen_at"),
        last_seen_at: r.get("last_seen_at"),
    }
}

fn row_to_service(r: &sqlx::postgres::PgRow) -> StoredService {
    StoredService {
        id: r.get("id"),
        tenant_id: r.get("tenant_id"),
        label: r.get("label"),
        host: r.get("host"),
        port: r.get("port"),
        protocol: r.get("protocol"),
        protocol_version: r.get("protocol_version"),
        cipher_suite: r.get("cipher_suite"),
        certificate_validation: r.get("certificate_validation"),
        risk_score: r.get("risk_score"),
        compliant: r.get("compliant"),
        violations: parse_violations(r.get("violations")),
        last_scanned_at: r.get("last_scanned_at"),
    }
}

fn row_to_alert(r: &sqlx::postgres::PgRow) -> StoredAlert {
    StoredAlert {
        id: r.get("id"),
        tenant_id: r.get("tenant_id"),
        fingerprint: r.get("fingerprint"),
        severity: r.get("severity"),
        source: r.get("source"),
        subject_label: r.get("subject_label"),
        message: r.get("message"),
        status: r.get("status"),
        first_seen_at: r.get("first_seen_at"),
        last_seen_at: r.get("last_seen_at"),
        acknowledged_at: r.get("acknowledged_at"),
    }
}

fn row_to_schedule(r: &sqlx::postgres::PgRow) -> ScanSchedule {
    ScanSchedule {
        id: r.get("id"),
        tenant_id: r.get("tenant_id"),
        name: r.get("name"),
        target_host: r.get("target_host"),
        target_port: r.get("target_port"),
        interval_secs: r.get("interval_secs"),
        enabled: r.get("enabled"),
        next_run_at: r.get("next_run_at"),
        last_run_at: r.get("last_run_at"),
        last_status: r.get("last_status"),
        last_error: r.get("last_error"),
        created_at: r.get("created_at"),
    }
}

fn row_to_job(r: &sqlx::postgres::PgRow) -> ScanJob {
    let created_at: DateTime<Utc> = r.get("created_at");
    ScanJob {
        id: r.get("id"),
        tenant_id: r.get("tenant_id"),
        schedule_id: r.get("schedule_id"),
        kind: r.get("kind"),
        targets: parse_targets(r.get("targets")),
        status: r.get("status"),
        attempts: r.get("attempts"),
        scanned_count: r.get("scanned_count"),
        error: r.get("error"),
        traceparent: r.get("traceparent"),
        created_at,
        started_at: r.get("started_at"),
        finished_at: r.get("finished_at"),
    }
}

fn row_to_webhook(r: &sqlx::postgres::PgRow) -> AlertWebhook {
    AlertWebhook {
        id: r.get("id"),
        tenant_id: r.get("tenant_id"),
        name: r.get("name"),
        url: r.get("url"),
        min_severity: r.get("min_severity"),
        secret_hmac: r.get("secret_hmac"),
        enabled: r.get("enabled"),
        created_at: r.get("created_at"),
    }
}

async fn load_twin_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    slug: &str,
) -> Result<DigitalTwin, StorageError> {
    let cert_rows = sqlx::query(&format!(
        r#"
        {SELECT_CERTIFICATES}
        WHERE c.tenant_id = $1
        ORDER BY c.subject ASC, c.issuer ASC, c.id ASC
        "#
    ))
    .bind(tenant_id)
    .fetch_all(&mut **tx)
    .await?;
    let certs: Vec<_> = cert_rows.iter().map(row_to_certificate).collect();

    let svc_rows = sqlx::query(
        r#"
        SELECT id, tenant_id, label, host, port, protocol, protocol_version,
               cipher_suite, risk_score, compliant, violations, certificate_validation,
               last_scanned_at
        FROM services
        WHERE tenant_id = $1
        ORDER BY label ASC
        "#,
    )
    .bind(tenant_id)
    .fetch_all(&mut **tx)
    .await?;
    let services: Vec<_> = svc_rows.iter().map(row_to_service).collect();

    let edge_rows = sqlx::query(
        r#"
        SELECT e.id, e.tenant_id, e.from_cert_id, e.to_cert_id, e.kind,
               fc.subject AS from_subject, fc.issuer AS from_issuer,
               tc.subject AS to_subject, tc.issuer AS to_issuer
        FROM trust_edges e
        JOIN certificates fc ON fc.id = e.from_cert_id
        JOIN certificates tc ON tc.id = e.to_cert_id
        WHERE e.tenant_id = $1
        "#,
    )
    .bind(tenant_id)
    .fetch_all(&mut **tx)
    .await?;
    let edges: Vec<_> = edge_rows
        .iter()
        .map(|r| StoredTrustEdge {
            id: r.get("id"),
            tenant_id: r.get("tenant_id"),
            from_cert_id: r.get("from_cert_id"),
            to_cert_id: r.get("to_cert_id"),
            from_subject: r.get("from_subject"),
            from_issuer: r.get("from_issuer"),
            to_subject: r.get("to_subject"),
            to_issuer: r.get("to_issuer"),
            kind: r.get("kind"),
        })
        .collect();

    Ok(reconstruct_twin(slug, &certs, &services, &edges))
}

async fn enqueue_postgres_outbox(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    emitted_alerts: &[StoredAlert],
) -> Result<(), StorageError> {
    if emitted_alerts.is_empty() {
        return Ok(());
    }
    for alert in emitted_alerts {
        let payload = serde_json::to_value(alert).unwrap_or_default();
        sqlx::query(
            r#"
            INSERT INTO alert_outbox (id, tenant_id, alert_id, payload, status, max_attempts)
            VALUES ($1, $2, $3, $4, 'pending', $5)
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(tenant_id)
        .bind(alert.id)
        .bind(payload)
        .bind(OUTBOX_MAX_ATTEMPTS)
        .execute(&mut **tx)
        .await?;
    }

    let hook_rows = sqlx::query(
        r#"
        SELECT id, min_severity
        FROM alert_webhooks
        WHERE tenant_id = $1 AND enabled = TRUE
        "#,
    )
    .bind(tenant_id)
    .fetch_all(&mut **tx)
    .await?;
    for row in hook_rows {
        let webhook_id: Uuid = row.get("id");
        let min_severity: String = row.get("min_severity");
        let min_rank = alert_severity_rank(&min_severity);
        let matching: Vec<_> = emitted_alerts
            .iter()
            .filter(|a| alert_severity_rank(&a.severity) >= min_rank)
            .collect();
        if matching.is_empty() {
            continue;
        }
        let payload = serde_json::json!({
            "tenant_id": tenant_id,
            "webhook_id": webhook_id,
            "alerts": matching,
        });
        sqlx::query(
            r#"
            INSERT INTO webhook_outbox (id, tenant_id, webhook_id, payload, status, max_attempts)
            VALUES ($1, $2, $3, $4, 'pending', $5)
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(tenant_id)
        .bind(webhook_id)
        .bind(payload)
        .bind(OUTBOX_MAX_ATTEMPTS)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL pointing to PostgreSQL"]
    async fn migrations_keep_certificates_stored_by_older_versions() {
        let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
        let schema = format!("migration_test_{}", Uuid::new_v4().simple());
        let search_path = format!("SET search_path TO {schema}");
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .after_connect(move |conn, _| {
                let search_path = search_path.clone();
                Box::pin(async move {
                    sqlx::query(&search_path).execute(conn).await?;
                    Ok(())
                })
            })
            .connect(&url)
            .await
            .unwrap();
        let run = |sql: String| {
            let pool = pool.clone();
            async move { sqlx::raw_sql(&sql).execute(&pool).await.unwrap() }
        };
        run(format!("CREATE SCHEMA {schema}")).await;
        run(include_str!("../migrations/0001_initial_schema.sql").to_string()).await;
        run(include_str!("../migrations/0002_service_certificate_validation.sql").to_string())
            .await;
        let tenant_id = Uuid::new_v4();
        run(format!(
            "INSERT INTO tenants (id, slug, name) VALUES ('{tenant_id}', 't', 'T');
             INSERT INTO certificates (id, tenant_id, subject, issuer, not_before, not_after)
             VALUES ('{}', '{tenant_id}', 'CN=a', 'CN=ca', NOW(), NOW()),
                    ('{}', '{tenant_id}', 'CN=b', 'CN=ca', NOW(), NOW())",
            Uuid::new_v4(),
            Uuid::new_v4(),
        ))
        .await;

        let store = PostgresStore { pool: pool.clone() };
        store.migrate().await.unwrap();
        let certs = store
            .list_certificates(tenant_id, &CertFilter::default())
            .await
            .unwrap();
        let subjects: Vec<_> = certs.iter().map(|c| c.subject.as_str()).collect();
        assert_eq!(subjects, ["CN=a", "CN=b"]);
        assert!(certs.iter().all(|c| c.fingerprint_sha256.is_none()));
        run(format!("DROP SCHEMA {schema} CASCADE")).await;
    }

    #[test]
    fn rls_migration_covers_all_tenant_tables() {
        let sql = include_str!("../migrations/0008_row_level_security.sql");
        for table in [
            "api_keys",
            "services",
            "certificates",
            "trust_edges",
            "alerts",
            "change_events",
            "scan_schedules",
            "scan_jobs",
            "alert_webhooks",
            "alert_outbox",
            "webhook_outbox",
        ] {
            assert!(
                sql.contains(&format!("'{table}'")),
                "missing RLS table {table}"
            );
        }
        assert!(sql.contains("ENABLE ROW LEVEL SECURITY"));
        assert!(sql.contains("FORCE ROW LEVEL SECURITY"));
        assert!(sql.contains("cip_current_tenant_id()"));
        assert!(sql.contains("cip_is_system_bypass()"));
    }

    /// An existing database whose tables belong to a superuser, as Docker Compose
    /// created them before it had a role for the application.
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL pointing to PostgreSQL as a superuser"]
    async fn app_role_script_puts_an_existing_database_under_rls() {
        let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
        let name = format!("cip_app_test_{}", Uuid::new_v4().simple());
        let admin = PgPool::connect(&url).await.unwrap();
        let run = |sql: String| {
            let admin = admin.clone();
            async move { sqlx::raw_sql(&sql).execute(&admin).await.unwrap() }
        };
        run(format!("CREATE DATABASE {name}")).await;
        let options: sqlx::postgres::PgConnectOptions = url.parse().unwrap();
        let options = options.database(&name);
        let connect = |options| async { PgPool::connect_with(options).await.unwrap() };

        let old = PostgresStore {
            pool: connect(options.clone()).await,
        };
        old.migrate().await.unwrap();
        assert!(old.role_ignoring_rls().await.unwrap().is_some());
        let tenant = old.create_tenant("t", "T", false).await.unwrap();
        old.upsert_twin_snapshot(tenant.id, &build_demo_twin())
            .await
            .unwrap();

        let script = include_str!("../sql/app_role.sql").replace("cip_app", &name);
        for _ in 0..2 {
            sqlx::raw_sql(&script).execute(&old.pool).await.unwrap();
        }
        run(format!("ALTER ROLE {name} PASSWORD 'test'")).await;

        let app = PostgresStore {
            pool: connect(options.username(&name).password("test")).await,
        };
        app.migrate().await.unwrap();
        assert_eq!(app.role_ignoring_rls().await.unwrap(), None);
        // The application may run later migrations, but sees no rows without a tenant.
        sqlx::raw_sql(
            "ALTER TABLE alerts ADD COLUMN x INT; ALTER TABLE alerts DROP COLUMN x;
             CREATE OR REPLACE FUNCTION cip_is_system_bypass() RETURNS BOOLEAN AS $$
                 SELECT COALESCE(current_setting('app.rls_bypass', true), '') = 'on';
             $$ LANGUAGE sql STABLE;
             CREATE TABLE later (id INT); DROP TABLE later;",
        )
        .execute(&app.pool)
        .await
        .unwrap();
        let unscoped: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM certificates")
            .fetch_one(&app.pool)
            .await
            .unwrap();
        assert_eq!(unscoped, 0);
        app.upsert_twin_snapshot(tenant.id, &build_demo_twin())
            .await
            .unwrap();
        let certs = app
            .list_certificates(tenant.id, &CertFilter::default())
            .await
            .unwrap();
        assert!(!certs.is_empty());

        app.pool.close().await;
        old.pool.close().await;
        run(format!("DROP DATABASE {name}")).await;
        run(format!("DROP ROLE {name}")).await;
    }

    #[tokio::test]
    #[ignore = "requires CIP_TEST_POSTGRES_URL pointing to PostgreSQL"]
    async fn postgres_rls_isolates_tenants_and_fails_closed() {
        let url = std::env::var("CIP_TEST_POSTGRES_URL")
            .or_else(|_| std::env::var("TEST_DATABASE_URL"))
            .expect("CIP_TEST_POSTGRES_URL must be set");
        let store = PostgresStore::connect(&url).await.unwrap();
        let tenant_a = store
            .create_tenant(&format!("rls-a-{}", Uuid::new_v4().simple()), "A", false)
            .await
            .unwrap();
        let tenant_b = store
            .create_tenant(&format!("rls-b-{}", Uuid::new_v4().simple()), "B", false)
            .await
            .unwrap();

        let role = format!("cip_rls_test_{}", Uuid::new_v4().simple());
        sqlx::raw_sql(&format!(
            "CREATE ROLE {role} NOLOGIN NOSUPERUSER NOBYPASSRLS;
             GRANT USAGE ON SCHEMA public TO {role};
             GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {role};"
        ))
        .execute(store.pool())
        .await
        .unwrap();

        // Seed rows for both tenants via store (uses begin_tenant_tx).
        store
            .create_api_key(
                tenant_a.id,
                "k-a",
                "cip_a",
                &format!("ha-{}", Uuid::new_v4()),
                Role::Viewer,
            )
            .await
            .unwrap();
        store
            .create_api_key(
                tenant_b.id,
                "k-b",
                "cip_b",
                &format!("hb-{}", Uuid::new_v4()),
                Role::Viewer,
            )
            .await
            .unwrap();

        // 1. Fail-closed when app.current_tenant_id is unset.
        let mut tx = store.pool().begin().await.unwrap();
        sqlx::raw_sql(&format!("SET LOCAL ROLE {role}"))
            .execute(&mut *tx)
            .await
            .unwrap();
        let unset_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM api_keys")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(unset_count, 0);
        tx.rollback().await.unwrap();

        // 2. Scoped to tenant_a sees only tenant_a and cannot insert for tenant_b.
        let mut tx = store.pool().begin().await.unwrap();
        sqlx::raw_sql(&format!("SET LOCAL ROLE {role}"))
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("SELECT set_config('app.current_tenant_id', $1, true)")
            .bind(tenant_a.id.to_string())
            .execute(&mut *tx)
            .await
            .unwrap();
        let rows: Vec<Uuid> = sqlx::query_scalar("SELECT tenant_id FROM api_keys")
            .fetch_all(&mut *tx)
            .await
            .unwrap();
        assert_eq!(rows, vec![tenant_a.id]);
        let bad_insert = sqlx::query(
            "INSERT INTO api_keys (id, tenant_id, name, key_prefix, key_hash, role) VALUES ($1, $2, 'x', 'cip_x', $3, 'viewer')",
        )
        .bind(Uuid::new_v4())
        .bind(tenant_b.id)
        .bind(format!("hx-{}", Uuid::new_v4()))
        .execute(&mut *tx)
        .await;
        assert!(bad_insert.is_err());
        tx.rollback().await.unwrap();

        // 3. System bypass sees both tenants.
        let mut tx = store.pool().begin().await.unwrap();
        sqlx::raw_sql(&format!("SET LOCAL ROLE {role}"))
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("SELECT set_config('app.rls_bypass', 'on', true)")
            .execute(&mut *tx)
            .await
            .unwrap();
        let all_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM api_keys WHERE tenant_id = ANY($1)")
                .bind(vec![tenant_a.id, tenant_b.id])
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert_eq!(all_count, 2);
        tx.rollback().await.unwrap();

        sqlx::raw_sql(&format!(
            "REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM {role};
             REVOKE USAGE ON SCHEMA public FROM {role};
             DROP ROLE {role};"
        ))
        .execute(store.pool())
        .await
        .unwrap();
    }
}
