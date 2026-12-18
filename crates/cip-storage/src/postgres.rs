use std::collections::HashMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use cip_core::DigitalTwin;
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::helpers::{
    build_demo_twin, compliance_to_parts, compute_alerts_for_twin, compute_change_events,
    reconstruct_twin, summarize_risk, system_time_to_utc,
};
use crate::models::{
    AlertWebhook, ApiKeyRecord, CertFilter, CreateScheduleInput, CreateWebhookInput, Role, ScanJob,
    ScanJobKind, ScanJobStatus, ScanSchedule, StoredAlert, StoredCertificate, StoredChangeEvent,
    StoredRiskSummary, StoredService, StoredTrustEdge, Tenant, TenantMembership, UpsertTwinResult,
    User,
};
use crate::trait_def::{StorageError, TwinStore};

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
        Ok(store)
    }

    pub async fn migrate(&self) -> Result<(), StorageError> {
        sqlx::migrate!("./migrations").run(&self.pool).await?;
        Ok(())
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

fn map_conflict(err: sqlx::Error) -> StorageError {
    if let sqlx::Error::Database(ref db_err) = err {
        if db_err.code().as_deref() == Some("23505") {
            return StorageError::Conflict(db_err.message().to_string());
        }
    }
    StorageError::Database(err)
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
        let row = sqlx::query(
            r#"
            INSERT INTO users (id, email, password_hash, display_name)
            VALUES ($1, $2, $3, $4)
            RETURNING id, email, password_hash, display_name, created_at
            "#,
        )
        .bind(id)
        .bind(normalized)
        .bind(password_hash)
        .bind(display_name)
        .fetch_one(&self.pool)
        .await
        .map_err(map_conflict)?;
        Ok(row_to_user(&row))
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
        .fetch_one(&self.pool)
        .await
        .map_err(map_conflict)?;
        row_to_api_key(&row)
    }

    async fn find_api_key_by_hash(
        &self,
        key_hash: &str,
    ) -> Result<Option<ApiKeyRecord>, StorageError> {
        let row = sqlx::query(
            r#"
            SELECT id, tenant_id, name, key_prefix, key_hash, role, created_at, last_used_at, revoked_at
            FROM api_keys
            WHERE key_hash = $1 AND revoked_at IS NULL
            "#,
        )
        .bind(key_hash)
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some(r) => Ok(Some(row_to_api_key(&r)?)),
            None => Ok(None),
        }
    }

    async fn list_api_keys(&self, tenant_id: Uuid) -> Result<Vec<ApiKeyRecord>, StorageError> {
        let rows = sqlx::query(
            r#"
            SELECT id, tenant_id, name, key_prefix, key_hash, role, created_at, last_used_at, revoked_at
            FROM api_keys
            WHERE tenant_id = $1
            ORDER BY created_at DESC
            "#,
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(row_to_api_key).collect()
    }

    async fn revoke_api_key(&self, tenant_id: Uuid, key_id: Uuid) -> Result<bool, StorageError> {
        let res = sqlx::query(
            "UPDATE api_keys SET revoked_at = NOW() WHERE id = $1 AND tenant_id = $2 AND revoked_at IS NULL",
        )
        .bind(key_id)
        .bind(tenant_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn touch_api_key_last_used(&self, key_id: Uuid) -> Result<(), StorageError> {
        sqlx::query("UPDATE api_keys SET last_used_at = NOW() WHERE id = $1")
            .bind(key_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn upsert_twin_snapshot(
        &self,
        tenant_id: Uuid,
        twin: &DigitalTwin,
    ) -> Result<UpsertTwinResult, StorageError> {
        let before = self.load_twin(tenant_id).await?;
        let change_events = compute_change_events(tenant_id, &before, twin);
        let computed_alerts = compute_alerts_for_twin(tenant_id, twin);

        let mut tx = self.pool.begin().await?;
        let mut svc_node_to_uuid: HashMap<cip_core::NodeId, Uuid> = HashMap::new();
        let mut services_upserted = 0usize;

        for svc in twin.services.values() {
            let (compliant, violations) = compliance_to_parts(&svc.meta.compliance);
            let host = svc
                .meta
                .label
                .split(':')
                .next()
                .unwrap_or(svc.meta.label.as_str())
                .to_string();
            let row = sqlx::query(
                r#"
                INSERT INTO services (
                    id, tenant_id, label, host, port, protocol,
                    protocol_version, cipher_suite, risk_score, compliant, violations, last_scanned_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NOW())
                ON CONFLICT (tenant_id, label) DO UPDATE SET
                    host = EXCLUDED.host,
                    port = EXCLUDED.port,
                    protocol = EXCLUDED.protocol,
                    protocol_version = EXCLUDED.protocol_version,
                    cipher_suite = EXCLUDED.cipher_suite,
                    risk_score = EXCLUDED.risk_score,
                    compliant = EXCLUDED.compliant,
                    violations = EXCLUDED.violations,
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
            .fetch_one(&mut *tx)
            .await?;

            let svc_uuid: Uuid = row.get("id");
            svc_node_to_uuid.insert(svc.meta.id, svc_uuid);
            services_upserted += 1;
        }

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
            let service_uuid = cert
                .service_id
                .and_then(|sid| svc_node_to_uuid.get(&sid).copied());

            let row = sqlx::query(
                r#"
                INSERT INTO certificates (
                    id, tenant_id, service_id, subject, issuer,
                    key_algorithm, key_bits, signature_algorithm, post_quantum,
                    not_before, not_after, risk_score, compliant, violations,
                    first_seen_at, last_seen_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, NOW(), NOW())
                ON CONFLICT (tenant_id, subject, issuer) DO UPDATE SET
                    service_id = COALESCE(EXCLUDED.service_id, certificates.service_id),
                    key_algorithm = EXCLUDED.key_algorithm,
                    key_bits = EXCLUDED.key_bits,
                    signature_algorithm = EXCLUDED.signature_algorithm,
                    post_quantum = EXCLUDED.post_quantum,
                    not_before = EXCLUDED.not_before,
                    not_after = EXCLUDED.not_after,
                    risk_score = EXCLUDED.risk_score,
                    compliant = EXCLUDED.compliant,
                    violations = EXCLUDED.violations,
                    last_seen_at = NOW()
                RETURNING id
                "#,
            )
            .bind(Uuid::new_v4())
            .bind(tenant_id)
            .bind(service_uuid)
            .bind(&cert.subject)
            .bind(&cert.issuer)
            .bind(key_algo.map(|a| a.meta.label.as_str()))
            .bind(key.and_then(|k| k.size_bits.and_then(|b| i32::try_from(b).ok())))
            .bind(sig_algo.map(|a| a.meta.label.as_str()))
            .bind(post_quantum)
            .bind(system_time_to_utc(cert.not_before))
            .bind(system_time_to_utc(cert.not_after))
            .bind(cert.meta.risk_score.map(|r| r.0))
            .bind(compliant)
            .bind(serde_json::to_value(&violations).unwrap_or_default())
            .fetch_one(&mut *tx)
            .await?;

            let cert_uuid: Uuid = row.get("id");
            cert_node_to_uuid.insert(cert.meta.id, cert_uuid);
            certs_upserted += 1;
        }

        for edge in &twin.trust_relationships {
            let (Some(&from_id), Some(&to_id)) = (
                cert_node_to_uuid.get(&edge.from),
                cert_node_to_uuid.get(&edge.to),
            ) else {
                continue;
            };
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
            .bind(format!("{:?}", edge.kind))
            .execute(&mut *tx)
            .await?;
        }

        let mut persisted_alerts = Vec::with_capacity(computed_alerts.len());
        for alert in computed_alerts {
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
                    message = EXCLUDED.message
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
            persisted_alerts.push(row_to_alert(&row));
        }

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
        let rows = sqlx::query(
            r#"
            SELECT c.id, c.tenant_id, c.service_id, s.label AS service_label,
                   c.subject, c.issuer, c.key_algorithm, c.key_bits, c.signature_algorithm,
                   c.post_quantum, c.not_before, c.not_after, c.risk_score, c.compliant,
                   c.violations, c.first_seen_at, c.last_seen_at
            FROM certificates c
            LEFT JOIN services s ON s.id = c.service_id
            WHERE c.tenant_id = $1
            ORDER BY c.subject ASC, c.issuer ASC
            "#,
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;

        let now = Utc::now();
        let query_lower = filter.query.as_ref().map(|q| q.trim().to_ascii_lowercase());
        let mut out = Vec::new();
        for r in &rows {
            let cert = row_to_certificate(r);
            if filter.high_risk_only && !cert.risk_score.is_some_and(|s| s >= 70.0) {
                continue;
            }
            if filter.violations_only && cert.compliant {
                continue;
            }
            if filter.expired_only && cert.not_after >= now {
                continue;
            }
            if let Some(q) = &query_lower {
                if !q.is_empty() {
                    let hay = format!(
                        "{} {} {} {}",
                        cert.subject,
                        cert.issuer,
                        cert.key_algorithm.as_deref().unwrap_or(""),
                        cert.signature_algorithm.as_deref().unwrap_or("")
                    )
                    .to_ascii_lowercase();
                    if !hay.contains(q) {
                        continue;
                    }
                }
            }
            out.push(cert);
        }
        Ok(out)
    }

    async fn list_services(&self, tenant_id: Uuid) -> Result<Vec<StoredService>, StorageError> {
        let rows = sqlx::query(
            r#"
            SELECT id, tenant_id, label, host, port, protocol, protocol_version,
                   cipher_suite, risk_score, compliant, violations, last_scanned_at
            FROM services
            WHERE tenant_id = $1
            ORDER BY label ASC
            "#,
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(row_to_service).collect())
    }

    async fn list_trust_edges(
        &self,
        tenant_id: Uuid,
    ) -> Result<Vec<StoredTrustEdge>, StorageError> {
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
        .fetch_all(&self.pool)
        .await?;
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
        let rows = sqlx::query(
            r#"
            SELECT id, tenant_id, fingerprint, severity, source, subject_label, message,
                   status, first_seen_at, last_seen_at, acknowledged_at
            FROM alerts
            WHERE tenant_id = $1 AND ($2::text IS NULL OR status = $2)
            ORDER BY
                CASE severity WHEN 'Critical' THEN 3 WHEN 'Warning' THEN 2 ELSE 1 END DESC,
                last_seen_at DESC
            "#,
        )
        .bind(tenant_id)
        .bind(status_filter)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(row_to_alert).collect())
    }

    async fn acknowledge_alert(
        &self,
        tenant_id: Uuid,
        alert_id: Uuid,
    ) -> Result<bool, StorageError> {
        let res = sqlx::query(
            "UPDATE alerts SET status = 'acknowledged', acknowledged_at = NOW() WHERE id = $1 AND tenant_id = $2",
        )
        .bind(alert_id)
        .bind(tenant_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_change_events(
        &self,
        tenant_id: Uuid,
        limit: usize,
    ) -> Result<Vec<StoredChangeEvent>, StorageError> {
        let rows = sqlx::query(
            r#"
            SELECT id, tenant_id, kind, node_label, detail, observed_at
            FROM change_events
            WHERE tenant_id = $1
            ORDER BY observed_at DESC
            LIMIT $2
            "#,
        )
        .bind(tenant_id)
        .bind(i64::try_from(limit).unwrap_or(100))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| StoredChangeEvent {
                id: r.get("id"),
                tenant_id: r.get("tenant_id"),
                kind: r.get("kind"),
                node_label: r.get("node_label"),
                detail: r.get("detail"),
                observed_at: r.get("observed_at"),
            })
            .collect())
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
        .fetch_one(&self.pool)
        .await
        .map_err(map_conflict)?;
        Ok(row_to_schedule(&row))
    }

    async fn list_schedules(&self, tenant_id: Uuid) -> Result<Vec<ScanSchedule>, StorageError> {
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
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(row_to_schedule).collect())
    }

    async fn delete_schedule(
        &self,
        tenant_id: Uuid,
        schedule_id: Uuid,
    ) -> Result<bool, StorageError> {
        let res = sqlx::query("DELETE FROM scan_schedules WHERE id = $1 AND tenant_id = $2")
            .bind(schedule_id)
            .bind(tenant_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn claim_due_schedules(&self, limit: usize) -> Result<Vec<ScanSchedule>, StorageError> {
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
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(row_to_schedule).collect())
    }

    async fn record_schedule_result(
        &self,
        schedule_id: Uuid,
        status: &str,
        error: Option<&str>,
    ) -> Result<(), StorageError> {
        sqlx::query(
            "UPDATE scan_schedules SET last_run_at = NOW(), last_status = $2, last_error = $3 WHERE id = $1",
        )
        .bind(schedule_id)
        .bind(status)
        .bind(error)
        .execute(&self.pool)
        .await?;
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
        .fetch_one(&self.pool)
        .await?;
        Ok(row_to_job(&row))
    }

    async fn get_scan_job(
        &self,
        tenant_id: Uuid,
        job_id: Uuid,
    ) -> Result<Option<ScanJob>, StorageError> {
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
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(row_to_job))
    }

    async fn list_scan_jobs(
        &self,
        tenant_id: Uuid,
        limit: usize,
    ) -> Result<Vec<ScanJob>, StorageError> {
        let rows = sqlx::query(
            r#"
            SELECT id, tenant_id, schedule_id, kind, targets, status, attempts, scanned_count,
                   error, traceparent, created_at, started_at, finished_at
            FROM scan_jobs
            WHERE tenant_id = $1
            ORDER BY created_at DESC
            LIMIT $2
            "#,
        )
        .bind(tenant_id)
        .bind(i64::try_from(limit).unwrap_or(50))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(row_to_job).collect())
    }

    async fn mark_job_running(&self, job_id: Uuid) -> Result<(), StorageError> {
        sqlx::query(
            "UPDATE scan_jobs SET status = $2, attempts = attempts + 1, started_at = COALESCE(started_at, NOW()) WHERE id = $1",
        )
        .bind(job_id)
        .bind(ScanJobStatus::Running.as_str())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn mark_job_succeeded(
        &self,
        job_id: Uuid,
        scanned_count: i32,
    ) -> Result<(), StorageError> {
        sqlx::query(
            "UPDATE scan_jobs SET status = $2, scanned_count = $3, finished_at = NOW(), error = NULL WHERE id = $1",
        )
        .bind(job_id)
        .bind(ScanJobStatus::Succeeded.as_str())
        .bind(scanned_count)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn mark_job_failed(&self, job_id: Uuid, error: &str) -> Result<(), StorageError> {
        sqlx::query(
            "UPDATE scan_jobs SET status = $2, error = $3, finished_at = NOW() WHERE id = $1",
        )
        .bind(job_id)
        .bind(ScanJobStatus::Failed.as_str())
        .bind(error)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn create_webhook(
        &self,
        tenant_id: Uuid,
        input: CreateWebhookInput,
    ) -> Result<AlertWebhook, StorageError> {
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
        .fetch_one(&self.pool)
        .await?;
        Ok(row_to_webhook(&row))
    }

    async fn list_webhooks(&self, tenant_id: Uuid) -> Result<Vec<AlertWebhook>, StorageError> {
        let rows = sqlx::query(
            r#"
            SELECT id, tenant_id, name, url, min_severity, secret_hmac, enabled, created_at
            FROM alert_webhooks
            WHERE tenant_id = $1
            ORDER BY created_at ASC
            "#,
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(row_to_webhook).collect())
    }

    async fn delete_webhook(
        &self,
        tenant_id: Uuid,
        webhook_id: Uuid,
    ) -> Result<bool, StorageError> {
        let res = sqlx::query("DELETE FROM alert_webhooks WHERE id = $1 AND tenant_id = $2")
            .bind(webhook_id)
            .bind(tenant_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_enabled_webhooks(
        &self,
        tenant_id: Uuid,
    ) -> Result<Vec<AlertWebhook>, StorageError> {
        let rows = sqlx::query(
            r#"
            SELECT id, tenant_id, name, url, min_severity, secret_hmac, enabled, created_at
            FROM alert_webhooks
            WHERE tenant_id = $1 AND enabled = TRUE
            "#,
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(row_to_webhook).collect())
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
        password_hash: r.get("password_hash"),
        display_name: r.get("display_name"),
        created_at: r.get("created_at"),
    }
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

fn row_to_certificate(r: &sqlx::postgres::PgRow) -> StoredCertificate {
    StoredCertificate {
        id: r.get("id"),
        tenant_id: r.get("tenant_id"),
        service_id: r.get("service_id"),
        service_label: r.get("service_label"),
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
