use std::collections::HashMap;

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use cip_core::DigitalTwin;
use tokio::sync::RwLock;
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

#[derive(Default)]
struct MemoryState {
    tenants: HashMap<Uuid, Tenant>,
    users: HashMap<Uuid, User>,
    memberships: Vec<TenantMembership>,
    api_keys: HashMap<Uuid, ApiKeyRecord>,
    certificates: HashMap<Uuid, StoredCertificate>,
    services: HashMap<Uuid, StoredService>,
    trust_edges: HashMap<Uuid, StoredTrustEdge>,
    alerts: HashMap<Uuid, StoredAlert>,
    change_events: Vec<StoredChangeEvent>,
    schedules: HashMap<Uuid, ScanSchedule>,
    jobs: HashMap<Uuid, ScanJob>,
    webhooks: HashMap<Uuid, AlertWebhook>,
}

/// Thread-safe in-memory [`TwinStore`] for offline tests and zero-DB local dev.
#[derive(Default)]
pub struct MemoryStore {
    state: RwLock<MemoryState>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl TwinStore for MemoryStore {
    async fn health_check(&self) -> Result<(), StorageError> {
        Ok(())
    }

    async fn ensure_demo_tenant(&self) -> Result<Tenant, StorageError> {
        let mut state = self.state.write().await;
        if let Some(t) = state.tenants.values().find(|t| t.slug == "demo") {
            return Ok(t.clone());
        }
        let tenant = Tenant {
            id: Uuid::new_v4(),
            slug: "demo".to_string(),
            name: "Vanta CIP Public Demo".to_string(),
            is_demo: true,
            created_at: Utc::now(),
        };
        state.tenants.insert(tenant.id, tenant.clone());
        Ok(tenant)
    }

    async fn get_tenant_by_id(&self, tenant_id: Uuid) -> Result<Option<Tenant>, StorageError> {
        let state = self.state.read().await;
        Ok(state.tenants.get(&tenant_id).cloned())
    }

    async fn get_tenant_by_slug(&self, slug: &str) -> Result<Option<Tenant>, StorageError> {
        let state = self.state.read().await;
        Ok(state.tenants.values().find(|t| t.slug == slug).cloned())
    }

    async fn create_tenant(
        &self,
        slug: &str,
        name: &str,
        is_demo: bool,
    ) -> Result<Tenant, StorageError> {
        let mut state = self.state.write().await;
        if state.tenants.values().any(|t| t.slug == slug) {
            return Err(StorageError::Conflict(format!(
                "tenant slug '{slug}' already exists"
            )));
        }
        let tenant = Tenant {
            id: Uuid::new_v4(),
            slug: slug.to_string(),
            name: name.to_string(),
            is_demo,
            created_at: Utc::now(),
        };
        state.tenants.insert(tenant.id, tenant.clone());
        Ok(tenant)
    }

    async fn find_user_by_email(&self, email: &str) -> Result<Option<User>, StorageError> {
        let state = self.state.read().await;
        let normalized = email.trim().to_ascii_lowercase();
        Ok(state
            .users
            .values()
            .find(|u| u.email.to_ascii_lowercase() == normalized)
            .cloned())
    }

    async fn find_user_by_id(&self, user_id: Uuid) -> Result<Option<User>, StorageError> {
        let state = self.state.read().await;
        Ok(state.users.get(&user_id).cloned())
    }

    async fn create_user(
        &self,
        email: &str,
        password_hash: &str,
        display_name: &str,
    ) -> Result<User, StorageError> {
        let mut state = self.state.write().await;
        let normalized = email.trim().to_ascii_lowercase();
        if state
            .users
            .values()
            .any(|u| u.email.to_ascii_lowercase() == normalized)
        {
            return Err(StorageError::Conflict(format!(
                "user '{normalized}' already exists"
            )));
        }
        let user = User {
            id: Uuid::new_v4(),
            email: normalized,
            password_hash: password_hash.to_string(),
            display_name: display_name.to_string(),
            created_at: Utc::now(),
        };
        state.users.insert(user.id, user.clone());
        Ok(user)
    }

    async fn upsert_membership(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        role: Role,
    ) -> Result<(), StorageError> {
        let mut state = self.state.write().await;
        let tenant_slug = state
            .tenants
            .get(&tenant_id)
            .map(|t| t.slug.clone())
            .ok_or_else(|| StorageError::NotFound(format!("tenant {tenant_id}")))?;
        if let Some(m) = state
            .memberships
            .iter_mut()
            .find(|m| m.tenant_id == tenant_id && m.user_id == user_id)
        {
            m.role = role;
        } else {
            state.memberships.push(TenantMembership {
                tenant_id,
                tenant_slug,
                user_id,
                role,
            });
        }
        Ok(())
    }

    async fn list_memberships_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<TenantMembership>, StorageError> {
        let state = self.state.read().await;
        Ok(state
            .memberships
            .iter()
            .filter(|m| m.user_id == user_id)
            .cloned()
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
        let mut state = self.state.write().await;
        let record = ApiKeyRecord {
            id: Uuid::new_v4(),
            tenant_id,
            name: name.to_string(),
            key_prefix: key_prefix.to_string(),
            key_hash: key_hash.to_string(),
            role,
            created_at: Utc::now(),
            last_used_at: None,
            revoked_at: None,
        };
        state.api_keys.insert(record.id, record.clone());
        Ok(record)
    }

    async fn find_api_key_by_hash(
        &self,
        key_hash: &str,
    ) -> Result<Option<ApiKeyRecord>, StorageError> {
        let state = self.state.read().await;
        Ok(state
            .api_keys
            .values()
            .find(|k| k.key_hash == key_hash && k.revoked_at.is_none())
            .cloned())
    }

    async fn list_api_keys(&self, tenant_id: Uuid) -> Result<Vec<ApiKeyRecord>, StorageError> {
        let state = self.state.read().await;
        let mut keys: Vec<_> = state
            .api_keys
            .values()
            .filter(|k| k.tenant_id == tenant_id)
            .cloned()
            .collect();
        keys.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        Ok(keys)
    }

    async fn revoke_api_key(&self, tenant_id: Uuid, key_id: Uuid) -> Result<bool, StorageError> {
        let mut state = self.state.write().await;
        let Some(key) = state.api_keys.get_mut(&key_id) else {
            return Ok(false);
        };
        if key.tenant_id != tenant_id {
            return Ok(false);
        }
        key.revoked_at = Some(Utc::now());
        Ok(true)
    }

    async fn touch_api_key_last_used(&self, key_id: Uuid) -> Result<(), StorageError> {
        let mut state = self.state.write().await;
        if let Some(key) = state.api_keys.get_mut(&key_id) {
            key.last_used_at = Some(Utc::now());
        }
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

        let mut state = self.state.write().await;
        let now = Utc::now();

        let mut svc_node_to_uuid: HashMap<cip_core::NodeId, (Uuid, String)> = HashMap::new();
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
            let existing_id = state
                .services
                .values()
                .find(|s| s.tenant_id == tenant_id && s.label == svc.meta.label)
                .map(|s| s.id);
            let id = existing_id.unwrap_or_else(Uuid::new_v4);
            let stored = StoredService {
                id,
                tenant_id,
                label: svc.meta.label.clone(),
                host,
                port: svc.port.map(i32::from),
                protocol: format!("{:?}", svc.protocol),
                protocol_version: svc.negotiated_protocol_version.clone(),
                cipher_suite: svc.negotiated_cipher_suite.clone(),
                risk_score: svc.meta.risk_score.map(|r| r.0),
                compliant,
                violations,
                last_scanned_at: now,
            };
            state.services.insert(id, stored);
            svc_node_to_uuid.insert(svc.meta.id, (id, svc.meta.label.clone()));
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
            let (service_id, service_label) = cert
                .service_id
                .and_then(|sid| svc_node_to_uuid.get(&sid))
                .map(|(id, lbl)| (Some(*id), Some(lbl.clone())))
                .unwrap_or((None, None));

            let existing = state
                .certificates
                .values()
                .find(|c| {
                    c.tenant_id == tenant_id && c.subject == cert.subject && c.issuer == cert.issuer
                })
                .map(|c| (c.id, c.first_seen_at));
            let (id, first_seen_at) = existing.unwrap_or_else(|| (Uuid::new_v4(), now));

            let stored = StoredCertificate {
                id,
                tenant_id,
                service_id,
                service_label,
                subject: cert.subject.clone(),
                issuer: cert.issuer.clone(),
                key_algorithm: key_algo.map(|a| a.meta.label.clone()),
                key_bits: key.and_then(|k| k.size_bits.and_then(|b| i32::try_from(b).ok())),
                signature_algorithm: sig_algo.map(|a| a.meta.label.clone()),
                post_quantum,
                not_before: system_time_to_utc(cert.not_before),
                not_after: system_time_to_utc(cert.not_after),
                risk_score: cert.meta.risk_score.map(|r| r.0),
                compliant,
                violations,
                first_seen_at,
                last_seen_at: now,
            };
            state.certificates.insert(id, stored);
            cert_node_to_uuid.insert(cert.meta.id, id);
            certs_upserted += 1;
        }

        for edge in &twin.trust_relationships {
            let (Some(&from_id), Some(&to_id)) = (
                cert_node_to_uuid.get(&edge.from),
                cert_node_to_uuid.get(&edge.to),
            ) else {
                continue;
            };
            let kind = format!("{:?}", edge.kind);
            let exists = state.trust_edges.values().any(|e| {
                e.tenant_id == tenant_id
                    && e.from_cert_id == from_id
                    && e.to_cert_id == to_id
                    && e.kind == kind
            });
            if !exists {
                let (from_subject, from_issuer) = state
                    .certificates
                    .get(&from_id)
                    .map(|c| (c.subject.clone(), c.issuer.clone()))
                    .unwrap_or_default();
                let (to_subject, to_issuer) = state
                    .certificates
                    .get(&to_id)
                    .map(|c| (c.subject.clone(), c.issuer.clone()))
                    .unwrap_or_default();
                let id = Uuid::new_v4();
                state.trust_edges.insert(
                    id,
                    StoredTrustEdge {
                        id,
                        tenant_id,
                        from_cert_id: from_id,
                        to_cert_id: to_id,
                        from_subject,
                        from_issuer,
                        to_subject,
                        to_issuer,
                        kind,
                    },
                );
            }
        }

        let mut persisted_alerts = Vec::new();
        for alert in computed_alerts {
            let existing_id = state
                .alerts
                .values()
                .find(|a| a.tenant_id == tenant_id && a.fingerprint == alert.fingerprint)
                .map(|a| a.id);
            if let Some(eid) = existing_id {
                if let Some(existing) = state.alerts.get_mut(&eid) {
                    existing.last_seen_at = now;
                    persisted_alerts.push(existing.clone());
                }
            } else {
                state.alerts.insert(alert.id, alert.clone());
                persisted_alerts.push(alert);
            }
        }

        state.change_events.extend(change_events.clone());

        Ok(UpsertTwinResult {
            certificates_upserted: certs_upserted,
            services_upserted,
            alerts: persisted_alerts,
            change_events,
        })
    }

    async fn load_twin(&self, tenant_id: Uuid) -> Result<DigitalTwin, StorageError> {
        let state = self.state.read().await;
        let slug = state
            .tenants
            .get(&tenant_id)
            .map(|t| t.slug.clone())
            .unwrap_or_else(|| "default".to_string());
        let certs: Vec<_> = state
            .certificates
            .values()
            .filter(|c| c.tenant_id == tenant_id)
            .cloned()
            .collect();
        let services: Vec<_> = state
            .services
            .values()
            .filter(|s| s.tenant_id == tenant_id)
            .cloned()
            .collect();
        let edges: Vec<_> = state
            .trust_edges
            .values()
            .filter(|e| e.tenant_id == tenant_id)
            .cloned()
            .collect();
        Ok(reconstruct_twin(&slug, &certs, &services, &edges))
    }

    async fn list_certificates(
        &self,
        tenant_id: Uuid,
        filter: &CertFilter,
    ) -> Result<Vec<StoredCertificate>, StorageError> {
        let state = self.state.read().await;
        let now = Utc::now();
        let query_lower = filter.query.as_ref().map(|q| q.trim().to_ascii_lowercase());
        let mut out: Vec<_> = state
            .certificates
            .values()
            .filter(|c| c.tenant_id == tenant_id)
            .filter(|c| {
                if filter.high_risk_only && !c.risk_score.is_some_and(|s| s >= 70.0) {
                    return false;
                }
                if filter.violations_only && c.compliant {
                    return false;
                }
                if filter.expired_only && c.not_after >= now {
                    return false;
                }
                if let Some(q) = &query_lower {
                    if !q.is_empty() {
                        let hay = format!(
                            "{} {} {} {}",
                            c.subject,
                            c.issuer,
                            c.key_algorithm.as_deref().unwrap_or(""),
                            c.signature_algorithm.as_deref().unwrap_or("")
                        )
                        .to_ascii_lowercase();
                        if !hay.contains(q) {
                            return false;
                        }
                    }
                }
                true
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            a.subject
                .cmp(&b.subject)
                .then_with(|| a.issuer.cmp(&b.issuer))
        });
        Ok(out)
    }

    async fn list_services(&self, tenant_id: Uuid) -> Result<Vec<StoredService>, StorageError> {
        let state = self.state.read().await;
        let mut out: Vec<_> = state
            .services
            .values()
            .filter(|s| s.tenant_id == tenant_id)
            .cloned()
            .collect();
        out.sort_by(|a, b| a.label.cmp(&b.label));
        Ok(out)
    }

    async fn list_trust_edges(
        &self,
        tenant_id: Uuid,
    ) -> Result<Vec<StoredTrustEdge>, StorageError> {
        let state = self.state.read().await;
        Ok(state
            .trust_edges
            .values()
            .filter(|e| e.tenant_id == tenant_id)
            .cloned()
            .collect())
    }

    async fn list_alerts(
        &self,
        tenant_id: Uuid,
        status_filter: Option<&str>,
    ) -> Result<Vec<StoredAlert>, StorageError> {
        let state = self.state.read().await;
        let mut out: Vec<_> = state
            .alerts
            .values()
            .filter(|a| a.tenant_id == tenant_id)
            .filter(|a| status_filter.is_none_or(|s| a.status == s))
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            severity_rank(&b.severity)
                .cmp(&severity_rank(&a.severity))
                .then_with(|| b.last_seen_at.cmp(&a.last_seen_at))
        });
        Ok(out)
    }

    async fn acknowledge_alert(
        &self,
        tenant_id: Uuid,
        alert_id: Uuid,
    ) -> Result<bool, StorageError> {
        let mut state = self.state.write().await;
        let Some(alert) = state.alerts.get_mut(&alert_id) else {
            return Ok(false);
        };
        if alert.tenant_id != tenant_id {
            return Ok(false);
        }
        alert.status = "acknowledged".to_string();
        alert.acknowledged_at = Some(Utc::now());
        Ok(true)
    }

    async fn list_change_events(
        &self,
        tenant_id: Uuid,
        limit: usize,
    ) -> Result<Vec<StoredChangeEvent>, StorageError> {
        let state = self.state.read().await;
        let mut out: Vec<_> = state
            .change_events
            .iter()
            .filter(|e| e.tenant_id == tenant_id)
            .cloned()
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.observed_at));
        out.truncate(limit);
        Ok(out)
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
        let mut state = self.state.write().await;
        let existing = state.schedules.values().find(|s| {
            s.tenant_id == tenant_id
                && s.target_host == input.target_host
                && s.target_port == input.target_port
        });
        if existing.is_some() {
            return Err(StorageError::Conflict(format!(
                "schedule for {}:{} already exists",
                input.target_host, input.target_port
            )));
        }
        let now = Utc::now();
        let sched = ScanSchedule {
            id: Uuid::new_v4(),
            tenant_id,
            name: input.name,
            target_host: input.target_host,
            target_port: input.target_port,
            interval_secs: input.interval_secs,
            enabled: true,
            next_run_at: now,
            last_run_at: None,
            last_status: None,
            last_error: None,
            created_at: now,
        };
        state.schedules.insert(sched.id, sched.clone());
        Ok(sched)
    }

    async fn list_schedules(&self, tenant_id: Uuid) -> Result<Vec<ScanSchedule>, StorageError> {
        let state = self.state.read().await;
        let mut out: Vec<_> = state
            .schedules
            .values()
            .filter(|s| s.tenant_id == tenant_id)
            .cloned()
            .collect();
        out.sort_by_key(|a| a.created_at);
        Ok(out)
    }

    async fn delete_schedule(
        &self,
        tenant_id: Uuid,
        schedule_id: Uuid,
    ) -> Result<bool, StorageError> {
        let mut state = self.state.write().await;
        let belongs = state
            .schedules
            .get(&schedule_id)
            .is_some_and(|s| s.tenant_id == tenant_id);
        if !belongs {
            return Ok(false);
        }
        state.schedules.remove(&schedule_id);
        Ok(true)
    }

    async fn claim_due_schedules(&self, limit: usize) -> Result<Vec<ScanSchedule>, StorageError> {
        let mut state = self.state.write().await;
        let now = Utc::now();
        let mut due_ids: Vec<Uuid> = state
            .schedules
            .values()
            .filter(|s| s.enabled && s.next_run_at <= now)
            .map(|s| s.id)
            .collect();
        due_ids.truncate(limit);

        let mut claimed = Vec::with_capacity(due_ids.len());
        for id in due_ids {
            if let Some(sched) = state.schedules.get_mut(&id) {
                sched.next_run_at = now + ChronoDuration::seconds(i64::from(sched.interval_secs));
                claimed.push(sched.clone());
            }
        }
        Ok(claimed)
    }

    async fn record_schedule_result(
        &self,
        schedule_id: Uuid,
        status: &str,
        error: Option<&str>,
    ) -> Result<(), StorageError> {
        let mut state = self.state.write().await;
        if let Some(sched) = state.schedules.get_mut(&schedule_id) {
            sched.last_run_at = Some(Utc::now());
            sched.last_status = Some(status.to_string());
            sched.last_error = error.map(str::to_string);
        }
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
        let mut state = self.state.write().await;
        let job = ScanJob {
            id: Uuid::new_v4(),
            tenant_id,
            schedule_id,
            kind: kind.as_str().to_string(),
            targets,
            status: ScanJobStatus::Queued.as_str().to_string(),
            attempts: 0,
            scanned_count: 0,
            error: None,
            traceparent,
            created_at: Utc::now(),
            started_at: None,
            finished_at: None,
        };
        state.jobs.insert(job.id, job.clone());
        Ok(job)
    }

    async fn get_scan_job(
        &self,
        tenant_id: Uuid,
        job_id: Uuid,
    ) -> Result<Option<ScanJob>, StorageError> {
        let state = self.state.read().await;
        Ok(state
            .jobs
            .get(&job_id)
            .filter(|j| j.tenant_id == tenant_id)
            .cloned())
    }

    async fn list_scan_jobs(
        &self,
        tenant_id: Uuid,
        limit: usize,
    ) -> Result<Vec<ScanJob>, StorageError> {
        let state = self.state.read().await;
        let mut out: Vec<_> = state
            .jobs
            .values()
            .filter(|j| j.tenant_id == tenant_id)
            .cloned()
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        out.truncate(limit);
        Ok(out)
    }

    async fn mark_job_running(&self, job_id: Uuid) -> Result<(), StorageError> {
        let mut state = self.state.write().await;
        if let Some(job) = state.jobs.get_mut(&job_id) {
            job.status = ScanJobStatus::Running.as_str().to_string();
            job.attempts += 1;
            job.started_at = Some(Utc::now());
        }
        Ok(())
    }

    async fn mark_job_succeeded(
        &self,
        job_id: Uuid,
        scanned_count: i32,
    ) -> Result<(), StorageError> {
        let mut state = self.state.write().await;
        if let Some(job) = state.jobs.get_mut(&job_id) {
            job.status = ScanJobStatus::Succeeded.as_str().to_string();
            job.scanned_count = scanned_count;
            job.finished_at = Some(Utc::now());
            job.error = None;
        }
        Ok(())
    }

    async fn mark_job_failed(&self, job_id: Uuid, error: &str) -> Result<(), StorageError> {
        let mut state = self.state.write().await;
        if let Some(job) = state.jobs.get_mut(&job_id) {
            job.status = ScanJobStatus::Failed.as_str().to_string();
            job.error = Some(error.to_string());
            job.finished_at = Some(Utc::now());
        }
        Ok(())
    }

    async fn create_webhook(
        &self,
        tenant_id: Uuid,
        input: CreateWebhookInput,
    ) -> Result<AlertWebhook, StorageError> {
        let mut state = self.state.write().await;
        let hook = AlertWebhook {
            id: Uuid::new_v4(),
            tenant_id,
            name: input.name,
            url: input.url,
            min_severity: input.min_severity,
            secret_hmac: input.secret_hmac,
            enabled: true,
            created_at: Utc::now(),
        };
        state.webhooks.insert(hook.id, hook.clone());
        Ok(hook)
    }

    async fn list_webhooks(&self, tenant_id: Uuid) -> Result<Vec<AlertWebhook>, StorageError> {
        let state = self.state.read().await;
        let mut out: Vec<_> = state
            .webhooks
            .values()
            .filter(|w| w.tenant_id == tenant_id)
            .cloned()
            .collect();
        out.sort_by_key(|a| a.created_at);
        Ok(out)
    }

    async fn delete_webhook(
        &self,
        tenant_id: Uuid,
        webhook_id: Uuid,
    ) -> Result<bool, StorageError> {
        let mut state = self.state.write().await;
        let belongs = state
            .webhooks
            .get(&webhook_id)
            .is_some_and(|w| w.tenant_id == tenant_id);
        if !belongs {
            return Ok(false);
        }
        state.webhooks.remove(&webhook_id);
        Ok(true)
    }

    async fn list_enabled_webhooks(
        &self,
        tenant_id: Uuid,
    ) -> Result<Vec<AlertWebhook>, StorageError> {
        let state = self.state.read().await;
        Ok(state
            .webhooks
            .values()
            .filter(|w| w.tenant_id == tenant_id && w.enabled)
            .cloned()
            .collect())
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

fn severity_rank(s: &str) -> u8 {
    match s {
        "Critical" => 3,
        "Warning" => 2,
        _ => 1,
    }
}
