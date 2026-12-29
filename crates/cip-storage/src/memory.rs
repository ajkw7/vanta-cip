use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cip_core::{Certificate, DigitalTwin};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::helpers::{
    alert_fingerprints_of, alert_severity_rank, build_demo_twin, compliance_to_parts,
    compute_alerts_for_twin, compute_change_events, extract_host_from_label,
    issuer_signature_to_text, merge_service_links, reconstruct_twin, revocation_changes,
    revocation_to_text, summarize_risk, system_time_to_utc, validation_to_text,
};
use crate::models::{
    AlertWebhook, ApiKeyRecord, CertFilter, CreatePasskeyInput, CreateScheduleInput,
    CreateSessionInput, CreateWebhookInput, OidcIdentity, OutboxAlert, OutboxWebhook,
    RecoveryCodeStatus, Role, ScanJob, ScanJobKind, ScanJobStatus, ScanSchedule, StoredAlert,
    StoredCertificate, StoredChangeEvent, StoredPasskey, StoredRiskSummary, StoredService,
    StoredTrustEdge, Tenant, TenantMembership, UpsertTwinResult, User, UserSession,
};
use crate::trait_def::{StorageError, TwinStore, OUTBOX_LEASE_SECS};

const OUTBOX_MAX_ATTEMPTS: i32 = 8;

#[derive(Clone)]
struct MemoryOutboxAlert {
    item: OutboxAlert,
    status: &'static str,
    next_attempt_at: DateTime<Utc>,
    last_error: Option<String>,
}

#[derive(Clone)]
struct MemoryOutboxWebhook {
    id: Uuid,
    tenant_id: Uuid,
    webhook_id: Uuid,
    payload: serde_json::Value,
    status: &'static str,
    attempts: i32,
    max_attempts: i32,
    next_attempt_at: DateTime<Utc>,
    last_error: Option<String>,
}

#[derive(Clone)]
struct StoredRecoveryCode {
    code_hash: String,
    created_at: DateTime<Utc>,
    used_at: Option<DateTime<Utc>>,
}

#[derive(Default)]
struct MemoryState {
    tenants: HashMap<Uuid, Tenant>,
    users: HashMap<Uuid, User>,
    oidc_identities: HashMap<Uuid, OidcIdentity>,
    passkeys: HashMap<Uuid, StoredPasskey>,
    recovery_codes: HashMap<Uuid, Vec<StoredRecoveryCode>>,
    /// By the hash of the cookie's secret.
    sessions: HashMap<String, UserSession>,
    /// When the tokens of finished logins expire.
    redeemed_logins: HashMap<Vec<u8>, DateTime<Utc>>,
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
    crl_history: HashMap<String, DateTime<Utc>>,
    alert_outbox: HashMap<Uuid, MemoryOutboxAlert>,
    webhook_outbox: HashMap<Uuid, MemoryOutboxWebhook>,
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

    async fn find_oidc_identity(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<OidcIdentity>, StorageError> {
        let state = self.state.read().await;
        Ok(state
            .oidc_identities
            .values()
            .find(|i| i.issuer == issuer && i.subject == subject)
            .cloned())
    }

    async fn link_oidc_identity(
        &self,
        user_id: Uuid,
        issuer: &str,
        subject: &str,
        email: Option<&str>,
    ) -> Result<OidcIdentity, StorageError> {
        let mut state = self.state.write().await;
        if let Some(existing) = state
            .oidc_identities
            .values()
            .find(|i| i.issuer == issuer && i.subject == subject)
        {
            if existing.user_id != user_id {
                return Err(StorageError::Conflict(
                    "OIDC identity is already linked to another user".to_string(),
                ));
            }
            return Ok(existing.clone());
        }
        let identity = OidcIdentity {
            id: Uuid::new_v4(),
            user_id,
            issuer: issuer.to_string(),
            subject: subject.to_string(),
            email: email.map(str::to_string),
            created_at: Utc::now(),
        };
        state.oidc_identities.insert(identity.id, identity.clone());
        Ok(identity)
    }

    async fn create_or_claim_sso_user(
        &self,
        issuer: &str,
        subject: &str,
        email: &str,
        display_name: &str,
    ) -> Result<User, StorageError> {
        let mut state = self.state.write().await;
        let normalized = email.trim().to_ascii_lowercase();
        if state
            .oidc_identities
            .values()
            .any(|i| i.issuer == issuer && i.subject == subject)
        {
            return Err(StorageError::Conflict(
                "OIDC identity is already linked".to_string(),
            ));
        }
        let existing = state
            .users
            .values()
            .find(|u| u.email.to_ascii_lowercase() == normalized)
            .cloned();
        let user = match existing {
            Some(user) => {
                let in_use = !user.password_hash.is_empty()
                    || state.passkeys.values().any(|p| p.user_id == user.id)
                    || state
                        .oidc_identities
                        .values()
                        .any(|i| i.user_id == user.id && i.issuer == issuer);
                if in_use {
                    return Err(StorageError::Conflict(format!(
                        "user '{normalized}' already has another way to sign in"
                    )));
                }
                user
            }
            None => User {
                id: Uuid::new_v4(),
                email: normalized.clone(),
                password_hash: String::new(),
                display_name: display_name.to_string(),
                created_at: Utc::now(),
            },
        };
        state.users.insert(user.id, user.clone());
        let identity = OidcIdentity {
            id: Uuid::new_v4(),
            user_id: user.id,
            issuer: issuer.to_string(),
            subject: subject.to_string(),
            email: Some(normalized),
            created_at: Utc::now(),
        };
        state.oidc_identities.insert(identity.id, identity);
        Ok(user)
    }

    async fn create_passkey(
        &self,
        input: CreatePasskeyInput,
    ) -> Result<StoredPasskey, StorageError> {
        let mut state = self.state.write().await;
        if state
            .passkeys
            .values()
            .any(|p| p.credential_id == input.credential_id)
        {
            return Err(StorageError::Conflict(
                "passkey credential ID already registered".to_string(),
            ));
        }
        let passkey = StoredPasskey {
            id: Uuid::new_v4(),
            user_id: input.user_id,
            credential_id: input.credential_id,
            public_key_cose: input.public_key_cose,
            algorithm: input.algorithm,
            sign_count: input.sign_count,
            label: input.label,
            transports: input.transports,
            created_at: Utc::now(),
            last_used_at: None,
        };
        state.passkeys.insert(passkey.id, passkey.clone());
        Ok(passkey)
    }

    async fn find_passkey_by_credential_id(
        &self,
        credential_id: &[u8],
    ) -> Result<Option<StoredPasskey>, StorageError> {
        let state = self.state.read().await;
        Ok(state
            .passkeys
            .values()
            .find(|p| p.credential_id == credential_id)
            .cloned())
    }

    async fn list_passkeys_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<StoredPasskey>, StorageError> {
        let state = self.state.read().await;
        let mut out: Vec<StoredPasskey> = state
            .passkeys
            .values()
            .filter(|p| p.user_id == user_id)
            .cloned()
            .collect();
        out.sort_by_key(|p| p.created_at);
        Ok(out)
    }

    async fn update_passkey_sign_count(
        &self,
        passkey_id: Uuid,
        sign_count: i64,
    ) -> Result<bool, StorageError> {
        let mut state = self.state.write().await;
        let passkey = state
            .passkeys
            .get_mut(&passkey_id)
            .filter(|p| p.sign_count <= 0 || p.sign_count < sign_count);
        let Some(passkey) = passkey else {
            return Ok(false);
        };
        passkey.sign_count = sign_count;
        passkey.last_used_at = Some(Utc::now());
        Ok(true)
    }

    async fn delete_passkey(&self, user_id: Uuid, passkey_id: Uuid) -> Result<bool, StorageError> {
        let mut state = self.state.write().await;
        let owned = state
            .passkeys
            .get(&passkey_id)
            .is_some_and(|p| p.user_id == user_id);
        if !owned {
            return Ok(false);
        }
        state.passkeys.remove(&passkey_id);
        Ok(true)
    }

    async fn replace_recovery_codes(
        &self,
        user_id: Uuid,
        code_hashes: &[String],
    ) -> Result<RecoveryCodeStatus, StorageError> {
        let now = Utc::now();
        let codes: Vec<StoredRecoveryCode> = code_hashes
            .iter()
            .map(|h| StoredRecoveryCode {
                code_hash: h.clone(),
                created_at: now,
                used_at: None,
            })
            .collect();
        let status = RecoveryCodeStatus {
            total: codes.len(),
            remaining: codes.len(),
            created_at: (!codes.is_empty()).then_some(now),
        };
        let mut state = self.state.write().await;
        state.recovery_codes.insert(user_id, codes);
        Ok(status)
    }

    async fn recovery_code_status(
        &self,
        user_id: Uuid,
    ) -> Result<RecoveryCodeStatus, StorageError> {
        let state = self.state.read().await;
        let Some(codes) = state.recovery_codes.get(&user_id) else {
            return Ok(RecoveryCodeStatus {
                total: 0,
                remaining: 0,
                created_at: None,
            });
        };
        let remaining = codes.iter().filter(|c| c.used_at.is_none()).count();
        let created_at = codes.iter().map(|c| c.created_at).max();
        Ok(RecoveryCodeStatus {
            total: codes.len(),
            remaining,
            created_at,
        })
    }

    async fn consume_recovery_code(
        &self,
        user_id: Uuid,
        code_hash: &str,
    ) -> Result<bool, StorageError> {
        let mut state = self.state.write().await;
        let Some(codes) = state.recovery_codes.get_mut(&user_id) else {
            return Ok(false);
        };
        let Some(entry) = codes
            .iter_mut()
            .find(|c| c.code_hash == code_hash && c.used_at.is_none())
        else {
            return Ok(false);
        };
        entry.used_at = Some(Utc::now());
        Ok(true)
    }

    async fn redeem_login(
        &self,
        token_id: &[u8],
        expires_at: DateTime<Utc>,
    ) -> Result<bool, StorageError> {
        let mut state = self.state.write().await;
        let now = Utc::now();
        state.redeemed_logins.retain(|_, expires| *expires > now);
        if expires_at <= now || state.redeemed_logins.contains_key(token_id) {
            return Ok(false);
        }
        state.redeemed_logins.insert(token_id.to_vec(), expires_at);
        Ok(true)
    }

    async fn create_session(&self, input: CreateSessionInput) -> Result<UserSession, StorageError> {
        let now = Utc::now();
        let session = UserSession {
            id: Uuid::new_v4(),
            user_id: input.user_id,
            tenant_id: input.tenant_id,
            auth_method: input.auth_method,
            authenticated_at: now,
            expires_at: now + ChronoDuration::seconds(input.ttl_secs),
        };
        let mut state = self.state.write().await;
        state.sessions.retain(|_, s| s.expires_at > now);
        state.sessions.insert(input.secret_hash, session.clone());
        Ok(session)
    }

    async fn find_session(&self, session_id: Uuid) -> Result<Option<UserSession>, StorageError> {
        let state = self.state.read().await;
        let session = state.sessions.values().find(|s| s.id == session_id);
        Ok(session.filter(|s| s.expires_at > Utc::now()).cloned())
    }

    async fn find_session_by_secret_hash(
        &self,
        secret_hash: &str,
    ) -> Result<Option<UserSession>, StorageError> {
        let state = self.state.read().await;
        let session = state.sessions.get(secret_hash);
        Ok(session.filter(|s| s.expires_at > Utc::now()).cloned())
    }

    async fn delete_session(&self, session_id: Uuid) -> Result<bool, StorageError> {
        let mut state = self.state.write().await;
        let before = state.sessions.len();
        state.sessions.retain(|_, s| s.id != session_id);
        Ok(state.sessions.len() < before)
    }

    async fn delete_sessions_for_user(&self, user_id: Uuid) -> Result<u64, StorageError> {
        let mut state = self.state.write().await;
        let before = state.sessions.len();
        state.sessions.retain(|_, s| s.user_id != user_id);
        Ok((before - state.sessions.len()) as u64)
    }

    async fn register_tenant(
        &self,
        slug: &str,
        name: &str,
        email: &str,
        password_hash: &str,
        display_name: &str,
    ) -> Result<(Tenant, User), StorageError> {
        let mut state = self.state.write().await;
        let normalized = email.trim().to_ascii_lowercase();
        if state.tenants.values().any(|t| t.slug == slug) {
            return Err(StorageError::Conflict(format!(
                "tenant '{slug}' already exists"
            )));
        }
        if state
            .users
            .values()
            .any(|u| u.email.to_ascii_lowercase() == normalized)
        {
            return Err(StorageError::Conflict(format!(
                "user '{normalized}' already exists"
            )));
        }
        let tenant = Tenant {
            id: Uuid::new_v4(),
            slug: slug.to_string(),
            name: name.to_string(),
            is_demo: false,
            created_at: Utc::now(),
        };
        let user = User {
            id: Uuid::new_v4(),
            email: normalized,
            password_hash: password_hash.to_string(),
            display_name: display_name.to_string(),
            created_at: tenant.created_at,
        };
        state.tenants.insert(tenant.id, tenant.clone());
        state.users.insert(user.id, user.clone());
        state.memberships.push(TenantMembership {
            tenant_id: tenant.id,
            tenant_slug: tenant.slug.clone(),
            user_id: user.id,
            role: Role::Admin,
        });
        Ok((tenant, user))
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
        let mut state = self.state.write().await;
        let slug = state
            .tenants
            .get(&tenant_id)
            .map(|t| t.slug.clone())
            .unwrap_or_else(|| "default".to_string());
        let before_certs: Vec<_> = state
            .certificates
            .values()
            .filter(|c| c.tenant_id == tenant_id)
            .cloned()
            .collect();
        let before_svcs: Vec<_> = state
            .services
            .values()
            .filter(|s| s.tenant_id == tenant_id)
            .cloned()
            .collect();
        let before_edges: Vec<_> = state
            .trust_edges
            .values()
            .filter(|e| e.tenant_id == tenant_id)
            .cloned()
            .collect();
        let before = reconstruct_twin(&slug, &before_certs, &before_svcs, &before_edges);
        let change_events = compute_change_events(tenant_id, &before, twin);
        let computed_alerts = compute_alerts_for_twin(tenant_id, twin);

        let now = Utc::now();

        let mut svc_node_to_uuid: HashMap<cip_core::NodeId, Uuid> = HashMap::new();
        let mut services_upserted = 0usize;

        for svc in twin.services.values() {
            let (compliant, violations) = compliance_to_parts(&svc.meta.compliance);
            let host = extract_host_from_label(&svc.meta.label);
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
                certificate_validation: svc.certificate_validation.as_ref().map(validation_to_text),
                risk_score: svc.meta.risk_score.map(|r| r.0),
                compliant,
                violations,
                last_scanned_at: now,
            };
            state.services.insert(id, stored);
            svc_node_to_uuid.insert(svc.meta.id, id);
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

            let existing = state
                .certificates
                .values()
                .filter(|c| c.tenant_id == tenant_id)
                .filter_map(|c| Some((stored_match(cert, c)?, c)))
                .max_by_key(|(found, _)| *found)
                .map(|(_, c)| c.clone());
            let (id, first_seen_at) = existing
                .as_ref()
                .map_or_else(|| (Uuid::new_v4(), now), |c| (c.id, c.first_seen_at));
            let issuer_signature = cert
                .x509
                .issuer_signature
                .map(|s| issuer_signature_to_text(s).to_string())
                .or_else(|| existing.as_ref().and_then(|c| c.issuer_signature.clone()));
            let checked = cert.x509.revocation.as_ref().map(revocation_to_text);
            let known = existing
                .as_ref()
                .and_then(|c| Some((c.revocation_status.clone()?, c.revocation_checked_at)));
            let (revocation_status, revocation_checked_at) = match (checked, known) {
                (Some(new), Some((old, _))) if revocation_changes(&old, &new) => {
                    (Some(new), Some(now))
                }
                (_, Some((old, at))) => (Some(old), at),
                (Some(new), None) => (Some(new), Some(now)),
                (None, None) => (None, None),
            };
            // A scan without services, such as a path scan, does not say that the
            // service known to serve this certificate stopped doing so.
            let known = existing.as_ref().map(service_links).unwrap_or_default();
            let links = merge_service_links(&served_by, &known, &scanned_services);

            let mut stored = StoredCertificate {
                id,
                tenant_id,
                service_id: None,
                service_label: None,
                additional_service_ids: Vec::new(),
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
                fingerprint_sha256: cert.x509.fingerprint_sha256.clone(),
                serial: cert.x509.serial.clone(),
                subject_alt_names: cert.x509.subject_alt_names.clone(),
                issuer_signature,
                revocation_status,
                revocation_checked_at,
                first_seen_at,
                last_seen_at: now,
            };
            set_service_links(&mut stored, &links, &state.services);
            state.certificates.insert(id, stored);
            cert_node_to_uuid.insert(cert.meta.id, id);
            certs_upserted += 1;
        }

        // A scanned service no longer serves its other certificates. Unlinking them
        // keeps later scans from reporting the same removal again.
        let current: HashSet<Uuid> = cert_node_to_uuid.values().copied().collect();
        let mut retired: HashSet<String> = HashSet::new();
        let MemoryState {
            certificates,
            services,
            ..
        } = &mut *state;
        for cert in certificates.values_mut() {
            if cert.tenant_id != tenant_id || current.contains(&cert.id) {
                continue;
            }
            let known = service_links(cert);
            let links = merge_service_links(&[], &known, &scanned_services);
            if links != known {
                set_service_links(cert, &links, services);
                retired.insert(cert.subject.clone());
            }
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
        // Remove stale trust edges whose source certificate was part of this scan.
        state.trust_edges.retain(|_, e| {
            if e.tenant_id != tenant_id || !current.contains(&e.from_cert_id) {
                return true;
            }
            desired_edges.contains(&(e.from_cert_id, e.to_cert_id, e.kind.clone()))
        });

        let covered_subjects: HashSet<String> = twin
            .certificates
            .values()
            .map(|c| c.subject.clone())
            .chain(twin.services.values().map(|s| s.meta.label.clone()))
            .chain(retired)
            .collect();
        // What services outside this scan serve under the same names is still there.
        let served_elsewhere: Vec<StoredCertificate> = state
            .certificates
            .values()
            .filter(|c| c.tenant_id == tenant_id && c.service_id.is_some())
            .filter(|c| covered_subjects.contains(&c.subject) && !current.contains(&c.id))
            .cloned()
            .collect();
        let active_fingerprints: HashSet<String> = computed_alerts
            .iter()
            .map(|a| a.fingerprint.clone())
            .chain(alert_fingerprints_of(tenant_id, &served_elsewhere))
            .collect();

        // Close open/acknowledged alerts for covered subjects whose cause is gone.
        for existing in state.alerts.values_mut() {
            if existing.tenant_id == tenant_id
                && existing.status != "resolved"
                && covered_subjects.contains(&existing.subject_label)
                && !active_fingerprints.contains(&existing.fingerprint)
            {
                existing.status = "resolved".to_string();
                existing.last_seen_at = now;
            }
        }

        let mut persisted_alerts = Vec::new();
        let mut emitted_alerts = Vec::new();
        for alert in computed_alerts {
            let existing_id = state
                .alerts
                .values()
                .find(|a| a.tenant_id == tenant_id && a.fingerprint == alert.fingerprint)
                .map(|a| a.id);
            if let Some(eid) = existing_id {
                if let Some(existing) = state.alerts.get_mut(&eid) {
                    let changed =
                        existing.severity != alert.severity || existing.status == "resolved";
                    existing.last_seen_at = now;
                    existing.severity = alert.severity;
                    existing.message = alert.message;
                    if existing.status == "resolved" {
                        existing.status = "open".to_string();
                        existing.acknowledged_at = None;
                    }
                    let cloned = existing.clone();
                    if changed {
                        emitted_alerts.push(cloned.clone());
                    }
                    persisted_alerts.push(cloned);
                }
            } else {
                state.alerts.insert(alert.id, alert.clone());
                emitted_alerts.push(alert.clone());
                persisted_alerts.push(alert);
            }
        }

        enqueue_memory_outbox(&mut state, tenant_id, &emitted_alerts, now);
        state.change_events.extend(change_events.clone());

        Ok(UpsertTwinResult {
            certificates_upserted: certs_upserted,
            services_upserted,
            alerts: persisted_alerts,
            emitted_alerts,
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
                .then_with(|| a.id.cmp(&b.id))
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
                .then_with(|| a.id.cmp(&b.id))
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
        if alert.status == "resolved" {
            return Err(StorageError::Conflict(
                "the alert is already resolved".to_string(),
            ));
        }
        alert.status = "acknowledged".to_string();
        if alert.acknowledged_at.is_none() {
            alert.acknowledged_at = Some(Utc::now());
        }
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
        out.sort_by_key(|a| (std::cmp::Reverse(a.observed_at), a.id));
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
        out.sort_by_key(|a| (std::cmp::Reverse(a.created_at), a.id));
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
        input.validate()?;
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

    async fn claim_pending_alert_outbox(
        &self,
        limit: usize,
    ) -> Result<Vec<OutboxAlert>, StorageError> {
        let mut state = self.state.write().await;
        let now = Utc::now();
        let mut due: Vec<_> = state
            .alert_outbox
            .values_mut()
            .filter(|e| e.status == "pending" && e.next_attempt_at <= now)
            .collect();
        due.sort_by_key(|e| e.item.alert.last_seen_at);
        Ok(due
            .into_iter()
            .take(limit)
            .map(|e| {
                e.next_attempt_at = now + ChronoDuration::seconds(OUTBOX_LEASE_SECS);
                e.item.clone()
            })
            .collect())
    }

    async fn mark_alert_outbox_delivered(&self, id: Uuid) -> Result<(), StorageError> {
        let mut state = self.state.write().await;
        if let Some(entry) = state.alert_outbox.get_mut(&id) {
            entry.status = "delivered";
            entry.last_error = None;
        }
        Ok(())
    }

    async fn mark_alert_outbox_retry(
        &self,
        id: Uuid,
        error: &str,
        backoff_secs: i64,
    ) -> Result<(), StorageError> {
        let mut state = self.state.write().await;
        if let Some(entry) = state.alert_outbox.get_mut(&id) {
            entry.item.attempts += 1;
            entry.last_error = Some(error.to_string());
            if entry.item.attempts >= entry.item.max_attempts {
                entry.status = "dead_letter";
            } else {
                entry.next_attempt_at = Utc::now() + ChronoDuration::seconds(backoff_secs.max(1));
            }
        }
        Ok(())
    }

    async fn claim_pending_webhook_outbox(
        &self,
        limit: usize,
    ) -> Result<Vec<OutboxWebhook>, StorageError> {
        let mut guard = self.state.write().await;
        let state = &mut *guard;
        let now = Utc::now();
        let mut out = Vec::new();
        for entry in state.webhook_outbox.values_mut() {
            if out.len() >= limit {
                break;
            }
            if entry.status != "pending" || entry.next_attempt_at > now {
                continue;
            }
            let Some(hook) = state.webhooks.get(&entry.webhook_id) else {
                continue;
            };
            if !hook.enabled {
                continue;
            }
            entry.next_attempt_at = now + ChronoDuration::seconds(OUTBOX_LEASE_SECS);
            out.push(OutboxWebhook {
                id: entry.id,
                tenant_id: entry.tenant_id,
                webhook_id: entry.webhook_id,
                webhook_url: hook.url.clone(),
                secret_hmac: hook.secret_hmac.clone(),
                payload: entry.payload.clone(),
                attempts: entry.attempts,
                max_attempts: entry.max_attempts,
            });
        }
        Ok(out)
    }

    async fn mark_webhook_outbox_delivered(&self, id: Uuid) -> Result<(), StorageError> {
        let mut state = self.state.write().await;
        if let Some(entry) = state.webhook_outbox.get_mut(&id) {
            entry.status = "delivered";
            entry.last_error = None;
        }
        Ok(())
    }

    async fn mark_webhook_outbox_retry(
        &self,
        id: Uuid,
        error: &str,
        backoff_secs: i64,
    ) -> Result<(), StorageError> {
        let mut state = self.state.write().await;
        if let Some(entry) = state.webhook_outbox.get_mut(&id) {
            entry.attempts += 1;
            entry.last_error = Some(error.to_string());
            if entry.attempts >= entry.max_attempts {
                entry.status = "dead_letter";
            } else {
                entry.next_attempt_at = Utc::now() + ChronoDuration::seconds(backoff_secs.max(1));
            }
        }
        Ok(())
    }

    async fn record_crl(
        &self,
        source: &str,
        this_update: DateTime<Utc>,
    ) -> Result<DateTime<Utc>, StorageError> {
        let mut state = self.state.write().await;
        let newest = state
            .crl_history
            .entry(source.to_string())
            .or_insert(this_update);
        *newest = this_update.max(*newest);
        Ok(*newest)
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

fn service_links(cert: &StoredCertificate) -> Vec<Uuid> {
    let additional = cert.additional_service_ids.iter().copied();
    cert.service_id.into_iter().chain(additional).collect()
}

fn set_service_links(
    cert: &mut StoredCertificate,
    links: &[Uuid],
    services: &HashMap<Uuid, StoredService>,
) {
    let mut links = links.iter().copied();
    cert.service_id = links.next();
    cert.service_label = cert
        .service_id
        .and_then(|id| services.get(&id))
        .map(|s| s.label.clone());
    cert.additional_service_ids = links.collect();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum StoredMatch {
    /// The same certificate, stored without a fingerprint.
    Incomplete,
    Exact,
}

/// Whether `stored` is the row of `cert`, by the rules the database uses.
fn stored_match(cert: &Certificate, stored: &StoredCertificate) -> Option<StoredMatch> {
    let same_names = stored.subject == cert.subject && stored.issuer == cert.issuer;
    match (&cert.x509.fingerprint_sha256, &stored.fingerprint_sha256) {
        (Some(new), Some(old)) => (new == old).then_some(StoredMatch::Exact),
        (None, None) => same_names.then_some(StoredMatch::Exact),
        (Some(_), None) => (same_names
            && stored.not_before == system_time_to_utc(cert.not_before)
            && stored.not_after == system_time_to_utc(cert.not_after))
        .then_some(StoredMatch::Incomplete),
        (None, Some(_)) => None,
    }
}

fn enqueue_memory_outbox(
    state: &mut MemoryState,
    tenant_id: Uuid,
    emitted_alerts: &[StoredAlert],
    now: DateTime<Utc>,
) {
    if emitted_alerts.is_empty() {
        return;
    }
    for alert in emitted_alerts {
        let id = Uuid::new_v4();
        state.alert_outbox.insert(
            id,
            MemoryOutboxAlert {
                item: OutboxAlert {
                    id,
                    tenant_id,
                    alert_id: alert.id,
                    alert: alert.clone(),
                    attempts: 0,
                    max_attempts: OUTBOX_MAX_ATTEMPTS,
                },
                status: "pending",
                next_attempt_at: now,
                last_error: None,
            },
        );
    }
    let hooks: Vec<_> = state
        .webhooks
        .values()
        .filter(|w| w.tenant_id == tenant_id && w.enabled)
        .map(|w| (w.id, w.min_severity.clone()))
        .collect();
    for (webhook_id, min_severity) in hooks {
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
        let id = Uuid::new_v4();
        state.webhook_outbox.insert(
            id,
            MemoryOutboxWebhook {
                id,
                tenant_id,
                webhook_id,
                payload,
                status: "pending",
                attempts: 0,
                max_attempts: OUTBOX_MAX_ATTEMPTS,
                next_attempt_at: now,
                last_error: None,
            },
        );
    }
}

fn severity_rank(s: &str) -> u8 {
    alert_severity_rank(s)
}
