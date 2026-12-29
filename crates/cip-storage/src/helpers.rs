use std::collections::{HashMap, HashSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use cip_alert::{
    alerts_from_compliance, alerts_from_forecasts, alerts_from_risk, alerts_from_trust, Alert,
    AlertEngine,
};
use cip_core::{
    Algorithm, AlgorithmFamily, Application, Certificate, CertificateIdentity,
    CertificateValidation, ComplianceStatus, DigitalTwin, IssuerSignature, Key, Network, NodeId,
    NodeMeta, Organization, RevocationStatus, RiskScore, Service, ServiceProtocol, System,
    TrustKind, TrustRelationship, X509Details,
};
use cip_monitor::diff_twins;
use cip_predict::{CertExpiryPredictor, Predictor};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::models::{
    StoredAlert, StoredCertificate, StoredChangeEvent, StoredRiskSummary, StoredService,
    StoredTrustEdge,
};

const EXPIRY_LOOKAHEAD: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const HIGH_RISK_THRESHOLD: f32 = 50.0;
const ROLLUP_HIGH_RISK_THRESHOLD: f32 = 70.0;

pub fn system_time_to_utc(t: SystemTime) -> DateTime<Utc> {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => DateTime::from_timestamp(d.as_secs() as i64, 0).unwrap_or_else(Utc::now),
        Err(e) => {
            DateTime::from_timestamp(-(e.duration().as_secs() as i64), 0).unwrap_or_else(Utc::now)
        }
    }
}

pub fn utc_to_system_time(dt: DateTime<Utc>) -> SystemTime {
    let ts = dt.timestamp();
    if ts >= 0 {
        UNIX_EPOCH
            .checked_add(Duration::from_secs(ts as u64))
            .unwrap_or(UNIX_EPOCH)
    } else {
        UNIX_EPOCH
            .checked_sub(Duration::from_secs(ts.unsigned_abs()))
            .unwrap_or(UNIX_EPOCH)
    }
}

pub fn compliance_to_parts(status: &ComplianceStatus) -> (bool, Vec<String>) {
    match status {
        ComplianceStatus::Compliant | ComplianceStatus::Unknown => (true, Vec::new()),
        ComplianceStatus::NonCompliant(v) => (false, v.clone()),
    }
}

pub fn parts_to_compliance(compliant: bool, violations: &[String]) -> ComplianceStatus {
    if compliant {
        ComplianceStatus::Compliant
    } else {
        ComplianceStatus::NonCompliant(violations.to_vec())
    }
}

pub fn validation_to_text(validation: &CertificateValidation) -> String {
    match validation {
        CertificateValidation::Trusted => "trusted".to_string(),
        CertificateValidation::Untrusted(reason) => format!("untrusted: {reason}"),
    }
}

pub fn text_to_validation(text: &str) -> Option<CertificateValidation> {
    if text == "trusted" {
        return Some(CertificateValidation::Trusted);
    }
    text.strip_prefix("untrusted: ")
        .map(|reason| CertificateValidation::Untrusted(reason.to_string()))
}

pub fn issuer_signature_to_text(signature: IssuerSignature) -> &'static str {
    match signature {
        IssuerSignature::Valid => "valid",
        IssuerSignature::Invalid => "invalid",
    }
}

fn text_to_issuer_signature(text: &str) -> Option<IssuerSignature> {
    match text {
        "valid" => Some(IssuerSignature::Valid),
        "invalid" => Some(IssuerSignature::Invalid),
        _ => None,
    }
}

pub fn revocation_to_text(status: &RevocationStatus) -> String {
    match status {
        RevocationStatus::Good => "good".to_string(),
        RevocationStatus::Revoked(details) => format!("revoked: {details}"),
        RevocationStatus::Unknown(reason) => format!("unknown: {reason}"),
    }
}

/// Whether `new` replaces the stored status `old`. No answer does not replace an
/// earlier answer. "Good" does not lift a revocation, which is final unless it
/// is a hold: it may be an answer from before the revocation.
pub fn revocation_changes(old: &str, new: &str) -> bool {
    let is_answer = |text: &str| !text.starts_with("unknown:");
    let is_final = old.starts_with("revoked:") && !old.contains("Hold");
    (is_answer(new) || !is_answer(old)) && !(is_final && new == "good")
}

fn text_to_revocation(text: &str) -> Option<RevocationStatus> {
    if text == "good" {
        return Some(RevocationStatus::Good);
    }
    let revoked = text.strip_prefix("revoked: ").map(str::to_string);
    let unknown = text.strip_prefix("unknown: ").map(str::to_string);
    revoked
        .map(RevocationStatus::Revoked)
        .or(unknown.map(RevocationStatus::Unknown))
}

/// `detail` identifies the alert within its source and subject. It must stay the
/// same for as long as the alert describes the same problem.
///
/// Severity is intentionally excluded so a severity transition (e.g. Warning ->
/// Critical) updates the existing alert in place instead of leaving a stale
/// duplicate open.
pub fn alert_fingerprint(source: &str, _severity: &str, subject: &str, detail: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(source.as_bytes());
    hasher.update(b":");
    hasher.update(subject.as_bytes());
    hasher.update(b":");
    hasher.update(detail.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn alert_severity_rank(severity: &str) -> u8 {
    match severity {
        "Critical" => 3,
        "Warning" => 2,
        _ => 1,
    }
}

/// Extracts the host portion from a service label (`[ipv6]:port`, `host:port`,
/// bare IPv6, or bare hostname) without truncating IPv6 literals.
pub fn extract_host_from_label(label: &str) -> String {
    let trimmed = label.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, _)) = rest.split_once(']') {
            return host.to_string();
        }
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok() {
        return trimmed.to_string();
    }
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if !host.is_empty() && port.parse::<u16>().is_ok() {
            return host.to_string();
        }
    }
    trimmed.to_string()
}

/// Expiry messages count down the days, so expiry alerts are identified by the
/// expiry date instead. A renewed certificate gets a new alert when it is due.
fn alert_detail(alert: &Alert, cert: Option<&Certificate>) -> String {
    match cert {
        Some(cert) if alert.source == "predict" => format!(
            "{} expires at {}",
            cert.issuer,
            system_time_to_utc(cert.not_after).timestamp()
        ),
        _ => alert.message.clone(),
    }
}

pub fn compute_alerts_for_twin(tenant_id: Uuid, twin: &DigitalTwin) -> Vec<StoredAlert> {
    let forecasts = CertExpiryPredictor::new(EXPIRY_LOOKAHEAD).predict(twin);
    let mut engine = AlertEngine::new();
    engine.ingest(alerts_from_forecasts(&forecasts));
    engine.ingest(alerts_from_risk(twin, HIGH_RISK_THRESHOLD));
    engine.ingest(alerts_from_compliance(twin));
    engine.ingest(alerts_from_trust(twin));

    let now = Utc::now();
    let mut out = Vec::new();
    for alert in engine.into_sorted() {
        let severity = format!("{:?}", alert.severity);
        let cert = twin.certificates.get(&alert.node);
        let subject_label = cert
            .map(|c| c.subject.clone())
            .or_else(|| twin.services.get(&alert.node).map(|s| s.meta.label.clone()))
            .unwrap_or_else(|| "unknown".to_string());
        let detail = alert_detail(&alert, cert);
        let fp = alert_fingerprint(alert.source, &severity, &subject_label, &detail);
        out.push(StoredAlert {
            id: Uuid::new_v4(),
            tenant_id,
            fingerprint: fp,
            severity,
            source: alert.source.to_string(),
            subject_label,
            message: alert.message,
            status: "open".to_string(),
            first_seen_at: now,
            last_seen_at: now,
            acknowledged_at: None,
        });
    }
    out
}

/// The fingerprints of the alerts that `certs` cause, which must stay open. An alert
/// names a subject, which other certificates can have too.
pub fn alert_fingerprints_of(tenant_id: Uuid, certs: &[StoredCertificate]) -> Vec<String> {
    if certs.is_empty() {
        return Vec::new();
    }
    let twin = reconstruct_twin("", certs, &[], &[]);
    let alerts = compute_alerts_for_twin(tenant_id, &twin);
    alerts.into_iter().map(|a| a.fingerprint).collect()
}

/// The services that serve a certificate after a scan, in which `served_by` did, of the
/// services it reached, `scanned`. Those it did not reach keep their `known` certificate.
/// The first is the one for `service_id`.
pub fn merge_service_links(served_by: &[Uuid], known: &[Uuid], scanned: &[Uuid]) -> Vec<Uuid> {
    let kept = known.iter().filter(|id| !scanned.contains(id));
    let mut links = Vec::with_capacity(served_by.len() + known.len());
    for id in served_by.iter().chain(kept) {
        if !links.contains(id) {
            links.push(*id);
        }
    }
    links
}

/// The part of `before` that `scan` looked at: the services it reached with the
/// certificates they served, any certificate it found again, and the certificate
/// that a newly found one replaced. Everything else was not scanned, so its
/// absence from `scan` says nothing.
fn scanned_part(before: &DigitalTwin, scan: &DigitalTwin) -> DigitalTwin {
    let labels: HashSet<&str> = scan
        .services
        .values()
        .map(|s| s.meta.label.as_str())
        .collect();
    let mut part = before.clone();
    part.services
        .retain(|_, s| labels.contains(s.meta.label.as_str()));

    let known: HashMap<CertificateIdentity<'_>, NodeId> = before
        .certificates
        .values()
        .map(|c| (c.identity(), c.meta.id))
        .collect();
    let mut covered: HashSet<NodeId> = before
        .certificates
        .values()
        .filter(|c| {
            // One that a service outside this scan serves too is still there.
            let services = c.all_service_ids();
            !services.is_empty() && services.iter().all(|id| part.services.contains_key(id))
        })
        .map(|c| c.meta.id)
        .collect();
    let scanned: HashSet<CertificateIdentity<'_>> =
        scan.certificates.values().map(|c| c.identity()).collect();
    // What a scanned service served before and this scan did not find again.
    let replaceable: Vec<&Certificate> = before
        .certificates
        .values()
        .filter(|old| covered.contains(&old.meta.id) && !scanned.contains(&old.identity()))
        .collect();
    for cert in scan.certificates.values() {
        // The service's own certificate was replaced, not another one that has
        // the same names.
        let replaces_served = replaceable
            .iter()
            .any(|old| old.subject == cert.subject && old.issuer == cert.issuer);
        let found = known.get(&cert.identity()).copied().or_else(|| {
            // Certificates that a service outside this scan serves are still there.
            before
                .certificates
                .values()
                .filter(|old| old.subject == cert.subject && old.issuer == cert.issuer)
                .filter(|old| cert.completes(old) || (old.service_id.is_none() && !replaces_served))
                .max_by_key(|old| (cert.completes(old), old.not_after, old.meta.id))
                .map(|old| old.meta.id)
        });
        covered.extend(found);
    }
    part.certificates.retain(|id, _| covered.contains(id));
    part
}

/// Derives the changes a scan revealed, limited to what the scan covered.
pub fn compute_change_events(
    tenant_id: Uuid,
    before: &DigitalTwin,
    after: &DigitalTwin,
) -> Vec<StoredChangeEvent> {
    let events = diff_twins(&scanned_part(before, after), after);
    events
        .into_iter()
        .map(|ev| {
            let node_label = after
                .certificates
                .get(&ev.node)
                .map(|c| c.subject.clone())
                .or_else(|| after.services.get(&ev.node).map(|s| s.meta.label.clone()))
                .or_else(|| {
                    before
                        .certificates
                        .get(&ev.node)
                        .map(|c| c.subject.clone())
                        .or_else(|| before.services.get(&ev.node).map(|s| s.meta.label.clone()))
                })
                .unwrap_or_else(|| ev.node.to_string());
            StoredChangeEvent {
                id: Uuid::new_v4(),
                tenant_id,
                kind: format!("{:?}", ev.kind),
                node_label,
                detail: ev.detail,
                observed_at: system_time_to_utc(ev.observed_at),
            }
        })
        .collect()
}

pub fn summarize_risk(certs: &[StoredCertificate]) -> StoredRiskSummary {
    let mut scores = Vec::new();
    let mut unscored = 0usize;
    for cert in certs {
        match cert.risk_score {
            Some(s) => scores.push(s),
            None => unscored += 1,
        }
    }
    let average_score = if scores.is_empty() {
        0.0
    } else {
        scores.iter().sum::<f32>() / scores.len() as f32
    };
    let max_score = scores.iter().copied().fold(0.0_f32, f32::max);
    let high_risk_count = scores
        .iter()
        .filter(|s| **s >= ROLLUP_HIGH_RISK_THRESHOLD)
        .count();
    StoredRiskSummary {
        certificates_scored: scores.len(),
        certificates_unscored: unscored,
        average_score,
        max_score,
        high_risk_count,
    }
}

/// Reconstructs an in-memory [`DigitalTwin`] from persisted rows so existing
/// `cip-dependency`, `cip-observatory`, `cip-risk`, `cip-policy`, and
/// `cip-simulate` engines work seamlessly against PostgreSQL-backed state.
pub fn reconstruct_twin(
    tenant_slug: &str,
    certs: &[StoredCertificate],
    services: &[StoredService],
    edges: &[StoredTrustEdge],
) -> DigitalTwin {
    let mut twin = DigitalTwin::new();

    let org = Organization {
        meta: NodeMeta::new(tenant_slug.to_string()),
    };
    let org_id = org.meta.id;
    let net = Network {
        meta: NodeMeta::new(format!("{tenant_slug}-network")),
        organization_id: org_id,
        cidr: None,
    };
    let net_id = net.meta.id;
    twin.organizations.insert(org_id, org);
    twin.networks.insert(net_id, net);

    let mut svc_uuid_to_node: HashMap<Uuid, NodeId> = HashMap::new();
    let mut svc_label_to_node: HashMap<String, NodeId> = HashMap::new();

    for svc in services {
        let sys = System {
            meta: NodeMeta::new(svc.host.clone()),
            network_id: net_id,
            hostname: Some(svc.host.clone()),
            addresses: Vec::new(),
        };
        let sys_id = sys.meta.id;
        let app = Application {
            meta: NodeMeta::new(svc.label.clone()),
            system_id: sys_id,
        };
        let app_id = app.meta.id;
        let mut meta = NodeMeta::new(svc.label.clone());
        meta.risk_score = svc.risk_score.map(RiskScore);
        meta.compliance = parts_to_compliance(svc.compliant, &svc.violations);
        let protocol = match svc.protocol.as_str() {
            "Tls" | "tls" => ServiceProtocol::Tls,
            "Ssh" | "ssh" => ServiceProtocol::Ssh,
            "Vpn" | "vpn" => ServiceProtocol::Vpn,
            "Api" | "api" => ServiceProtocol::Api,
            other => ServiceProtocol::Other(other.to_string()),
        };
        let service = Service {
            meta,
            application_id: app_id,
            port: svc.port.and_then(|p| u16::try_from(p).ok()),
            protocol,
            negotiated_protocol_version: svc.protocol_version.clone(),
            negotiated_cipher_suite: svc.cipher_suite.clone(),
            certificate_validation: svc
                .certificate_validation
                .as_deref()
                .and_then(text_to_validation),
        };
        let svc_node_id = service.meta.id;
        twin.systems.insert(sys_id, sys);
        twin.applications.insert(app_id, app);
        twin.services.insert(svc_node_id, service);
        svc_uuid_to_node.insert(svc.id, svc_node_id);
        svc_label_to_node.insert(svc.label.clone(), svc_node_id);
    }

    let mut algo_cache: HashMap<(String, bool), NodeId> = HashMap::new();
    let mut cert_uuid_to_node: HashMap<Uuid, NodeId> = HashMap::new();

    for cert in certs {
        let key_id = cert.key_algorithm.as_ref().map(|algo_name| {
            let algo_id = *algo_cache
                .entry((algo_name.clone(), cert.post_quantum))
                .or_insert_with(|| {
                    let algo = Algorithm {
                        meta: NodeMeta::new(algo_name.clone()),
                        family: AlgorithmFamily::Signature,
                        post_quantum: cert.post_quantum,
                    };
                    let id = algo.meta.id;
                    twin.algorithms.insert(id, algo);
                    id
                });
            let key = Key {
                meta: NodeMeta::new(format!("{algo_name} key")),
                algorithm_id: algo_id,
                size_bits: cert.key_bits.and_then(|b| u32::try_from(b).ok()),
            };
            let kid = key.meta.id;
            twin.keys.insert(kid, key);
            kid
        });

        let sig_algo_id = cert.signature_algorithm.as_ref().map(|sig_name| {
            *algo_cache
                .entry((sig_name.clone(), cert.post_quantum))
                .or_insert_with(|| {
                    let algo = Algorithm {
                        meta: NodeMeta::new(sig_name.clone()),
                        family: AlgorithmFamily::Signature,
                        post_quantum: cert.post_quantum,
                    };
                    let id = algo.meta.id;
                    twin.algorithms.insert(id, algo);
                    id
                })
        });

        let service_node_id = cert
            .service_id
            .and_then(|id| svc_uuid_to_node.get(&id).copied())
            .or_else(|| {
                cert.service_label
                    .as_ref()
                    .and_then(|lbl| svc_label_to_node.get(lbl).copied())
            });

        let additional_service_ids = cert
            .additional_service_ids
            .iter()
            .filter_map(|id| svc_uuid_to_node.get(id).copied())
            .collect();

        let mut meta = NodeMeta::new(cert.subject.clone());
        meta.risk_score = cert.risk_score.map(RiskScore);
        meta.compliance = parts_to_compliance(cert.compliant, &cert.violations);

        let c = Certificate {
            meta,
            service_id: service_node_id,
            subject: cert.subject.clone(),
            issuer: cert.issuer.clone(),
            not_before: utc_to_system_time(cert.not_before),
            not_after: utc_to_system_time(cert.not_after),
            key_id,
            signature_algorithm_id: sig_algo_id,
            x509: X509Details {
                fingerprint_sha256: cert.fingerprint_sha256.clone(),
                serial: cert.serial.clone(),
                subject_alt_names: cert.subject_alt_names.clone(),
                issuer_signature: cert
                    .issuer_signature
                    .as_deref()
                    .and_then(text_to_issuer_signature),
                revocation: cert
                    .revocation_status
                    .as_deref()
                    .and_then(text_to_revocation),
                is_ca: false,
                additional_service_ids,
                der: Vec::new(),
            },
        };
        let cid = c.meta.id;
        twin.certificates.insert(cid, c);
        cert_uuid_to_node.insert(cert.id, cid);
    }

    for edge in edges {
        if let (Some(&from), Some(&to)) = (
            cert_uuid_to_node.get(&edge.from_cert_id),
            cert_uuid_to_node.get(&edge.to_cert_id),
        ) {
            let kind = match edge.kind.as_str() {
                "Issues" => TrustKind::Issues,
                "Signs" => TrustKind::Signs,
                _ => TrustKind::Chains,
            };
            twin.trust_relationships
                .push(TrustRelationship { from, to, kind });
        }
    }

    twin
}

/// Builds a rich, realistic demo [`DigitalTwin`] for the read-only public demo tenant.
pub fn build_demo_twin() -> DigitalTwin {
    let mut twin = DigitalTwin::new();
    let now = SystemTime::now();
    let day = Duration::from_secs(24 * 60 * 60);

    let org = Organization {
        meta: NodeMeta::new("vanta-demo-corp"),
    };
    let org_id = org.meta.id;
    let net = Network {
        meta: NodeMeta::new("prod-edge-vpc"),
        organization_id: org_id,
        cidr: Some("10.24.0.0/16".to_string()),
    };
    let net_id = net.meta.id;
    twin.organizations.insert(org_id, org);
    twin.networks.insert(net_id, net);

    let mut add_algo = |label: &str, family: AlgorithmFamily, pq: bool| -> NodeId {
        let a = Algorithm {
            meta: NodeMeta::new(label),
            family,
            post_quantum: pq,
        };
        let id = a.meta.id;
        twin.algorithms.insert(id, a);
        id
    };

    let rsa_algo = add_algo("rsaEncryption", AlgorithmFamily::Signature, false);
    let ec_algo = add_algo("id-ecPublicKey", AlgorithmFamily::Signature, false);
    let ed_algo = add_algo("Ed25519", AlgorithmFamily::Signature, false);
    let pq_algo = add_algo("ML-DSA-65", AlgorithmFamily::Signature, true);
    let sha1_sig = add_algo("sha1WithRSAEncryption", AlgorithmFamily::Signature, false);
    let sha256_rsa_sig = add_algo("sha256WithRSAEncryption", AlgorithmFamily::Signature, false);
    let ecdsa_sig = add_algo("ecdsa-with-SHA256", AlgorithmFamily::Signature, false);

    let mut add_svc = |host: &str,
                       port: u16,
                       proto_ver: &str,
                       cipher: &str,
                       risk: f32,
                       violations: Vec<&str>|
     -> NodeId {
        let sys = System {
            meta: NodeMeta::new(host),
            network_id: net_id,
            hostname: Some(host.to_string()),
            addresses: Vec::new(),
        };
        let sys_id = sys.meta.id;
        let app = Application {
            meta: NodeMeta::new(format!("svc-{host}")),
            system_id: sys_id,
        };
        let app_id = app.meta.id;
        let mut meta = NodeMeta::new(format!("{host}:{port}"));
        meta.risk_score = Some(RiskScore(risk));
        meta.compliance = if violations.is_empty() {
            ComplianceStatus::Compliant
        } else {
            ComplianceStatus::NonCompliant(violations.into_iter().map(str::to_string).collect())
        };
        let svc = Service {
            meta,
            application_id: app_id,
            port: Some(port),
            protocol: ServiceProtocol::Tls,
            negotiated_protocol_version: Some(proto_ver.to_string()),
            negotiated_cipher_suite: Some(cipher.to_string()),
            certificate_validation: None,
        };
        let id = svc.meta.id;
        twin.systems.insert(sys_id, sys);
        twin.applications.insert(app_id, app);
        twin.services.insert(id, svc);
        id
    };

    let api_svc = add_svc(
        "api.vanta-demo.example",
        443,
        "TLSv1_3",
        "TLS13_AES_256_GCM_SHA384",
        0.0,
        vec![],
    );
    let auth_svc = add_svc(
        "auth.vanta-demo.example",
        443,
        "TLSv1_2",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        0.0,
        vec![],
    );
    let legacy_svc = add_svc(
        "legacy-vpn.vanta-demo.example",
        8443,
        "TLSv1_0",
        "TLS_RSA_WITH_RC4_128_SHA",
        100.0,
        vec![
            "negotiated protocol TLSv1_0 is below the policy minimum of TLSv1_2",
            "negotiated cipher suite TLS_RSA_WITH_RC4_128_SHA contains forbidden marker 'RC4'",
        ],
    );
    let partner_svc = add_svc(
        "partner-gw.vanta-demo.example",
        443,
        "TLSv1_2",
        "TLS_RSA_WITH_AES_128_GCM_SHA256",
        20.0,
        vec![],
    );

    let mut add_cert = |subject: &str,
                        issuer: &str,
                        svc: Option<NodeId>,
                        key_algo: NodeId,
                        bits: u32,
                        sig_algo: NodeId,
                        not_before: SystemTime,
                        not_after: SystemTime,
                        risk: f32,
                        violations: Vec<&str>|
     -> NodeId {
        let key = Key {
            meta: NodeMeta::new("key"),
            algorithm_id: key_algo,
            size_bits: Some(bits),
        };
        let key_id = key.meta.id;
        twin.keys.insert(key_id, key);

        let mut meta = NodeMeta::new(subject);
        meta.risk_score = Some(RiskScore(risk));
        meta.compliance = if violations.is_empty() {
            ComplianceStatus::Compliant
        } else {
            ComplianceStatus::NonCompliant(violations.into_iter().map(str::to_string).collect())
        };
        let cert = Certificate {
            meta,
            service_id: svc,
            subject: subject.to_string(),
            issuer: issuer.to_string(),
            not_before,
            not_after,
            key_id: Some(key_id),
            signature_algorithm_id: Some(sig_algo),
            x509: Default::default(),
        };
        let id = cert.meta.id;
        twin.certificates.insert(id, cert);
        id
    };

    let root_ca = add_cert(
        "CN=Vanta Demo Root CA, O=Vanta Demo",
        "CN=Vanta Demo Root CA, O=Vanta Demo",
        None,
        ec_algo,
        384,
        ecdsa_sig,
        now - day * 365,
        now + day * 365 * 5,
        0.0,
        vec![],
    );
    let inter_ca = add_cert(
        "CN=Vanta Demo Edge Intermediate, O=Vanta Demo",
        "CN=Vanta Demo Root CA, O=Vanta Demo",
        None,
        ec_algo,
        256,
        ecdsa_sig,
        now - day * 180,
        now + day * 365 * 2,
        0.0,
        vec![],
    );
    let api_leaf = add_cert(
        "CN=api.vanta-demo.example",
        "CN=Vanta Demo Edge Intermediate, O=Vanta Demo",
        Some(api_svc),
        ec_algo,
        256,
        ecdsa_sig,
        now - day * 30,
        now + day * 180,
        0.0,
        vec![],
    );
    let auth_leaf = add_cert(
        "CN=auth.vanta-demo.example",
        "CN=Vanta Demo Edge Intermediate, O=Vanta Demo",
        Some(auth_svc),
        ed_algo,
        256,
        ecdsa_sig,
        now - day * 20,
        now + day * 12,
        20.0,
        vec![],
    );
    let legacy_leaf = add_cert(
        "CN=legacy-vpn.vanta-demo.example, O=Legacy Corp",
        "CN=Legacy Corp Root CA",
        Some(legacy_svc),
        rsa_algo,
        1024,
        sha1_sig,
        now - day * 800,
        now - day * 30,
        100.0,
        vec![
            "certificate is expired",
            "1024-bit rsaEncryption key is below the policy minimum of 2048 bits",
            "signature algorithm sha1WithRSAEncryption uses forbidden marker 'sha1'",
        ],
    );
    let partner_leaf = add_cert(
        "CN=partner-gw.vanta-demo.example",
        "CN=Vanta Demo Edge Intermediate, O=Vanta Demo",
        Some(partner_svc),
        rsa_algo,
        2048,
        sha256_rsa_sig,
        now - day * 40,
        now + day * 18,
        20.0,
        vec![],
    );
    let _pqc_leaf = add_cert(
        "CN=pqc-pilot.vanta-demo.example",
        "CN=Vanta Demo Root CA, O=Vanta Demo",
        None,
        pq_algo,
        1952,
        pq_algo,
        now - day * 10,
        now + day * 300,
        0.0,
        vec![],
    );

    twin.trust_relationships.push(TrustRelationship {
        from: api_leaf,
        to: inter_ca,
        kind: TrustKind::Chains,
    });
    twin.trust_relationships.push(TrustRelationship {
        from: auth_leaf,
        to: inter_ca,
        kind: TrustKind::Chains,
    });
    twin.trust_relationships.push(TrustRelationship {
        from: partner_leaf,
        to: inter_ca,
        kind: TrustKind::Chains,
    });
    twin.trust_relationships.push(TrustRelationship {
        from: inter_ca,
        to: root_ca,
        kind: TrustKind::Chains,
    });
    let _ = legacy_leaf;

    twin
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_certificates_raise_one_alert_per_service() {
        let mut twin = build_demo_twin();
        let outcomes = [
            Some(CertificateValidation::Untrusted("UnknownIssuer".into())),
            Some(CertificateValidation::Trusted),
            None,
            None,
        ];
        let mut untrusted = String::new();
        for (service, outcome) in twin.services.values_mut().zip(outcomes) {
            if matches!(outcome, Some(CertificateValidation::Untrusted(_))) {
                untrusted = service.meta.label.clone();
            }
            service.certificate_validation = outcome;
        }
        let alerts: Vec<_> = compute_alerts_for_twin(Uuid::new_v4(), &twin)
            .into_iter()
            .filter(|a| a.source == "trust")
            .collect();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, "Warning");
        assert_eq!(alerts[0].subject_label, untrusted);
        assert!(alerts[0].message.contains("UnknownIssuer"));
    }

    #[test]
    fn expiry_alert_keeps_its_fingerprint_as_days_pass() {
        let twin = build_demo_twin();
        let mut cert = twin.certificates.into_values().next().unwrap();
        let fingerprint = |message: &str, cert: &Certificate| {
            let alert = Alert {
                severity: cip_alert::AlertSeverity::Warning,
                node: cert.meta.id,
                source: "predict",
                message: message.to_string(),
            };
            let detail = alert_detail(&alert, Some(cert));
            alert_fingerprint(alert.source, "Warning", &cert.subject, &detail)
        };
        let today = fingerprint("expires in 12 day(s)", &cert);
        assert_eq!(today, fingerprint("expires in 11 day(s)", &cert));

        cert.not_after += Duration::from_secs(90 * 24 * 60 * 60);
        assert_ne!(today, fingerprint("expires in 12 day(s)", &cert));
    }
}
