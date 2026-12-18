use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use cip_alert::{alerts_from_compliance, alerts_from_forecasts, alerts_from_risk, AlertEngine};
use cip_core::{
    Algorithm, AlgorithmFamily, Application, Certificate, ComplianceStatus, DigitalTwin, Key,
    Network, NodeId, NodeMeta, Organization, RiskScore, Service, ServiceProtocol, System,
    TrustKind, TrustRelationship,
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

pub fn alert_fingerprint(source: &str, severity: &str, subject: &str, message: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(source.as_bytes());
    hasher.update(b":");
    hasher.update(severity.as_bytes());
    hasher.update(b":");
    hasher.update(subject.as_bytes());
    hasher.update(b":");
    hasher.update(message.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn compute_alerts_for_twin(tenant_id: Uuid, twin: &DigitalTwin) -> Vec<StoredAlert> {
    let forecasts = CertExpiryPredictor::new(EXPIRY_LOOKAHEAD).predict(twin);
    let mut engine = AlertEngine::new();
    engine.ingest(alerts_from_forecasts(&forecasts));
    engine.ingest(alerts_from_risk(twin, HIGH_RISK_THRESHOLD));
    engine.ingest(alerts_from_compliance(twin));

    let now = Utc::now();
    let mut out = Vec::new();
    for alert in engine.into_sorted() {
        let severity = format!("{:?}", alert.severity);
        let subject_label = twin
            .certificates
            .get(&alert.node)
            .map(|c| c.subject.clone())
            .or_else(|| twin.services.get(&alert.node).map(|s| s.meta.label.clone()))
            .unwrap_or_else(|| "unknown".to_string());
        let fp = alert_fingerprint(alert.source, &severity, &subject_label, &alert.message);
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

pub fn compute_change_events(
    tenant_id: Uuid,
    before: &DigitalTwin,
    after: &DigitalTwin,
) -> Vec<StoredChangeEvent> {
    let events = diff_twins(before, after);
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
