#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Multi-tenant persistence layer (`PostgreSQL` + `sqlx` migrations and
//! `MemoryStore` for offline tests/local development).

pub mod helpers;
pub mod memory;
pub mod models;
pub mod postgres;
pub mod trait_def;

use std::sync::Arc;

pub use memory::MemoryStore;
pub use models::*;
pub use postgres::PostgresStore;
pub use trait_def::{StorageError, TwinStore, OUTBOX_LEASE_SECS};

/// Opens a [`PostgresStore`] when `database_url` is provided (running embedded
/// migrations automatically), or falls back to an in-memory [`MemoryStore`].
pub async fn open_store(database_url: Option<&str>) -> Result<Arc<dyn TwinStore>, StorageError> {
    match database_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(url) => {
            let store = PostgresStore::connect(url).await?;
            Ok(Arc::new(store))
        }
        None => Ok(Arc::new(MemoryStore::new())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cip_core::{Algorithm, AlgorithmFamily, Certificate, Key, NodeMeta};
    use std::time::{Duration, SystemTime};
    use uuid::Uuid;

    fn sample_twin(subject: &str, bits: u32) -> cip_core::DigitalTwin {
        let mut twin = cip_core::DigitalTwin::new();
        let algo = Algorithm {
            meta: NodeMeta::new("rsaEncryption"),
            family: AlgorithmFamily::Signature,
            post_quantum: false,
        };
        let algo_id = algo.meta.id;
        let key = Key {
            meta: NodeMeta::new("RSA key"),
            algorithm_id: algo_id,
            size_bits: Some(bits),
        };
        let key_id = key.meta.id;
        let mut meta = NodeMeta::new(subject);
        meta.risk_score = Some(cip_core::RiskScore(if bits < 2048 { 80.0 } else { 10.0 }));
        let cert = Certificate {
            meta,
            service_id: None,
            subject: subject.to_string(),
            issuer: "CN=Root CA".to_string(),
            not_before: SystemTime::now() - Duration::from_secs(3600),
            not_after: SystemTime::now() + Duration::from_secs(86_400 * 10),
            key_id: Some(key_id),
            signature_algorithm_id: Some(algo_id),
            x509: Default::default(),
        };
        twin.algorithms.insert(algo_id, algo);
        twin.keys.insert(key_id, key);
        twin.certificates.insert(cert.meta.id, cert);
        twin
    }

    #[tokio::test]
    async fn memory_store_enforces_tenant_isolation_and_deduplication() {
        let store = MemoryStore::new();
        let t_a = store
            .create_tenant("acme", "Acme Corp", false)
            .await
            .unwrap();
        let t_b = store
            .create_tenant("beta", "Beta Inc", false)
            .await
            .unwrap();

        let twin_a = sample_twin("CN=acme.example", 1024);
        store.upsert_twin_snapshot(t_a.id, &twin_a).await.unwrap();
        store.upsert_twin_snapshot(t_a.id, &twin_a).await.unwrap();

        let certs_a = store
            .list_certificates(t_a.id, &CertFilter::default())
            .await
            .unwrap();
        let certs_b = store
            .list_certificates(t_b.id, &CertFilter::default())
            .await
            .unwrap();
        assert_eq!(certs_a.len(), 1);
        assert!(certs_b.is_empty());

        let alerts_a = store.list_alerts(t_a.id, None).await.unwrap();
        assert!(!alerts_a.is_empty());
        assert!(!store
            .acknowledge_alert(t_b.id, alerts_a[0].id)
            .await
            .unwrap());
        assert!(store
            .acknowledge_alert(t_a.id, alerts_a[0].id)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn demo_seeding_is_idempotent_and_load_twin_supports_blast_radius() {
        let store = MemoryStore::new();
        let demo = store.ensure_demo_tenant().await.unwrap();
        store.seed_demo_data(demo.id).await.unwrap();
        store.seed_demo_data(demo.id).await.unwrap();

        let certs = store
            .list_certificates(demo.id, &CertFilter::default())
            .await
            .unwrap();
        assert_eq!(certs.len(), 7);

        let loaded = store.load_twin(demo.id).await.unwrap();
        assert_eq!(loaded.certificates.len(), 7);
        assert_eq!(loaded.services.len(), 4);
    }

    /// Behaviour of accounts and alerts both stores must share.
    async fn check_sso_and_ack_contract(store: &dyn TwinStore) {
        let run = uuid::Uuid::new_v4();
        let mail = |name: &str| format!("{name}-{run}@corp.test");
        let conflict = |r: Result<User, StorageError>| matches!(r, Err(StorageError::Conflict(_)));
        let subject = |name: &str| format!("{name}-{run}");
        let sso = |issuer: &'static str, name: &'static str, email: &'static str| {
            let (subject, email) = (subject(name), mail(email));
            async move {
                store
                    .create_or_claim_sso_user(issuer, &subject, &email, "Name")
                    .await
            }
        };

        // New: account and identity are created together.
        let alice = sso("idp", "alice", "alice").await.unwrap();
        assert!(alice.password_hash.is_empty());
        let identity = store
            .find_oidc_identity("idp", &subject("alice"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(identity.user_id, alice.id);
        // The same address at the same provider is another person by now, or a repeat.
        assert!(conflict(sso("idp", "alice2", "alice").await));
        assert!(conflict(sso("idp", "alice", "other").await));
        assert!(store
            .find_user_by_email(&mail("other"))
            .await
            .unwrap()
            .is_none());
        // After a change of provider, the account can be claimed again.
        assert_eq!(sso("idp-2", "a", "alice").await.unwrap().id, alice.id);

        // Accounts that somebody can sign in to are not handed over.
        store
            .create_user(&mail("password"), "hash", "P")
            .await
            .unwrap();
        assert!(conflict(sso("idp", "password", "password").await));
        let passkey = store.create_user(&mail("passkey"), "", "K").await.unwrap();
        store
            .create_passkey(CreatePasskeyInput {
                user_id: passkey.id,
                credential_id: run.as_bytes().to_vec(),
                public_key_cose: vec![1],
                algorithm: -8,
                sign_count: 0,
                label: "Key".to_string(),
                transports: Vec::new(),
            })
            .await
            .unwrap();
        assert!(conflict(sso("idp", "passkey", "passkey").await));
        assert!(store
            .find_oidc_identity("idp", &subject("passkey"))
            .await
            .unwrap()
            .is_none());
        // An account that nobody can sign in to yet is.
        let unused = store.create_user(&mail("unused"), "", "U").await.unwrap();
        assert_eq!(sso("idp", "unused", "unused").await.unwrap().id, unused.id);

        // Acknowledging a resolved alert would silence the problem when it returns.
        let tenant = store
            .create_tenant(&format!("ack-{run}"), "Ack", false)
            .await
            .unwrap();
        let weak = sample_twin("CN=ack.example", 1024);
        let mut strong = sample_twin("CN=ack.example", 2048);
        for cert in strong.certificates.values_mut() {
            cert.not_after = SystemTime::now() + Duration::from_secs(86_400 * 365);
        }
        let first = store.upsert_twin_snapshot(tenant.id, &weak).await.unwrap();
        assert!(!first.emitted_alerts.is_empty());
        store
            .upsert_twin_snapshot(tenant.id, &strong)
            .await
            .unwrap();
        for alert in &first.emitted_alerts {
            assert!(matches!(
                store.acknowledge_alert(tenant.id, alert.id).await,
                Err(StorageError::Conflict(_))
            ));
        }
        assert!(!store
            .acknowledge_alert(tenant.id, uuid::Uuid::new_v4())
            .await
            .unwrap());
        let again = store.upsert_twin_snapshot(tenant.id, &weak).await.unwrap();
        assert_eq!(again.emitted_alerts.len(), first.emitted_alerts.len());
        assert!(again.alerts.iter().all(|a| a.status == "open"));
        for alert in &again.alerts {
            assert!(store.acknowledge_alert(tenant.id, alert.id).await.unwrap());
        }
    }

    /// Sessions end when they expire or are deleted, in both stores.
    async fn check_session_contract(store: &dyn TwinStore) {
        let run = uuid::Uuid::new_v4();
        let slug = format!("session-{run}");
        let tenant = store.create_tenant(&slug, "S", false).await.unwrap();
        let mail = |name: &str| format!("{name}-{run}@corp.test");
        let ann = store.create_user(&mail("ann"), "h", "A").await.unwrap();
        let bob = store.create_user(&mail("bob"), "h", "B").await.unwrap();
        let start = |user_id, name: &str, ttl_secs| {
            store.create_session(CreateSessionInput {
                secret_hash: format!("{name}-{run}"),
                user_id,
                tenant_id: tenant.id,
                auth_method: AuthMethod::Passkey,
                ttl_secs,
            })
        };
        let first = start(ann.id, "first", 60).await.unwrap();
        let found = store
            .find_session_by_secret_hash(&format!("first-{run}"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!((found.id, found.user_id), (first.id, ann.id));
        assert_eq!(found.tenant_id, tenant.id);
        assert_eq!(found.auth_method, AuthMethod::Passkey);

        let expired = start(ann.id, "expired", -1).await.unwrap();
        assert!(store.find_session(expired.id).await.unwrap().is_none());
        assert!(store
            .find_session_by_secret_hash(&format!("expired-{run}"))
            .await
            .unwrap()
            .is_none());

        assert!(store.delete_session(first.id).await.unwrap());
        assert!(!store.delete_session(first.id).await.unwrap());
        assert!(store.find_session(first.id).await.unwrap().is_none());

        let other = start(bob.id, "bob", 60).await.unwrap();
        start(ann.id, "second", 60).await.unwrap();
        start(ann.id, "third", 60).await.unwrap();
        assert_eq!(store.delete_sessions_for_user(ann.id).await.unwrap(), 2);
        assert!(store.find_session(other.id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn recovery_codes_are_single_use_and_replaced_per_user() {
        let store = MemoryStore::new();
        let ann = store.create_user("ann@r.test", "h", "A").await.unwrap();
        let bob = store.create_user("bob@r.test", "h", "B").await.unwrap();

        let empty = store.recovery_code_status(ann.id).await.unwrap();
        assert_eq!((empty.total, empty.remaining, empty.created_at), (0, 0, None));

        let hashes = vec!["hash-1".to_string(), "hash-2".to_string()];
        let created = store.replace_recovery_codes(ann.id, &hashes).await.unwrap();
        assert_eq!((created.total, created.remaining), (2, 2));
        assert!(created.created_at.is_some());

        // Isolated per user.
        assert!(!store.consume_recovery_code(bob.id, "hash-1").await.unwrap());
        // Single-use redemption.
        assert!(store.consume_recovery_code(ann.id, "hash-1").await.unwrap());
        assert!(!store.consume_recovery_code(ann.id, "hash-1").await.unwrap());

        let after_use = store.recovery_code_status(ann.id).await.unwrap();
        assert_eq!((after_use.total, after_use.remaining), (2, 1));

        // Replacement invalidates previously unused codes.
        let replacement = vec!["hash-3".to_string()];
        let replaced = store
            .replace_recovery_codes(ann.id, &replacement)
            .await
            .unwrap();
        assert_eq!((replaced.total, replaced.remaining), (1, 1));
        assert!(!store.consume_recovery_code(ann.id, "hash-2").await.unwrap());
        assert!(store.consume_recovery_code(ann.id, "hash-3").await.unwrap());
    }

    /// A login token and a passkey's count can each be used once, in both stores.
    async fn check_login_contract(store: &dyn TwinStore) {
        let now = chrono::Utc::now();
        let later = now + chrono::Duration::seconds(60);
        let id = |n: u8| [uuid::Uuid::new_v4().as_bytes().as_slice(), &[n]].concat();
        let (first, second, old) = (id(1), id(2), id(3));

        assert!(store.redeem_login(&first, later).await.unwrap());
        assert!(!store.redeem_login(&first, later).await.unwrap());
        // Its record may be gone, so an expired token is refused even if unused.
        let past = now - chrono::Duration::seconds(1);
        assert!(!store.redeem_login(&old, past).await.unwrap());
        let results = tokio::join!(
            store.redeem_login(&second, later),
            store.redeem_login(&second, later),
            store.redeem_login(&second, later),
            store.redeem_login(&second, later),
        );
        let results = [results.0, results.1, results.2, results.3];
        let redeemed = results.into_iter().filter(|r| *r.as_ref().unwrap()).count();
        assert_eq!(redeemed, 1);
        assert!(!store.redeem_login(&first, later).await.unwrap());

        let mail = format!("{}@corp.test", uuid::Uuid::new_v4());
        let user = store.create_user(&mail, "", "K").await.unwrap();
        let passkey = store
            .create_passkey(CreatePasskeyInput {
                user_id: user.id,
                credential_id: id(4),
                public_key_cose: vec![1],
                algorithm: -8,
                sign_count: 0,
                label: "Key".to_string(),
                transports: Vec::new(),
            })
            .await
            .unwrap();
        // Some authenticators do not count and always send 0.
        for (count, accepted) in [(0, true), (0, true), (5, true), (5, false), (4, false)] {
            let result = store.update_passkey_sign_count(passkey.id, count).await;
            assert_eq!(result.unwrap(), accepted, "{count}");
        }
        let (a, b) = tokio::join!(
            store.update_passkey_sign_count(passkey.id, 6),
            store.update_passkey_sign_count(passkey.id, 6),
        );
        assert_ne!(a.unwrap(), b.unwrap());
        let stored = store.list_passkeys_for_user(user.id).await.unwrap();
        assert_eq!(stored[0].sign_count, 6);
        let unknown = uuid::Uuid::new_v4();
        assert!(!store.update_passkey_sign_count(unknown, 1).await.unwrap());
    }

    #[tokio::test]
    async fn memory_store_finishes_a_login_once() {
        check_login_contract(&MemoryStore::new()).await;
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL pointing to PostgreSQL"]
    async fn postgres_store_finishes_a_login_once() {
        let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
        let store = PostgresStore::connect(&url).await.unwrap();
        check_login_contract(&store).await;

        // Records go once their token has expired, and not before.
        let (gone, kept) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        for (id, age) in [(gone, 120), (kept, 1)] {
            sqlx::query(
                "INSERT INTO redeemed_logins
                 VALUES ($1, NOW() - make_interval(secs => $2::double precision))",
            )
            .bind(id.as_bytes().as_slice())
            .bind(age)
            .execute(store.pool())
            .await
            .unwrap();
        }
        let later = chrono::Utc::now() + chrono::Duration::seconds(60);
        let new = uuid::Uuid::new_v4();
        assert!(store.redeem_login(new.as_bytes(), later).await.unwrap());
        for (id, expected) in [(gone, 0i64), (kept, 1)] {
            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM redeemed_logins WHERE token_id = $1")
                    .bind(id.as_bytes().as_slice())
                    .fetch_one(store.pool())
                    .await
                    .unwrap();
            assert_eq!(count, expected);
        }

        // Without a database, no login is accepted.
        store.pool().close().await;
        let fresh = uuid::Uuid::new_v4();
        assert!(store.redeem_login(fresh.as_bytes(), later).await.is_err());
    }

    #[tokio::test]
    async fn memory_store_ends_sessions() {
        check_session_contract(&MemoryStore::new()).await;
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL pointing to PostgreSQL"]
    async fn postgres_store_ends_sessions() {
        let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
        check_session_contract(&PostgresStore::connect(&url).await.unwrap()).await;
    }

    #[tokio::test]
    async fn memory_store_keeps_sso_accounts_apart_and_resolved_alerts_unacknowledged() {
        check_sso_and_ack_contract(&MemoryStore::new()).await;
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL pointing to PostgreSQL"]
    async fn postgres_store_keeps_sso_accounts_apart_and_resolved_alerts_unacknowledged() {
        let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
        check_sso_and_ack_contract(&PostgresStore::connect(&url).await.unwrap()).await;
    }

    /// Behaviour both stores must share.
    async fn check_store_contract(store: &dyn TwinStore) {
        let slug = format!("contract-{}", uuid::Uuid::new_v4());
        let tenant = store.create_tenant(&slug, "Contract", false).await.unwrap();
        let list = || async {
            store
                .list_certificates(tenant.id, &CertFilter::default())
                .await
                .unwrap()
        };
        let with_print = |twin: &mut cip_core::DigitalTwin, fingerprint: &str, days: u64| {
            for cert in twin.certificates.values_mut() {
                cert.not_before = SystemTime::UNIX_EPOCH;
                cert.not_after = SystemTime::UNIX_EPOCH + Duration::from_secs(days * 86_400);
                if !fingerprint.is_empty() {
                    cert.x509 = cip_core::X509Details {
                        fingerprint_sha256: Some(fingerprint.to_string()),
                        serial: Some(format!("0{days}")),
                        subject_alt_names: vec!["DNS:a.test".to_string()],
                        ..Default::default()
                    };
                }
            }
        };
        let kinds = |result: UpsertTwinResult| {
            let mut kinds: Vec<_> = result.change_events.into_iter().map(|e| e.kind).collect();
            kinds.sort();
            kinds
        };

        // A row from before fingerprints were stored is completed, not duplicated.
        let mut old = host_twin("a", "CN=CA");
        with_print(&mut old, "", 1);
        store.upsert_twin_snapshot(tenant.id, &old).await.unwrap();
        let before = list().await;
        assert_eq!(before.len(), 1);
        assert_eq!(before[0].fingerprint_sha256, None);
        let mut seen = host_twin("a", "CN=CA");
        with_print(&mut seen, "aa", 1);
        let result = store.upsert_twin_snapshot(tenant.id, &seen).await.unwrap();
        assert!(kinds(result).is_empty());
        let after = list().await;
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].id, before[0].id);
        assert_eq!(after[0].first_seen_at, before[0].first_seen_at);
        assert_eq!(after[0].fingerprint_sha256.as_deref(), Some("aa"));
        assert_eq!(after[0].serial.as_deref(), Some("01"));
        assert_eq!(after[0].subject_alt_names, ["DNS:a.test"]);
        let service = after[0].service_id;
        assert!(service.is_some());

        // A path scan knows no services, so it keeps the link to one.
        let mut file = sample_twin("CN=a", 2048);
        for cert in file.certificates.values_mut() {
            cert.issuer = "CN=CA".to_string();
        }
        with_print(&mut file, "aa", 1);
        let result = store.upsert_twin_snapshot(tenant.id, &file).await.unwrap();
        assert!(kinds(result).is_empty());
        let after = list().await;
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].service_id, service);
        assert_eq!(after[0].service_label.as_deref(), Some("a:443"));

        // Another certificate with the same names does not overwrite the first.
        with_print(&mut file, "bb", 2);
        let result = store.upsert_twin_snapshot(tenant.id, &file).await.unwrap();
        assert_eq!(kinds(result), ["CertificateIssued"]);
        let result = store.upsert_twin_snapshot(tenant.id, &file).await.unwrap();
        assert!(kinds(result).is_empty());
        let mut prints: Vec<_> = list()
            .await
            .into_iter()
            .map(|c| c.fingerprint_sha256)
            .collect();
        prints.sort();
        assert_eq!(prints, [Some("aa".to_string()), Some("bb".to_string())]);
        assert_eq!(
            store.load_twin(tenant.id).await.unwrap().certificates.len(),
            2
        );

        // Renewing the certificate a service serves moves the link to the new one.
        let mut renewed = host_twin("a", "CN=CA");
        with_print(&mut renewed, "cc", 3);
        let result = store
            .upsert_twin_snapshot(tenant.id, &renewed)
            .await
            .unwrap();
        assert_eq!(kinds(result), ["CertificateReplaced"]);
        let linked: Vec<_> = list()
            .await
            .into_iter()
            .filter(|c| c.service_id.is_some())
            .map(|c| c.fingerprint_sha256)
            .collect();
        assert_eq!(linked, [Some("cc".to_string())]);

        // Answers about a certificate last until a scan has a newer answer.
        use cip_core::RevocationStatus::{Good, Revoked, Unknown};
        let mut trust = |signature, revocation: Option<cip_core::RevocationStatus>| {
            for cert in renewed.certificates.values_mut() {
                cert.x509.issuer_signature = signature;
                cert.x509.revocation = revocation.clone();
            }
            renewed.clone()
        };
        let valid = Some(cip_core::IssuerSignature::Valid);
        for (twin, expected) in [
            (trust(None, Some(Unknown("x".into()))), (None, "unknown: x")),
            (trust(valid, Some(Good)), (Some("valid"), "good")),
            (trust(None, None), (Some("valid"), "good")),
            (
                trust(None, Some(Unknown("y".into()))),
                (Some("valid"), "good"),
            ),
            (
                trust(None, Some(Revoked("x (CertificateHold)".into()))),
                (Some("valid"), "revoked: x (CertificateHold)"),
            ),
            (trust(None, Some(Good)), (Some("valid"), "good")),
            (
                trust(None, Some(Revoked("z".into()))),
                (Some("valid"), "revoked: z"),
            ),
            // A replayed answer does not lift a revocation.
            (trust(None, Some(Good)), (Some("valid"), "revoked: z")),
        ] {
            store.upsert_twin_snapshot(tenant.id, &twin).await.unwrap();
            let certs = list().await;
            let cert = certs.iter().find(|c| c.service_id.is_some()).unwrap();
            assert_eq!(cert.issuer_signature.as_deref(), expected.0);
            assert_eq!(cert.revocation_status.as_deref(), Some(expected.1));
            assert!(cert.revocation_checked_at.is_some());
        }
        let loaded = store.load_twin(tenant.id).await.unwrap();
        assert!(loaded
            .certificates
            .values()
            .any(|c| c.x509.revocation == Some(Revoked("z".into()))));

        // The newest list of a source only moves forward, whoever comes first.
        let day = |n: i64| chrono::DateTime::from_timestamp(n * 86_400, 0).unwrap();
        let (one, other) = (format!("{slug}-1"), format!("{slug}-2"));
        for (source, seen, newest) in [
            (&one, 5, 5),
            (&one, 3, 5),
            (&one, 5, 5),
            (&one, 6, 6),
            (&other, 2, 2),
        ] {
            let result = store.record_crl(source, day(seen)).await.unwrap();
            assert_eq!(result, day(newest), "{source} {seen}");
        }
        let (a, b, c) = tokio::join!(
            store.record_crl(&other, day(7)),
            store.record_crl(&other, day(9)),
            store.record_crl(&other, day(8)),
        );
        assert!(a.unwrap() >= day(7) && b.unwrap() == day(9) && c.unwrap() >= day(8));
        assert_eq!(store.record_crl(&other, day(1)).await.unwrap(), day(9));

        // Pages follow the order of the whole list, and filters apply first.
        let all = list().await;
        let page = |limit, offset| Page {
            limit: Some(limit),
            offset,
        };
        let filter = CertFilter {
            query: Some(" cn=A ".to_string()),
            ..CertFilter::default()
        };
        for (limit, offset, expected) in [(2, 0, &all[..2]), (2, 2, &all[2..]), (2, 9, &[])] {
            let part = store
                .page_certificates(tenant.id, &filter, page(limit, offset))
                .await
                .unwrap();
            assert_eq!(part.total, 3);
            let ids: Vec<_> = part.items.iter().map(|c| c.id).collect();
            let expected: Vec<_> = expected.iter().map(|c| c.id).collect();
            assert_eq!(ids, expected);
        }
        let filter = CertFilter {
            high_risk_only: true,
            violations_only: true,
            expired_only: true,
            ..CertFilter::default()
        };
        let none = store
            .page_certificates(tenant.id, &filter, page(1, 0))
            .await
            .unwrap();
        assert_eq!((none.items.len(), none.total), (0, 0));

        for _ in 0..3 {
            store
                .create_scan_job(tenant.id, None, ScanJobKind::TlsTargets, vec![], None)
                .await
                .unwrap();
        }
        let jobs = store.page_scan_jobs(tenant.id, page(2, 2)).await.unwrap();
        assert_eq!((jobs.items.len(), jobs.total), (1, 3));
        assert_eq!(store.list_scan_jobs(tenant.id, 2).await.unwrap().len(), 2);
        let events = store
            .page_change_events(tenant.id, page(1, 0))
            .await
            .unwrap();
        assert_eq!((events.items.len(), events.total), (1, 4));
        // Ensure at least two active open alerts exist to verify alert paging.
        let mut second_host = host_twin("b", "CN=CA");
        with_print(&mut second_host, "dd", 4);
        store
            .upsert_twin_snapshot(tenant.id, &second_host)
            .await
            .unwrap();
        let alerts = store.list_alerts(tenant.id, Some("open")).await.unwrap();
        assert!(alerts.len() > 1);
        let part = store
            .page_alerts(tenant.id, Some("open"), page(1, 1))
            .await
            .unwrap();
        assert_eq!((part.items[0].id, part.total), (alerts[1].id, alerts.len()));
    }

    #[tokio::test]
    async fn memory_store_satisfies_the_contract() {
        check_store_contract(&MemoryStore::new()).await;
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL pointing to PostgreSQL"]
    async fn postgres_store_satisfies_the_contract() {
        let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
        check_store_contract(&PostgresStore::connect(&url).await.unwrap()).await;
    }

    async fn check_registration(store: &dyn TwinStore) {
        let suffix = Uuid::new_v4().simple().to_string();
        let slug = |name: &str| format!("{name}-{suffix}");
        let email = |name: &str| format!("{name}-{suffix}@example.com");
        let register = |s: String, e: String| async move {
            store
                .register_tenant(&s, "Name", &e, "hash", "Someone")
                .await
        };

        let (tenant, user) = register(slug("a"), email("A")).await.unwrap();
        assert_eq!(user.email, email("a"));
        let memberships = store.list_memberships_for_user(user.id).await.unwrap();
        assert_eq!(memberships.len(), 1);
        assert_eq!(
            (memberships[0].tenant_id, memberships[0].role),
            (tenant.id, Role::Admin)
        );

        // A used email leaves no tenant behind, and a used short name no user.
        let taken = register(slug("b"), email("a")).await;
        assert!(matches!(taken, Err(StorageError::Conflict(m)) if m.contains("user")));
        assert!(store
            .get_tenant_by_slug(&slug("b"))
            .await
            .unwrap()
            .is_none());
        let taken = register(slug("a"), email("b")).await;
        assert!(matches!(taken, Err(StorageError::Conflict(m)) if m.contains("tenant")));
        assert!(store
            .find_user_by_email(&email("b"))
            .await
            .unwrap()
            .is_none());

        // Of two at the same moment, one wins and the other leaves nothing.
        let (one, two) = tokio::join!(
            register(slug("c"), email("c")),
            register(slug("d"), email("c"))
        );
        assert!(one.is_ok() != two.is_ok());
        let loser = if one.is_ok() { slug("d") } else { slug("c") };
        assert!(store.get_tenant_by_slug(&loser).await.unwrap().is_none());
    }

    /// Several workers at once get each outbox entry once.
    async fn check_outbox_claims(store: &dyn TwinStore) {
        const EVERYTHING: usize = 100_000;
        let slug = format!("outbox-{}", Uuid::new_v4().simple());
        let tenant = store.create_tenant(&slug, "Outbox", false).await.unwrap();
        let hook = CreateWebhookInput {
            name: "SOC".to_string(),
            url: "https://example.com/hook".to_string(),
            min_severity: "Warning".to_string(),
            secret_hmac: "secret".to_string(),
        };
        store.create_webhook(tenant.id, hook).await.unwrap();
        let mut emitted = 0;
        for i in 0..5 {
            let weak = sample_twin(&format!("CN=host-{i}.example"), 1024);
            emitted += store
                .upsert_twin_snapshot(tenant.id, &weak)
                .await
                .unwrap()
                .emitted_alerts
                .len();
        }
        assert!(emitted >= 5);

        let mut alerts = Vec::new();
        let mut hooks = Vec::new();
        loop {
            let (a, b, c, d) = tokio::join!(
                store.claim_pending_alert_outbox(2),
                store.claim_pending_alert_outbox(2),
                store.claim_pending_webhook_outbox(2),
                store.claim_pending_webhook_outbox(2),
            );
            let (a, b, c, d) = (a.unwrap(), b.unwrap(), c.unwrap(), d.unwrap());
            if a.is_empty() && b.is_empty() && c.is_empty() && d.is_empty() {
                break;
            }
            // Others may be using the same database.
            alerts.extend(a.into_iter().chain(b).filter(|e| e.tenant_id == tenant.id));
            hooks.extend(c.into_iter().chain(d).filter(|e| e.tenant_id == tenant.id));
        }
        let distinct: std::collections::HashSet<_> = alerts.iter().map(|e| e.id).collect();
        assert_eq!((alerts.len(), distinct.len()), (emitted, emitted));
        let distinct: std::collections::HashSet<_> = hooks.iter().map(|e| e.id).collect();
        assert_eq!((hooks.len(), distinct.len()), (5, 5));
        assert_eq!(hooks[0].webhook_url, "https://example.com/hook");

        // What failed comes back when its time has come.
        store
            .mark_alert_outbox_retry(alerts[0].id, "no broker", 1)
            .await
            .unwrap();
        store
            .mark_webhook_outbox_retry(hooks[0].id, "503", 1)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let again = store.claim_pending_alert_outbox(EVERYTHING).await.unwrap();
        let again: Vec<_> = again.iter().filter(|e| e.tenant_id == tenant.id).collect();
        assert_eq!(
            (again.len(), again[0].id, again[0].attempts),
            (1, alerts[0].id, 1)
        );
        let again = store
            .claim_pending_webhook_outbox(EVERYTHING)
            .await
            .unwrap();
        let again: Vec<_> = again.iter().filter(|e| e.tenant_id == tenant.id).collect();
        assert_eq!(
            (again.len(), again[0].id, again[0].attempts),
            (1, hooks[0].id, 1)
        );
    }

    /// A service that got a certificate with another name has no alerts about the old one.
    async fn check_alerts_of_replaced_certificates(store: &dyn TwinStore) {
        // The scan of `host`, which serves a weak or a good certificate for `subject`.
        fn scan(host: &str, subject: &str, bits: u32) -> cip_core::DigitalTwin {
            let mut twin = sample_twin(subject, bits);
            let mut service = host_twin(host, "CN=ca")
                .services
                .into_values()
                .next()
                .unwrap();
            service.meta = NodeMeta::new(format!("{host}:443"));
            for cert in twin.certificates.values_mut() {
                cert.service_id = Some(service.meta.id);
                cert.not_after = SystemTime::now() + Duration::from_secs(86_400 * 300);
                cert.x509.fingerprint_sha256 = Some(format!("{host} {subject} {bits}"));
            }
            twin.services.insert(service.meta.id, service);
            twin
        }
        let slug = format!("replaced-{}", Uuid::new_v4().simple());
        let tenant = store.create_tenant(&slug, "Replaced", false).await.unwrap();
        let open = || async {
            let alerts = store.list_alerts(tenant.id, Some("open")).await.unwrap();
            let subjects = alerts.into_iter().map(|a| a.subject_label);
            subjects.collect::<std::collections::BTreeSet<_>>()
        };
        let scanned =
            |twin| async move { store.upsert_twin_snapshot(tenant.id, &twin).await.unwrap() };
        scanned(scan("one", "CN=old", 1024)).await;
        scanned(scan("two", "CN=shared", 1024)).await;
        scanned(scan("three", "CN=shared", 1024)).await;
        assert!(open().await.contains("CN=old") && open().await.contains("CN=shared"));

        scanned(scan("one", "CN=new", 4096)).await;
        assert!(!open().await.contains("CN=old"), "{:?}", open().await);
        // Another service still has a certificate of that name.
        scanned(scan("two", "CN=new", 4096)).await;
        assert!(open().await.contains("CN=shared"));
        scanned(scan("three", "CN=new", 4096)).await;
        assert!(!open().await.contains("CN=shared"));

        // A good certificate of one service says nothing about another service's weak one.
        scanned(scan("four", "CN=wild", 1024)).await;
        scanned(scan("five", "CN=wild", 4096)).await;
        assert!(open().await.contains("CN=wild"));
        let again = scanned(scan("four", "CN=wild", 1024)).await;
        assert!(again.emitted_alerts.is_empty(), "{again:?}");
        // The alert ends with its cause, although both still serve that name.
        scanned(scan("four", "CN=wild", 3072)).await;
        assert!(!open().await.contains("CN=wild"));

        // Services that serve the same certificate are all linked to it.
        let shared = |hosts: &[&str]| {
            let mut twin = scan(hosts[0], "CN=both", 1024);
            for host in &hosts[1..] {
                twin.services.extend(scan(host, "CN=both", 1024).services);
            }
            let mut services: Vec<_> = twin.services.keys().copied().collect();
            services.sort();
            for cert in twin.certificates.values_mut() {
                cert.x509.fingerprint_sha256 = Some("both".to_string());
                for id in &services {
                    cert.add_service_id(*id);
                }
            }
            twin
        };
        let served_by = || async {
            let twin = store.load_twin(tenant.id).await.unwrap();
            let mut certs = twin.certificates.values();
            let cert = certs.find(|c| c.subject == "CN=both").unwrap();
            let ids = cert.all_service_ids().into_iter();
            let mut labels: Vec<_> = ids
                .map(|id| twin.services[&id].meta.label.clone())
                .collect();
            labels.sort();
            labels
        };
        scanned(shared(&["six", "seven"])).await;
        assert_eq!(served_by().await, ["seven:443", "six:443"]);
        // Scans of one of them do not unlink the other.
        let result = scanned(shared(&["six"])).await;
        assert!(result.change_events.is_empty(), "{result:?}");
        assert_eq!(served_by().await, ["seven:443", "six:443"]);
        let result = scanned(scan("six", "CN=six", 4096)).await;
        let kinds: Vec<_> = result.change_events.iter().map(|e| &e.kind).collect();
        assert_eq!(kinds, ["CertificateIssued"]);
        assert_eq!(served_by().await, ["seven:443"]);
        assert!(open().await.contains("CN=both"));
        scanned(scan("seven", "CN=seven", 4096)).await;
        assert!(served_by().await.is_empty());
        assert!(!open().await.contains("CN=both"));
    }

    #[tokio::test]
    async fn memory_store_registers_claims_and_retires() {
        let store = MemoryStore::new();
        check_registration(&store).await;
        check_outbox_claims(&store).await;
        check_alerts_of_replaced_certificates(&store).await;
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL pointing to PostgreSQL"]
    async fn postgres_store_registers_claims_and_retires() {
        let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
        let store = PostgresStore::connect(&url).await.unwrap();
        check_registration(&store).await;
        check_outbox_claims(&store).await;
        check_alerts_of_replaced_certificates(&store).await;

        // An alert that cannot be read does not come back for ever.
        let tenant = store
            .create_tenant(&format!("bad-{}", Uuid::new_v4()), "Bad", false)
            .await
            .unwrap();
        let id = Uuid::new_v4();
        // Row-level security applies to these queries unless the role is a superuser.
        let bypass = || async {
            let mut tx = store.pool().begin().await.unwrap();
            sqlx::query("SELECT set_config('app.rls_bypass', 'on', true)")
                .execute(&mut *tx)
                .await
                .unwrap();
            tx
        };
        let mut tx = bypass().await;
        sqlx::query(
            "INSERT INTO alert_outbox (id, tenant_id, alert_id, payload) VALUES ($1, $2, $1, '{}')",
        )
        .bind(id)
        .bind(tenant.id)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let claimed = store.claim_pending_alert_outbox(100_000).await.unwrap();
        assert!(claimed.iter().all(|e| e.id != id));
        let mut tx = bypass().await;
        let status: String = sqlx::query_scalar("SELECT status FROM alert_outbox WHERE id = $1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(status, "dead_letter");
    }

    /// Scans of one tenant at the same time neither deadlock nor report a change twice.
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL pointing to PostgreSQL"]
    async fn postgres_scans_at_the_same_time_record_each_change_once() {
        let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
        let store = PostgresStore::connect(&url).await.unwrap();
        let slug = format!("parallel-{}", Uuid::new_v4().simple());
        let tenant = store.create_tenant(&slug, "Parallel", false).await.unwrap();
        // The same hosts in every scan, in another order.
        let merged = |shift: usize| {
            let mut twin = host_twin(&format!("h{}", shift % 6), "CN=ca");
            for i in 1..6 {
                let other = host_twin(&format!("h{}", (shift + i) % 6), "CN=ca");
                twin.services.extend(other.services);
                twin.certificates.extend(other.certificates);
                twin.keys.extend(other.keys);
                twin.algorithms.extend(other.algorithms);
            }
            twin
        };
        let mut scans = tokio::task::JoinSet::new();
        for shift in 0..12 {
            let (store, twin) = (store.clone(), merged(shift));
            scans.spawn(async move { store.upsert_twin_snapshot(tenant.id, &twin).await });
        }
        let (mut changes, mut emitted) = (0, 0);
        while let Some(result) = scans.join_next().await {
            let result = result.unwrap().unwrap();
            changes += result.change_events.len();
            emitted += result.emitted_alerts.len();
        }
        let once = MemoryStore::new();
        let alone = once.create_tenant("alone", "Alone", false).await.unwrap();
        let expected = once
            .upsert_twin_snapshot(alone.id, &merged(0))
            .await
            .unwrap();
        assert!(!expected.change_events.is_empty());
        assert_eq!(changes, expected.change_events.len());
        assert_eq!(emitted, expected.emitted_alerts.len());
    }

    /// What a TLS scan of `host` yields when it serves a certificate from `issuer`.
    fn host_twin(host: &str, issuer: &str) -> cip_core::DigitalTwin {
        let mut twin = sample_twin(&format!("CN={host}"), 2048);
        let service = cip_core::Service {
            meta: NodeMeta::new(format!("{host}:443")),
            application_id: NodeMeta::new("app").id,
            port: Some(443),
            protocol: cip_core::ServiceProtocol::Tls,
            negotiated_protocol_version: None,
            negotiated_cipher_suite: None,
            certificate_validation: None,
        };
        for cert in twin.certificates.values_mut() {
            cert.issuer = issuer.to_string();
            cert.not_after = SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000);
            cert.service_id = Some(service.meta.id);
        }
        twin.services.insert(service.meta.id, service);
        twin
    }

    #[tokio::test]
    async fn scans_only_report_changes_in_what_they_covered() {
        let store = MemoryStore::new();
        let tenant = store.create_tenant("diff", "Diff", false).await.unwrap();
        let mut scans = Vec::new();
        for (host, issuer) in [
            ("a", "CN=Old CA"),
            ("b", "CN=Old CA"),
            ("a", "CN=Old CA"),
            ("a", "CN=New CA"),
            ("a", "CN=New CA"),
        ] {
            let result = store
                .upsert_twin_snapshot(tenant.id, &host_twin(host, issuer))
                .await
                .unwrap();
            let mut kinds: Vec<_> = result.change_events.into_iter().map(|e| e.kind).collect();
            kinds.sort();
            scans.push(kinds);
        }
        // First sight of each host, then no change on a repeat scan.
        assert_eq!(scans[0], ["CertificateIssued", "ServiceAppeared"]);
        assert_eq!(scans[1], ["CertificateIssued", "ServiceAppeared"]);
        assert!(scans[2].is_empty(), "{:?}", scans[2]);
        // A replaced certificate is reported once (removals use ServiceRemoved).
        assert_eq!(scans[3], ["CertificateIssued", "ServiceRemoved"]);
        assert!(scans[4].is_empty(), "{:?}", scans[4]);
    }

    #[tokio::test]
    async fn certificate_validation_survives_storage() {
        use cip_core::CertificateValidation::{Trusted, Untrusted};
        let store = MemoryStore::new();
        let tenant = store.create_tenant("val", "Val", false).await.unwrap();
        let mut twin = helpers::build_demo_twin();
        let expected = [
            Some(Trusted),
            Some(Untrusted("invalid peer certificate: Expired".to_string())),
            None,
        ];
        for (svc, validation) in twin.services.values_mut().zip(expected.iter().cycle()) {
            svc.certificate_validation = validation.clone();
        }
        store.upsert_twin_snapshot(tenant.id, &twin).await.unwrap();
        let loaded = store.load_twin(tenant.id).await.unwrap();
        for svc in twin.services.values() {
            let stored = loaded
                .services
                .values()
                .find(|s| s.meta.label == svc.meta.label)
                .unwrap();
            assert_eq!(stored.certificate_validation, svc.certificate_validation);
        }
    }

    #[tokio::test]
    async fn schedules_claim_and_advance_next_run_at() {
        let store = MemoryStore::new();
        let tenant = store.create_tenant("ops", "Ops", false).await.unwrap();
        let sched = store
            .create_schedule(
                tenant.id,
                CreateScheduleInput {
                    name: "Edge".to_string(),
                    target_host: "example.com".to_string(),
                    target_port: 443,
                    interval_secs: 120,
                },
            )
            .await
            .unwrap();
        let claimed = store.claim_due_schedules(10).await.unwrap();
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].id, sched.id);

        // Immediately claiming again should return none since next_run_at moved forward.
        let claimed_again = store.claim_due_schedules(10).await.unwrap();
        assert!(claimed_again.is_empty());
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL pointing to PostgreSQL"]
    async fn postgres_migrations_and_roundtrip_work_against_live_db() {
        let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
        let store = PostgresStore::connect(&url).await.unwrap();
        store.health_check().await.unwrap();
        let demo = store.ensure_demo_tenant().await.unwrap();
        store.seed_demo_data(demo.id).await.unwrap();
        let certs = store
            .list_certificates(demo.id, &CertFilter::default())
            .await
            .unwrap();
        assert!(certs.len() >= 7);
    }

    #[tokio::test]
    async fn alert_lifecycle_emits_only_changes_resolves_fixed_and_preserves_ack_time() {
        let store = MemoryStore::new();
        let tenant = store.create_tenant("lc", "Lifecycle", false).await.unwrap();
        store
            .create_webhook(
                tenant.id,
                CreateWebhookInput {
                    name: "SOC".to_string(),
                    url: "https://example.com/hook".to_string(),
                    min_severity: "Warning".to_string(),
                    secret_hmac: "secret".to_string(),
                },
            )
            .await
            .unwrap();

        // First scan produces alerts and enqueues outbox rows.
        let weak = sample_twin("CN=svc.example", 1024);
        let first = store.upsert_twin_snapshot(tenant.id, &weak).await.unwrap();
        assert!(!first.emitted_alerts.is_empty());
        let first_alert_id = first.emitted_alerts[0].id;
        let pending_alerts = store.claim_pending_alert_outbox(50).await.unwrap();
        assert_eq!(pending_alerts.len(), first.emitted_alerts.len());
        let pending_hooks = store.claim_pending_webhook_outbox(50).await.unwrap();
        assert!(!pending_hooks.is_empty());
        for a in pending_alerts {
            store.mark_alert_outbox_delivered(a.id).await.unwrap();
        }
        for w in pending_hooks {
            store.mark_webhook_outbox_delivered(w.id).await.unwrap();
        }

        // Acknowledge and re-acknowledge: original acknowledged_at must be preserved.
        assert!(store
            .acknowledge_alert(tenant.id, first_alert_id)
            .await
            .unwrap());
        let first_ack = store
            .list_alerts(tenant.id, Some("acknowledged"))
            .await
            .unwrap()[0]
            .acknowledged_at
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(store
            .acknowledge_alert(tenant.id, first_alert_id)
            .await
            .unwrap());
        let second_ack = store
            .list_alerts(tenant.id, Some("acknowledged"))
            .await
            .unwrap()[0]
            .acknowledged_at
            .unwrap();
        assert_eq!(first_ack, second_ack);

        // Rescanning identical state emits no duplicate alerts and enqueues nothing new.
        let second = store.upsert_twin_snapshot(tenant.id, &weak).await.unwrap();
        assert!(second.emitted_alerts.is_empty());
        assert!(store
            .claim_pending_alert_outbox(50)
            .await
            .unwrap()
            .is_empty());

        // Fixing the certificate (strong key + long validity) resolves previous alerts.
        let mut strong = sample_twin("CN=svc.example", 2048);
        for cert in strong.certificates.values_mut() {
            cert.not_after = SystemTime::now() + Duration::from_secs(86_400 * 365);
        }
        let third = store
            .upsert_twin_snapshot(tenant.id, &strong)
            .await
            .unwrap();
        assert!(third.alerts.is_empty());
        let open_after = store.list_alerts(tenant.id, Some("open")).await.unwrap();
        let ack_after = store
            .list_alerts(tenant.id, Some("acknowledged"))
            .await
            .unwrap();
        let resolved_after = store
            .list_alerts(tenant.id, Some("resolved"))
            .await
            .unwrap();
        assert!(open_after.is_empty());
        assert!(ack_after.is_empty());
        assert!(!resolved_after.is_empty());
    }

    #[test]
    fn alert_fingerprint_ignores_severity_so_changes_update_in_place() {
        let warn = helpers::alert_fingerprint("predict", "Warning", "CN=a", "CN=ca expires at 100");
        let crit =
            helpers::alert_fingerprint("predict", "Critical", "CN=a", "CN=ca expires at 100");
        assert_eq!(warn, crit);
    }

    #[tokio::test]
    async fn stale_trust_edges_are_removed_on_rescan() {
        let store = MemoryStore::new();
        let tenant = store.create_tenant("edges", "Edges", false).await.unwrap();

        let mut twin = sample_twin("CN=leaf.example", 2048);
        let leaf_id = *twin.certificates.keys().next().unwrap();
        let ca_cert = Certificate {
            meta: NodeMeta::new("CN=CA-1"),
            service_id: None,
            subject: "CN=CA-1".to_string(),
            issuer: "CN=CA-1".to_string(),
            not_before: SystemTime::now() - Duration::from_secs(3600),
            not_after: SystemTime::now() + Duration::from_secs(86_400 * 365),
            key_id: None,
            signature_algorithm_id: None,
            x509: cip_core::X509Details {
                fingerprint_sha256: Some("ca1".to_string()),
                ..Default::default()
            },
        };
        let ca_id = ca_cert.meta.id;
        twin.certificates.insert(ca_id, ca_cert);
        twin.trust_relationships.push(cip_core::TrustRelationship {
            from: leaf_id,
            to: ca_id,
            kind: cip_core::TrustKind::Signs,
        });
        store.upsert_twin_snapshot(tenant.id, &twin).await.unwrap();
        assert_eq!(store.list_trust_edges(tenant.id).await.unwrap().len(), 1);

        // Rescan with the same leaf certificate and no trust relationship: stale edge removed.
        twin.trust_relationships.clear();
        store.upsert_twin_snapshot(tenant.id, &twin).await.unwrap();
        assert!(store.list_trust_edges(tenant.id).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn webhook_outbox_dead_letters_after_max_attempts() {
        let store = MemoryStore::new();
        let tenant = store.create_tenant("dlq", "DLQ", false).await.unwrap();
        store
            .create_webhook(
                tenant.id,
                CreateWebhookInput {
                    name: "Flaky".to_string(),
                    url: "https://example.com/hook".to_string(),
                    min_severity: "Warning".to_string(),
                    secret_hmac: "secret".to_string(),
                },
            )
            .await
            .unwrap();
        let weak = sample_twin("CN=flaky.example", 1024);
        store.upsert_twin_snapshot(tenant.id, &weak).await.unwrap();
        let pending = store.claim_pending_webhook_outbox(10).await.unwrap();
        let id = pending[0].id;
        let max_attempts = pending[0].max_attempts;
        for _ in 0..max_attempts {
            store
                .mark_webhook_outbox_retry(id, "503 Service Unavailable", 0)
                .await
                .unwrap();
        }
        assert!(store
            .claim_pending_webhook_outbox(10)
            .await
            .unwrap()
            .is_empty());
    }

    #[test]
    fn extract_host_from_label_preserves_ipv6() {
        assert_eq!(
            helpers::extract_host_from_label("[2001:db8::1]:8443"),
            "2001:db8::1"
        );
        assert_eq!(
            helpers::extract_host_from_label("2001:db8::1"),
            "2001:db8::1"
        );
        assert_eq!(
            helpers::extract_host_from_label("example.com:8443"),
            "example.com"
        );
        assert_eq!(
            helpers::extract_host_from_label("example.com"),
            "example.com"
        );
    }
}
