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
pub use trait_def::{StorageError, TwinStore};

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
}
