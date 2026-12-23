#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::time::Duration;

use cip_queue::{connect_queue, AlertEvent, QueueHandle, ScanJobMessage};
use futures_util::StreamExt;
use uuid::Uuid;

async fn run_contract(handle: QueueHandle, expected_backend: &str) {
    assert_eq!(handle.scans.backend_name(), expected_backend);
    assert_eq!(handle.alerts.backend_name(), expected_backend);
    handle.scans.health_check().await.unwrap();

    let tenant_id = Uuid::new_v4();
    let job_id = Uuid::new_v4();
    let group = format!("test-group-{}", Uuid::new_v4().simple());

    // Subscribe to alerts before publishing.
    let mut alert_stream = handle.alerts.subscribe(Some(tenant_id)).await.unwrap();
    let mut delivery_stream = handle.scans.subscribe(&group, "worker-1").await.unwrap();

    let job = ScanJobMessage {
        job_id,
        tenant_id,
        schedule_id: None,
        kind: "tls_targets".to_string(),
        targets: vec!["example.com:443".to_string()],
        paths: Vec::new(),
        traceparent: Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string()),
        attempt: 0,
    };
    handle.scans.enqueue(&job).await.unwrap();

    let delivery = tokio::time::timeout(Duration::from_secs(5), delivery_stream.next())
        .await
        .expect("timed out waiting for scan job delivery")
        .expect("stream ended")
        .expect("delivery error");
    assert_eq!(delivery.job.job_id, job_id);
    assert_eq!(delivery.job.tenant_id, tenant_id);
    assert_eq!(delivery.job.traceparent, job.traceparent);
    delivery.ack().await.unwrap();

    let alert = AlertEvent {
        id: Uuid::new_v4(),
        tenant_id,
        severity: "Critical".to_string(),
        source: "risk".to_string(),
        subject_label: "CN=example.com".to_string(),
        message: "test alert".to_string(),
        observed_at: 1_700_000_000,
        traceparent: job.traceparent,
    };
    handle.alerts.publish(&alert).await.unwrap();

    let received_alert = tokio::time::timeout(Duration::from_secs(5), alert_stream.next())
        .await
        .expect("timed out waiting for alert event")
        .expect("alert stream ended")
        .expect("alert decode error");
    assert_eq!(received_alert.id, alert.id);
    assert_eq!(received_alert.message, "test alert");
}

#[tokio::test]
async fn memory_queue_satisfies_contract() {
    let handle = connect_queue(Some("memory://")).await.unwrap();
    run_contract(handle, "memory").await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to PostgreSQL"]
async fn postgres_queue_keeps_jobs_until_they_are_done() {
    use cip_queue::connect_queue_or_database;
    use cip_storage::{PostgresStore, ScanJobKind, TwinStore};
    let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let store = PostgresStore::connect(&url).await.unwrap();
    let tenant = store
        .create_tenant(&format!("queue-{}", Uuid::new_v4()), "Queue", false)
        .await
        .unwrap();
    let record = store
        .create_scan_job(tenant.id, None, ScanJobKind::TlsTargets, Vec::new(), None)
        .await
        .unwrap();
    let job = ScanJobMessage {
        job_id: record.id,
        tenant_id: tenant.id,
        schedule_id: None,
        kind: record.kind,
        targets: vec!["example.com:443".to_string()],
        paths: Vec::new(),
        traceparent: None,
        attempt: 0,
    };
    let connect = || async {
        connect_queue_or_database(Some(""), Some(&url))
            .await
            .unwrap()
    };
    let wait = Duration::from_secs(3);

    let first = connect().await;
    assert_eq!(first.scans.backend_name(), "postgres");
    first.scans.health_check().await.unwrap();
    first.scans.enqueue(&job).await.unwrap();
    drop(first);

    // The job survives a restart, and only one worker gets it.
    let second = connect().await;
    let mut deliveries = second.scans.subscribe("g", "a").await.unwrap();
    let mut others = second.scans.subscribe("g", "b").await.unwrap();
    for attempt in 0..5 {
        let delivery = tokio::time::timeout(Duration::from_secs(10), deliveries.next())
            .await
            .expect("timed out waiting for the job")
            .unwrap()
            .unwrap();
        assert_eq!(delivery.job.job_id, record.id);
        assert_eq!(delivery.job.targets, job.targets);
        assert_eq!(delivery.job.attempt, attempt);
        let keepalive = delivery.keepalive.clone().unwrap();
        keepalive().await.unwrap();
        assert!(tokio::time::timeout(wait, others.next()).await.is_err());
        delivery.nack(None).await.unwrap();
        if attempt == 4 {
            assert!(keepalive().await.is_err(), "the lease has ended");
        }
    }
    assert!(tokio::time::timeout(wait, deliveries.next()).await.is_err());

    // A finished job is gone, and a worker that died does not keep its job.
    second.scans.enqueue(&job).await.unwrap();
    deliveries
        .next()
        .await
        .unwrap()
        .unwrap()
        .ack()
        .await
        .unwrap();
    assert!(tokio::time::timeout(wait, deliveries.next()).await.is_err());
    store.mark_job_running(record.id).await.unwrap();
    second.scans.enqueue(&job).await.unwrap();
    sqlx::query("UPDATE scan_queue SET deliveries = 5 WHERE job_id = $1")
        .bind(record.id)
        .execute(store.pool())
        .await
        .unwrap();
    assert!(tokio::time::timeout(wait, deliveries.next()).await.is_err());
    let failed = store.get_scan_job(tenant.id, record.id).await.unwrap();
    assert_eq!(failed.unwrap().status, "failed");
}

#[tokio::test]
#[ignore = "requires TEST_NATS_URL pointing to NATS JetStream"]
async fn nats_queue_satisfies_contract() {
    let url = std::env::var("TEST_NATS_URL").expect("TEST_NATS_URL must be set");
    let suffix = Uuid::new_v4().simple().to_string();
    let q = std::sync::Arc::new(
        cip_queue::nats::NatsQueue::connect_with_stream(
            &url,
            &format!("CIP_SCANS_TEST_{suffix}"),
            &format!("cip_test.scans.{suffix}"),
        )
        .await
        .unwrap(),
    );
    let handle = QueueHandle {
        scans: q.clone(),
        alerts: q,
    };
    run_contract(handle, "nats").await;
}

/// Workers that die with a job must not leave it "running" for ever.
#[tokio::test]
#[ignore = "requires TEST_NATS_URL pointing to NATS JetStream"]
async fn nats_queue_reports_a_job_that_always_crashes() {
    use async_nats::jetstream::{self, consumer::pull};
    use cip_queue::{nats::NatsQueue, QueueError, ScanQueue};
    let url = std::env::var("TEST_NATS_URL").expect("TEST_NATS_URL must be set");
    let suffix = Uuid::new_v4().simple().to_string();
    let stream = format!("CIP_SCANS_TEST_{suffix}");
    let q = NatsQueue::connect_with_stream(&url, &stream, &format!("cip_test.scans.{suffix}"))
        .await
        .unwrap()
        .with_ack_wait(Duration::from_millis(300));

    // The consumer of an older version, which stopped at five deliveries.
    let js = jetstream::new(async_nats::connect(&url).await.unwrap());
    let old = pull::Config {
        durable_name: Some("workers".to_string()),
        ack_wait: Duration::from_secs(60),
        max_deliver: 5,
        ..Default::default()
    };
    js.get_stream(&stream)
        .await
        .unwrap()
        .create_consumer(old)
        .await
        .unwrap();

    let job = ScanJobMessage {
        job_id: Uuid::new_v4(),
        tenant_id: Uuid::new_v4(),
        schedule_id: None,
        kind: "tls_targets".to_string(),
        targets: Vec::new(),
        paths: Vec::new(),
        traceparent: None,
        attempt: 0,
    };
    q.enqueue(&job).await.unwrap();
    let mut deliveries = q.subscribe("workers", "w").await.unwrap();
    for attempt in 0..5 {
        let delivery = tokio::time::timeout(Duration::from_secs(10), deliveries.next())
            .await
            .expect("timed out")
            .unwrap()
            .unwrap();
        assert_eq!(
            (delivery.job.job_id, delivery.job.attempt),
            (job.job_id, attempt)
        );
        // Neither ack nor nack, as after a crash.
        drop(delivery);
    }
    let last = tokio::time::timeout(Duration::from_secs(10), deliveries.next()).await;
    let error = last
        .expect("the job was given up without a word")
        .unwrap()
        .err()
        .unwrap();
    assert!(matches!(error, QueueError::Exhausted { job_id, .. } if job_id == job.job_id));
    // It is gone from the queue.
    assert!(
        tokio::time::timeout(Duration::from_secs(1), deliveries.next())
            .await
            .is_err()
    );
    js.delete_stream(&stream).await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_VALKEY_URL pointing to Valkey/Redis"]
async fn valkey_queue_satisfies_contract() {
    let url = std::env::var("TEST_VALKEY_URL").expect("TEST_VALKEY_URL must be set");
    let handle = connect_queue(Some(&url)).await.unwrap();
    run_contract(handle, "valkey").await;
    // Not a test of its own, because it would disturb this one.
    valkey_goes_on_after_its_connections_are_closed(&url).await;
}

/// The server closes every connection, as it does when it restarts.
async fn valkey_goes_on_after_its_connections_are_closed(url: &str) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let handle = connect_queue(Some(url)).await.unwrap();
    let group = format!("test-group-{}", Uuid::new_v4().simple());
    let mut deliveries = handle.scans.subscribe(&group, "w").await.unwrap();
    let tenant_id = Uuid::new_v4();
    let mut alerts = handle.alerts.subscribe(Some(tenant_id)).await.unwrap();

    for _ in 0..2 {
        let address = url.split("//").nth(1).unwrap().trim_end_matches('/');
        let mut admin = tokio::net::TcpStream::connect(address).await.unwrap();
        for kind in ["normal", "pubsub"] {
            let kill = format!("CLIENT KILL TYPE {kind} SKIPME yes\r\n");
            admin.write_all(kill.as_bytes()).await.unwrap();
            assert!(admin.read(&mut [0u8; 64]).await.unwrap() > 0);
        }
        let job = ScanJobMessage {
            job_id: Uuid::new_v4(),
            tenant_id,
            schedule_id: None,
            kind: "tls_targets".to_string(),
            targets: Vec::new(),
            paths: Vec::new(),
            traceparent: None,
            attempt: 0,
        };
        handle.scans.enqueue(&job).await.unwrap();
        let arrives = async {
            loop {
                if let Ok(delivery) = deliveries.next().await.unwrap() {
                    if delivery.job.job_id == job.job_id {
                        break delivery;
                    }
                }
            }
        };
        let delivery = tokio::time::timeout(Duration::from_secs(20), arrives).await;
        delivery.unwrap().ack().await.unwrap();

        // Pub/Sub keeps nothing, so repeat this until the subscription is back.
        let alert = AlertEvent {
            id: Uuid::new_v4(),
            tenant_id,
            severity: "Info".to_string(),
            source: "risk".to_string(),
            subject_label: String::new(),
            message: String::new(),
            observed_at: 0,
            traceparent: None,
        };
        let start = std::time::Instant::now();
        loop {
            handle.alerts.publish(&alert).await.unwrap();
            let next = tokio::time::timeout(Duration::from_millis(200), alerts.next());
            if let Ok(Some(Ok(received))) = next.await {
                if received.id == alert.id {
                    break;
                }
            }
            assert!(start.elapsed() < Duration::from_secs(20), "no alerts");
        }
    }
}
