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

#[tokio::test]
#[ignore = "requires TEST_VALKEY_URL pointing to Valkey/Redis"]
async fn valkey_queue_satisfies_contract() {
    let url = std::env::var("TEST_VALKEY_URL").expect("TEST_VALKEY_URL must be set");
    let handle = connect_queue(Some(&url)).await.unwrap();
    run_contract(handle, "valkey").await;
}
