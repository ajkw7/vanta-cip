#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Dual-backend [`ScanQueue`] + [`AlertBroker`] supporting NATS JetStream
//! (`nats://...`), Valkey / Redis Streams (`valkey://...` / `redis://...`),
//! and in-memory Tokio channels (`memory://` or unset). Without a broker, a
//! configured PostgreSQL database keeps the scan jobs.

pub mod memory;
#[cfg(feature = "nats")]
pub mod nats;
#[cfg(feature = "postgres")]
pub mod postgres;
pub mod types;
#[cfg(feature = "valkey")]
pub mod valkey;

use std::sync::Arc;

use async_trait::async_trait;
use uuid::Uuid;

pub use memory::MemoryQueue;
pub use types::*;

#[async_trait]
pub trait ScanQueue: Send + Sync {
    fn backend_name(&self) -> &'static str;
    async fn enqueue(&self, job: &ScanJobMessage) -> Result<(), QueueError>;
    async fn subscribe(&self, group: &str, consumer: &str) -> Result<DeliveryStream, QueueError>;
    async fn health_check(&self) -> Result<(), QueueError>;
}

#[async_trait]
pub trait AlertBroker: Send + Sync {
    fn backend_name(&self) -> &'static str;
    async fn publish(&self, event: &AlertEvent) -> Result<(), QueueError>;
    async fn subscribe(&self, tenant_id: Option<Uuid>) -> Result<AlertStream, QueueError>;
}

/// Paired handles to the active queue and alert broker.
#[derive(Clone)]
pub struct QueueHandle {
    pub scans: Arc<dyn ScanQueue>,
    pub alerts: Arc<dyn AlertBroker>,
}

/// Connects to the broker at `queue_url`. Without one, keeps scan jobs in the
/// PostgreSQL database at `database_url`, which must be migrated already, or in
/// memory when there is no database either.
pub async fn connect_queue_or_database(
    queue_url: Option<&str>,
    database_url: Option<&str>,
) -> Result<QueueHandle, QueueError> {
    let is_set = |url: &&str| !url.trim().is_empty();
    #[cfg(feature = "postgres")]
    if let (None, Some(url)) = (queue_url.filter(is_set), database_url.filter(is_set)) {
        let q = Arc::new(postgres::PostgresQueue::connect(url.trim()).await?);
        return Ok(QueueHandle {
            scans: q.clone(),
            alerts: q,
        });
    }
    connect_queue(queue_url).await
}

/// Connects to the configured queue backend based on URL scheme:
/// - `nats://...` -> NATS JetStream (`nats` feature)
/// - `valkey://...`, `valkeys://...`, `redis://...`, `rediss://...` -> Valkey (`valkey` feature)
/// - `memory://` or `None` -> In-memory Tokio channels
pub async fn connect_queue(url: Option<&str>) -> Result<QueueHandle, QueueError> {
    let trimmed = url.map(str::trim).filter(|s| !s.is_empty());
    match trimmed {
        None => {
            let mem = Arc::new(MemoryQueue::new());
            Ok(QueueHandle {
                scans: mem.clone(),
                alerts: mem,
            })
        }
        Some(u) if u.starts_with("memory://") => {
            let mem = Arc::new(MemoryQueue::new());
            Ok(QueueHandle {
                scans: mem.clone(),
                alerts: mem,
            })
        }
        #[cfg(feature = "nats")]
        Some(u) if u.starts_with("nats://") || u.starts_with("tls://") => {
            let q = Arc::new(nats::NatsQueue::connect(u).await?);
            Ok(QueueHandle {
                scans: q.clone(),
                alerts: q,
            })
        }
        #[cfg(feature = "valkey")]
        Some(u)
            if u.starts_with("valkey://")
                || u.starts_with("valkeys://")
                || u.starts_with("redis://")
                || u.starts_with("rediss://") =>
        {
            let q = Arc::new(valkey::ValkeyQueue::connect(u).await?);
            Ok(QueueHandle {
                scans: q.clone(),
                alerts: q,
            })
        }
        Some(other) => Err(QueueError::UnsupportedBackend(other.to_string())),
    }
}
