use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::StreamExt;
use tokio::sync::{broadcast, mpsc, Mutex};
use uuid::Uuid;

use crate::types::{
    AlertEvent, AlertStream, DeliveryStream, QueueDelivery, QueueError, ScanJobMessage,
};
use crate::{AlertBroker, ScanQueue};

/// In-memory [`ScanQueue`] + [`AlertBroker`] for offline tests and zero-broker dev.
pub struct MemoryQueue {
    tx: mpsc::UnboundedSender<ScanJobMessage>,
    rx: Arc<Mutex<mpsc::UnboundedReceiver<ScanJobMessage>>>,
    alerts: broadcast::Sender<AlertEvent>,
}

impl Default for MemoryQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryQueue {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let (alerts, _) = broadcast::channel(512);
        Self {
            tx,
            rx: Arc::new(Mutex::new(rx)),
            alerts,
        }
    }
}

#[async_trait]
impl ScanQueue for MemoryQueue {
    fn backend_name(&self) -> &'static str {
        "memory"
    }

    async fn enqueue(&self, job: &ScanJobMessage) -> Result<(), QueueError> {
        self.tx
            .send(job.clone())
            .map_err(|e| QueueError::Publish(e.to_string()))
    }

    async fn subscribe(&self, _group: &str, _consumer: &str) -> Result<DeliveryStream, QueueError> {
        let rx = Arc::clone(&self.rx);
        let tx = self.tx.clone();
        let stream = futures_util::stream::unfold((rx, tx), |(rx, tx)| async move {
            let maybe_job = {
                let mut guard = rx.lock().await;
                guard.recv().await
            };
            let job = maybe_job?;
            let tx_retry = tx.clone();
            let job_retry = job.clone();
            let delivery = QueueDelivery::new(
                job,
                Box::new(|| Box::pin(async { Ok(()) })),
                Box::new(move |delay: Option<Duration>| {
                    Box::pin(async move {
                        if let Some(d) = delay {
                            tokio::time::sleep(d).await;
                        }
                        let mut next = job_retry;
                        next.attempt += 1;
                        if next.attempt < 5 {
                            let _ = tx_retry.send(next);
                        }
                        Ok(())
                    })
                }),
            );
            Some((Ok(delivery), (rx, tx)))
        });
        Ok(Box::pin(stream))
    }

    async fn health_check(&self) -> Result<(), QueueError> {
        Ok(())
    }
}

#[async_trait]
impl AlertBroker for MemoryQueue {
    fn backend_name(&self) -> &'static str {
        "memory"
    }

    async fn publish(&self, event: &AlertEvent) -> Result<(), QueueError> {
        let _ = self.alerts.send(event.clone());
        Ok(())
    }

    async fn subscribe(&self, tenant_id: Option<Uuid>) -> Result<AlertStream, QueueError> {
        let rx = self.alerts.subscribe();
        let stream = futures_util::stream::unfold(rx, move |mut rx| async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        if tenant_id.is_none_or(|t| ev.tenant_id == t) {
                            return Some((Ok(ev), rx));
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        });
        Ok(Box::pin(stream.boxed()))
    }
}
