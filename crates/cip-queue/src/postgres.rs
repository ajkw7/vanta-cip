use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::memory::MemoryQueue;
use crate::types::{
    AlertEvent, AlertStream, DeliveryStream, QueueDelivery, QueueError, ScanJobMessage,
};
use crate::{AlertBroker, ScanQueue};

/// How long a taken job stays hidden without a keepalive, as with the brokers.
const LEASE_SECS: f64 = 60.0;
const MAX_DELIVERIES: i32 = 5;
const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// [`ScanQueue`] in the `scan_queue` table, which `cip-storage` creates. Alerts
/// are not stored: they reach subscribers in this process only.
pub struct PostgresQueue {
    pool: PgPool,
    alerts: MemoryQueue,
}

impl PostgresQueue {
    pub async fn connect(database_url: &str) -> Result<Self, QueueError> {
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(database_url)
            .await
            .map_err(|e| QueueError::Connection(e.to_string()))?;
        Ok(Self {
            pool,
            alerts: MemoryQueue::new(),
        })
    }
}

/// Takes the oldest free job, if any, and hides it for [`LEASE_SECS`].
async fn take_job(pool: &PgPool) -> Result<Option<QueueDelivery>, QueueError> {
    fail_abandoned_jobs(pool).await.map_err(subscribe_error)?;
    let row = sqlx::query(
        r#"
        UPDATE scan_queue
        SET deliveries = deliveries + 1, available_at = NOW() + make_interval(secs => $1)
        WHERE job_id = (
            SELECT job_id FROM scan_queue
            WHERE available_at <= NOW() AND deliveries < $2
            ORDER BY available_at ASC
            LIMIT 1
            FOR UPDATE SKIP LOCKED
        )
        RETURNING job_id, message, deliveries
        "#,
    )
    .bind(LEASE_SECS)
    .bind(MAX_DELIVERIES)
    .fetch_optional(pool)
    .await
    .map_err(subscribe_error)?;
    let Some(row) = row else {
        return Ok(None);
    };

    // The delivery count tells this delivery from a later one of the same job,
    // so a worker that lost its lease cannot settle the job for the new one.
    let lease = Lease {
        pool: pool.clone(),
        job_id: row.get("job_id"),
        delivery: row.get("deliveries"),
    };
    let mut job: ScanJobMessage = match serde_json::from_value(row.get("message")) {
        Ok(job) => job,
        Err(e) => {
            lease.remove().await?;
            return Err(QueueError::Serde(e));
        }
    };
    job.attempt = u32::try_from(lease.delivery - 1).unwrap_or(0);

    let (acked, nacked, kept) = (lease.clone(), lease.clone(), lease);
    let delivery = QueueDelivery::new(
        job,
        Box::new(move || Box::pin(async move { acked.remove().await })),
        Box::new(move |delay| {
            Box::pin(async move {
                if nacked.delivery >= MAX_DELIVERIES {
                    return nacked.remove().await;
                }
                nacked
                    .hide_for(delay.unwrap_or_default().as_secs_f64())
                    .await
            })
        }),
    )
    .with_keepalive(Arc::new(move || {
        let lease = kept.clone();
        Box::pin(async move { lease.hide_for(LEASE_SECS).await })
    }));
    Ok(Some(delivery))
}

/// A job still queued after its last delivery ran out took its worker down each
/// time. It is not tried again, and must not look as if it were still running.
async fn fail_abandoned_jobs(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('app.rls_bypass', 'on', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        r#"
        WITH abandoned AS (
            DELETE FROM scan_queue
            WHERE available_at <= NOW() AND deliveries >= $1
            RETURNING job_id
        )
        UPDATE scan_jobs j
        SET status = 'failed', finished_at = NOW(),
            error = 'the worker stopped during every attempt'
        FROM abandoned
        WHERE j.id = abandoned.job_id AND j.status IN ('queued', 'running')
        "#,
    )
    .bind(MAX_DELIVERIES)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

#[derive(Clone)]
struct Lease {
    pool: PgPool,
    job_id: Uuid,
    delivery: i32,
}

impl Lease {
    async fn remove(&self) -> Result<(), QueueError> {
        sqlx::query("DELETE FROM scan_queue WHERE job_id = $1 AND deliveries = $2")
            .bind(self.job_id)
            .bind(self.delivery)
            .execute(&self.pool)
            .await
            .map_err(publish_error)?;
        Ok(())
    }

    async fn hide_for(&self, secs: f64) -> Result<(), QueueError> {
        let changed = sqlx::query(
            r#"
            UPDATE scan_queue SET available_at = NOW() + make_interval(secs => $3)
            WHERE job_id = $1 AND deliveries = $2
            "#,
        )
        .bind(self.job_id)
        .bind(self.delivery)
        .bind(secs)
        .execute(&self.pool)
        .await
        .map_err(publish_error)?;
        if changed.rows_affected() == 0 {
            return Err(QueueError::Publish(
                "another worker holds this job".to_string(),
            ));
        }
        Ok(())
    }
}

fn subscribe_error(err: sqlx::Error) -> QueueError {
    QueueError::Subscribe(err.to_string())
}

fn publish_error(err: sqlx::Error) -> QueueError {
    QueueError::Publish(err.to_string())
}

#[async_trait]
impl ScanQueue for PostgresQueue {
    fn backend_name(&self) -> &'static str {
        "postgres"
    }

    async fn enqueue(&self, job: &ScanJobMessage) -> Result<(), QueueError> {
        sqlx::query(
            "INSERT INTO scan_queue (job_id, message) VALUES ($1, $2) ON CONFLICT (job_id) DO NOTHING",
        )
        .bind(job.job_id)
        .bind(serde_json::to_value(job)?)
        .execute(&self.pool)
        .await
        .map_err(publish_error)?;
        Ok(())
    }

    async fn subscribe(&self, _group: &str, _consumer: &str) -> Result<DeliveryStream, QueueError> {
        let stream = futures_util::stream::unfold(self.pool.clone(), |pool| async move {
            loop {
                match take_job(&pool).await {
                    Ok(Some(delivery)) => return Some((Ok(delivery), pool)),
                    Ok(None) => tokio::time::sleep(POLL_INTERVAL).await,
                    Err(e) => return Some((Err(e), pool)),
                }
            }
        });
        Ok(Box::pin(stream))
    }

    async fn health_check(&self) -> Result<(), QueueError> {
        sqlx::query("SELECT 1 FROM scan_queue LIMIT 1")
            .execute(&self.pool)
            .await
            .map_err(|e| QueueError::Connection(e.to_string()))?;
        Ok(())
    }
}

#[async_trait]
impl AlertBroker for PostgresQueue {
    fn backend_name(&self) -> &'static str {
        "postgres"
    }

    async fn publish(&self, event: &AlertEvent) -> Result<(), QueueError> {
        AlertBroker::publish(&self.alerts, event).await
    }

    async fn subscribe(&self, tenant_id: Option<Uuid>) -> Result<AlertStream, QueueError> {
        AlertBroker::subscribe(&self.alerts, tenant_id).await
    }
}
