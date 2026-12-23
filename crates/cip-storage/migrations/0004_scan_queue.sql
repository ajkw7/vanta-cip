-- Scan jobs waiting for a worker, used when no broker is configured. A row is
-- free once `available_at` has passed. Taking it moves `available_at` forward,
-- so a job whose worker disappears becomes free again.
CREATE TABLE IF NOT EXISTS scan_queue (
    job_id UUID PRIMARY KEY REFERENCES scan_jobs(id) ON DELETE CASCADE,
    message JSONB NOT NULL,
    deliveries INTEGER NOT NULL DEFAULT 0,
    available_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    enqueued_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scan_queue_available ON scan_queue (available_at);
