# Vanta CIP — Production Architecture & Load Report

This document details the production architecture of **Vanta CIP** (`vanta-cip`), covering its PostgreSQL persistence layer, dual-backend queue/worker subsystem (NATS JetStream + Valkey), multi-tenant RBAC and read-only public demo mode, OpenTelemetry + Prometheus observability, and measured load-test results against the live Dockerized stack.

---

## 1. System Architecture

```mermaid
flowchart LR
    UI["React/TS Dashboard (web/)"] --> API["cip-api (:8080 REST/GQL/WS, :50051 gRPC)"]
    CLI["cip CLI / cip-sdk"] --> API
    GQL_C["GraphQL Clients (/graphql)"] --> API
    GRPC_C["gRPC Clients (:50051)"] --> API
    WS_C["WebSocket Clients (/ws)"] --> API
    ICED["cip-dashboard (Iced)"] -. "twin.json (/api/v1/export)" .-> API

    API --> PG["PostgreSQL 16 (cip-storage)"]

    API --> Q["cip-queue (NATS JetStream | Valkey)"]
    Q --> WRK["cip-worker (:9091)"]
    WRK --> PG
    WRK --> Q
    WRK --> WH["Outbound HMAC-SHA256 Webhooks"]

    API -. "OTLP /metrics" .-> OBS["Prometheus + Jaeger + Grafana"]
    WRK -. "OTLP /metrics" .-> OBS
```

### Core Design Principles
- **Shared domain engine preserved:** `cip-core`, `cip-discovery-*`, `cip-analysis-*`, `cip-risk`, `cip-policy`, `cip-predict`, `cip-simulate`, `cip-monitor`, `cip-dependency`, and `cip-observatory` remain pure domain crates. `cip-storage::helpers::reconstruct_twin` hydrates an in-memory `DigitalTwin` from PostgreSQL rows on demand so blast-radius, observatory, and simulation queries work identically on persisted multi-tenant state.
- **Zero-regression local tooling:** `cip` (CLI), `cip-dashboard` (Iced desktop snapshot viewer), and `MemoryStore` / `MemoryQueue` offline mode continue to work with zero external services required.

---

## 2. Persistence & Migrations (`cip-storage`)

`cip-storage` replaces the per-process `Arc<Mutex<DigitalTwin>>` with a `TwinStore` async trait backed by `PostgresStore` (`sqlx` 0.8 + embedded `sqlx::migrate!("./migrations")`) and `MemoryStore` (for fast unit tests).

### Relational Schema (`0001_initial_schema.sql`)
- **Multi-tenancy & Auth:** `tenants`, `users`, `tenant_memberships` (`viewer | operator | admin`), `api_keys` (SHA-256 hashed, prefix-indexed, revocable).
- **Cryptographic Twin:**
  - `services` (`UNIQUE (tenant_id, label)`) — TLS endpoints, negotiated protocol version, cipher suite, risk score, compliance status.
  - `certificates` (`UNIQUE (tenant_id, subject, issuer)`) — deduplicated per tenant, key/signature algorithms, PQ readiness flag, validity window, risk score, policy violations.
  - `trust_edges` (`UNIQUE (tenant_id, from_cert_id, to_cert_id, kind)`) — certificate-to-CA `Chains` relationships.
- **Monitoring, Alerting & Scheduling:**
  - `alerts` (`UNIQUE (tenant_id, fingerprint)`) — deterministic SHA-256 fingerprint prevents duplicate alert storms across repeated scans while updating `last_seen_at`.
  - `change_events` — twin-to-twin drift events (`CertificateIssued`, `CertificateReplaced`, `KeyRotated`, `AlgorithmUpgraded`, `AlgorithmDowngraded`, `TlsConfigChanged`, `CipherSuiteChanged`, etc.).
  - `scan_schedules` — recurring TLS scan targets claimed atomically via `FOR UPDATE SKIP LOCKED` in `claim_due_schedules`.
  - `scan_jobs` — queued/running/succeeded/failed audit log with `attempts`, `scanned_count`, and W3C `traceparent`.
  - `alert_webhooks` — tenant-scoped outbound webhook targets signed with `X-CIP-Signature-256: sha256=<hmac>`.

---

## 3. Dual-Backend Queue & Worker (`cip-queue` + `cip-worker`)

`cip-queue` exposes two narrow async traits — `ScanQueue` and `AlertBroker` — selectable at runtime via `CIP_QUEUE_URL` with **zero code changes**:

| `CIP_QUEUE_URL` | Backend | Work Queue Mechanism | Alert Fan-Out |
|---|---|---|---|
| `nats://...` (Default) | **NATS JetStream** | `CIP_SCANS` `WorkQueue` stream, durable pull consumer, `ack`/`nak`, `max_deliver: 5` | NATS Core `cip.alerts.<tenant_id>` |
| `valkey://...` / `redis://...` | **Valkey** (BSD-3-Clause) | Redis Streams (`XADD MAXLEN ~ 100000`), `XREADGROUP`, `XAUTOCLAIM` (>60s idle recovery), `cip:scans:dlq` | Pub/Sub `cip:alerts:<tenant_id>` |
| unset, with `DATABASE_URL` | **PostgreSQL** | `scan_queue` table, `FOR UPDATE SKIP LOCKED`, 60 s lease, at most 5 deliveries | `tokio::sync::broadcast`, within one process |
| `memory://`, or unset without a database | **In-Memory** | `tokio::sync::mpsc` | `tokio::sync::broadcast` |

### Switching Between NATS JetStream and Valkey
```sh
# Default (NATS JetStream)
docker compose up -d

# Drop-in switch to Valkey (zero code changes)
CIP_QUEUE_URL=valkey://valkey:6379 docker compose --profile valkey up -d
```

Both backends are verified against the identical integration contract suite in `crates/cip-queue/tests/contract.rs` (`nats_queue_satisfies_contract` and `valkey_queue_satisfies_contract`), proving message enqueue, consumer delivery, explicit ack, and tenant-scoped alert pub/sub parity.

---

## 4. Multi-Tenant Auth, RBAC & Public Demo Mode (`cip-auth`)

- **Passwords:** Argon2id (`argon2` crate) with random per-user salts.
- **Sessions:** `HS256` JWTs (`jsonwebtoken`) carrying `tenant_id`, `tenant_slug`, `user_id`, and `role`. The tenant membership and role are read again on every request, so a removed user loses access immediately. Open alert streams (`/ws` and `/api/v1/alerts/stream`) repeat the check before sending an alert, at most once a second, and every 30 seconds when idle; they close once access is gone. `CIP_JWT_SECRET` is required unless `CIP_DEV_MODE=true`.
- **Service-to-Service / CI:** `cip_<prefix>_<random>` API keys stored as SHA-256 hashes; accepted via `X-API-Key` or `Authorization: Bearer cip_...`.
- **RBAC Hierarchy:** `Viewer` (read posture, alerts, trust graph, blast radius, export) < `Operator` (trigger scans, manage schedules, acknowledge alerts) < `Admin` (manage API keys and outbound webhooks).
- **Read-Only Public Demo Mode (`CIP_PUBLIC_DEMO_MODE=true`):** Unauthenticated requests fall back to the seeded `demo` tenant with `Role::Viewer` and `is_demo_readonly = true`. All read endpoints succeed (`200 OK`), while any mutation (`POST`/`DELETE`) is rejected with `403 Forbidden` (`AuthError::DemoReadOnly`).

---

## 5. Observability (`cip-telemetry`)

- **Distributed Tracing:** `cip-telemetry` configures `TraceContextPropagator` and optional OTLP HTTP export (`OTEL_EXPORTER_OTLP_ENDPOINT`). When `cip-api` or `cip-worker` enqueues a `ScanJobMessage`, it injects `current_traceparent()` into the queue envelope/headers, and `cip-worker` restores `parent_context_from_traceparent()` via `tracing_opentelemetry::OpenTelemetrySpanExt::set_parent`, linking API → Queue → Worker spans in Jaeger.
- **Prometheus Metrics (`/metrics`):**
  - `cip_http_requests_total{service, method, route, status}`
  - `cip_http_request_duration_seconds{service, method, route}`
  - `cip_scans_total{kind, status, tenant}`
  - `cip_scan_duration_seconds{kind}`
  - `cip_alerts_emitted_total{severity, source}`
  - `cip_queue_jobs_total{backend, outcome}`
  - `cip_certificates_tracked{tenant, compliance}`
  - `cip_high_risk_certificates{tenant}`

---

## 6. Live Load-Test Results (`cip-loadgen`)

All benchmarks were executed against the live Docker Compose stack (`postgres:16-alpine`, `nats:2-alpine`, `cip-api`, `cip-worker`) on Windows Docker Desktop using `cip-loadgen` in `--release` mode.

| Workload | Concurrency | Duration | Total Requests | Errors | Throughput (RPS) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
|---|---|---|---|---|---|---|---|---|---|
| **Read Mix** (`/overview`, `/certificates`, `/alerts`, `/blast-radius`) | 16 | 10s | 20,039 | **0** | **2,003.0** | 6.93 | 16.53 | 24.39 | 97.11 |
| **Read Mix** (`/overview`, `/certificates`, `/alerts`, `/blast-radius`) | 64 | 10s | 22,733 | **0** | **2,268.4** | 26.75 | 49.72 | 59.05 | 149.07 |
| **Authenticated Async Scan Enqueue** (`POST /api/v1/scans/tls`, `X-API-Key` + Postgres `INSERT` + NATS JetStream `WorkQueue` publish/ack) | 16 | 10s | 1,788 | **0** | **177.4** | 63.60 | 243.00 | 362.84 | 820.33 |

### Bottleneck & Sizing Observations
1. **Read throughput scales cleanly from c=16 to c=64** (`2,003 -> 2,268 RPS`, 0% errors) with sub-60ms p99 latency, bounded primarily by `sqlx::PgPool` (`max_connections = 24`) serialization and `/api/v1/blast-radius` reconstructing the tenant's `DigitalTwin` per request.
2. **Async enqueue path (~177 RPS at c=16)** performs a SHA-256 API-key lookup + `UPDATE api_keys SET last_used_at = NOW()` + `INSERT INTO scan_jobs` + durable JetStream publish ack (`ack.await`) per request, all with zero errors.
3. **Scaling levers:** Adding a short-TTL read cache (or Valkey cache) for `/api/v1/overview` and `/api/v1/blast-radius` and batching `touch_api_key_last_used` updates would raise sustained enqueue and read capacity further without changing client contracts.

---

## 7. Verification Summary

- **Rust Workspace:** `cargo clippy --workspace --exclude cip-grpc --exclude cip-dashboard --all-targets -- -D warnings` (0 warnings) and `cargo test` passed across all crates including `cip-dashboard` (8/8). `cip-grpc` compiled and started cleanly in the Linux Docker multi-stage build.
- **Live Integration Contracts:**
  - `postgres_migrations_and_roundtrip_work_against_live_db` (`cip-storage`): **PASSED** against live `postgres:16-alpine`.
  - `nats_queue_satisfies_contract` (`cip-queue`): **PASSED** against live `nats:2-alpine` JetStream.
  - `valkey_queue_satisfies_contract` (`cip-queue`): **PASSED** against live `valkey/valkey:8-alpine`.
- **React/TypeScript Dashboard (`web/`):** `npm.cmd test` (10/10 Vitest) and `npm.cmd run build` (`tsc -b && vite build`) passed cleanly.
