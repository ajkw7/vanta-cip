# Deploying the Vanta CIP public demo to Fly.io

This folder contains Fly.io manifests for deploying the **read-only public demo** (`CIP_PUBLIC_DEMO_MODE=true`) with PostgreSQL, NATS JetStream (or Valkey), `cip-api` (serving both `/api/v1/*` and the React dashboard), and `cip-worker`.

## Prerequisites

1. Install `flyctl` and sign in: `fly auth login`
2. Provision a Fly Postgres cluster (or any external PostgreSQL 16+ database):
   ```sh
   fly postgres create --name vanta-cip-demo-db --region iad
   ```

## Option A: NATS JetStream (default)

The API and the worker must share one database. `fly postgres attach` names the database after the app unless told otherwise, so pass the same `--database-name` for both. The second `attach` asks for confirmation because the database already exists.

```sh
# 1. Deploy NATS JetStream with a persistent volume
fly apps create vanta-cip-demo-nats
fly volumes create nats_data --size 1 --region iad -a vanta-cip-demo-nats
fly deploy --config deploy/fly/fly.nats.toml

# 2. Deploy API + React SPA
fly apps create vanta-cip-demo-api
fly postgres attach vanta-cip-demo-db -a vanta-cip-demo-api --database-name vanta_cip
fly secrets set CIP_JWT_SECRET="$(openssl rand -hex 32)" -a vanta-cip-demo-api
fly deploy --config deploy/fly/fly.api.toml .

# 3. Deploy background scan & alert worker
fly apps create vanta-cip-demo-worker
fly postgres attach vanta-cip-demo-db -a vanta-cip-demo-worker --database-name vanta_cip
fly deploy --config deploy/fly/fly.worker.toml .
```

## Option B: Valkey (no code changes)

To use a managed Valkey / Redis-compatible service instead of NATS JetStream, update one secret on both `vanta-cip-demo-api` and `vanta-cip-demo-worker`:

```sh
fly secrets set CIP_QUEUE_URL="valkey://:<password>@<host>:6379" -a vanta-cip-demo-api
fly secrets set CIP_QUEUE_URL="valkey://:<password>@<host>:6379" -a vanta-cip-demo-worker
```
