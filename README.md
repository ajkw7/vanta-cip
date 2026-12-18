# Vanta CIP

X.509/TLS certificate discovery, risk/policy analysis, simulation, and crypto benchmarking in Rust and TypeScript.

- [docs/architecture-and-load-report.md](docs/architecture-and-load-report.md)
- [docs/raft-cluster-benchmarks.md](docs/raft-cluster-benchmarks.md)
- [deploy/fly/README.md](deploy/fly/README.md)

Docker Compose (PostgreSQL 16, NATS JetStream, `cip-api` on `:8080` / gRPC `:50051`, `cip-worker` on `:9091`):

```sh
docker compose up -d --build
CIP_QUEUE_URL=valkey://valkey:6379 docker compose --profile valkey up -d
OTEL_EXPORTER_OTLP_ENDPOINT=http://jaeger:4318/v1/traces docker compose --profile observability up -d
```

Local CLI, tests, Iced viewer, and Raft cluster mode (no Postgres or broker required):

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p cip-cli --bin cip -- scan-certs testdata
cargo run -p cip-dashboard
cargo test -p cip-cluster
cargo run --release -p cip-cluster --bin cip-bench
```

On Windows, `cip-discovery-tls` (`aws-lc-sys`) requires MSVC `cl.exe` and `cmake`; `cip-grpc` uses `PROTOC` if set or `protoc-bin-vendored`.

Layout: core (`cip-core`, `cip-plugin`), infra (`cip-storage`, `cip-queue`, `cip-auth`, `cip-telemetry`, `cip-worker`, `cip-loadgen`, `cip-cluster`), analysis (`cip-discovery*`, `cip-monitor`, `cip-analysis*`, `cip-risk`, `cip-policy`, `cip-alert`, `cip-dependency`, `cip-simulate`, `cip-predict`, `cip-benchmark*`, `cip-observatory`), interfaces (`cip-cli`, `cip-sdk`, `cip-api`, `cip-dashboard`, `web/`).
