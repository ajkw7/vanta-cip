# Vanta CIP

Cryptographic Intelligence Platform in Rust for X.509 certificate and live TLS discovery, inventory diffing, trust-chain and posture risk scoring, policy compliance, alerting, dependency blast-radius queries, migration and failure simulation, expiry forecasting, post-quantum readiness checks, and algorithm benchmarking.

## Quick Start

```sh
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets
```

- `cip-discovery-tls` (and dependents such as `cip-cli`) requires a C compiler (`cl.exe` on Windows via `vcvars64.bat`, or `cc` + `cmake` on Linux/macOS) to compile `aws-lc-sys`.
- `cip-grpc` uses `PROTOC` if set, or falls back to `protoc-bin-vendored`.
- Networked `example.com:443` tests are marked `#[ignore]` and run with `cargo test --workspace -- --ignored`.
- `Dockerfile` and `docker-compose.yml` provide a multi-stage container build for all five binaries.

CLI commands (`testdata/` provides OpenSSL-generated `weak.pem` — expired, 1024-bit RSA, SHA-1 — and `strong.pem` — valid, P-256 ECDSA):

```sh
cargo run -p cip-cli --bin cip -- scan-certs testdata
cargo run -p cip-cli --bin cip -- scan-tls example.com:443
cargo run -p cip-cli --bin cip -- benchmark all
cargo run -p cip-cli --bin cip -- predict --days 36500 testdata
cargo run -p cip-cli --bin cip -- simulate RSA ML-DSA testdata
cargo run -p cip-cli --bin cip -- fail corp testdata
cargo run -p cip-cli --bin cip -- diff testdata/weak.pem testdata/strong.pem
cargo run -p cip-cli --bin cip -- observatory testdata
cargo run -p cip-cli --bin cip -- policy testdata
cargo run -p cip-cli --bin cip -- alerts testdata
cargo run -p cip-cli --bin cip -- blast-radius rsa testdata
cargo run -p cip-cli --bin cip -- export testdata > dashboard/twin.json
```

## Servers and Dashboard

All four servers bind `127.0.0.1` by default and honor `CIP_BIND_ADDR` (e.g., `CIP_BIND_ADDR=0.0.0.0` in containers):

- `cargo run -p cip-api` (default `:8080`): `GET /health`, `POST /scan`, `GET /certificates`, `GET /risk`, `GET /alerts`
- `cargo run -p cip-grpc` (default `:50051`): `Health`, `Scan`, `ListCertificates`, `RiskSummary`
- `cargo run -p cip-graphql` (default `:8081`): `/graphql` (`health`, `certificates`, `riskSummary`, `scan`)
- `cargo run -p cip-ws` (default `:9001`): accepts `{"paths": [...]}` frames and streams sorted `Alert` JSON frames until `{"done": true}`

View a snapshot in the Iced desktop dashboard: `cargo run -p cip-dashboard` opens `dashboard/twin.json` when run from the repo root, `cargo run -p cip-dashboard -- path/to/twin.json` opens a specific file, and **Load JSON** or drag-and-drop opens any other snapshot.

## Layout

- **Core & Plugins**: `cip-core` (in-memory digital twin graph model), `cip-plugin` (extension traits).
- **Discovery & Monitoring**: `cip-discovery`, `cip-discovery-x509` (PEM/DER files, bundles, directories), `cip-discovery-tls` (live TLS handshakes via `rustls` / `aws-lc-rs`), `cip-monitor` (change log, `diff_twins`, certificate deduplication).
- **Analysis, Policy & Risk**: `cip-analysis`, `cip-analysis-x509` (expiry, key strength, signature algorithm, PQ readiness), `cip-analysis-tls` (TLS version, AEAD, forward secrecy), `cip-analysis-trust` (`Chains` trust-edge validation), `cip-risk`, `cip-policy` (baseline compliance rules), `cip-alert`, `cip-dependency`.
- **Simulation, Forecasting & Benchmarks**: `cip-simulate` (algorithm migration and node failure simulation), `cip-predict` (expiry forecasting), `cip-benchmark`, `cip-benchmark-crypto` (SHA-256, SHA3-256, BLAKE3, AES-256-GCM, ChaCha20-Poly1305, Ed25519, X25519, ML-KEM-768, ML-DSA-65, Argon2id), `cip-observatory`.
- **Interfaces**: `cip-cli` (`cip`), `cip-sdk` (blocking `ureq` client), `cip-api` (`axum` REST), `cip-grpc` (`tonic` gRPC), `cip-graphql` (`async-graphql` + `axum`), `cip-ws` (`tokio-tungstenite` WebSocket), `cip-dashboard` (Iced desktop snapshot viewer).

## Limits

- The digital twin is stored in memory per process; durable shared storage across replicas is not implemented.
- Discovery covers local X.509 files/directories and live TLS handshakes; cloud, container, and Kubernetes discovery are not implemented.
