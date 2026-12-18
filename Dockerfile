# Multi-stage build for the React/TypeScript dashboard and the consolidated
# Vanta CIP server/CLI binaries (`cip`, `cip-api` with gRPC, `cip-worker`).
# cmake and a C compiler are required in the Rust build stage for aws-lc-sys.

FROM node:22-alpine AS web-builder
WORKDIR /web
COPY web/package*.json ./
RUN npm ci
COPY web ./
RUN npm run build

FROM rust:1-bookworm AS builder
RUN apt-get update && apt-get install -y --no-install-recommends cmake && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p cip-cli -p cip-worker && cargo build --release -p cip-api --features grpc

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
    && useradd --system --no-create-home --shell /usr/sbin/nologin cip
WORKDIR /app
COPY --from=builder /build/target/release/cip /usr/local/bin/cip
COPY --from=builder /build/target/release/cip-api /usr/local/bin/cip-api
COPY --from=builder /build/target/release/cip-worker /usr/local/bin/cip-worker
COPY --from=web-builder /web/dist /app/web/dist
COPY testdata /app/testdata

USER cip
CMD ["cip"]
