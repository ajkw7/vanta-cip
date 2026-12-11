# Multi-stage build for cip, cip-api, cip-grpc, cip-ws, and cip-graphql.
# cmake and a C compiler are required in the build stage for aws-lc-sys.

FROM rust:1-bookworm AS builder
RUN apt-get update && apt-get install -y --no-install-recommends cmake && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
# The desktop dashboard (cip-dashboard, Iced) is not part of the server image.
RUN cargo build --release --workspace --exclude cip-dashboard

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
    && useradd --system --no-create-home --shell /usr/sbin/nologin cip
WORKDIR /app
COPY --from=builder /build/target/release/cip /usr/local/bin/cip
COPY --from=builder /build/target/release/cip-api /usr/local/bin/cip-api
COPY --from=builder /build/target/release/cip-grpc /usr/local/bin/cip-grpc
COPY --from=builder /build/target/release/cip-ws /usr/local/bin/cip-ws
COPY --from=builder /build/target/release/cip-graphql /usr/local/bin/cip-graphql

USER cip
CMD ["cip"]
