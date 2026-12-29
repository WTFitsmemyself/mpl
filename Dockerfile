# MPL Proxy Dockerfile
# Multi-stage build for minimal image size.
# Base image is auto-tracked to the latest stable 1.x — rebuilds pick up
# security patches without manual bumps. Cargo.toml's rust-version = "1.75"
# remains the MSRV; the builder just uses a newer toolchain.

FROM rust:1-bookworm AS builder

WORKDIR /app

# Copy workspace files
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

# Build release binaries
RUN cargo build --release --package mpl-proxy --package mplx

# Runtime image
FROM debian:bookworm-slim

# ca-certificates: TLS for outbound HTTPS.
# curl: used by the HEALTHCHECK below (missing before, containers were always unhealthy).
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

# The Helm chart runs this image as 1000:1000 with a read-only root filesystem,
# so the user has to exist here and own what the proxy writes.
RUN groupadd --gid 1000 mpl \
    && useradd --uid 1000 --gid 1000 --no-create-home --shell /usr/sbin/nologin mpl

WORKDIR /app

# Copy binaries from builder
COPY --from=builder /app/target/release/mpl-proxy /usr/local/bin/
COPY --from=builder /app/target/release/mpl /usr/local/bin/mpl

# Copy registry
COPY registry /app/registry

# Copy default config
COPY mpl-config.yaml /app/mpl-config.yaml

# QoM history goes under the working directory. The chart mounts an emptyDir
# here, because with readOnlyRootFilesystem it has to be writable at runtime.
RUN mkdir -p /app/.mpl && chown -R 1000:1000 /app

ENV HOME=/app

USER 1000

# Expose ports
EXPOSE 9443 9100

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:9443/health || exit 1

# Run proxy
ENTRYPOINT ["mpl-proxy"]
CMD ["--config", "/app/mpl-config.yaml"]
