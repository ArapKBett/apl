# Multi-stage build for Cerberus Core
FROM rust:1.75-slim AS builder

# Install build dependencies
RUN apt-get update && apt-get install -y \
    libssl-dev \
    pkg-config \
    protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /usr/src/cerberus-core

# Copy manifests
COPY Cargo.toml Cargo.lock ./
COPY build.rs ./

# Copy source
COPY src ./src
COPY protobuf ./protobuf

# Build dependencies
RUN cargo build --release --locked

# Production image
FROM debian:bookworm-slim

# Install runtime dependencies
RUN apt-get update && apt-get install -y \
    libssl3 \
    ca-certificates \
    tini \
    && rm -rf /var/lib/apt/lists/*

# Create cerberus user
RUN groupadd -r cerberus && useradd -r -g cerberus -d /var/lib/cerberus -s /sbin/nologin cerberus

# Create directories
RUN mkdir -p /var/lib/cerberus/{data,certificates,logs,keys} \
    /etc/cerberus \
    /var/log/cerberus

# Set permissions
RUN chown -R cerberus:cerberus /var/lib/cerberus \
    /etc/cerberus \
    /var/log/cerberus

# Copy binary from builder
COPY --from=builder /usr/src/cerberus-core/target/release/cerberus-core /usr/local/bin/

# Copy certificates and scripts
COPY certificates/* /var/lib/cerberus/certificates/
COPY scripts/* /usr/local/bin/

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:9090/metrics || exit 1

# Expose ports
EXPOSE 50051  # gRPC
EXPOSE 9090   # Metrics

# Switch to non-root user
USER cerberus

# Set environment variables
ENV CERBERUS_CONFIG=/etc/cerberus/config.yaml \
    RUST_LOG=info \
    RUST_BACKTRACE=1

# Use tini as init
ENTRYPOINT ["/usr/bin/tini", "--"]

# Run cerberus-core
CMD ["cerberus-core"]
