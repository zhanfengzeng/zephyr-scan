# --- build stage ---------------------------------------------------------
FROM rust:1.83-slim AS builder

WORKDIR /build

# Cache dependencies separately from source so a code-only change does not
# rebuild the whole dependency tree.
COPY Cargo.toml Cargo.lock* ./
RUN mkdir -p src && echo "fn main() {}" > src/main.rs && echo "" > src/lib.rs \
    && cargo build --release \
    && rm -rf src

COPY src ./src
RUN touch src/main.rs src/lib.rs && cargo build --release

# --- runtime stage -------------------------------------------------------
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

# Non-root user: the scanner never needs privileges.
RUN useradd --system --no-create-home --shell /usr/sbin/nologin zephyr

WORKDIR /app

COPY --from=builder /build/target/release/zephyr-scan /usr/local/bin/zephyr-scan
COPY conf/zephyrscan.toml.example /app/conf/zephyrscan.toml
COPY rules /app/rules

USER zephyr

# 8080 = HTTP API, 1344 = ICAP
EXPOSE 8080 1344

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/health || exit 1

ENTRYPOINT ["/usr/local/bin/zephyr-scan"]
CMD ["--config", "/app/conf/zephyrscan.toml"]
