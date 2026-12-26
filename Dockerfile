# --- 构建阶段 ---------------------------------------------------------
# Base images are tag-pinned; repinning by digest is a deliberate release
# step (see docs/supply-chain.md) — CI scans the built image with Trivy so
# a vulnerable base surfaces there rather than in production.
FROM rust:1.83-slim AS builder

WORKDIR /build

# 将依赖与源码分开缓存，这样仅修改代码时不会重建整个依赖树。
COPY Cargo.toml Cargo.lock* ./
RUN mkdir -p src && echo "fn main() {}" > src/main.rs && echo "" > src/lib.rs \
    && cargo build --release \
    && rm -rf src

COPY src ./src
RUN touch src/main.rs src/lib.rs && cargo build --release

# --- 运行阶段 -------------------------------------------------------
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

# 非 root 用户：扫描器永远不需要特权。
RUN useradd --system --no-create-home --shell /usr/sbin/nologin zephyr

WORKDIR /app

COPY --from=builder /build/target/release/zephyr-scan /usr/local/bin/zephyr-scan
COPY conf/zephyrscan.toml.example /app/conf/zephyrscan.toml
# Rules are NOT baked in: the default rules_dir points at the separate
# zephyr-scan-signatures repository (mount it at /app/zephyr-scan-signatures
# to enable the full YARA set); without it the engine runs its built-in
# rules and logs the fallback — never a silent no-rules pass.

USER zephyr

# 8080 = HTTP API，1344 = ICAP
EXPOSE 8080 1344

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/health || exit 1

ENTRYPOINT ["/usr/local/bin/zephyr-scan"]
CMD ["--config", "/app/conf/zephyrscan.toml"]
