# Deployment Guide

## Docker (recommended)

```bash
docker compose up -d
```

This starts ZephyrScan on ports `8080` (HTTP) and `1344` (ICAP), plus a Redis
instance for result caching.

Verify:

```bash
curl -sS http://localhost:8080/health
curl -sS http://localhost:8080/api/v1/status | jq
```

## From source

### Requirements

- Rust 1.80+ (MSVC toolchain on Windows, default toolchain elsewhere)
- Redis 6+ (optional — only needed when `cache.enabled = true`)

### Build

```bash
cargo build --release
```

The binary lands at `target/release/zephyr-scan`.

### Run

```bash
cp conf/zephyrscan.toml.example conf/zephyrscan.toml
./target/release/zephyr-scan --config conf/zephyrscan.toml
```

## Configuration

Configuration is layered — built-in defaults, then a TOML file, then
environment variables. See `docs/api.md` for the full precedence rules and
`conf/zephyrscan.toml.example` for every key.

### Production checklist

| Setting | Recommended | Why |
|---|---|---|
| `logging.format` | `json` | Machine-parseable for log ingestion |
| `logging.level` | `info` | `debug` is verbose and may leak timing detail |
| `cache.enabled` | `true` | Avoids rescanning identical payloads |
| `scan.max_body_bytes` | as low as your traffic allows | Bounds worst-case memory |
| `server.max_concurrency` | sized to CPU | Prevents queue collapse under load |

## Running behind a proxy

ZephyrScan is designed to sit behind Squid or a similar ICAP-capable proxy.
See the Squid snippet in `docs/api.md`.

If you expose the HTTP API directly, put it behind TLS and authentication —
the API itself does not implement either.

## Resource limits

The scanner is bounded by:

- `scan.max_body_bytes` — hard cap on payload size (default 32 MiB)
- `MAX_NODES = 200_000` — parser node ceiling
- `MAX_DEPTH = 128` — parser nesting ceiling
- `server.max_concurrency` — in-flight scan ceiling

These are the defences against zip bombs, XML bombs and deeply-nested
documents. Lower them if your traffic is more constrained.

## Monitoring

| Endpoint | Use |
|---|---|
| `GET /health` | Liveness probe |
| `GET /api/v1/status` | Readiness + config introspection |

Logs are structured JSON. Every scan emits one `scan complete` (or
`icap scan complete`) event carrying `id`, `verdict`, `score`, `findings`,
`bytes` and `elapsed_ms`. Payload content is never logged.

## Upgrading

```bash
docker compose pull
docker compose up -d
```

Configuration is read at startup only — restart the process to pick up
changes.
