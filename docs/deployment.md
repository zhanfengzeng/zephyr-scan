# Deployment Guide

## Docker (Recommended)

```bash
docker compose up -d
```

This starts ZephyrScan on ports `8080` (HTTP) and `1344` (ICAP), along with a Redis instance for result caching.

Verify:

```bash
curl -sS http://localhost:8080/health
curl -sS http://localhost:8080/api/v1/status | jq
```

## Build from Source

### Requirements

- Rust 1.80+ (MSVC toolchain on Windows, default toolchain elsewhere)
- Redis 6+ (optional — only required when `cache.enabled = true`)

### Build

```bash
cargo build --release
```

The binary is at `target/release/zephyr-scan`.

### Run

```bash
cp conf/zephyrscan.toml.example conf/zephyrscan.toml
./target/release/zephyr-scan --config conf/zephyrscan.toml
```

## Configuration

Config is layered — built-in defaults, TOML file, environment variables. For the full precedence rules see `docs/api.md`; for each option see `conf/zephyrscan.toml.example`.

### Production Checklist

| Config | Recommended value | Reason |
|---|---|---|
| `logging.format` | `json` | Machine-parseable, easy log ingestion |
| `logging.level` | `info` | `debug` is too verbose and may leak timing details |
| `cache.enabled` | `true` | Avoids re-scanning identical payloads |
| `scan.max_body_bytes` | As low as traffic allows | Caps worst-case memory usage |
| `server.max_concurrency` | Set per CPU core count | Prevents queue collapse under load |
| `cdr.enabled` | `false` unless deliberately wanted | CDR changes the bytes a recipient receives |

### Enabling CDR (content disarm and reconstruction)

CDR is **off by default** and must be enabled deliberately — it rewrites the
content a recipient receives, which is a business decision, not just a security
one. See `conf/cdr.toml.example` and the CDR section of `docs/architecture.md`.

```toml
# conf/cdr.toml
[cdr]
enabled = true
max_bytes = 16777216            # keep at or below scan.max_body_bytes
max_archive_entries = 1000     # keep in step with scan.binary_unpack_max_entries
max_decompressed_bytes = 67108864
```

Operational notes:

- **It does not replace blocking.** A rebuilt payload is delivered only after a
  full re-scan of it returns `clean`. Every other outcome declines and the
  original block/quarantine decision stands.
- **Budget for the extra scan.** Each CDR request costs one scan of the
  original plus one scan of the rebuilt payload, and archive rebuilds are
  CPU-bound. Keep `cdr.max_bytes` well below `scan.max_body_bytes` on busy
  gateways.
- **Monitor the decline reasons.** A high `rescan_not_clean` rate means threats
  are surviving reconstruction (expected for most malware); a high
  `unsupported_type` rate means the traffic is dominated by formats CDR cannot
  rebuild — both are signals about policy, not failures.
- **CDR is not wired into ICAP yet.** It is reachable only through
  `POST /api/v1/scan/cdr`; ICAP REQMOD/RESPMOD still blocks or passes whole
  payloads.

## Signatures Repository

ZephyrScan supports an external signatures repository for managing YARA rules, hash signatures, and feature patterns.

### Deploy signatures

```bash
# Clone signatures repository
git clone https://github.com/zhanfengzeng/zephyr-scan-signatures.git /opt/zephyr-scan-signatures

# Run installation script (sets up cron for auto-updates)
cd /opt/zephyr-scan-signatures
./scripts/install.sh --install-dir /opt/zephyr-scan-signatures --cron
```

### Configure engine

```toml
# conf/zephyrscan.toml
[scan]
rules_dir = "/opt/zephyr-scan-signatures/yara"    # Signatures repository
```

### Update signatures manually

```bash
# Update all signatures (hashes + YARA)
cd /opt/zephyr-scan-signatures && python3 scripts/update_signatures.py

# Hot-reload rules
curl -X POST http://localhost:8080/api/v1/rules/reload

# Verify loaded rules
curl http://localhost:8080/api/v1/status | jq '.rules_loaded'
```

### Update signatures automatically

The `install.sh` script sets up a cron job for automatic updates:

```bash
# Manual cron setup (/etc/cron.d/zephyr-signatures)
0 */6 * * * root cd /opt/zephyr-scan-signatures && python3 scripts/update_signatures.py >> /var/log/zephyr-signatures-update.log 2>&1
```

### YARA hot-reload

ZephyrScan supports automatic hot-reload of YARA rules when files change:

```toml
[scan]
rules_hot_reload = true              # Enable auto-reload (default: true)
rules_reload_interval_secs = 60      # Check interval (default: 60s)
```

## Running Behind a Proxy

ZephyrScan is designed to be deployed behind Squid or a similar ICAP-capable proxy. For the Squid config snippet see `docs/api.md`.

If exposing the HTTP API directly, put it behind TLS and authentication — the API implements neither itself.

## Resource Limits

The scanner is constrained by:

- `scan.max_body_bytes` — hard payload size limit (default 32 MiB)
- `MAX_NODES = 200_000` — parser node count limit
- `MAX_DEPTH = 128` — parser nesting depth limit
- `server.max_concurrency` — in-flight scan limit (HTTP; enforced via a concurrency layer, additional requests queue then fail with 408 on deadline)

These defend against zip bombs, XML bombs, and deeply nested documents. Lower them if your traffic is more constrained.

## Monitoring

| Endpoint | Purpose |
|---|---|
| `GET /health` | Liveness probe |
| `GET /api/v1/status` | Readiness check + config introspection |

Logs are structured JSON. Each scan emits a `scan complete` (or `icap scan complete`) event carrying `id`, `verdict`, `score`, `findings`, `bytes`, and `elapsed_ms`. Payload content is never logged.

### Log Rotation

Traditional deployments (`logging.output = "file"` or `"both"`) support automatic rotation:

```toml
[logging]
output = "both"

[logging.file]
path = "/var/log/zephyr-scan/zephyr-scan.log"
rotation = "daily"        # daily | hourly | size
max_size_mb = 100         # effective when rotation = "size"
max_files = 30            # retained historical file count
max_age_days = 90         # retention days
compress = true           # gzip-compress historical logs
```

For container deployments, `output = "stdout"` is recommended; the container runtime (Docker/Kubernetes) collects the logs.

## Upgrading

```bash
docker compose pull
docker compose up -d
```

Configuration is read only at startup — restart the process for changes to take effect.
