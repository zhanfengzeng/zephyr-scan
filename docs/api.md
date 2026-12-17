# API Reference

## HTTP API

Base URL: `http://<host>:8080`

### `GET /health`

Liveness probe. Returns `200` whenever the process is up.

```json
{ "status": "ok" }
```

### `GET /api/v1/status`

Engine status and configuration summary.

```json
{
  "version": "0.1.0",
  "rules_enabled": true,
  "ai_enabled": false,
  "rules_loaded": 7,
  "max_body_bytes": 33554432,
  "cache_enabled": false
}
```

### `POST /api/v1/scan`

Scan a raw payload.

**Request**

| Header | Required | Notes |
|---|---|---|
| `Content-Type` | recommended | Drives format detection. `application/xml`, `application/hl7-v2`, `application/json`, `text/plain` |
| body | yes | The payload verbatim |

**Response** — always `200` on a completed scan, even for a blocking verdict.
The caller inspects `verdict`. Transport-level failures use 4xx/5xx.

```json
{
  "id": "18f3a1c0b2d4e5f6-1",
  "verdict": "malicious",
  "score": 1.0,
  "findings": [
    {
      "engine": "rule",
      "rule_id": "active.script_tag",
      "severity": "critical",
      "message": "script element in payload"
    }
  ],
  "elapsed_ms": 2,
  "cached": false
}
```

**Verdict values**

| Value | Meaning | Blocks |
|---|---|---|
| `clean` | No engine raised anything actionable | no |
| `suspicious` | Something looked off, below the block threshold | yes |
| `malicious` | Confirmed malicious | yes |
| `error` | The pipeline itself failed | yes (fail-closed) |

**Engine values**: `precheck`, `parser`, `rule`, `ai`

**Severity values**: `info`, `warn`, `critical`

**Errors**

| Status | Cause |
|---|---|
| `413` | Body exceeds `scan.max_body_bytes` |
| `400` | Malformed request |
| `500` | Internal error |

**Example**

```bash
curl -sS -X POST http://localhost:8080/api/v1/scan \
  -H 'Content-Type: application/xml' \
  --data-binary @sample.xml | jq
```

## ICAP

ZephyrScan implements RFC 3507 on `server.icap_addr` (default `1344`).

### `OPTIONS`

Capability advertisement.

```
ICAP/1.0 200 OK
Methods: RESPMOD, REQMOD
Service: ZephyrScan
ISTag: "zephyrscan-0.1"
Max-Connections: 256
Options-TTL: 3600
```

### `RESPMOD` / `REQMOD`

Scans the encapsulated HTTP body. ZephyrScan does not act as an HTTP proxy and
never rewrites the encapsulated message.

| Response | Meaning |
|---|---|
| `204 No Modifications` | Clean — forward the original message |
| `403 Forbidden` | Blocking verdict — do not forward |
| `400 Bad Request` | Malformed ICAP request |
| `405 Method Not Allowed` | Unsupported method |

A `X-Scan-Verdict` header carries the verdict for logging on the proxy side.

### Squid integration

```
icap_enable on
icap_send_client_ip on
icap_service zephyr_resp respmod_precache bypass=0 icap://127.0.0.1:1344/respmod
adaptation_access zephyr_resp allow all
```

`bypass=0` is deliberate: if ZephyrScan is unreachable, Squid fails closed
rather than forwarding unscanned content.

## Configuration

Layered, lowest precedence first:

1. Built-in defaults
2. A TOML file (`--config <path>` or `ZEPHYR_CONFIG`)
3. Environment variables prefixed `ZEPHYR_`, with `__` as the nesting separator

```bash
ZEPHYR_SCAN__AI_ENABLED=true
ZEPHYR_CACHE__ENABLED=true
ZEPHYR_CACHE__URL=redis://redis:6379
```

See `conf/zephyrscan.toml.example` for every key and its default.
