---
name: zephyr-architecture
description: Explain ZephyrScan's scan pipeline, module boundaries, and non-negotiable invariants. Use when adding a pipeline stage, changing verdict logic, modifying the parser, or when unsure which module owns a responsibility.
version: 2.0.0
---

# ZephyrScan Architecture

## What this project is

A content-security scanning engine for **structured documents** — XML, HL7 v2, JSON. It decides whether a document payload is safe to pass downstream.

It is **not** a general-purpose antivirus. It does not analyse PE/ELF binaries. Do not add binary-malware detection.

## Module map

| Module | Path | Responsibility |
|---|---|---|
| ICAP server | `src/server/icap.rs` | RFC 3507 listener, RESPMOD/REQMOD/OPTIONS, Preview mode |
| HTTP API | `src/server/http.rs` | `/health`, `/api/v1/status`, `/api/v1/scan`, `/api/v1/rules/reload`, `/api/v1/report/*` |
| Pipeline | `src/pipeline/mod.rs` | Stage orchestration, `ScanRequest`/`ScanReport` |
| Pre-check | `src/pipeline/precheck.rs` | Size limits, type sniffing, bomb guards, type allowlist, timeout budget |
| Parser | `src/pipeline/parser.rs` | XML / HL7 / JSON structural extraction |
| AI analyzer | `src/pipeline/analyzer.rs` | ONNX inference (L2) |
| Rule engine | `src/pipeline/rules.rs` | L1 signature matching, hot reload, community rule import |
| Heuristic | `src/pipeline/heuristic.rs` | L1.5 structural and content anomaly detection |
| Verdict | `src/pipeline/verdict.rs` | Finding fusion, thresholds |
| Cache | `src/cache/` | Multi-level: Redis (L1) → Persistence (L2) → Engine (L3) |
| Reporting | `src/report/` | Scan metadata recording, CLI query, HTTP API |
| Config | `src/config/mod.rs` | Layered TOML + env vars + `include` |
| Logging | `src/util/logger.rs` | Structured JSON/pretty + file rotation + gzip |

## Pipeline stages

Stages run in fixed order. Each may append `Finding`s. Only pre-check is terminal on rejection.

1. **Pre-check** — size limits, type allowlist, type sniffing, DTD entity guard, timeout budget.
2. **Parse** — produces `Parsed { format, fields, node_count, max_depth, findings }`.
3. **AI analyze** (L2) — ONNX inference; skipped when no model is loaded.
4. **Rule match** (L1) — runs on raw bytes; supports hot reload.
5. **Heuristic** (L1.5) — structural anomalies, content anomalies, entropy detection.
6. **Verdict** — fuses findings into `(Verdict, score)`.

A parse failure is **not** fatal. It records a `parser.failed` finding and the pipeline continues to rule matching.

## Invariants — do not break these

### Fail-closed

The engine never fails open.

- A stage error produces `Verdict::Error`, which blocks.
- `ScanReport::is_blocking()` returns `true` for anything not explicitly `Clean`.
- A cache failure degrades to a fresh scan, never to a cached wrong answer.
- A missing AI model produces a `warn` finding and a degraded run, not a silent pass.
- Rule hot-reload failure preserves the old engine unchanged.

The one deliberate exception: unavailable Redis is a performance problem, not a correctness problem. The scan still runs.

### Payload bytes never reach the log

Log identifiers, sizes, verdicts, and rule ids — **never content**. Payloads routinely carry sensitive data. This applies to `tracing` calls, error messages that get logged, and `Finding::message`.

### Payload bytes never reach reporting

Reporting records metadata only (format, verdict, finding count, latency, size) — **never payload content**.

### Parser is non-validating

The parser never resolves external entities and never fetches remote schemas. Anything requiring either becomes a `Finding` instead.

### Resource ceilings

Independent of byte size, to bound pathological input:

- `MAX_NODES = 200_000`
- `MAX_DEPTH = 128`
- `scan.max_body_bytes` (default 32 MiB)

## Streaming reception

Streaming is a **transport-layer concern, not a scanning-layer concern** — the server processes whatever data arrives, and the caller decides via protocol mechanisms.

### ICAP

The caller decides via the `Preview` header:

- **Sends `Preview: 1024`**: server reads 1KB → early verdict → hit returns 204/403 directly; miss replies `100 Continue` and continues.
- **No `Preview`**: server reads the full encapsulated body → full scan.

No server-side configuration needed.

### HTTP

The caller decides via transfer encoding:

- **`Transfer-Encoding: chunked`**: scan while receiving, return on hit.
- **`Content-Length: N`**: scan while receiving, return on hit (no need to wait for all N bytes).

No server-side configuration needed.

### Configuration

| Setting | Default | Purpose |
|---|---|---|
| `scan.stream_window_kb` | 64 | First-verdict window size (KB) |
| `scan.stream_early_verdict` | true | Allow early verdict |

## ICAP compliance

- OPTIONS advertises `Allow: 204` and `Preview: 1024`
- 204 responses include `Encapsulated: null-body=0`
- 403 responses include `X-Infection-Found` header and JSON body
- Responses use `Transfer-Encoding: chunked`
- Supports `Connection: close`

## Verdict scoring

Findings are weighted by severity and the total is clamped to `0.0..=1.0`:

| Severity | Weight |
|---|---|
| `info` | 0.1 |
| `warn` | 0.4 |
| `critical` | 1.0 |

A single `critical` is decisive — verdict is `malicious` regardless of score. Otherwise the score is compared against `scan.block_threshold` (0.8) and `scan.suspect_threshold` (0.3).

Resulting ladder with default thresholds:

| Findings | Score | Verdict |
|---|---|---|
| 1 × info | 0.1 | clean |
| 3 × info | 0.3 | suspicious |
| 1 × warn | 0.4 | suspicious |
| 2 × warn | 0.8 | malicious |
| 1 × critical | 1.0 | malicious |

## Heuristic analysis

Does not rely on known signatures; detects unknown threats through structural and content anomalies.

| Category | Check | Config Key | Default |
|---|---|---|---|
| Structure | Nesting depth anomaly | `heuristic_max_depth` | 20 |
| Structure | Node count anomaly | `heuristic_max_nodes` | 100000 |
| Content | High entropy | `heuristic_entropy_threshold` | 4.5 |
| Content | Oversized field | `heuristic_max_field_len` | 4096 |
| Content | Control characters | — | — |
| Content | Encoded content | — | — |

Master switch `heuristic_enabled` defaults to `true`. Zero overhead when disabled.

## Configuration structure

Configs are split by module and included via `include`:

```
conf/
├── zephyrscan.toml    ← Main (server + include)
├── scan.toml          ← Scan pipeline
├── llm.toml           ← LLM
├── redis.toml         ← Redis (L1 cache + task store)
├── logging.toml       ← Logging (with rotation)
└── report.toml        ← Reporting
```

Precedence: included files < main file < env vars.

## ICAP offset semantics

`Encapsulated: req-hdr=0, res-hdr=137, res-body=274` — the body offset is **absolute from the start of the encapsulated section**, so skip exactly 274 bytes. Do not subtract the preceding header offsets.

## Naming note

`src/cache/redis_cache.rs` is deliberately **not** named `redis.rs` — that would shadow the `redis` crate and break path resolution.
