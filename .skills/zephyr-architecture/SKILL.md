---
name: zephyr-architecture
description: Explain ZephyrScan's scan pipeline, module boundaries, and non-negotiable invariants. Use when adding a pipeline stage, changing verdict logic, modifying the parser, or when unsure which module owns a responsibility.
version: 1.0.0
---

# ZephyrScan Architecture

## What this project is

A content-security scanning engine for **structured documents** — XML, HL7 v2,
JSON. It decides whether a document payload is safe to pass downstream.

It is **not** a general-purpose antivirus. It does not analyse PE/ELF binaries.
Do not add binary-malware detection.

## Module map

| Module | Path | Owns |
|---|---|---|
| ICAP server | `src/server/icap.rs` | RFC 3507 listener, RESPMOD/REQMOD/OPTIONS |
| HTTP API | `src/server/http.rs` | `/health`, `/api/v1/status`, `/api/v1/scan` |
| Pipeline | `src/pipeline/mod.rs` | Stage orchestration, `ScanRequest`/`ScanReport` |
| Pre-check | `src/pipeline/precheck.rs` | Size limits, type sniffing, bomb guards |
| Parser | `src/pipeline/parser.rs` | XML / HL7 / JSON structural extraction |
| AI analyzer | `src/pipeline/analyzer.rs` | ONNX inference (stub until Phase 3) |
| Rule engine | `src/pipeline/rules.rs` | L1 signature matching |
| Verdict | `src/pipeline/verdict.rs` | Finding fusion, thresholds |
| Cache | `src/cache/` | Redis result cache, FNV-1a keying |
| Config | `src/config/mod.rs` | Layered TOML + env loading |
| Logging | `src/util/logger.rs` | Structured JSON / pretty output |

## Pipeline stages

Stages run in fixed order. Each may append `Finding`s. Only pre-check is
terminal on rejection.

1. **Pre-check** — size limit, declared-vs-actual type, DTD entity guard.
2. **Parse** — produces `Parsed { format, fields, node_count, max_depth, findings }`.
3. **AI analyze** (L2) — stubbed; seam is stable for Phase 3.
4. **Rule match** (L1) — runs on raw bytes, so it fires even when parsing failed.
5. **Verdict** — fuses findings into `(Verdict, score)`.

A parse failure is **not** fatal. It records a `parser.failed` finding and the
pipeline continues to rule matching.

## Invariants — do not break these

### Fail-closed

The engine never fails open.

- A stage error produces `Verdict::Error`, which blocks.
- `ScanReport::is_blocking()` returns `true` for anything not explicitly `Clean`.
- A cache failure degrades to a fresh scan, never to a cached wrong answer.
- A missing AI model produces a `warn` finding and a degraded run, not a silent pass.

The one deliberate exception: unavailable Redis is a performance problem, not a
correctness problem. The scan still runs.

### Payload bytes never reach the log

Log identifiers, sizes, verdicts, and rule ids — **never content**. Payloads
routinely carry patient data. This applies to `tracing` calls, error messages
that get logged, and `Finding::message`.

### Parser is non-validating

The parser never resolves external entities and never fetches remote schemas.
Anything requiring either becomes a `Finding` instead.

### Resource ceilings

Independent of byte size, to bound pathological input:

- `MAX_NODES = 200_000`
- `MAX_DEPTH = 128`
- `scan.max_body_bytes` (default 32 MiB)

## Verdict scoring

Findings are weighted by severity and the total is clamped to `0.0..=1.0`:

| Severity | Weight |
|---|---|
| `info` | 0.1 |
| `warn` | 0.4 |
| `critical` | 1.0 |

A single `critical` is decisive — verdict is `malicious` regardless of score.
Otherwise the score is compared against `scan.block_threshold` (0.8) and
`scan.suspect_threshold` (0.3).

Resulting ladder with default thresholds:

| Findings | Score | Verdict |
|---|---|---|
| 1 × info | 0.1 | clean |
| 3 × info | 0.3 | suspicious |
| 1 × warn | 0.4 | suspicious |
| 2 × warn | 0.8 | malicious |
| 1 × critical | 1.0 | malicious |

## ICAP offset semantics

`Encapsulated: req-hdr=0, res-hdr=137, res-body=274` — the body offset is
**absolute from the start of the encapsulated section**, so skip exactly 274
bytes. Do not subtract the preceding header offsets.

## Naming note

`src/cache/redis_cache.rs` is deliberately **not** named `redis.rs` — that
would shadow the `redis` crate and break path resolution.
