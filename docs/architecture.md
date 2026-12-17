# Architecture

## Overview

ZephyrScan is a content-security scanning engine for structured documents —
XML, HL7 v2 and JSON. It is **not** a general-purpose antivirus: it does not
analyse PE/ELF binaries. Its job is to decide whether a document payload is
safe to pass to a downstream system.

```
  ICAP Client / HTTP Client
          │
          ▼
  ┌─────────────────────────────────┐
  │         ZephyrScan              │
  │                                 │
  │  ┌───────────┐  ┌───────────┐   │
  │  │ ICAP/HTTP │  │  管理API   │   │
  │  │  Server   │  │  (配置/    │   │
  │  │           │  │   监控)    │   │
  │  └─────┬─────┘  └───────────┘   │
  │        │                        │
  │        ▼                        │
  │  ┌─────────────────────────┐    │
  │  │     Scan Pipeline       │    │
  │  │  1. Pre-check           │    │
  │  │  2. Parse               │    │
  │  │  3. AI Analyze          │    │
  │  │  4. Rule Match          │    │
  │  │  5. Verdict             │    │
  │  └────────────┬────────────┘    │
  │               │                 │
  │               ▼                 │
  │  ┌─────────────────────────┐    │
  │  │  ONNX Runtime (AI推理)  │    │
  │  └─────────────────────────┘    │
  │               │                 │
  │               ▼                 │
  │  ┌─────────────────────────┐    │
  │  │  Redis (结果缓存)       │    │
  │  └─────────────────────────┘    │
  └─────────────────────────────────┘
```

## Module map

| Module | Path | Responsibility |
|---|---|---|
| ICAP server | `src/server/icap.rs` | RFC 3507 listener, RESPMOD/REQMOD/OPTIONS |
| HTTP API | `src/server/http.rs` | Scan endpoint, health, status |
| Pipeline | `src/pipeline/mod.rs` | Stage orchestration, `ScanRequest`/`ScanReport` |
| Pre-check | `src/pipeline/precheck.rs` | Size limits, type sniffing, bomb guards |
| Parser | `src/pipeline/parser.rs` | XML / HL7 / JSON structural extraction |
| AI analyzer | `src/pipeline/analyzer.rs` | ONNX inference (Phase 3) |
| Rule engine | `src/pipeline/rules.rs` | L1 signature matching |
| Verdict | `src/pipeline/verdict.rs` | Finding fusion, thresholds |
| Cache | `src/cache/` | Redis result cache, FNV-1a keying |
| Config | `src/config/mod.rs` | Layered TOML + env loading |
| Logging | `src/util/logger.rs` | Structured JSON / pretty output |

## Scan pipeline

Stages run in a fixed order. Each may append `Finding`s; none may short-circuit
except pre-check, which is terminal on rejection.

### 1. Pre-check

Cheap guards that run before any parsing:

- **Size limit** — payloads above `scan.max_body_bytes` are rejected outright.
- **Type consistency** — a payload declared as XML/HL7/JSON that sniffs as a
  binary archive is rejected.
- **DTD entity guard** — a byte-level heuristic that catches
  `<!DOCTYPE ... <!ENTITY` before the parser sees the document.

### 2. Parse

Produces a `Parsed` view: format, field names, node count, max depth, and any
findings raised during parsing.

The parser is **non-validating**. It never resolves external entities and never
fetches remote schemas. Constructs that would require either are reported as
findings instead:

| Construct | Rule id | Severity |
|---|---|---|
| `<!DOCTYPE ... SYSTEM/PUBLIC` | `xml.doctype` | critical |
| `<!DOCTYPE ...>` (internal only) | `xml.doctype` | warn |
| `<xsl:stylesheet>` | `xml.xslt.stylesheet` | critical |
| `<xi:include>` | `xml.xinclude` | warn |
| `<script>` / `<object>` / `<embed>` | `xml.active_content` | critical |

Two hard ceilings bound pathological input independently of byte size:
`MAX_NODES = 200_000` and `MAX_DEPTH = 128`.

A parse failure is **not** fatal — it is recorded as a `parser.failed` finding
and the pipeline continues to rule matching, which operates on raw bytes.

### 3. AI analysis (L2)

Runs an ONNX classifier over the parsed payload. The model contract is fixed:

| | |
|---|---|
| Input | `input_ids`, `int64`, shape `[batch, 512]` |
| Output | `malicious_prob`, `float32`, shape `[batch, 1]`, range `0..1` |

Tokenization is currently **byte-level** — each byte becomes its numeric value,
padded with zeros and truncated to 512. This exists so the pipeline can be
exercised before a real vocabulary is trained; Phase 3.2 replaces it with the
tokenizer that ships alongside the trained model.

A payload whose probability clears `scan.ai_threshold` produces a `critical`
finding. Inference failures produce a `warn` finding rather than passing
silently — the layer never fails open.

The model is loaded once at startup and shared immutably. If loading fails, the
scanner logs a warning and runs degraded; it does not refuse to start.

### 4. Rule matching (L1)

Matched against raw bytes, so rules still fire on payloads the parser could not
handle.

Two backends:

| Backend | When | Source |
|---|---|---|
| **yara-x** | `rules_dir` loads successfully | `rules/*.yar` |
| **built-in** | fallback, or no corpus loaded | `src/pipeline/rules.rs` |

The yara-x engine compiles every `*.yar` file in `scan.rules_dir` at startup.
A corpus that fails to compile logs a warning and falls back to the built-in
set — the scanner keeps running rather than refusing to start. The active
backend is reported by `GET /api/v1/status` as `rules_backend`.

Severity comes from each rule's `meta.severity`; `meta.description` becomes the
finding message.

### 5. Verdict fusion

Findings are weighted by severity and normalized into a `0.0..=1.0` score:

| Severity | Weight |
|---|---|
| `info` | 0.1 |
| `warn` | 0.4 |
| `critical` | 1.0 |

A single `critical` finding is decisive — the verdict is `malicious` regardless
of score. Otherwise the score is compared against `scan.block_threshold` and
`scan.suspect_threshold`.

## Fail-closed

The engine **never fails open**:

- A stage error produces `Verdict::Error`, which blocks.
- `ScanReport::is_blocking()` returns `true` for anything that is not
  explicitly `Clean`.
- A cache failure degrades to a fresh scan, never to a cached wrong answer.
- A missing AI model produces a `warn` finding and a degraded run, not a
  silent pass.

The one deliberate exception: an unavailable Redis is treated as a performance
problem, not a correctness problem. The scan still runs.

## Logging and redaction

Logs are structured JSON in production. **Payload bytes never reach the log.**
Log identifiers, sizes, verdicts and rule ids — never content. This matters
because payloads routinely carry patient data.

## Caching

Cache keys are `{prefix}:scan:{fnv1a(body)}`. FNV-1a is used because it is
stable across processes and restarts. Collisions are possible in principle; the
consequence is a stale verdict for a different payload, so the TTL is kept
short (default 1 hour).

## Performance targets

| Metric | Target |
|---|---|
| 10 MB file scan | ≤ 1 s (L1+L2) |
| Concurrent connections | ≥ 100 |
| Memory (excl. model) | ≤ 512 MB |
| Model size | ≤ 100 MB (ONNX) |

## Roadmap

| Phase | Scope |
|---|---|
| 1 | Skeleton, ICAP/HTTP, rule engine, basic scanning |
| 2 | yara-x backend, full XML/HL7 parsing, verdict tuning |
| 3 | Dataset, ONNX model, inference integration |
| 4 | Redis cache, audit logging, config, docs, benchmarks |
