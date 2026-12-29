# Architecture Design

## Overview

ZephyrScan is a content security scanning engine for structured documents — supporting XML, HL7 v2, and JSON — and binary formats including PE, ELF, archives, Office documents, and PDF. It combines signature-based detection with structural heuristics and AI inference to identify threats.

```
  ICAP Client / HTTP Client
          │
          ▼
  ┌─────────────────────────────────┐
  │         ZephyrScan              │
  │                                 │
  │  ┌───────────┐  ┌───────────┐   │
  │  │ ICAP/HTTP │  │  Mgmt API │   │
  │  │  Server   │  │  (config/ │   │
  │  │           │  │  monitor) │   │
  │  └─────┬─────┘  └───────────┘   │
  │        │                        │
  │        ▼                        │
  │  ┌─────────────────────────┐    │
  │  │     Scan Pipeline       │    │
  │  │  1. Precheck            │    │
  │  │  2. Parse               │    │
  │  │  3. AI Analyze          │    │
  │  │  4. Rule Match          │    │
  │  │  5. Verdict             │    │
  │  └────────────┬────────────┘    │
  │               │                 │
  │               ▼                 │
  │  ┌─────────────────────────┐    │
  │  │  ONNX Runtime (AI)      │    │
  │  └─────────────────────────┘    │
  │               │                 │
  │               ▼                 │
  │  ┌─────────────────────────┐    │
  │  │  Redis (Result Cache)   │    │
  │  └─────────────────────────┘    │
  └─────────────────────────────────┘
```

## Module Map

| Module | Path | Responsibility |
|---|---|---|
| ICAP Service | `src/server/icap.rs` | RFC 3507 listener, RESPMOD/REQMOD/OPTIONS |
| HTTP API | `src/server/http.rs` | Scan endpoint, health check, status query |
| Transport Security | `src/server/tls.rs` | Inbound TLS / mTLS on the HTTP listener; fails closed at startup |
| Config Reload | `src/config/reload.rs` | Live policy reload on SIGHUP or file change; refuses a bad config, never half-applies |
| Task Storage | `src/server/task_store.rs` | Async scan task state: process-local by default, or Redis shared across replicas |
| Pipeline | `src/pipeline/mod.rs` | Stage orchestration, `ScanRequest`/`ScanReport` |
| Precheck | `src/pipeline/precheck.rs` | Size limits, type sniffing, bomb guards |
| Format Detection | `src/pipeline/binary.rs` | Binary format detection (PE/ELF/OLE/PDF/archives) |
| Parser | `src/pipeline/parser.rs` | XML / HL7 / JSON structural extraction |
| Unpack | `src/pipeline/unpack.rs` | Archive extraction (ZIP/TAR/GZIP/7z) with bomb guards |
| AI Analyzer | `src/pipeline/analyzer.rs` | ONNX inference, inference timeout degradation, score drift monitoring (Phase 3) |
| Feedback | `src/pipeline/feedback.rs` | FP/FN labeling loop, in-memory ring + optional database write-through |
| Rule Engine | `src/pipeline/rules.rs` | L1 signature matching, hot reload, version history |
| Rule Distribution | `src/pipeline/rule_dist.rs` | Verified rule bundles across a cluster (SHA-256 + HMAC + replay protection) |
| Model Distribution | `src/pipeline/model_dist.rs` | Verified L2 model delivery (SHA-256 + HMAC + persisted replay watermark + load-before-swap) |
| Heuristic Analysis | `src/pipeline/heuristic.rs` | L1.5 structural and content anomaly detection |
| Binary Heuristic | `src/pipeline/binary_heuristic.rs` | PE/ELF structural analysis |
| VBA Detection | `src/pipeline/vba.rs` | Office macro threat detection |
| PDF Detection | `src/pipeline/pdf.rs` | PDF JS/embedded files, FlateDecode stream recovery |
| Archive Heuristic | `src/pipeline/archive_heuristic.rs` | 7z/RAR structural anomaly detection |
| Verdict | `src/pipeline/verdict.rs` | Finding fusion, threshold scoring |
| CDR | `src/pipeline/cdr.rs` | Content disarm and reconstruction, mandatory re-scan gate |
| SIEM Export | `src/util/siem.rs` | CEF / LEEF / RFC 5424 Syslog export over UDP or TCP |
| SLO Alerting | `src/util/slo.rs` | Sliding-window SLO evaluation and breach alerts |
| Lifecycle | `src/util/lifecycle.rs` | Startup / readiness / draining state for rolling upgrades |
| Cache | `src/cache/` | Multi-level result cache (Redis L1 → persistence L2), SHA-256 key generation |
| Reporting | `src/report/` | Scan metadata recording and querying |
| ACL | `src/acl.rs` | IP filtering, API key authentication, constant-time comparison |
| Metrics | `src/util/metrics.rs` | Counters, latency histogram, Prometheus exposition |
| RBAC | `src/rbac.rs` | Role-based permissions bound to API keys |
| Tenancy | `src/tenant.rs` | Per-tenant policy overrides and isolation |
| Config | `src/config/mod.rs` | Layered TOML + env var loading |
| Logging | `src/util/logger.rs` | Structured JSON / pretty output |

## Scan Pipeline

Stages execute in a fixed order. Each stage may append a `Finding`; no stage may short-circuit except precheck — precheck is terminal on rejection.

### 1. Precheck

Cheap guards that run before any parsing:

- **Size limit** — payloads exceeding `scan.max_body_bytes` are rejected outright. Always enforced.
- **Type allowlist** — `precheck_allowed_types` rejects formats not on the allowed list.
- **Type consistency** — payloads declared as XML/HL7/JSON but sniffed as binary archives are rejected.
- **DTD entity guard** — byte-level heuristic catches `<!DOCTYPE ... <!ENTITY` before the parser sees the document.
- **Timeout budget** — `precheck_timeout_ms` caps precheck duration; remaining checks are skipped on timeout.
- **Error policy** — `precheck_on_error` decides `skip` (let the engine decide) or `reject` when precheck itself errors.

### 1.5 Format Detection

Detects binary formats by magic bytes and routes to the appropriate analysis path:

| Detected type | Analysis path |
|---|---|
| XML / HL7 / JSON / text | Structured path (parse → AI → heuristic) |
| PE / ELF / Mach-O | Binary heuristics → rule matching |
| ZIP / TAR / GZIP / 7z | Unpack → recursive scan |
| 7z / RAR | Structure heuristics, then unpack (7z) or reject (RAR, fail-closed) |
| OLE (legacy Office) | VBA macro detection → rule matching |
| PDF | PDF threat detection → rule matching |

### 2. Parse

Produces a `Parsed` view: format, field names, node count, max depth, and any findings raised during parsing.

The parser is **non-validating**. It never resolves external entities, never fetches remote schemas. Constructs requiring either are reported as findings:

| Construct | Rule ID | Severity |
|---|---|---|
| `<!DOCTYPE ... SYSTEM/PUBLIC` | `xml.doctype` | critical |
| `<!DOCTYPE ...>` (internal only) | `xml.doctype` | warn |
| `<xsl:stylesheet>` | `xml.xslt.stylesheet` | critical |
| `<xi:include>` | `xml.xinclude` | warn |
| `<script>` / `<object>` / `<embed>` | `xml.active_content` | critical |

Two hard limits constrain pathological inputs independent of byte size: `MAX_NODES = 200_000` and `MAX_DEPTH = 128`.

Parse failure is **not** fatal — it is recorded as a `parser.failed` finding, and the pipeline continues to the rule-matching stage, which operates on the raw bytes.

### 3. AI Analysis (L2)

Runs an ONNX classifier over the parsed payload. The model contract is fixed:

| | |
|---|---|
| Input | `input_ids`, `int64`, shape `[batch, 512]` |
| Output | `malicious_prob`, `float32`, shape `[batch, 1]`, range `0..1` |

Tokenization is currently **byte-level** — each byte becomes its numeric value. Long payloads are split into **overlapping windows** (stride = half a window) rather than truncated, so a threat deep in a 32 MiB payload is still scored. The window count is capped (`MAX_WINDOWS = 2048`) to bound work on pathological input; each window is scored and the highest probability across windows is used. This byte-level contract gets the pipeline running before a real vocabulary is trained; Phase 3.2 will replace it with a tokenizer shipped alongside the trained model.

Payloads whose probability exceeds `scan.ai_threshold` produce a `critical` finding. Inference failure produces a `warn` finding rather than a silent pass — the layer never fails open.

**Model-missing behaviour:** when `ai_enabled = true` but no model is installed (or loading fails), the pipeline emits an `ai.model_missing` **Warn** finding instead of silently passing the payload. The model is loaded once at startup and shared immutably. If loading fails, the scanner logs a warning and runs in degraded mode; it does not refuse to start. `GET /api/v1/status` reports `ai_model_loaded`, `ai_model_version`, and `ai_fast_mode`.

**Inference timeout and degradation.** A single inference call is bounded by `scan.ai_inference_timeout_ms` (default 2000; `0` disables the budget). The deadline is checked between windows, so a pathological payload cannot multiply into unbounded work. On expiry the analyzer returns an `ai.inference_timeout` **Warn** finding and the other engines still run — a slow model can neither hang a request nor degrade silently. Whether that finding then *blocks* is policy: with `scan.fail_closed_on_stage_error = true` (the default) the scan escalates to `Verdict::Error`/block, because the engine did not finish judging; with the switch off it lands in Monitor. See *Fail-closed escalation* under the scan pipeline.

**Drift monitoring.** Every inference probability is folded into a lock-free running mean (`DRIFT` counters: sample count, scaled score sum, flagged count). Once at least `DRIFT_MIN_SAMPLES` (20) inferences have been observed, `observe_score()` compares the running mean against `scan.ai_threshold`; a deviation larger than `scan.ai_drift_threshold_delta` (default 0.25; `0.0` disables monitoring) increments the `zephyrscan_ai_drift_events_total` metric and fires an **edge-triggered** warning log (rising edge into drift, info on recovery). Drift is **observability only** and is deliberately not a per-scan finding: it describes the fleet baseline, not the payload. Attaching it to individual scans previously flagged every benign file after a run of malicious traffic dragged the running mean up — measured at 27–62% benign false positives on the corpus gate from that mechanism alone. Current values are exposed through `observed_mean_score()`, `observed_count()`, and `observed_flagged()`.

**FP/FN feedback loop.** Analysts label scan outcomes as false positives or false negatives through `POST /api/v1/feedback`; labels are retained in a bounded in-memory ring (`MAX_RECORDS = 1000`, oldest evicted first) and summarised by `GET /api/v1/feedback`. The loop is gated by `scan.feedback_enabled` (default `true`): when disabled, submissions are refused with `403` before anything is stored. Storage has two tiers selected by `scan.feedback_persistence` (default `false`): the memory ring alone, or write-through to the `feedback_records` table in the report database (reusing `cache.persistence`), which survives restarts and is what a retraining pipeline consumes — a failed durable write surfaces as `503` to the caller instead of a silent drop, and the memory ring is still updated first. Only `scan_id`, the label, an optional engine, a note, and a timestamp are stored; **no payload bytes ever enter the store**, preserving the logging invariant.

#### Fast Mode

When `scan.ai_fast_mode` is enabled, L2 runs statistical analysis instead of ONNX inference — no model is required. Signals:

| Signal | Contribution |
|---|---|
| Character entropy above `scan.heuristic_entropy_threshold` | +0.3 |
| Suspicious keyword density (`eval(`, `powershell`, …) | +0.15 / +0.3 |
| Longest base64-alphabet run (40+ chars) | +0.2 |
| Hex / unicode escape sequences | +0.2 |
| Length anomaly (very short or very long) | +0.1 |

Score at or above `scan.ai_threshold` produces a `critical` finding (`ai.fast_classifier`); at or above `scan.suspect_threshold` a `warn` finding (`ai.fast_suspicious`). The entropy threshold is shared with L1.5 heuristic analysis so both layers judge obfuscation by one consistent standard.

Fast mode and ONNX inference are mutually exclusive branches: when fast mode is on, the ONNX session is never touched. It is useful for high-throughput gateways where per-request inference latency is unacceptable, or where no trained model is deployed.

### 4. Rule Matching (L1)

Matches against the raw bytes, so rules can still fire on payloads the parser could not handle.

Two backends:

| Backend | When used | Source |
|---|---|---|
| **yara-x** | `rules_dir` loaded successfully | `rules/*.yar` |
| **Built-in** | Fallback, or no rule set loaded | `src/pipeline/rules.rs` |

The yara-x engine compiles every `*.yar` file in `scan.rules_dir` at startup. A rule set that fails to compile logs a warning and falls back to the built-in rules — the scanner keeps running rather than refusing to start. The active backend is reported by `GET /api/v1/status` as `rules_backend`.

Each YARA scan is bounded by `scan.rules_scan_timeout_ms` (default 1000 ms) so a malicious or pathological rule cannot exhaust CPU. On timeout a `rules.scan_timeout` **Warn** finding is recorded — the payload is not silently passed through. Set to `0` to disable the timeout (not recommended).

#### Rule Management and Hot Reload

Rules support runtime hot-reload without restarting the service:

```bash
# 1. Import community YARA rules
python scripts/import_rules.py https://github.com/Yara-Rules/rules

# 2. Hot-reload
curl -X POST http://localhost:8080/api/v1/rules/reload
```

Hot-reload uses a `RwLock` to swap the global engine. On compilation failure the old engine is preserved unchanged — an update must never weaken existing protection.

#### Rule Set Versioning and Rollback

Each rule set gets a **content-derived version** (a short SHA-256 over the sorted rule sources) — two loads of the same corpus yield the same version, a different corpus yields a different one. The active version and rule count are reported by `GET /api/v1/status` (`rules_version`, `rules_loaded`, `rules_history`).

Every successful hot-reload retains the outgoing engine in a bounded history (8 deep). A bad rule update is reverted atomically, without a restart:

```bash
curl -X POST http://localhost:8080/api/v1/rules/rollback
```

Rollback restores the most recently replaced engine and makes the reload/rollback pair reversible (the engine being replaced becomes the new history head). Rolling back with an empty history returns `409 Conflict`.

**YARA `meta` convention:** rule severity comes from `meta.severity` (`critical` / `warn` / `info`, default `warn`); the finding message comes from `meta.description`. Rules without these fields still load and match, but carry default severity and a generic message.

#### Rule Distribution Across a Cluster

Hot-reload solves updating rules on *one* node. A cluster needs the same rules everywhere, and needs a way to notice when node 7 is still running last month's rule set. Distribution delivers the rule set to every node as a **verified bundle** and installs it through the same atomic swap a hot-reload uses (`src/pipeline/rule_dist.rs`).

**Rule distribution is a detection-disablement channel.** Anyone who can write to the distribution source can replace the fleet's rules with a set that matches nothing, and every node will then report `clean` for everything while every dashboard stays green. Three separate properties defend against that — and they are not the same property:

| Property | Mechanism | What it stops |
|---|---|---|
| **Integrity** | SHA-256 per file, listed in the manifest | A truncated or corrupted download becoming the active rule set |
| **Authenticity** | HMAC-SHA256 over the manifest, keyed by `signing_key` | An attacker who can write to the distribution source |
| **Freshness** | Monotonic `sequence`, downgrade refused by default | Replay of an older rule set whose gaps are already known |

The distinction between the first two matters and is easy to get wrong. **Per-file digests alone prove only that the files match the manifest sitting beside them** — an attacker who can rewrite the rules can rewrite the manifest too. Authenticity is therefore a separate switch, and `require_signature` refuses an unsigned bundle outright rather than accepting it with a warning. Configuration validation rejects plain `http://` distribution unless `require_signature` is true, since over plaintext anyone on the path can replace the fleet's rules.

**Fail-closed:** a bundle that fails *any* check is rejected and the currently loaded rule set is kept unchanged. There is no partial install and no "install what verified" — distribution failing is an availability problem for rule updates, never a reason to weaken detection that is already running.

Verification order (first failure wins, nothing installed):

1. manifest present and well-formed JSON, `schema` supported
2. bundle non-empty, within `max_files` and `max_total_bytes`
3. signature valid under `signing_key` — checked *before* the digests, so an unsigned bundle is reported as unsigned rather than as some downstream mismatch
4. each manifest entry names a plain `.yar` file — separators, `..`, absolute paths, drive letters and control characters are rejected, because **the manifest arrives from outside the process and its file names are untrusted input**
5. each file present, size matches, SHA-256 matches (compared in constant time)
6. `sequence` not below the installed one, unless `allow_downgrade`
7. rules compile — compiled into a fresh engine *first*, so a broken bundle never touches the running one

| Source | Use |
|---|---|
| `dir` | A mounted directory — Kubernetes ConfigMap, NFS, a sidecar-written volume |
| `http` | An HTTP(S) endpoint serving the bundle as `.tar.gz`, downloaded into a staging directory and verified identically |

Both transports converge on the same verification path, so a downloaded bundle is checked exactly as strictly as a mounted one. The staging directory is emptied before each download, so a rule file removed from the bundle cannot linger from a previous one and be compiled in. Archive members are accepted only if they are flat paths with safe names — the same boundary check as manifest entries, since those names also come from the network.

A bundle already installed is detected from the manifest alone, so a steady state costs a manifest read rather than a full rule compile. Distributed updates share the undo history with hot-reload, so `POST /api/v1/rules/rollback` reverts a distributed rule set exactly as it reverts a local one.

Rejections are counted in `zephyrscan_rule_dist_total{outcome="rejected"}`. **Alert on that counter**: it means nodes have stopped taking rule updates, and in practice that means the fleet is drifting apart in what it can detect.


#### Model Distribution (verified L2 delivery)

`src/pipeline/model_dist.rs` applies the rule-distribution trust scheme to
model artifacts: a signed manifest (SHA-256 per file, HMAC-SHA256 over a
canonical payload, same format as rule bundles with a `zephyrscan-model-v1`
domain tag), an extension allowlist (`.onnx` / `.json` only — a bundle is
not a file drop), and a **persisted** sequence watermark so replay
protection survives restarts. `model_dist.enabled = true` requires a
signing key: unsigned model distribution is a detection-disablement channel
(a model that scores everything benign replaces every AI verdict).

The install order is the safety property: the candidate model is loaded
into a fresh `Analyzer` **before** anything is written; only then are files
installed via write-temp-then-rename and the process-global analyzer
swapped with a single `Arc` write. A model that fails to load — or a bundle
that fails any check — leaves the running model and its verdicts untouched.

#### IOC Hash Matching (L1)

Matches each payload's **MD5 / SHA-1 / SHA-256** against a blocklist of known-bad
digests — consuming the signature repository's `hashes/{md5,sha1,sha256}.txt`
corpus (one hex digest per line). A hit produces an `ioc.hash_match` **Critical**
finding carrying the matched algorithm and a truncated digest for attribution.

| Setting | Default | Purpose |
|---|---|---|
| `ioc_enabled` | **true** | Master switch. The hash corpus ships in the repository and `ioc_dir` already points at it, so a default of `false` meant the shipped blocklist was never consulted. An exact digest match cannot false-positive |
| `ioc_dir` | `./zephyr-scan-signatures/hashes` | Corpus directory |

The blocklist is loaded once at startup and shared immutably; a missing or
malformed file is skipped with a warning and never blocks startup. `GET
/api/v1/status` reports `ioc_loaded` (digest count) and `ioc_enabled`.

Recommended community rule sources:

| Repository | Description |
|---|---|
| [Yara-Rules/rules](https://github.com/Yara-Rules/rules) | General-purpose YARA rule set |
| [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) | High-quality YARA rules (Florian Roth) |

Severity comes from each rule's `meta.severity`; `meta.description` becomes the finding message.

### 4.4.1 Decode / Normalization Layer (L1)

Raw-byte matching is bypassed by a single encoding pass — base64, hex, or
URL-encoding a payload hides it from every rule. The decode layer reverses that:
it recursively decodes the payload into alternate **views** and re-scans each
one with the same rule engine.

| Encoding | Detection |
|---|---|
| base64 | Longest base64-alphabet run ≥ `decode_min_run` |
| hex | Longest hex run ≥ `decode_min_run`, even length |
| URL | Any `%XX` sequence |

Each decoded view is scanned independently; a hit produces a `decoder.<rule_id>`
finding tagged with the **decoding path** (e.g. `raw -> base64 -> hex`) so the
encoded source is traceable. Findings never contain the decoded payload bytes.

Decoding is attacker-controlled, so it is strictly budgeted:

| Limit | Config | Default | Purpose |
|---|---|---|---|
| Layer depth | `decode_max_layers` | 3 | Nested encoding deeper than this is left undecoded (budget stop, not failure) |
| Total bytes | `decode_max_total_bytes` | 8 MiB | Bounds cumulative decoded output, defeating decode bombs |
| Min run | `decode_min_run` | 16 | Shorter runs are skipped, avoiding false positives on ordinary words |

Master switch `decode_enabled` is **on by default**, which closes the
single-encoding bypass. It was off, which meant the default configuration could
be evaded by one base64 pass. It was turned on only after measuring the effect on
false positives, since in a fail-closed engine a false positive blocks legitimate
traffic rather than logging: against the committed corpus and a battery of
realistic benign payloads — base64 of plain text and of JSON, a URL-encoded
query, a hex digest, a long base64 attachment, clinical XML, an HL7 message — it
produced **zero new false positives**, with detection unchanged at 7/7 and clean
samples unchanged at 0/4 flagged. `enabling_ioc_and_decode_adds_no_false_positives`
in `tests/test_corpus_regression.rs` keeps that true. The layer runs after the raw
rule stage and produces `Engine::Decoder` findings.

### 4.5 Heuristic Analysis (L1.5)

Identifies unknown threats by analyzing **structural anomalies** and **content anomalies**, without relying on known signatures. Master switch `heuristic_enabled` is on by default.

#### Structural Heuristics

| Detection | Config key | Default | Description |
|---|---|---|---|
| Abnormal nesting depth | `heuristic_max_depth` | 20 | Flag when document nesting exceeds threshold |
| Abnormal node count | `heuristic_max_nodes` | 100000 | Flag when node count exceeds threshold |

#### Content Heuristics

| Detection | Config key | Default | Description |
|---|---|---|---|
| High-entropy content | `heuristic_entropy_threshold` | 4.5 | Field value entropy too high (possibly encoded/obfuscated) |
| Oversized fields | `heuristic_max_field_len` | 4096 | Single field value length exceeds threshold |
| Control characters | — | — | Invisible control characters (`\x00`-`\x08`, etc.) |
| Encoded content | — | — | Contiguous base64/hex encoding exceeding 200 chars |

Entropy detection principle: normal English text has entropy around 3.5–4.0; random data around 7.5–8.0. Exceeding the threshold indicates the field content may be encoded, encrypted, or obfuscated.

### 5. Verdict Fusion and Policy

Findings are fused with **probabilistic OR** (independent-evidence fusion):

```
score = 1 - Π(1 - weight_i)
```

| Severity | Weight |
|---|---|
| `info` | 0.1 |
| `warn` | 0.4 |
| `critical` | 1.0 |

Unlike a linear sum, probabilistic OR saturates smoothly toward 1.0: many weak
findings cannot overshoot, and a single strong finding dominates. A single
`critical` finding is decisive — the verdict is `malicious` regardless of score.
Otherwise the score is compared against `scan.block_threshold` and
`scan.suspect_threshold`.

**Tiered action.** The verdict maps to a disposition:

| Verdict | Action |
|---|---|
| `clean` | `allow` |
| `suspicious` | `monitor` |
| `malicious` | `block` (or `quarantine` per `scan.action_malicious`) |
| `error` | `block` |

**Shadow mode** (`scan.shadow_mode`): the verdict and action are still computed
and recorded, but enforcement is suppressed — a would-be `block`/`quarantine`
is downgraded to `monitor` (record-only). This lets policy changes be evaluated
safely before enforcement.

**Exceptions** (`scan.exception_rule_prefixes`): findings whose `rule_id` starts
with a listed prefix are downgraded to `info`, so a known false positive cannot
escalate the verdict. This closes the false-positive loop without editing rules.

The response layer decides whether to reject from `report.should_block()`
(block/quarantine only) — so shadow mode never blocks a policy verdict, and
the verdict is still reported as `malicious`. One deliberate exception:
stage-error escalation (`scan.fail_closed_on_stage_error`, default on)
blocks even in shadow mode — an engine that could not finish judging is a
fact about the engine, not a policy outcome being rehearsed.

### 4.6 Binary Analysis (L1.5)

When a payload is detected as binary, the engine routes to a dedicated analysis path:

#### Archive Unpacking

Archives are extracted in memory with configurable limits:

| Format | Crate | Notes |
|---|---|---|
| ZIP | `zip` | Mature, encrypted entry detection |
| TAR | `tar` | Paired with `flate2`/`xz` for compression |
| GZIP | `flate2` | Single-stream decompression |
| 7z | `sevenz-rust2` | Pure-Rust LZMA/LZMA2 |
| RAR | — | Rejected (pure-Rust support incomplete) |

Safety limits (all configurable):

| Limit | Default | Purpose |
|---|---|---|
| Recursion depth | 3 | Nested archive protection |
| Total decompressed bytes | 64 MB | Bomb protection |
| Single entry size | 16 MB | Large file protection |
| Entry count | 1000 | Entry-count bomb protection |
| Compression ratio | 100:1 | Decompression bomb protection |

Encrypted entries are detected and reported as `Critical` (fail-closed).

**Recursion and attribution:** nested archives are unpacked recursively up to the
configured `binary_unpack_max_depth` (default 3); exceeding it emits a
`binary.unpack_depth_exceeded` `Critical` finding (fail-closed) rather than
silently stopping. Every entry's findings are prefixed with the archive entry
path (e.g. `docs/archive.zip!/payload.exe`), so a hit can be traced to the
offending entry. The archive **shell** (container bytes) is also run through
YARA matching, so a rule that matches only the outer container is still caught.

#### PE/ELF Structural Heuristics

Uses `goblin` for header parsing:

| Check | Config key | Description |
|---|---|---|
| Section entropy | `binary_heuristic_section_entropy_threshold` | High-entropy sections (packing indicator) |
| Packer detection | `binary_heuristic_detect_packing` | Known packer section names (UPX, ASPack) |
| Suspicious imports | `binary_heuristic_detect_suspicious_imports` | Process injection, anti-debug, keylogger APIs |
| RWX sections | `binary_heuristic_detect_rwx_sections` | Writable+executable sections |
| Overlay data | `binary_heuristic_detect_overlay` | Data appended after PE image |

#### VBA Macro Detection

Scans Office documents for suspicious macros:

| Format | Method |
|---|---|
| OOXML (.docx/.xlsm) | Extract `vbaProject.bin` from ZIP |
| Legacy OLE (.doc/.xls) | Scan for VBA stream signatures |

Suspicious indicators: auto-execution triggers, Shell/CreateObject APIs, network download APIs, obfuscation patterns.

**Compressed macro recovery:** the VBA compressor (MS-OVBA) is a proprietary RLE
scheme, not zlib, so macro code inside a `vbaProject.bin` `CompressedContainer`
is invisible to plain string matching. When `vba_decompress` is on (default),
each compressed container is decompressed and the content checks re-run on the
recovered plaintext, so compressed macros are detected.

#### PDF Threat Detection

Scans PDF for malicious content:

| Check | Finding | Severity |
|---|---|---|
| JavaScript | `pdf.javascript` | Critical |
| Embedded file | `pdf.embedded_file` | Warn |
| Auto-action | `pdf.auto_action` | Warn |
| Launch action | `pdf.launch_action` | Critical |
| XFA forms | `pdf.xfa` | Warn |
| Incremental update | `pdf.incremental_update` | Warn |

**Compressed stream recovery:** PDF object streams are commonly `/FlateDecode`
(zlib-deflate) compressed, hiding their content from raw-byte matching. When
`pdf_decompress_streams` is on (default), each `/FlateDecode` stream is
decompressed and the JavaScript / embedded-file / launch checks re-run on the
decompressed content. Decompression is bounded by `pdf_max_decompressed_bytes`
(default 16 MiB) to defeat bombs; `%%EOF` counting detects incremental updates
(appended revisions that a shallow first-xref parser would miss).

#### Archive Structural Heuristics

For 7z/RAR archives:

| Check | Description |
|---|---|
| Encrypted entries | Archive uses encryption (suspicious for business documents) |
| Header corruption | File header is malformed or truncated |
| Suspicious entry names | Executable extensions in archive names |

### 4.7 Sandbox Analysis (L3, async)

Optional dynamic analysis via an external sandbox service (`sandbox.enabled`). Only runs on the deep path (HTTP API); the gateway hot path is never blocked by it.

The flow is asynchronous end to end:

```
run_deep ──submit──> sandbox service
     │                    │
     └── register task ──>│  (minutes)
                          ▼
poller ──task_state──> pending / failed / finished
                          ▼
        get_report → merge findings → re-fuse verdict → cache writeback
```

- **Submit is fire-and-forget** — the scan response returns immediately with the L1/L2 verdict.
- **A background poller** checks pending tasks every 10 s. On completion, sandbox findings are merged into the original report, the verdict is re-fused with the **configuration captured at submit time**, and the enriched report is written back under the scan path's cache key — so subsequent scans of the same payload hit the enriched verdict.
- **Expiry** — tasks the sandbox never finishes are expired after `sandbox.timeout_secs` with a `sandbox.timeout` warning finding. The registry never grows unbounded.
- **Transient failures retry** — a report fetch failure keeps the task registered for the next poll instead of losing the analysis.
- **Backends** — `cuckoo` (Cuckoo Sandbox / CAPE), `joe` (Joe Sandbox, jbxapi v2), pluggable via the `SandboxAnalyzer` trait.

Sandbox failures produce `Severity::Warn` findings — never a silent pass. **Privacy:** enabling the sandbox sends full payload bytes to the sandbox endpoint; see the warnings in `conf/sandbox.toml.example`.

### 6. Content Disarm and Reconstruction (CDR)

CDR answers a different question from scanning. Scanning decides *"is this payload bad?"*. CDR asks *"can I hand the recipient a rebuilt version that is structurally safe, so the business flow does not have to break?"* It is optional, off by default, and reached only through `POST /api/v1/scan/cdr` — it is **not** a pipeline stage, and `run()` never invokes it.

```
payload ──> scan (original verdict, always reported)
   │
   └──> reconstruct ──> rebuilt bytes ──> full pipeline re-scan
                              │                    │
                              │              clean ┴ not clean
                              │                │         │
                              │          deliverable   declined
                              │          (+ base64)    (keep the block)
```

**The safety contract.** Reconstruction is never trusted on its own — a sanitiser is a parser, and parsers have bugs. So there are two steps, and the second is mandatory:

1. **Reconstruct** — strip active content and rebuild the payload.
2. **Re-scan** — run the *full* pipeline over the rebuilt bytes.

The rebuilt copy is deliverable **only if the re-scan comes back `Clean`**. A surviving hit, a reconstruction failure, an unsupported format, or a size limit all produce a *decline*, and the caller keeps its original block/quarantine decision. There is deliberately **no configuration knob to skip the re-scan** — a "trust the sanitiser" switch would be a fail-open footgun.

| Format | Strategy |
|---|---|
| XML / HTML markup | Strip `<!DOCTYPE`/`<!ENTITY`, `<?xml-stylesheet?>`, `<script>`-family elements, XSLT, `on*=` handlers, `javascript:`/`vbscript:`/`data:text/html` URLs, conditional comments |
| JSON | Re-parse and re-serialise — neutralises trailing garbage and polyglots |
| PDF | **Offset-preserving** neutralisation of active-content keywords |
| ZIP (incl. OOXML) | Drop macro-bearing and non-clean entries, rebuild the archive |
| GZIP | Decompress (bounded), reconstruct the inner payload, recompress |
| OLE, PE/ELF/Mach-O, 7z, RAR, TAR, HL7, unknown | **Declined** — no safe reconstruction exists |

**PDF: why offsets are preserved.** Each active keyword (`/JavaScript`, `/JS`, `/OpenAction`, `/Launch`, `/EmbeddedFile`, `/RichMedia`, `/XFA`, `/AA`, …) is overwritten with spaces of exactly the same length. PDF permits arbitrary whitespace between tokens, so every object offset in the `xref` table stays valid and the document still opens — it simply no longer carries an open action or a JavaScript entry point. Rebuilding the file from scratch would invalidate the xref table.

*Known limitation, and why it is safe:* keywords inside a `FlateDecode` stream are compressed and are therefore invisible to this pass. That is not a hole — the mandatory re-scan runs `pdf::analyze`, which *does* decompress and inspect those streams. If a live `/JS` survives inside a compressed stream, the re-scan is not clean and the reconstruction is declined. The gate converts a sanitiser blind spot into a decline rather than a bypass.

**Why CDR is not part of `ScanReport`.** The report is cached in Redis and persisted to the database. Carrying reconstructed payload bytes inside it would put payload content into the cache and the report store, weakening the "no payload bytes outside the payload path" invariant. The CDR endpoint therefore returns its own response object: the original report, a payload-free `CdrSummary` (removal kinds, construct names or entry paths, offsets, counts), and the rebuilt bytes base64-encoded only when they are deliverable.

**Resource bounds.** Reconstruction is bounded by `cdr.max_bytes`, `cdr.max_archive_entries`, `cdr.max_decompressed_bytes` and `scan.binary_unpack_max_depth`, so a disarm attempt cannot become a decompression-bomb or unbounded-recursion vector. Archive entries that are oversized, unreadable, or that do not themselves scan clean are dropped; an archive exceeding the entry limit is declined outright rather than partially rebuilt.

## Verdict Explainability (C2/V2)

Every `ScanReport` carries an `explain` section derived from the same data
`verdict::decide` computes, so the explanation cannot disagree with the
verdict:

| Section | Content |
|---|---|
| `contributing` | Deduplicated evidence that drove the score, each with its fusion weight (0.1/0.4/1.0) and how many raw findings (decoded views) it collapsed |
| `suppressed` | What the exception prefixes pardoned, naming the matching prefix |
| `fusion` | Score, both thresholds, Critical short-circuit flag, raw vs distinct evidence counts |
| `layers` | Per-layer outcome: `ran_hit{n}` / `ran_no_hit` / `off{flag}` — a "clean" verdict says which layers actually looked |
| `action` | Verdict → action mapping and shadow handling |

The fail-closed stub (`ScanReport::failed`) carries no explanation — its
single `pipeline.error` finding IS the explanation. Reports from before
the field existed deserialize with `explain: null` (cache back-compat).

The explanation closes into every consumer: the HTTP response body, the
SIEM digest (`explain=` in CEF/LEEF/syslog: layer statuses + top-4
evidence + weights), and the report database (`explain` JSON column).

## Capability Declaration (C1)

`GET /api/v1/capabilities` returns the engine's shape as machine-readable
JSON, **generated from the same tables the pipeline dispatches on** (format
detection, reject decisions, stage switches) — never a hand-written second
truth. Reloads are reflected on the next request:

- `formats` — structured / heuristic / unpack / reject / expand per format
- `stages` — live switches (`loaded`, `builtin_fallback`, `off{flag}`, …)
- `limits` — the resource ceilings (`max_body_bytes`, `MAX_NODES`, …)
- `egress` — the posture of every outbound-capable layer (`opt_in` until enabled)

## String IOC Matching (V4)

Stage 4.6: URL/domain/IP indicators from `urls.txt` / `domains.txt` /
`ips.txt` (beside the digest blocklists) matched against the parser's
extracted text and field values — never raw binary noise. Word-boundary
matching throughout: `notevil.example.com` does not match
`evil.example.com`; an IP inside a longer token (a digest) does not match.
Hits are Critical `ioc.{url,domain,ip}_match` findings.

## Trust-Tiered Rules (E1-E6)

Every compiled rule carries a `RuleProvenance` label:

| Tier | Source | Blocking authority |
|---|---|---|
| `curated` | The project-maintained set | Full |
| `distributed` | A signed bundle (HMAC + watermark) | Full |
| `imported` | The community library (`imported/`) | **Observe only** (E5 contract) |
| `unknown` | Could not be identified | **Observe only** (fail-closed default) |

Identifiers come from the COMPILER's output (two snapshot compilers at
load time), never from text parsing — a rule shape the parser missed
used to silently default to the HIGHEST trust tier.

**Only the signed distribution path may claim `distributed`.** The label is an
assertion that HMAC, sequence and atomic-swap verification happened, so it is
earned in exactly one place — `rule_dist` — and every other loader says
`curated`. `RuleEngine::from_file_list` used to stamp `distributed` on whatever
it compiled, which meant a plain read of the local curated directory reported
`rules_tiers: [{"tier":"distributed"}]` in `/api/v1/status` and wrote that false
provenance into the audit chain for every finding, on every default deployment.
`a_local_directory_load_is_curated_not_distributed` and
`both_loaders_agree_on_the_curated_tier` fail if that returns.

Note that `local` is NOT the right label for a local directory either: only
`curated` and `distributed` carry blocking authority, so relabelling to `local`
would silently strip the default rule set's ability to block.

The E5 fusion contract is explicit in `verdict.rs`: observe-tier
evidence pushes the score but CANNOT cross the block threshold without
at least one trusted finding. A payload with only observe evidence
above the threshold gets Suspicious — recorded, not blocked.

## Mutation Probe (G1/三1)

`POST /api/v1/scan?mutation_probe=N` — the active adversarial probe.
Five mutation families (Unicode zero-width, case folding, whitespace
injection, comment splices, benign padding); N variants scanned on the
fast path; the response carries the full matrix. The probe answers:
"if an attacker applied semantic-equivalence transformations to a payload
we caught, would we still catch it?" — before the attacker arrives.

Budget guardrails: variant count ≤ 16, payload ≤ 1 MiB, fast path only
(no L3, no outbound), and the probe does NOT change the primary verdict.

## Coverage Profile (D5 + F1-F2 + H1)

Every scan produces a coverage vector: per attack family, which layers
examined it and with what outcome (`hit` / `no_hit` /
`not_applicable`). Families whose detectors don't apply to the payload's
format show `not_applicable` — the coverage denominator no longer lies.

The vector reaches the SIEM digest, the report database, and
`GET /api/v1/coverage/trend` (per-family examination/hit/unexamined
rates over recent scans). "Are our blind spots shrinking" is a query.

## Rule Reputation (V1)

`GET /api/v1/rules/reputation`: per-rule hit counts, computed trust
scores, and derived statuses (cold_start / observe / active / suspect).
`/api/v1/status` carries `rules_effective_trusted` — the subset with
full blocking authority vs the total loaded. The number to compare
against "~35,800 rules loaded" (2026-12-28 signature set).

## Fuzzy Hashing / Variant Detection (Y2)

Exact SHA-256 identifies identical payloads. The fuzzy hash
(`src/pipeline/fuzzy.rs`) identifies VARIANTS — the same malware with a
changed timestamp, a polymorphic packer, or an appended comment. 7-byte
n-gram windows are hashed into a fingerprint set; Jaccard similarity
between fingerprints gives a 0.0–1.0 score. `StoredFingerprint` enables
persistent variant clustering for threat intelligence.

## Audit Chain (Y5)

Every security-relevant event (rule reloads, ACL denials, config
changes) is appended to an HMAC-SHA-256 chain — each entry signs the
hash of the previous one. `GET /api/v1/audit/verify` walks the chain
and reports where (if anywhere) it breaks. Tampering with any single
entry invalidates every subsequent verification. Compliance's answer
to "has anyone edited the audit log?"

## Quarantine Storage (Y6)

The `Action::Quarantine` verdict now has teeth: the payload is stored
(XOR-obfuscated at rest), the scan report is preserved as metadata,
and a TTL sweeps expired entries. `GET /api/v1/quarantine/list` shows
what's quarantined and how much storage is used. The XOR obfuscation
level is documented as a known risk in SECURITY.md — it prevents
casual inspection, not a determined attacker.

## Policy DSL (X4)

Operator-authored detection rules in JSON: field matching (exact or
suffix), value_contains, length_above, node_count_above, severity per
rule. Loaded from `policies.json`, hot-reloadable. Runs as stage 4.55
in the pipeline — after the parser, before the injection probe. No
YARA syntax knowledge required.

## Deep Health (Y1)

`GET /health/deep` reports per-dependency status: rules engine (or
builtin fallback), IOC blocklist, AI model (loaded / degraded / off),
cache, report store, provenance manifest, policy DSL, webhook alerts.
Returns "healthy" or "degraded" — the readiness probe's smarter
sibling.

## Fail-Closed

The engine **never fails open**:

- Stage errors produce `Verdict::Error`, which blocks.
- `ScanReport::is_blocking()` returns `true` for any result that is not explicitly `Clean`.
- Cache failures degrade to a re-scan, never to a cached wrong answer.
- A missing AI model produces a `warn` finding and degraded operation, not a silent pass.
- CDR never delivers a reconstructed payload unless a full re-scan of it returns `Clean`; every other outcome declines and leaves the original block in place.

The one deliberate exception: Redis unavailability is treated as a performance issue, not a correctness issue. Scanning still runs.

## Streaming Reception

Streaming is a **transport-layer concern, not a scan-layer concern** — the server processes what it receives, and the caller decides via protocol mechanisms.

### ICAP

The caller decides via the `Preview` header:

| Caller behavior | Server behavior |
|---|---|
| Send `Preview: 1024` | Read 1 KB → early verdict → hit returns 204/403 directly; miss responds `100 Continue` and continues |
| No `Preview` | Read the complete encapsulated body → full scan |

The declared preview size is clamped by `scan.icap_preview_bytes` (default 1024),
so preview memory stays bounded. The ICAP path shares the HTTP scan pipeline:
encapsulated `Content-Type` is fed to the precheck type check, and results flow
through the same multi-level cache and L3 (LLM/sandbox) path. A single ICAP
request is bounded by `scan.request_deadline_ms` (408 on expiry).

### HTTP

The caller decides via transfer encoding:

| Caller behavior | Server behavior |
|---|---|
| `Transfer-Encoding: chunked` | Scan as data arrives; return on hit |
| `Content-Length: N` | Scan as data arrives; return on hit (don't wait for all N bytes) |

No server-side configuration needed.

### Early Verdict

| Config | Default | Purpose |
|---|---|---|
| `scan.stream_window_kb` | 64 | Window size (KB) for the first verdict attempt |
| `scan.stream_early_verdict` | true | Whether to allow early verdicts |

**Threats amenable to early verdict**: XML bombs, XXE, EICAR, script injection, format mismatch.
**Threats requiring the complete file**: deep nesting anomalies, tail injection, AI semantic analysis.

## Logging and Desensitization

Production logs are structured JSON. **Payload bytes never enter logs.** Identifiers, sizes, verdicts, and rule IDs are logged — never content. This matters because payloads frequently carry sensitive data.

### Log Rotation

File output supports automatic rotation, designed to industry standards:

| Feature | Config key | Default |
|---|---|---|
| Enable rotation | `logging.file.rotation_enabled` | `true` |
| Rotation policy | `logging.file.rotation` | `daily` |
| Per-file size limit | `logging.file.max_size_mb` | 100 MB (when rotating by size) |
| Retained file count | `logging.file.max_files` | 30 |
| Retention days | `logging.file.max_age_days` | 90 |
| Compress history | `logging.file.compress` | `true` (gzip) |

Rotated filenames follow the format `zephyr-scan.2026-01-01.log`, compressed to `zephyr-scan.2026-01-01.log.gz`. Historical logs exceeding the retained count or age are deleted automatically. When the rotation switch is off, logs append to a single file forever.

## SIEM Export and SLO Alerting

The JSON audit stream on the `audit` tracing target is the low-effort integration path. Two optional components sit alongside it.

### SIEM Export

`siem.enabled` ships one structured event per completed scan to an off-box collector. The **same** fields as the audit event are sent — scan id, source, format, verdict, action, shadowed, score, finding count, rule ids, body size, cache hit, latency — and **payload bytes are never included**. The JSON stream and the SIEM stream cannot drift apart in what they disclose, because both are built from the same payload-free event shape.

| Format | Rendered as | Typical target |
|---|---|---|
| `cef` | `CEF:0\|Vendor\|Product\|Version\|SignatureID\|Name\|Severity\|extension` | ArcSight and most SIEMs |
| `leef` | `LEEF:2.0\|Vendor\|Product\|Version\|EventID\|0x09\|key=value…` | IBM QRadar |
| `syslog` | RFC 5424 `<PRI>1 TIMESTAMP HOST APP - MSGID [SD] MSG` | rsyslog, syslog-ng, Splunk |

Severity is mapped from the verdict on both scales: CEF `clean=0, suspicious=4, malicious=8, error=10`; RFC 5424 `clean=info, suspicious=warning, malicious=critical, error=error`. All three formats are rendered by hand — no new dependency. Header and value escaping is applied in each format (`\|`/`\\` in CEF headers, `\=` in CEF extensions, `"`/`]` in syslog structured data) so a crafted scan id cannot inject fields into the record.

**Export cannot take the scanner down.** Events go onto a bounded `mpsc` queue drained by a background task that owns the socket. `export()` uses `try_send` and returns immediately: if the queue is full — because the collector is slow, unreachable, or down — the event is **dropped and counted**, and the scan continues unaffected. A send failure is likewise counted and logged, never propagated. TCP reconnects on the next event rather than permanently disabling export. The trade-off is explicit and deliberate: a dead collector degrades *visibility*, never *availability*. Drops are never silent — they appear as `zephyrscan_siem_events_total{outcome="dropped"}` and are logged periodically.

### SLO Alerting

`slo.enabled` evaluates three objectives over a bounded sliding window of recent scans:

| Objective | Config | Alert id |
|---|---|---|
| p99 scan latency | `slo.latency_p99_ms` | `slo.latency_breach` |
| Fraction of `Verdict::Error` scans | `slo.max_error_rate` | `slo.error_rate_breach` |
| Fraction of blocked scans | `slo.max_block_rate` | `slo.block_rate_breach` |

An exact window is used rather than the Prometheus histogram, because that histogram is cumulative since process start and bucketed — it cannot answer "what is p99 *right now*". The tracker keeps a fixed-size `VecDeque` of the last `slo.window` observations and computes p99 from it by nearest rank, so memory is bounded and the number is exact for the recent window.

Alerting behaviour:

- **Observability only** — a breach never changes a verdict, an action, or a response.
- **No cold-start paging** — nothing is evaluated below `slo.min_samples`.
- **Per-kind cooldown** — `slo.cooldown_secs` means a sustained breach produces one alert per cooldown period, not one per scan. The last-fired timestamps are updated under the same lock that decides whether to fire, so concurrent threads cannot double-alert.
- **Fan-out** — each alert is logged on the `slo` target, counted as `zephyrscan_slo_alerts_total`, emitted on the `audit` target, and therefore also reaches the SIEM when export is enabled.

The three counters from both components are appended to the same Prometheus document by the `/metrics` handler.

## Lifecycle and Rolling Upgrade

A gateway is upgraded by replacing one process with another, and that only
works if the outgoing instance stops *receiving* traffic before it stops
*accepting* connections. Two probes answer two different questions:

| Probe | Question | Endpoint | During shutdown |
|---|---|---|---|
| Liveness | Is this process alive, or should it be restarted? | `GET /health` | **Still 200** |
| Readiness | Should this instance receive traffic right now? | `GET /ready` | **503** |

`/health` keeps answering yes while draining on purpose — restarting a
draining instance turns a clean rolling upgrade into dropped requests. Point
`livenessProbe` at `/health` and `readinessProbe` at `/ready`; pointing both at
`/health` is what makes an orchestrator keep routing to a terminating pod.

The lifecycle is a small state machine (`util::lifecycle`):
`starting → ready → draining → stopped`. Transitions are `compare_exchange`
based, so a drain requested during startup **cannot** be undone by a late
`mark_ready` — a slow start would otherwise re-advertise an instance that is
already shutting down.

### Shutdown sequence

```text
SIGTERM / SIGINT
   │
   ├─ 1. state → draining           /ready now returns 503
   │
   ├─ 2. sleep shutdown_drain_delay  the load balancer notices and stops
   │                                 routing (endpoint removal is asynchronous;
   │                                 closing the listener immediately means
   │                                 requests are still arriving at a socket
   │                                 nobody accepts on — a 502 on every deploy)
   │
   ├─ 3. stop accepting connections, let in-flight requests finish
   │      • HTTP: axum graceful shutdown
   │      • ICAP: listener closed, in-flight connections awaited
   │
   └─ 4. after shutdown_grace_ms, exit regardless and log what was abandoned
```

Three details that matter:

- **The grace cap is not optional in practice.** Without it, one stuck scan
  holds the process open until the orchestrator sends SIGKILL, which then drops
  every *other* in-flight request as well. **The grace clock starts when the drain
  begins, not when the process starts** — a server that has been up for longer
  than `shutdown_grace_ms` must still get its full grace at shutdown. Timing it
  from process start instead (by wrapping `serve` in a `timeout`, which arms its
  timer on first poll) means every ordinary SIGTERM on a long-lived process hits
  the expiry branch, and the warning about abandoned requests fires when there
  were none. The abandonment count is reported as `abandoned`, and the branch
  with nothing in flight logs at `info` rather than `warn`, so the warning stays
  meaningful.
- **ICAP drains too.** Previously the accept loop was aborted and the process
  exited, cutting in-flight ICAP scans off mid-response — the proxy received a
  truncated reply rather than the real verdict. In a fail-closed gateway that
  is the worst outcome available: the payload was neither delivered nor cleanly
  refused.
- **Draining never changes a verdict.** It is an availability state. In-flight
  scans run to completion and return their real verdict; nothing is waved
  through because the process is shutting down.

`readiness_require_rules` additionally gates readiness on the yara-x corpus
being loaded. It is off by default because running on the built-in rule set is
a legitimate configuration; enable it where a deployment must never take
traffic with weaker rules than it was configured for.

The probes are exempt from RBAC and from `require_tenant`, since a load
balancer and a kubelet hold no API key. `acl.require_key_for_health` still
protects both where a deployment wants that. `/metrics` exposes
`zephyrscan_ready`, `zephyrscan_in_flight_requests` and
`zephyrscan_lifecycle_state{state=…}` so an upgrade can be watched from a
dashboard rather than by scraping the probe.

## Access Control: ACL, RBAC and Tenancy

Three layers run in order on every HTTP request, in `access_middleware`. Each is off by default, so enabling the binary changes nothing until it is configured.

```
request ──> 1. ACL      IP allow/deny lists, legacy shared API key
        ──> 2. ACL      constant-time key comparison
        ──> 3. RBAC     key → role → permission for this route
        ──> 4. Tenancy  resolve tenant (key binding, else trusted header)
        ──> 5. Tenant   kill switch, then policy applied to a config copy
```

### RBAC

The ACL answers *"may this caller reach the API at all?"*. RBAC answers *"which parts of the API may this caller use?"*.

| Permission | Admin | Operator | Scanner | ReadOnly |
|---|:--:|:--:|:--:|:--:|
| `Scan` — submit payloads | ✅ | ✅ | ✅ | — |
| `Cdr` — request reconstruction | ✅ | ✅ | ✅ | — |
| `ReadStatus` — status / OpenAPI | ✅ | ✅ | ✅ | ✅ |
| `ReadMetrics` — `/metrics` | ✅ | ✅ | — | ✅ |
| `ReadReports` — report and feedback reads | ✅ | ✅ | — | — |
| `WriteFeedback` — label FP/FN | ✅ | ✅ | — | — |
| `ManageRules` — reload / rollback / redo | ✅ | — | — | — |

`ManageRules` is **admin-only deliberately**: replacing or rolling back the rule set disables detection wholesale, so an operator role holding it would be an admin role under a friendlier name. `Scanner` is what an integration proxy holds — submit and health-check, but never read reports, which describe other tenants' traffic.

Two fail-closed details worth stating:

- An **unrecognised route maps to `ManageRules`**, so an endpoint added in a future release is denied to non-admins until someone classifies it, rather than silently becoming reachable.
- An **anonymous caller gets the least privileged role** (`readonly`), never a privileged one.

Key comparison is **constant time** (`acl::constant_time_eq`). The comparison walks the full length of the longer input and folds the length difference in, so a secret cannot be recovered byte by byte from response timings. This also replaced the previous `==` in `acl::check_api_key`.

### Tenant Isolation

> A tenant identifier the *caller* chooses is not a tenant identifier — it is an escalation vector. If anyone can send `X-Zephyr-Tenant: permissive`, then per-tenant policy means an attacker picks the weakest policy you have configured.

Tenant identity is therefore resolved in a fixed order of decreasing trust, and the untrusted source is **off by default**:

| Order | Source | Trusted? | Condition |
|---|---|---|---|
| 1 | API key → `tenant` binding | Yes | `rbac.enabled` and the key declares a tenant |
| 2 | Tenant header | **Only if explicitly enabled** | `tenancy.trust_tenant_header = true` |
| 3 | None | — | Falls back to `default_policy` |

A key binding **always wins**: a caller holding a key bound to `acme` cannot become `widgets` by sending a header. Tenant ids are validated against `[A-Za-z0-9._-]{1,64}` and rejected outright if malformed rather than sanitised, because they reach log lines, audit events and SIEM records.

Isolation properties:

- Each request receives a **copy** of the global `ScanConfig` with the tenant's overrides applied. The global configuration is never mutated, so concurrent tenants cannot observe each other's policy.
- An **unknown tenant receives `default_policy`** — never another tenant's policy, and never the most permissive one configured. `default_policy` should therefore be the strictest policy you are willing to serve.
- **Cached verdicts are keyed per tenant** (`cache::key_for_tenant`). This is essential rather than cosmetic: a verdict is a function of the payload *and the policy applied to it*, so a shared key would serve a permissive tenant's verdict to a strict tenant. The default tenant keeps the historical un-scoped key, so enabling tenancy does not invalidate an existing single-policy cache.
- **A tenant can only narrow capabilities, never widen them.** CDR requires the global setting *and* the tenant's; a tenant cannot enable a globally disabled feature.
- Overrides are **validated at load time** — a tenant whose `suspect_threshold` exceeds its `block_threshold` is rejected, because that would make the verdict ladder incoherent.
- `require_tenant = true` refuses requests that resolve to no tenant, rather than serving them silently under the default.
- Each tenant has a kill switch: `enabled = false` refuses its requests with `403`.

The resolved tenant and its source (`api_key` / `header` / `default`) are recorded in the audit event and in every SIEM record, so downstream systems can partition by tenant without the engine needing a per-tenant report schema.

### What is not covered yet

Tenant identity is available on the HTTP path. ICAP connections carry no tenant identity, so ICAP scans are attributed to the `default` tenant. Per-tenant filtering of the report database is not implemented — reports are stored together, and the tenant label is carried in the audit/SIEM stream instead.

Inbound TLS and mTLS **are** implemented — see "Transport Security" below. What remains open is mTLS for **outbound and node-to-node** connections: the rule-distribution HTTP client verifies the server's certificate against the system roots but presents no client certificate, and the ICAP listener is still plaintext. See "Rule Distribution Across a Cluster" above for how rules reach a cluster.

## Transport Security: TLS and mTLS

ACL, RBAC and tenancy answer *"who is this caller and what may they do?"*. They say nothing about the channel the question arrives on. Over plaintext HTTP an API key is transmitted in the clear and a verdict can be rewritten in flight, so `[tls]` protects the channel — off by default, because it needs certificate material a fresh clone does not have.

```
client ──TCP──> ACL check on peer address ──> bounded TLS handshake ──> hyper ──> axum Router
                  (denied peer never            (failure logged and        (same router as
                   reaches the handshake,        counted, connection        the plaintext path)
                   so it costs no key            dropped)
                   exchange)
```

### The invariant that shapes it

**With `tls.enabled = true`, a certificate that cannot be loaded stops the process from starting.** There is no "try TLS, fall back to HTTP" path — and that is enforced by the types, not just by convention: the `main.rs` branch that loads the acceptor cannot reach the plaintext `axum::serve` arm, so the tempting `warn!(...)`-and-continue fallback does not compile.

This is invariant 1 (fail-closed) applied to transport. Degrading to plaintext is the failure the switch exists to prevent, and it is *invisible*: every client that was working keeps working, just unencrypted.

Note where the check lives. `Settings::load` does **not** verify that the certificate files exist — it only checks that the paths are present, distinct and non-empty. Existence and parseability are enforced by `tls::load_server_config`, which runs at listener startup and is fatal. This is deliberate: config is often rendered by one system and secrets provisioned by another, and a load-time existence check would break that, as well as making the shipped example configuration untestable.

### mTLS

Setting `client_ca_path` makes a client certificate **mandatory**. `WebPkiClientVerifier` defaults to requiring one, and `.allow_unauthenticated()` is deliberately never called — "verify the certificate if the client happens to send one" is not mutual TLS, and it is the single easiest way to ship decorative transport security. Two tests fail if that line is ever added.

A certificate that is valid but signed by a CA outside the bundle is also refused, so a correct-looking certificate from the wrong issuer does not get in.

### Deliberate limitations

- **HTTP listener only.** ICAP stays plaintext; the process warns about it at startup when TLS is on. ICAP clients generally do not speak `icaps`, so a TLS-terminating sidecar is the answer.
- **No certificate hot reload.** Rotation needs a restart. A partial reload — new connections get the new cert, existing ones keep the old — invites believing a rotation completed when it did not.
- **No revocation checking.** Chain verification and validity periods are enforced; OCSP/CRL are not.
- **Handshakes are bounded** by `handshake_timeout_ms`, so a peer that opens a socket and never sends a `ClientHello` cannot hold a connection slot.

## Async Task Storage

`POST /api/v1/scan/async` accepts a payload and returns a task id; the caller
polls `GET /api/v1/scan/async/{id}`. The registry backing this was a `HashMap`
inside the process, which is correct for one instance and wrong for everything
else.

```
POST /scan/async ──> replica A ──> local map ──┐
                                               ├──> backend (Redis, optional)
GET  /scan/async/{id} ──> replica B ──> local map (miss) ──> backend ──> found
```

### The two failure modes it removes

| | Process-local store | With `store = "redis"` |
|---|---|---|
| Poll served by another replica | `404` for a task that exists | Found |
| Process restart / rolling deploy | Every in-flight task lost | Survives |

The first is the damaging one, because it is **silent**. Replica B has genuinely
never seen the id, so there is nothing to log — no error, no warning. Under a
load balancer with `n` backends roughly `(n-1)/n` of polls fail, the payload was
accepted, the scan ran, the verdict was computed, and the caller cannot retrieve
it. It reads as a client bug.

### Task state is not a cache

This distinction drives the design, and it is worth stating because the obvious
implementation is to reuse the cache layer:

| | Scan-result cache | Task state |
|---|---|---|
| On a miss | Re-scan; correct, just slower | A caller is told `404` for work that was done |
| On a failed write | Log and swallow | `ERROR`, counted, alerted on |
| Expiry | Any policy is fine | Must outlast a caller's polling |

So: writes are not fire-and-forget; a failed read is reported as an
**infrastructure error** rather than as "not found" (a Redis outage surfacing as
a wave of 404s gets diagnosed as a client bug); and the TTL is set on the stored
value rather than enforced by each reader sweeping, because the replica that
would sweep may never receive the request.

The counters are separate from the cache counters for the same reason, and
exposed as `zephyrscan_task_store_errors_total`.

### Tenancy survives the trip

The task record carries the submitting tenant, and `get_for_tenant` re-checks it
on every read — on every replica. Moving the state into Redis does not weaken
the isolation property the registry already had: one tenant's task cannot be
read by another, whatever replica answers.

### Still local-first

The in-process map is kept even with an external backend, and acts as a
read-through cache. A task this replica accepted can be polled here if Redis is
briefly unavailable, and a single-instance deployment pays no network round-trip.
`is_shared()` exists so `/api/v1/status` can tell an operator which of the two
configurations they actually have, rather than leaving them to infer it.

### Failure to reach a configured store is fatal — and bounded

`async_tasks.store = "redis"` with an unreachable Redis stops the process.
Falling back to process-local state would restore precisely the broken
multi-replica behaviour the setting was set to fix, and would do so invisibly.

That guarantee is only worth anything if the refusal actually happens, so the
connect is wrapped in an explicit `tokio::time::timeout`. Relying on the redis
crate's own timeout is not safe: in 0.27 `set_connection_timeout` was stored and
never applied to the TCP connect, and an unreachable Redis hung startup instead
of returning an error. Startup now fails in about 8 seconds with a message
naming the URL. The crate's settings are still passed in, so a version that
honours them makes this faster rather than slower.

### Ids are validated at the boundary

The id comes from a URL path and is concatenated into a store key, so
`is_valid_task_id` restricts it to `[A-Za-z0-9_-]{1,128}`. Redis keys are opaque
strings — there is no filesystem traversal in the literal sense — but an
unvalidated id still lets a crafted request reach keys this component has no
business touching, and lets one caller deliberately collide with another's
record. A malformed id is `404`, never an error, and never reaches the backend.

## RAR Support (optional)

A RAR archive is **detected and rejected, fail-closed**, with a Critical
`binary.unsupported_archive` finding. That is the default build's behaviour and
it is deliberate: there is no usable pure-Rust RAR decompressor. The `rar` crate
parses archive headers but its extractor never reads the compression field — its
own README lists FASTEST, FAST, NORMAL, GOOD and BEST as unimplemented, and only
STORED entries work. Real archives use NORMAL or better, so using it would return
undecompressed bytes while reporting success, which is worse for a scanning
gateway than refusing.

### The audit chain covers every scan

There were two audit mechanisms and nothing connecting them. `tracing` on the
`audit` target emitted fifteen kinds of event; `audit_chain::audit()` appended to
the HMAC chain at seven call sites. The one place it mattered most did not:
**`scan_event` wrote the log line but never entered the chain.**

It runs on every scan, so the single most frequent audit event in the system was
absent from the tamper-evident record. The chain held rule reloads and key
denials — a handful of events a day — and could say nothing about the traffic the
gateway actually judged. For an implementation whose stated capability is a
"tamper-evident audit trail", that was a gap in the claim.

`util::audit::audit(event)` is now the single way to emit an audit event, and it
does both halves: logs the structured record and appends to the chain. A caller
cannot do one without the other, which makes the pairing a property of the code
rather than a habit of whoever writes it.

**The chain is now bounded, and that was a prerequisite rather than a separate
improvement.** `append` pushed to a `Vec` forever and `verify` walked the whole
thing from genesis. Survivable while only rule reloads were recorded; at one link
per scan it is an out-of-memory vector in a gateway that must stay up, and a
`/api/v1/audit/verify` that walks ever more links on every call. The chain now
retains at most 10,000 links, and `verify` starts from the hash of the most
recently pruned link instead of from "genesis", so the retained window still
verifies end to end.

Sequence numbers stay monotonic across pruning, so a tampered chain cannot be
renumbered into a consistent-looking one. `pruned_count()` is exposed so an
operator can tell "the chain covers the last N events" from "everything since
startup" — and entries older than the window genuinely cannot be verified, which
is the honest consequence of bounding memory.

Verified against a running process: five scans took the chain from empty to five
`scan` links, `verified: true`, `state: intact`.

### Shared distribution boundary checks

`rule_dist` and `model_dist` implement the same shape of mechanism — fetch a
signed manifest, verify it, install atomically — and a redundancy audit
(`docs/design-redundancy-audit-2026-12-28.md`, §1) found several pieces
implemented twice.

Not all of it was: `model_dist` already imports `sha256_hex` and
`hmac_sha256_hex` from `rule_dist`, and both use `acl::constant_time_eq`, so the
crypto primitives were never duplicated. What was duplicated, **byte for byte**,
is the path-traversal boundary applied to manifest entry names. It now lives in
`src/pipeline/dist_common.rs` and both channels call it, supplying only their
own extension policy.

This mattered beyond tidiness. These are security checks on untrusted input: a
distribution manifest comes from a directory or an HTTP endpoint that whoever
can write to the distribution source controls. Two copies had to stay in step
with nothing making them.

Consolidating it exposed a real gap. Removing the traversal check from the
shared function failed the rule channel's test and **every model_dist test still
passed** — the model channel's path-traversal boundary had never been tested at
all. Three tests now cover it, and re-injecting the fault fails all three suites.

### Detection switches are independent

Each detection layer is disabled by its own switch and by nothing else. Two
exceptions were found and fixed (audit §3): macro detection and PDF threat
detection both required `binary_heuristic_enabled`, so turning off PE/ELF
structural analysis — a narrow, reasonable decision — silently disabled Office
macro detection and PDF threat detection as well, with nothing in the log or the
configuration saying the three were connected. `vba.rs` and `pdf.rs` are called
as independent analyzers in the pipeline, not as sub-features of
`binary_heuristic`, so the config taxonomy now matches the module taxonomy:
`scan.vba_enabled` and `scan.pdf_enabled` stand alone.

The older per-feature names (`binary_heuristic_detect_vba`,
`binary_heuristic_detect_pdf`) still disable their feature when set to false, so
existing configurations keep their behaviour. What changed is that
`binary_heuristic_enabled = false` no longer does.

### Enabling real RAR extraction

Two switches, both off by default, and **both required**:

```bash
cargo build --release --features rar-support   # 1. compile libunrar in
```

```toml
[scan]
rar_unpack_enabled = true                      # 2. actually use it
# rar_temp_dir = "/dev/shm/zephyrscan"         # optional: stage on volatile storage
```

With either switch off, behaviour is exactly the default above. Verified: a
default build rejects RAR and creates no staging file **even when**
`rar_unpack_enabled = true`, because the unpacker was never compiled in.

### Why RAR is the one exception to "never writes to disk"

Every other format in `unpack.rs` is extracted entirely in memory. libunrar's C
API cannot do that: `RAROpenArchiveDataEx` carries only an `ArcName` field and
there is no memory-based open, so the archive must exist as a file path. The
submitted bytes are therefore staged to a temporary file for the duration of the
call.

That makes it the only place in the scan path where attacker-controlled bytes
reach the filesystem, so `ScratchFile` handles it explicitly:

| Property | How |
|---|---|
| Not readable by other local users | created `0600` on Unix |
| Not predictable | name from a CSPRNG, not a counter or timestamp |
| No collision between concurrent scans | one unique file per scan |
| Not leaked on error or panic | `Drop` removes it on every exit path |
| Not on persistent storage, if you prefer | `rar_temp_dir` — point it at `tmpfs` |

Verified against a running process: three real RAR archives scanned through the
HTTP API, zero files left in the staging directory after each.

A `SIGKILL` between creation and drop still leaves the file — nothing in a
userspace process can prevent that, which is why the location is configurable
and why both switches default to off.

### Licence

The UnRAR licence permits use "in any software to handle RAR archives without
limitations free of charge" and explicitly allows distribution inside other
software. It forbids using the source to build a RAR-compatible archiver or to
re-create the RAR compression algorithm — this project only extracts. Its terms
require the licence text be reproduced; it is, in `NOTICE`. No fee, and
`cargo deny check licenses` is unaffected because the crates declare
`MIT OR Apache-2.0`.

## Startup

`src/startup/` holds one function per component, and `main()` is the
orchestration that calls them in order.

```
main()
 ├─ components::init_process_globals   audit-chain key, imported-rule observe mode
 ├─ state::build_cache                 Redis (L1) over persistence (L2)
 ├─ components::init_rules             YARA corpus, hot-reload task
 ├─ components::init_ioc               hash blocklist and string indicators
 ├─ components::init_ai                ONNX analyzer (L2)
 ├─ components::init_sandbox           sandbox client (L3)
 ├─ components::init_distribution      verified rule and model distribution
 ├─ AppState::new + state::build_task_store + install_config_reload
 │                      + attach_report_store
 ├─ background::start_siem_and_slo     returns the handles shutdown must drain
 ├─ background::start_sandbox_poller
 ├─ background::start_retention_sweeps
 └─ bind ICAP, bind HTTP (TLS or plaintext), serve, drain, stop
```

### Why it is arranged this way

`main()` was 682 lines and did about twenty things. The cost was not readability
but ordering: each new component had to be inserted at the right point in one
long sequence, and every insertion risked an assumption the others relied on —
logging must be up before anything warns, the audit key before anything audits,
the task store before `AppState` is cloned into the listeners. Adding shared task
storage meant inserting a forty-line block into the middle of it. Testing any
single component meant running the whole binary.

Each function now takes the configuration it needs, does one thing, and logs
exactly what the inline code logged. `main()` is 294 lines.

Two rules the functions follow, because they are invariants rather than style:

- **Fail closed where it matters, degrade loudly where it does not.** A rule
  corpus that will not compile warns and falls back to built-in rules; a TLS
  certificate that will not load is a hard startup error. Each function
  documents which it is.
- **No secret material in logs** — paths and counts only.

`background::start_siem_and_slo` returns its shutdown handles rather than
leaving them as locals, so the drain order at shutdown is visible in the
shutdown sequence instead of implied by which variable is still in scope.

### Behaviour is unchanged, and that was measured

The refactor was verified by building the pre-refactor binary from the previous
commit and running both against the same configuration:

| Check | Result |
|---|---|
| `/api/v1/status` | byte-identical |
| EICAR scan | identical apart from `id` and `elapsed_ms` |
| Benign scan | identical apart from `id` and `elapsed_ms` |
| Startup log | same messages, same order |

Two differences appeared in the startup log and neither is a behaviour change.
One message's embedded whitespace is now single-spaced (a Rust string
continuation had leaked into the log text) — an improvement. And the ICAP/HTTP
listener lines appeared in the opposite order, but the *old* binary produced
both orderings across four runs: the ICAP listener binds inside a
`tokio::spawn`, so that ordering was always a race rather than a guarantee.

`src/startup/` carries 15 tests, which is the point of the split: the switch-off
behaviour of each component is now testable without starting a server.

## Live Configuration Reload

The configuration used to be read once, at startup. `[reload]` makes policy
swappable at runtime — off by default, because a config file is how policy is
expressed and applying an edited one to a running gateway is a way to change
detection fleet-wide with one typo, with no deploy to roll back.

```
SIGHUP ──┐
         ├──> attempt()  ──> Settings::load ──> validate ──> plan() ──> merge() ──> replace_settings()
file ────┘                        │                  │            │           │             │
changed                           ▼                  ▼            ▼           ▼             ▼
                              parse error      incoherent    what changed  restore      atomic Arc
                              → REJECTED       → REJECTED    what needs    restart-      swap; no
                              running kept     running kept  a restart     required      request sees
                                                                          fields        a mixture
```

### The four properties that make it safe to enable

1. **Refused, never partially applied.** A file that fails to parse or to
   validate is rejected and the running configuration is kept. Validation
   matters as much as parsing: it means an edit putting `suspect_threshold`
   above `block_threshold` cannot be installed at runtime, exactly as it cannot
   be installed at startup.

2. **No request sees a mixture.** `AppState` holds `ArcSwap<Settings>` and the
   swap is a single atomic pointer store, so a reader gets one complete
   configuration. Handlers take **one snapshot per request** — reading `scan`
   from the old config and `cdr` from the new would evaluate a payload against
   a policy that never existed in any file.

   `settings()` returns an owned `Arc`, not a guard. That is deliberate: a
   request awaiting a scan must not hold anything, or a reload would block for
   the duration of the slowest in-flight scan.

   **The lock-free swap is an algorithm choice, not a stylistic one.** The
   configuration is read on essentially every request — over sixty call sites
   across the HTTP and ICAP request paths — and written almost never. That is the
   worst possible ratio for an `RwLock`: even an uncontended read increments and
   decrements a reader count in shared memory, so one cache line bounces
   between every core serving traffic, and it gets *worse* as concurrency rises.
   Measured on the dev box, 8 threads reading the same state:

   | Representation | 8 threads |
   |---|---|
   | `ArcSwap<Settings>` (now) | ~44 ns/read |
   | `RwLock<Arc<Settings>>` (before) | ~97 ns/read |

   The measurement is reproducible: `cargo test --lib
   settings_read_cost -- --ignored --nocapture`.

   **Taking one snapshot per operation is a correctness requirement, not just a
   tidiness one, and it was violated.** `scan_uncached` read `llm.enabled`,
   `sandbox.enabled`, `llm` and `sandbox` in four separate calls; the ICAP path
   read those plus `scan` seven times inside one decision; the ACL check read
   `acl.enabled` and then `acl` separately. Each call returns the configuration
   as of that instant, so a reload landing between them produced an engine that
   had chosen a path under one policy and taken its settings from another —
   exactly what this invariant forbids. Those sites now bind one snapshot and
   pass it down, and
   `a_single_snapshot_is_never_half_applied_under_concurrent_reloads` fails if a
   swap ever becomes non-atomic.

3. **Only policy is reloaded, and that is enforced rather than documented.**
   `merge()` copies every restart-required field back from the running
   configuration, so an edit to `http_addr` cannot be stored — otherwise the
   socket would stay put while `/api/v1/status` began reporting an address the
   process is not bound to. The list of those settings
   (`reload::RESTART_REQUIRED`) is what `plan()` iterates to decide what to
   report, so a setting cannot be declared as needing a restart without also
   being compared. A test changes each one in isolation and asserts it is named.

4. **Failure is visible.** Applied and refused reloads are counted separately and
   exposed in `/api/v1/status`. Without that, "nothing changed" and "your edit
   was refused" look identical from outside.

### Two triggers, one code path

SIGHUP bumps a generation counter in `Lifecycle`; the file watcher stats the main
config file **and every file it includes**. Either way the same `attempt()` runs,
so there is no second implementation to drift.

SIGHUP is handled separately from SIGINT/SIGTERM. Reloading policy and draining a
node are different requests, and conflating them would mean that tightening a
threshold takes the node out of the load balancer.

The file watcher polls modification times rather than using inotify. Config
directories hold a handful of rarely-changing files, and polling behaves
identically on every platform and on the network and container-overlay
filesystems where inotify events famously do not fire.

### What this deliberately does not do

- **No reload of listener, TLS, logging or cache-connection settings.** Each is
  named in a WARN line with its reason rather than being silently dropped.
- **No reload of the YARA rule set here.** Rules already have their own hot
  reload (`scan.rules_hot_reload`), with version history and rollback; this
  module does not duplicate it.
- **No per-key diff in the log.** The reload line names *sections* that changed,
  never values. Config values include API keys and the rule-distribution
  signing key, so a key-level diff would put secrets in the log (invariant 2).
  Error messages from the config loader are redacted for the same reason.

## Cache

Cache keys are `{prefix}:scan:{sha256(body)}`, and the full SHA-256 is stored alongside the cached report. With tenancy enabled the key becomes `{prefix}:scan:{tenant}:{sha256(body)}` — a verdict depends on the policy it was computed under, so tenants must not share entries. On read the stored hash is verified against the request's hash, so a key collision cannot return a verdict computed for different content — a mismatch is treated as a miss. Lookups go L1 (Redis) → L2 (persistence); an L2 hit backfills L1. A short TTL (1 hour by default) still bounds staleness when rules or models change.

## Performance Targets

| Metric | Target |
|---|---|
| 10 MB file scan | ≤ 1 s (L1+L2) |
| Concurrent connections | ≥ 100 |
| Memory (excluding model) | ≤ 512 MB |
| Model size | ≤ 100 MB (ONNX) |

## Roadmap

| Phase | Scope |
|---|---|
| 1 | Skeleton, ICAP/HTTP, rule engine, basic scanning |
| 2 | yara-x backend, full XML/HL7 parsing, verdict tuning |
| 3 | Dataset, ONNX model, inference integration |
| 4 | Redis cache, audit logging, config, docs, benchmarks |
| 4.5 | Heuristic scanning, precheck enhancements, modular config |

## Testing

For the complete testing documentation, see [docs/testing.md](testing.md). Covers unit tests, integration tests, test sample descriptions, and test authoring guidelines.


## Accepted Limitations (reviewed 2026-12-26)

Decisions taken after the U5/U6 review, recorded so they are re-evaluated
deliberately rather than rediscovered:

1. **ICAPS / outbound & inter-node mTLS (U5)**: the ICAP listener stays
   plaintext by design; TLS for it is terminated in a sidecar (the documented
   deployment convention). Outbound LLM/sandbox connections and node-to-node
   rule-distribution traffic rely on network-level isolation plus the
   bundle-signing scheme, not mutual TLS. Revisit when a deployment needs
   zero-trust segmentation.
2. **CDR action ladder (U6; text tier added 2026-12-27 as V5)**: the ladder
   is now Declined → **convert-to-text** (`cdr.text_fallback`, off by
   default) → Sanitized. The text tier drops all structure and every
   active-content vector, keeps human-readable content, and delivers
   through the SAME mandatory re-scan gate — the gate stays deterministic
   and L3-free. The remaining rungs (quarantine tiers, Office/OLE
   structural sanitisation policies) still need product decisions about
   what a "sanitized" Office document is allowed to keep.
3. **ICAP tenant identity (carried from R8)**: ICAP connections attribute to
   the default tenant; per-connection tenant identity needs an authenticated
   mapping the protocol does not carry natively.
4. **Decompression pre-charge by declared size (B6, reviewed 2026-12-26)**:
   the unpack layer does NOT pre-charge its budgets from archive-declared
   entry sizes before reading. Charging happens on bytes actually
   decompressed, bounded by three layers: per-archive
   `binary_unpack_max_total_bytes`, the request-level `ScanBudget`, and the
   uniform compression-ratio guard. Pre-charging was evaluated and
   rejected: declared headers are attacker-controlled, and a forged size
   would amplify a parse artefact into a false block — the opposite of the
   fail-closed intent.
