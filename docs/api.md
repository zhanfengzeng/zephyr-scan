# API Reference

## HTTP API

Base URL: `http://<host>:8080`

### `GET /health`

Liveness probe. Returns `200` for as long as the process is alive —
**including while draining**, because restarting a draining instance turns a
clean rolling upgrade into dropped requests. Use `/ready` to decide whether to
route traffic.

```json
{ "status": "ok", "lifecycle": "ready" }
```

### `GET /ready`

Readiness probe — should this instance receive traffic right now?

Distinct from `/health`, which reports liveness only. **Point your load
balancer and Kubernetes `readinessProbe` here**, and your `livenessProbe` at
`/health`. Conflating the two is what makes an orchestrator keep routing to a
terminating pod during a deploy.

Ready (`200 OK`):

```json
{
  "ready": true,
  "lifecycle": "ready",
  "reason": "ready",
  "in_flight": 3,
  "rules_loaded": true
}
```

Not ready (`503 Service Unavailable`):

```json
{
  "ready": false,
  "lifecycle": "draining",
  "reason": "draining for shutdown",
  "in_flight": 1,
  "rules_loaded": true
}
```

| Field | Meaning |
|---|---|
| `ready` | `true` only in the `ready` state |
| `lifecycle` | `starting` / `ready` / `draining` / `stopped` |
| `reason` | `ready`, `still starting`, `draining for shutdown`, `stopped`, or `rule corpus not loaded` |
| `in_flight` | Requests currently being served — watch this reach zero while draining |
| `rules_loaded` | Whether the yara-x corpus is loaded |

| Code | Meaning |
|---|---|
| `200` | Ready for traffic |
| `503` | Starting, draining, stopped, or the required rule corpus is missing |

The probe requires no API key and no tenant, even with RBAC and
`require_tenant` enabled — a load balancer holds neither. `acl.require_key_for_health`
protects both probes where a deployment wants that.

### `GET /api/v1/status`

Engine status and configuration summary.

### `POST /api/v1/scan?mutation_probe=N`

The mutation probe: generates N semantic-equivalence variants of the
payload (Unicode, case, whitespace, comment, padding), scans each on
the fast path, and reports the matrix alongside the primary verdict.
Budget-capped (N ≤ 16, payload ≤ 1 MiB); does NOT change the verdict.

```json
{
  "verdict": "clean",
  "mutation_probe": {
    "variants": 5, "blocked": 3, "escaped": 2,
    "escaping_mutations": ["case", "whitespace"],
    "matrix": [
      { "mutation": "unicode", "verdict": "suspicious", "blocked": false }
    ]
  }
}
```

### `GET /api/v1/coverage/trend`

Per-family coverage over recent scans: examination rate, hit rate,
unexamined rate (the negative-information core — "are blind spots
shrinking"). Reads from the report store's coverage data.

### `GET /api/v1/rules/reputation`

The rule reputation ranking: per-rule hit counts, computed trust scores,
derived statuses. The metric that replaces "how many rules loaded" in a
world where rule supply is inflating.

### `GET /api/v1/capabilities`

Machine-readable declaration of what this engine can and cannot judge:
format table (structured / heuristic / unpack / reject), live stage
switches, resource limits, and the egress posture of every
outbound-capable layer. Derived from the live configuration — a reload
is reflected on the next request. Consumers should prefer this over
hardcoding assumptions from the README.

```json
{
  "version": "0.1.0",
  "policy_version": "1",
  "policy_generation": 3,
  "rules_enabled": true,
  "ai_enabled": false,
  "ai_model_version": "zephyrscan-v1",
  "ai_model_loaded": false,
  "ai_fast_mode": false,
  "rules_loaded": 7,
  "rules_backend": "yara-x",
  "rules_version": "a1b2c3d4e5f60718",
  "rules_history": 1,
  "ioc_enabled": false,
  "ioc_loaded": 0,
  "max_body_bytes": 33554432,
  "cache_enabled": false,
  "cdr_enabled": false
}
```

`policy_version` is the operator-set label (`scan.policy_version`);
`policy_generation` is the internal counter that rotates cache keys on every
config reload, rule hot-reload or model swap — compare it across nodes to
confirm they serve under the same live policy.

**Newer scan knobs** (full documentation in `conf/scan.toml.example`):
`max_request_bytes` (request-level decompression/decode ceiling, default
128 MiB), `ai_max_windows` (L2 window cap; text beyond it raises
`ai.coverage_truncated`), `stream_early_max_bytes` (streaming early-verdict
scan cap), `fail_closed_on_stage_error` (default true — see the scan
endpoint section). Model distribution (`[model_dist]`, verified bundles
with persisted replay watermark) is documented in
`conf/model_dist.toml.example` and `docs/architecture.md` → *Model
Distribution*.

### `POST /api/v1/scan`

Scan a raw payload.

**Request**

| Header | Required | Description |
|---|---|---|
| `Content-Type` | Recommended | Drives format detection. `application/xml`, `application/hl7-v2`, `application/json`, `text/plain` |
| body | Yes | Raw payload bytes |

**Response** — always `200` when scanning completes, even for blocking verdicts. Callers inspect the `verdict` field. Transport-layer failures use 4xx/5xx.

**Stage errors**: a stage that could not finish judging (rule-engine error or
timeout, inference failure, degraded LLM/sandbox call) escalates the whole
scan to `verdict: "error"` with `action: "block"` — on by default
(`scan.fail_closed_on_stage_error`, see `conf/scan.toml.example`). With the
switch off, stage errors remain visible `warn` findings and the scan lands in
`monitor`. The escalation applies to every channel (sync, async, batch, CDR
re-scan) and ignores shadow mode: an engine outage is a fact, not a policy
rehearsal.

```json
{
  "id": "18f3a1c0b2d4e5f6-1",
  "verdict": "malicious",
  "score": 1.0,
  "findings": [
    {
      "engine": "decoder",
      "rule_id": "decoder.active.script_tag",
      "severity": "critical",
      "message": "script element in payload [via decode raw -> base64]"
    }
  ],
  "elapsed_ms": 2,
  "cached": false,
  "action": "block",
  "shadowed": false
}
```

**Verdict values**

| Value | Meaning | Blocks |
|---|---|---|
| `clean` | No engine produced an actionable finding | No |
| `suspicious` | Something looks off, but below the block threshold | Yes |
| `malicious` | Confirmed malicious | Yes |
| `error` | Pipeline itself failed | Yes (fail-closed) |

**Engine values**: `precheck`, `parser`, `rule`, `ai`, `sandbox`, `decoder`

**Severity values**: `info`, `warn`, `critical`

**Errors**

| Status | Reason |
|---|---|
| `413` | Request body exceeds `scan.max_body_bytes` |
| `400` | Malformed request |
| `500` | Internal error |

**Example**

```bash
curl -sS -X POST http://localhost:8080/api/v1/scan \
  -H 'Content-Type: application/xml' \
  --data-binary @sample.xml | jq
```


#### The `explain` section

Every scan response carries an `explain` object (null on fail-closed stub
reports) — the verdict's evidence chain:

```json
{
  "explain": {
    "contributing": [
      { "engine": "rule", "rule_id": "xml.xxe.doctype", "severity": "critical",
        "weight": 1.0, "occurrences": 2 }
    ],
    "suppressed": [],
    "fusion": { "score": 1.0, "suspect_threshold": 0.3, "block_threshold": 0.8,
                "critical_short_circuit": true, "raw_findings": 2, "distinct_evidence": 1 },
    "layers": [
      { "layer": "rules", "status": { "kind": "ran_hit", "findings": 2 } },
      { "layer": "ai",   "status": { "kind": "off", "flag": "scan.ai_enabled" } }
    ],
    "action": { "verdict": "malicious", "action": "block", "shadowed": false }
  }
}
```

`contributing` lists the deduplicated evidence with fusion weights;
`layers` tells you which detection layers actually ran — a "clean" verdict
always says who looked.
### `POST /api/v1/scan/async`

Submit a payload for **asynchronous** scanning. Returns `202 Accepted` with a
`task_id`; poll the status endpoint for the result. Suitable for large payloads
or slow L3 (sandbox/LLM) analysis.

**Request** (`application/json`)

```json
{
  "body_b64": "PHBhdGllbnQ+...",
  "content_type": "application/xml",
  "callback_url": "https://caller.example/hook"
}
```

| Field | Required | Description |
|---|---|---|
| `body_b64` | yes | Base64-encoded payload |
| `content_type` | no | Caller-declared content type |
| `callback_url` | no | URL the finished result is POSTed to (best-effort) |

**Response** (`202 Accepted`)

```json
{ "task_id": "abc123", "status": "pending" }
```

Notes:

- Async tasks run the **deep path** (L3 sandbox/LLM when either is enabled) —
  that is their documented purpose. The batch endpoint stays on the fast path.
- Task ids come from the CSPRNG: they are capability handles (anyone holding
  one can poll the report), not sequence numbers.
- A submission carrying `callback_url` while `async_tasks.callback_enabled`
  is false is refused with `403` up front. When enabled, the target host must
  match `async_tasks.callback_allow_hosts` (suffix match; loopback/private/
  link-local IP literals and non-http(s) schemes are always refused), and
  deliveries may carry `X-ZephyrScan-Signature: hmac-sha256=<hex>` when a
  key is configured. The callback fires **after** the task is already
  complete — delivery can never delay polling.

Identical payloads are **not re-scanned**: the task runner consults the cache
first (keyed by payload SHA-256, **tenant-scoped**, and rotated whenever the
policy generation changes — a config reload or rule hot-update invalidates
cached verdicts immediately rather than at TTL) and reuses a cached report
when present.

### Where task state is stored

The id returned by `POST /api/v1/scan/async` is only useful if the follow-up
`GET` can find it. That depends on `[async_tasks] store`:

```toml
[async_tasks]
store = "redis"          # "memory" (default) | "redis"
retention_secs = 300
```

**The default is process-local, and that has consequences:**

| Deployment | Behaviour with `store = "memory"` |
|---|---|
| One instance | Correct |
| Behind a load balancer, n replicas | **~`(n-1)/n` of polls return `404`** |
| Any restart or rolling deploy | Every in-flight task is lost → `404` |

The load-balancer case is the damaging one, because it is **silent**. The submit
lands on replica A, the poll lands on replica B, and replica B has genuinely
never heard of that id. The payload was accepted, the scan ran, the verdict was
computed — and the caller can never retrieve it. Nothing is logged, because from
the serving replica's point of view the id really is unknown. It reads to
callers as "the scan disappeared" and to operators as a client bug.

Set `store = "redis"` to fix both. Task ids then work on every replica and
survive a restart. The connection comes from `[cache.redis]`, and is independent
of `cache.enabled`.

It **fails closed**: if `store = "redis"` and Redis cannot be reached, the
process exits within about 8 seconds with an error naming the URL, rather than
falling back to process-local state. The in-process map is kept even with Redis,
as a local read-through cache, so a task this replica accepted can still be
polled here if Redis is briefly unavailable. Tenancy is preserved across
replicas — the submitting tenant is part of the stored record.

Check what a running deployment is actually doing:

```bash
curl -s localhost:8080/api/v1/status | jq '{task_store, task_store_shared}'
```

`task_store_shared: false` means you are still on the process-local store. The
startup log says the same thing in plain language.

`task_store_write_errors` and `task_store_read_errors` are worth alerting on, and
are counted **separately from the cache counters on purpose**: a lost cache write
costs one re-scan, whereas a lost task write means a caller who was told `202
Accepted` will poll an id nothing knows about. Exposed as
`zephyrscan_task_store_errors_total` on `/metrics`.

### `GET /api/v1/scan/async/{id}``

Query an asynchronous task. **A task answers only to the tenant that
submitted it**: polling under a different tenant yields the same `404` as an
unknown id, so the endpoint cannot be used to probe which task ids exist.

| Status | Meaning |
|---|---|
| `pending` | Accepted, not yet started |
| `running` | Executing |
| `completed` | Done — `report` holds the result |
| `failed` | Terminal error — `error` holds the message |

```json
{
  "id": "abc123",
  "status": "completed",
  "report": { "verdict": "clean", "score": 0.0, "action": "allow", "shadowed": false }
}
```

Returns `404` for an unknown or expired task.

### `POST /api/v1/scan/batch`

Scan multiple payloads in one request, returning one result per item in order.
Each item is scanned independently (with cache dedup); a malformed item yields
an error for that slot without failing the whole batch.

**Request** (`application/json`)

```json
{
  "items": [
    { "body_b64": "PHBhdGllbnQ+...", "content_type": "application/xml" },
    { "body_b64": "PGRvYz4..." }
  ]
}
```

**Response** (`200 OK`)

```json
{
  "results": [
    { "index": 0, "result": { "report": { "verdict": "clean" } } },
    { "index": 1, "result": { "error": "invalid base64 body" } }
  ]
}
```

| Code | Meaning |
|---|---|
| `400` | Empty batch |
| `413` | Batch exceeds 100 items |

### `POST /api/v1/scan/cdr`

Scan a payload and, where a safe reconstruction exists, return a **disarmed
copy** that has been verified by a full re-scan. This is CDR — content disarm
and reconstruction.

Send the raw payload as the request body, with its `Content-Type` header set.
The response always carries the scan report for the **original** payload; the
`cdr` fields describe whether a rebuilt copy may be delivered.

```bash
curl -sS -X POST http://localhost:8080/api/v1/scan/cdr \
  -H 'Content-Type: application/xml' \
  --data-binary @infected.xml
```

Deliverable response:

```json
{
  "report": { "id": "…", "verdict": "malicious", "action": "block", "findings": [] },
  "deliverable": true,
  "reason": null,
  "removals": [
    { "kind": "script", "location": "script", "offset": 24, "count": 1 }
  ],
  "original_len": 96,
  "sanitized_len": 62,
  "rescan_verdict": "clean",
  "sanitized_b64": "PHBhdGllbnQ+…"
}
```

Declined response — note that the original verdict is still reported honestly:

```json
{
  "report": { "id": "…", "verdict": "malicious", "action": "block" },
  "deliverable": false,
  "reason": "rescan_not_clean",
  "removals": [],
  "original_len": 68,
  "sanitized_len": 0,
  "rescan_verdict": "malicious"
}
```

| Field | Description |
|---|---|
| `report` | Scan report for the **original** payload. Never altered by CDR |
| `deliverable` | `true` only when the rebuilt payload re-scanned clean |
| `reason` | Why it was declined; `null` when deliverable |
| `removals` | What was removed — kind, construct name or archive entry path, offset, count. **Never payload bytes** |
| `original_len` / `sanitized_len` | Byte counts of the input and the rebuilt output |
| `rescan_verdict` | Verdict of the mandatory re-scan of the rebuilt bytes |
| `sanitized_b64` | Base64 of the rebuilt payload. **Present only when `deliverable` is `true`** |
| `tenant` | Tenant the request was attributed to (`"default"` when tenancy is off) |

| Code | Meaning |
|---|---|
| `200` | Scan completed; check `deliverable` to learn whether a copy is offered |
| `400` | Empty payload |
| `403` | CDR is disabled (`cdr.enabled = false`) |
| `500` | The reconstruction task itself failed (fail-closed: no bytes are returned) |

`reason` values: `disabled`, `unsupported_type`, `too_large`, `malformed`,
`limit_exceeded`, `rescan_not_clean`, `output_too_large`.

**Contract.** A rebuilt payload is offered **only** when a full re-scan of it
returns `clean`. If the threat survives reconstruction, if the format has no
safe reconstruction, or if anything errors, `deliverable` is `false`, no bytes
are returned, and the caller must keep its original block/quarantine decision.
CDR never launders a blocking verdict into a `200` with deliverable bytes.

Supported formats: XML/HTML markup, JSON, PDF, ZIP (including OOXML
`.docx`/`.xlsx`/`.pptx`), GZIP. Legacy OLE (`.doc`/`.xls`), PE/ELF/Mach-O
executables, 7z, RAR, TAR and HL7 are **declined** — there is no safe way to
rebuild them.

### `GET /api/v1/openapi.json`

OpenAPI 3.0 description of the HTTP scan API.

### `GET /health/deep`

Per-dependency health check — every component the scan path depends on
(rules, IOC, AI model, cache, report store, provenance, policy DSL,
alerts). Returns "healthy" or "degraded" with per-component status.

#### Which endpoints `report.api_enabled` gates

**Only the report-query endpoints.** With `report.api_enabled = false` (the
default) these four are not registered, and return `404`:

| Gated on `report.api_enabled` |
|---|
| `GET /api/v1/report/summary` |
| `GET /api/v1/report/recent` |
| `GET /api/v1/report/trend` |
| `GET /api/v1/coverage/trend`, `GET /api/v1/correlation` |

Everything else documented in this file — including `/health/deep`,
`/api/v1/config/drift`, `/api/v1/rules/lint`, `/api/v1/scan/diff`,
`/api/v1/alerts/status`, `/api/v1/audit/verify`, `/api/v1/quarantine/list`,
`/api/v1/keys/generate` and `/api/v1/scan/replay/{id}` — is **always
registered**, regardless of that setting.

This is worth stating because it was previously wrong. All fourteen of those
operational endpoints sat inside the `report.api_enabled` block in the router,
and since that switch defaults to `false`, they returned `404` on a fresh clone
and in every deployment that had not enabled reporting — including
`/health/deep`, the probe a load balancer is pointed at. None of them reads the
report database, and the setting is documented as "Expose reporting HTTP API",
so there was no way for an operator to discover the connection. Whether each
feature is *enabled* is still decided by its own config; a disabled feature now
answers with its own documented shape instead of vanishing from the router.

`operational_endpoints_are_registered_with_default_settings` in
`src/server/http/tests.rs` fails if any of them is moved back behind a switch.

### `GET /api/v1/alerts/status`

The webhook alert configuration: enabled, URL configured, HMAC
configured, trigger verdicts.

### `GET /api/v1/audit/verify`

Walk the tamper-evident audit chain (HMAC-SHA-256 linked entries).
Returns chain length, verification result, break point (if tampered),
and the 10 most recent entries.

### `GET /api/v1/config/drift`

Compare 16 key policy fields between the running configuration and the
reference (example) config. The operator's answer to "what has changed
since the reference deployment?"

### `GET /api/v1/correlation?ioc=rule.prefix&hours=24`

Cross-payload IOC/rule correlation over recent scans. Returns matches
within the time window and whether escalation is recommended (>=3 hits).

### `POST /api/v1/keys/generate`

Generate a new API key (`zeph_<hex>`). Returns the key once with role
and tenant binding. RBAC requires the ManageRules permission (admin-only).

### `GET /api/v1/quarantine/list`

Metadata of quarantined payloads (no payload bytes). Returns entries,
total count, total bytes stored.

### `GET /api/v1/rules/lint`

Quality check on the loaded rule set: tier distribution, rule counts.
A full per-rule metadata lint requires the engine lock.

### `POST /api/v1/rules/test`

Compile a single YARA rule and scan up to 10 sample payloads against it
in isolation. The operator's sandbox for validating new rules before
deployment.

### `POST /api/v1/scan/diff`

Scan two base64-encoded payloads side by side and diff the results:
verdict_changed, score delta, rules_only_a/b, rules_common. The
operator's answer to "what changed between these two payloads?"

### `POST /api/v1/scan/replay/{id}`

Re-examine a stored scan against the current rule set fingerprint.
Pairs the original verdict with the current ruleset version and tier
manifest so an operator can see whether a rule update would change
the outcome.

### `GET /metrics`

Prometheus text exposition format. Exposes scan counts by verdict and action,
cache hits, shadowed counts, and a scan-latency histogram. Intended to be
scraped by Prometheus (or any compatible collector).

```text
# TYPE zephyrscan_scans_total counter
zephyrscan_scans_total 42
# TYPE zephyrscan_verdict_total counter
zephyrscan_verdict_total{verdict="malicious"} 3
zephyrscan_action_total{action="block"} 2
# TYPE zephyrscan_scan_duration_ms histogram
zephyrscan_scan_duration_ms_bucket{le="100"} 30
# TYPE zephyrscan_siem_events_total counter
zephyrscan_siem_events_total{outcome="sent"} 42
zephyrscan_siem_events_total{outcome="dropped"} 0
# TYPE zephyrscan_slo_alerts_total counter
zephyrscan_slo_alerts_total{objective="latency"} 0
# TYPE zephyrscan_rule_dist_total counter
zephyrscan_rule_dist_total{outcome="installed"} 1
zephyrscan_rule_dist_total{outcome="rejected"} 0
# TYPE zephyrscan_rule_dist_sequence gauge
zephyrscan_rule_dist_sequence 42
```

SIEM export, SLO alerting, lifecycle and rule distribution append their own counters to the same document:

| Metric | Labels | Meaning |
|---|---|---|
| `zephyrscan_siem_events_total` | `outcome` = `queued` / `sent` / `dropped` / `failed` | Export pipeline counters. A rising `dropped` means the collector cannot keep up; scanning is unaffected |
| `zephyrscan_slo_alerts_total` | `objective` = `latency` / `error_rate` / `block_rate` | SLO breaches alerted since start |
| `zephyrscan_ready` | — | Gauge: `1` when this instance should receive traffic |
| `zephyrscan_in_flight_requests` | — | Gauge: requests currently being served |
| `zephyrscan_lifecycle_state` | `state` = `starting` / `ready` / `draining` / `stopped` | Gauge: `1` for the active state |
| `zephyrscan_rule_dist_total` | `outcome` = `installed` / `up_to_date` / `rejected` / `fetch_failed` | Rule distribution attempts. **A rising `rejected` means this node has stopped taking rule updates** and the fleet is drifting apart in what it can detect |
| `zephyrscan_rule_dist_sequence` | — | Gauge: `sequence` of the installed distributed rule set. Compare across nodes to confirm they run the same rules |

### `POST /api/v1/feedback`

Label a previous scan outcome as a false positive or a false negative. This
is the input side of the detection-quality feedback loop; the records are what
rule and model tuning is driven from.

Request body (`application/json`):

```json
{
  "scan_id": "0f9a1c2b",
  "label": "false_positive",
  "note": "benign HL7 message flagged by heuristic.long_base64_run",
  "engine": "heuristic"
}
```

| Field | Required | Description |
|---|---|---|
| `scan_id` | yes | `id` from the `ScanReport` being labeled |
| `label` | yes | `false_positive` or `false_negative` |
| `note` | no | Short operator note. Must not contain payload data |
| `engine` | no | Engine that produced the disputed finding (`precheck`, `parser`, `rule`, `ai`, `sandbox`, `decoder`) |

Response (`202 Accepted`) — the stored record, including a server-assigned
`created_at` (RFC 3339):

```json
{
  "scan_id": "0f9a1c2b",
  "label": "false_positive",
  "note": "benign HL7 message flagged by heuristic.long_base64_run",
  "engine": "rule",
  "created_at": "2026-12-23T09:14:22Z"
}
```

| Code | Meaning |
|---|---|
| `202` | Feedback recorded |
| `400` | `scan_id` is empty, or the body is not valid JSON / the label is unknown |
| `403` | Feedback is disabled (`scan.feedback_enabled = false`) |
| `503` | Persistence is enabled (`scan.feedback_persistence = true`) but the durable write failed or no report database is configured |

Only identifiers and the operator note are stored — **no payload bytes ever
enter the feedback store**. Storage has two tiers, selected by
`scan.feedback_persistence`:

- **memory** (default) — a bounded in-process ring of the most recent 1000
  records (oldest evicted first). Not durable: records are lost on restart.
- **database** — write-through to the `feedback_records` table in the report
  database (reuses `cache.persistence`; PostgreSQL/MySQL). Records survive a
  restart and `GET /api/v1/feedback` reads from the database. A failed write
  is surfaced to the caller as `503` instead of being silently dropped — the
  in-memory ring is still updated first, so the label is not lost either way.

The endpoint is gated by `scan.feedback_enabled` (default `true`); the gate is
checked **before** persistence, so a deployment that must retain nothing keeps
retaining nothing even with persistence configured.

### `GET /api/v1/feedback`

Read back the accumulated counters and the most recent records, newest first.

Query parameters:

| Parameter | Default | Max | Description |
|---|---|---|---|
| `limit` | `50` | `500` | Maximum number of recent records to return |

Response (`200 OK`):

```json
{
  "false_positives": 12,
  "false_negatives": 3,
  "recent": [
    {
      "scan_id": "0f9a1c2b",
      "label": "false_positive",
      "note": "benign HL7 message",
      "engine": "rule",
      "created_at": "2026-12-23T09:14:22Z"
    }
  ]
}
```

The counters are cumulative and are **not** bounded by `limit` — only `recent`
is. Requesting `limit=0` returns the counters with an empty `recent` array.
With `scan.feedback_persistence = true` the response comes from the report
database (restart-surviving totals); a database error is reported as `503`
rather than answered from the memory ring.

### `POST /api/v1/rules/reload`

Hot-reload YARA rules. Recompiles all `.yar` files from `scan.rules_dir`. On compilation failure the old engine is preserved unchanged — an update must never weaken existing protection.

**Response**

```json
{
  "status": "ok",
  "rules_loaded": 42
}
```

**Example**

```bash
# Reload after importing community rules
python scripts/import_rules.py https://github.com/Yara-Rules/rules
curl -X POST http://localhost:8080/api/v1/rules/reload
```

### `POST /api/v1/rules/rollback`

Revert to the most recently replaced rule engine. Each successful reload
retains the outgoing engine in a bounded history; rollback restores it
atomically, so a bad rule update can be undone without a restart. The
restored version is returned.

Rule sets installed by **rule distribution** (`rules_dist.enabled`) share this
history, so a bad distributed bundle is reverted exactly like a bad local
reload. Distribution itself is configured and operated through config and
`/metrics` only — there is no endpoint for it, because an endpoint that can
replace the rule set is a detection-disablement channel and should not exist on
the scan API.

**Response** (success)

```json
{
  "status": "ok",
  "rules_version": "a1b2c3d4e5f60718",
  "rules_loaded": 42
}
```

**Errors**

| Code | Meaning |
|---|---|
| `409 Conflict` | No previous rule set is available to roll back to |

### `POST /api/v1/rules/redo`

Re-apply the most recently rolled-back rule engine (the inverse of rollback).
A fresh reload clears the redo stack, since it forks history.

**Response** (success)

```json
{
  "status": "ok",
  "rules_version": "a1b2c3d4e5f60718",
  "rules_loaded": 42
}
```

**Errors**

| Code | Meaning |
|---|---|
| `409 Conflict` | No rolled-back rule set is available to redo |

## Finding Rule-ID Catalog

Every finding carries a stable `rule_id`. The families:

| Prefix | Layer | Severity | Meaning |
|---|---|---|---|
| `xml.*`, `hl7.*`, `json.*` | Parser / heuristics | Warn–Critical | Structural threats: XXE, entity bombs, injection |
| `heuristic.*` | L1.5 | Warn | Entropy, encoded content, field anomalies, VBA/PDF heuristics |
| `rule.*` (YARA identifiers) | L1 | per rule meta | Signature matches (severity from the rule's `meta.severity`) |
| `ioc.hash_match` | L1 | Critical | Payload digest matches the blocklist |
| `ioc.url_match`, `ioc.domain_match`, `ioc.ip_match` | L1 | Critical | Content references a known-bad URL/domain/IP |
| `decoder.<original_id>` | Decoder | per original | A threat matched only in a decoded view (base64/hex/QP) |
| `ai.classifier`, `ai.fast_*` | L2 | Critical/Warn | Model verdict |
| `llm.*` | L3 | Warn | LLM analysis findings and stage errors |
| `sandbox.*` | L3 | Warn–Critical | Sandbox verdicts and stage errors |
| `pipeline.error`, `pipeline.request_budget_exceeded` | Core | Critical | Fail-closed: the engine could not finish judging |
| `binary.*` | Precheck/unpack | Critical | Rejected types, bomb guards, budget ceilings, SFX archives |
| `rtf.embedded_object` | Precheck | Warn | RTF carries an embedded OLE object |
| `vba.decompress_timeout` | L1.5 | Warn | VBA container scan exceeded its time budget (stage error) |

Stage errors (`rules.scan_timeout`, `ai.inference_error`, `llm.request_error`,
`sandbox.submit_error`, …) escalate the whole scan to `verdict: error` /
`action: block` under the default `scan.fail_closed_on_stage_error = true`.

## Authentication, Roles and Tenancy

Three access layers run on every HTTP request, in order. Each is **off by
default**, so an unconfigured engine behaves exactly as documented above.

| Layer | Config | Failure status |
|---|---|---|
| ACL — IP allow/deny, legacy shared key | `acl.*` | `401` / `403` |
| RBAC — key → role → route permission | `rbac.*` | `401` unknown key, `403` insufficient role |
| Tenancy — resolve tenant, apply its policy | `tenancy.*` | `403` unresolved or disabled tenant |

### API keys

Present the key as a bearer token:

```bash
curl -H 'Authorization: Bearer <key>' http://localhost:8080/api/v1/status
```

With `rbac.enabled = true`, unknown or missing keys are rejected with `401`
(unless `rbac.allow_anonymous = true`, which treats them as `readonly`). With
RBAC disabled, the legacy single shared key in `acl.api_key` applies instead.

An insufficient role returns `403` with the reason spelled out:

```json
{
  "error": "role is not permitted to perform this action",
  "role": "scanner",
  "required_permission": "manage_rules"
}
```

| Permission | Admin | Operator | Scanner | ReadOnly |
|---|:--:|:--:|:--:|:--:|
| Submit scans, request CDR | ✅ | ✅ | ✅ | — |
| Read status / OpenAPI | ✅ | ✅ | ✅ | ✅ |
| Read `/metrics` | ✅ | ✅ | — | ✅ |
| Read reports / feedback summary | ✅ | ✅ | — | — |
| Submit feedback | ✅ | ✅ | — | — |
| Reload / rollback / redo rules | ✅ | — | — | — |

`/health` stays reachable without a key even with RBAC on, so orchestrators can
health-check. An unrecognised path requires the most privileged permission, so
new routes are not silently reachable.

### Tenancy

The tenant is taken from the API key's `tenant` binding when one exists. The
`x-zephyr-tenant` header is consulted **only** when
`tenancy.trust_tenant_header = true`, which is off by default — a tenant id the
caller can choose is an escalation vector, not an identity. Enable it only when
a proxy you control sets the header and strips any inbound copy.

Tenant ids must match `[A-Za-z0-9._-]{1,64}`; anything else is rejected and the
default policy applies. A key binding always overrides a header.

Scan and CDR responses carry the resolved tenant:

```json
{ "report": {}, "deliverable": true, "tenant": "acme" }
```

Requests are refused with `403` when `tenancy.require_tenant = true` and no
tenant resolves, or when the resolved tenant is configured `enabled = false`.

## Transport Security (TLS / mTLS)

The three layers above authenticate the **requester**. They do not protect the
**channel**: over plaintext HTTP the API key travels in the clear, and anything
on the path can rewrite a `Block` verdict into an `Allow`. The `[tls]` section
protects the channel, and is **off by default** so a fresh clone starts with no
certificate material.

```toml
# conf/tls.toml
[tls]
enabled = true
cert_path = "conf/tls/server.crt"   # PEM, leaf first, then intermediates
key_path  = "conf/tls/server.key"   # PEM; PKCS#8, PKCS#1 or SEC1
# client_ca_path = "conf/tls/clients.crt"   # setting this turns on mTLS
```

With `enabled = true` the HTTP listener serves HTTPS on `server.http_addr`. There
is no separate port and no fallback: the listener is either TLS or it is not,
decided once at startup.

### Fail-closed startup

**If `tls.enabled = true` and the certificate cannot be loaded, the process
exits with a non-zero status. It does not start in plaintext.**

```
ERROR TLS is enabled but its certificate material could not be loaded; refusing
      to start rather than serving plaintext
      error="cannot read TLS certificate chain conf/tls/server.crt: ... (os error 2)"
Error: Other(tls.enabled is true but the TLS configuration could not be loaded: ...)
```

This is the fail-closed invariant applied to transport. Degrading to plaintext
would be exactly the failure the switch was set to prevent, and it would be
invisible: every client that was working would keep working, just unencrypted.
The error names the file so the fix is obvious.

Failure is at *startup*, not at config load. `Settings::load` still succeeds for
a config that describes certificates not yet provisioned, which is what lets a
deployment render config and secrets separately.

### Mutual TLS

Setting `client_ca_path` makes a client certificate **mandatory**:

```bash
curl --cacert server.crt --cert client.crt --key client.key \
     https://localhost:8080/api/v1/status
```

This is transport-layer authentication, strictly stronger than a bearer token —
the client's private key never leaves the client, so there is nothing on the
wire to replay. API keys and RBAC still apply on top, for authorization.

Three things are worth being explicit about:

| Client | Result |
|---|---|
| No certificate | **Handshake fails.** A configured CA means *required*, not *verified if offered* |
| Certificate from a CA not in the bundle | **Handshake fails.** A valid certificate that is simply not yours is not accepted |
| Certificate from the configured CA | Accepted, then ACL/RBAC run as usual |

A rejected handshake is logged **and** counted in
`zephyrscan_tls_handshake_failures_total`, so a bad certificate rotation shows
up on a dashboard rather than only in a log file.

### Scope and limitations

* **HTTP only.** The ICAP listener stays plaintext. When `tls.enabled = true`
  the process logs a warning naming `server.icap_addr`, because ICAP clients
  (Squid and similar) generally do not speak `icaps`. Terminate TLS for ICAP in
  a sidecar, or keep it on a trusted segment.
* **No certificate hot reload.** Rotation requires a restart — serving a stale
  certificate after the file changed would be worse, and a partial reload
  invites believing a rotation completed when some connections still use the old
  key.
* **No revocation checking.** Validity periods and chain verification are
  enforced; OCSP/CRL are not. Use short-lived client certificates for prompt
  revocation.
* **Handshakes are bounded** by `handshake_timeout_ms` (default 10s), so a
  client that opens a socket and never sends a `ClientHello` is dropped rather
  than holding a connection slot.

## Live Configuration Reload

Policy can be changed without restarting, when `reload.enabled = true`. It is
**off by default** — see `conf/reload.toml.example` for why that is a security
decision and not a convenience default.

Two triggers, one code path:

```bash
kill -HUP $(pidof zephyr-scan)     # by signal (Linux/macOS)
$EDITOR conf/zephyrscan.toml       # or just edit it, with reload.watch = true
```

SIGHUP reloads configuration. It does **not** start a drain — SIGINT and
SIGTERM are unchanged, and an operator who wants to tighten a threshold does
not thereby take the node out of the load balancer.

### What changes live

| Reloaded — the next request uses the new value |
|---|
| `scan.*` thresholds, size limits, engine switches (rules/AI/IOC/decode/heuristic) |
| `acl.*` IP lists, API key |
| `rbac.*` keys and roles |
| `tenancy.*` tenants and their policy overrides |
| `cdr.*`, `siem.*`, `slo.*`, `report.*`, `llm.*`, `sandbox.*` |
| `cache.key_prefix`, `cache.ttl_secs` |

| Restart required — the running value is kept |
|---|
| `server.http_addr`, `server.icap_addr` (sockets already bound) |
| `server.max_concurrency`, `server.shutdown_*`, `server.readiness_require_rules` |
| `tls.*`, `logging.*` |
| `cache.enabled`, `cache.redis.*`, `cache.persistence.*` |
| `reload.*` |

The two are not a guess: the list lives in `config::reload::RESTART_REQUIRED`
and the reload planner is driven from it, so a setting cannot be declared as
needing a restart without also being compared. An edit to one is **named in a
WARN line**, with the reason:

```json
{"level":"WARN","message":"these settings were edited but require a restart to take effect; the running values were kept",
 "settings":["server.http_addr (the HTTP socket is already bound)"]}
```

### Fail-closed behaviour

* A file that does not parse is **refused**; the running configuration is kept.
* A file that fails validation is **refused**; the running configuration is
  kept. So an edit that would put the verdict ladder in an incoherent state
  cannot be applied at runtime any more than it can at startup.
* There is **no partial apply**. The new configuration is built completely or
  not at all, and swapped in as one `Arc`, so no request can observe a mixture
  of old and new policy.
* A refused reload is logged at **ERROR**, not WARN — an operator asked for a
  change and did not get it.

The two outcomes are counted separately and visible in `GET /api/v1/status`:

```json
{ "config_reload_enabled": true, "config_reloads_applied": 3, "config_reloads_rejected": 1 }
```

Without that, "nothing has changed" and "your edit was rejected" are
indistinguishable from outside the process — and an operator has no way to tell
whether the threshold they just set is actually in force.

### A caution about ACL and RBAC

`acl.*` and `rbac.*` **are** reloaded, so removing a key or an IP takes effect
on the next request. That is correct for revoking access. It also means a config
edit can *widen* who may call this API, at runtime, with no deploy to roll back
— which is inherent to live policy reload and the reason it is off by default.
If the config file is writable by anyone you would not hand the admin API key
to, do not enable it.

## ICAP

ZephyrScan implements RFC 3507 on `server.icap_addr` (default `1344`).

### `OPTIONS`

Capability advertisement. The `ISTag` is **dynamic** — it changes with the
rule count and the configured body limit, so a client caching `OPTIONS` can
detect a configuration change. `Preview` reflects `scan.icap_preview_bytes`.

```
ICAP/1.0 200 OK
Methods: RESPMOD, REQMOD
Allow: 204
Preview: 1024
Service: ZephyrScan
ISTag: "zephyrscan-0.1.0-42-10485760"
Max-Connections: 256
Options-TTL: 3600
```

### `RESPMOD` / `REQMOD`

Scan the encapsulated HTTP request/response body. ZephyrScan does not act as an
HTTP proxy and never rewrites encapsulated messages.

The encapsulated header block is parsed far enough to extract the encapsulated
`Content-Type`, which is fed to the precheck type-consistency check — so ICAP
and HTTP behave identically. Caching and the L3 deep path (LLM/sandbox) run on
the ICAP path exactly as they do on HTTP.

| Response | Meaning |
|---|---|
| `204 No Content` | Clean — forward the original message (no body, see below) |
| `403 Forbidden` | Blocked — do not forward |
| `400 Bad Request` | Malformed ICAP request |
| `405 Method Not Allowed` | Unsupported method |
| `408 Request Timeout` | Request exceeded `scan.request_deadline_ms` |
| `500 Internal Server Error` | Handler failure |

**Response headers:**

| Header | Description |
|---|---|
| `X-Scan-Verdict` | Verdict (`clean` / `suspicious` / `malicious` / `error`) |
| `X-Infection-Found` | Threat details (403 responses only) |
| `Encapsulated` | `null-body=0` (204) or `res-hdr=0, res-body=N` (403) |
| `ISTag` | Dynamic service tag (see `OPTIONS`) |

**204 responses carry no body.** Per RFC 3507 §4.3.3 a `204` declares
`Encapsulated: null-body=0` and emits **no** `Transfer-Encoding: chunked` and
**no** terminating `0\r\n\r\n` chunk — the absence of a body is what
distinguishes "no modifications" from a body-carrying response.

**403 responses carry a full encapsulation.** Both a `res-hdr` block and a
`res-body` are present (`res-hdr=0, res-body=<header-length>`), so the proxy
has a complete HTTP response to relay. The body is `Transfer-Encoding: chunked`.

### Preview Mode (Streaming)

The caller decides via the `Preview: N` header; the server caps it at
`scan.icap_preview_bytes`:

| Caller behavior | Server behavior |
|---|---|
| Send `Preview: 1024` | Read 1 KB → early verdict → hit returns 204/403 directly; miss responds `100 Continue` and continues receiving |
| No `Preview` | Read the complete encapsulated body → full scan |

**Example: caller declares a preview**

```
RESPMOD icap://server/respmod ICAP/1.0
Preview: 1024
Encapsulated: req-hdr=0, res-hdr=137, res-body=274
[first 1024 bytes]
```

**Server early hit:**

```
ICAP/1.0 403 Forbidden
X-Infection-Found: Type=0; Resolution=2; Threat=xml.xxe.external_entity
Encapsulated: res-hdr=0, res-body=95
Transfer-Encoding: chunked
...
{"verdict":"Malicious","score":1.0,"threats":["xml.xxe.external_entity"]}
```

**Server miss, continue receiving:**

```
ICAP/1.0 100 Continue
```

### Squid Integration

```
icap_enable on
icap_send_client_ip on
icap_service zephyr_resp respmod_precache bypass=0 icap://127.0.0.1:1344/respmod
adaptation_access zephyr_resp allow all
```

`bypass=0` is deliberate: if ZephyrScan is unreachable, Squid fails closed rather than forwarding unscanned content.

## Configuration

Layered loading, precedence from low to high:

1. Built-in defaults
2. Included external config files (via the `include` key)
3. Main TOML file (`--config <path>` or `ZEPHYR_CONFIG`)
4. Environment variables prefixed with `ZEPHYR_`, using `__` as the nesting separator

### Including External Config Files

Pull other TOML files into the main config via the `include` key:

```toml
# Paths relative to the main config file, or absolute
include = ["cache.toml", "logging.toml"]
```

Included files have lower precedence than the main file — keys in the main file override included files of the same name. Useful for splitting config by responsibility.

### Environment Variable Overrides

```bash
ZEPHYR_SCAN__AI_ENABLED=true
ZEPHYR_CACHE__ENABLED=true
ZEPHYR_CACHE__URL=redis://redis:6379
```

For each option and its default, see `conf/zephyrscan.toml.example`.
