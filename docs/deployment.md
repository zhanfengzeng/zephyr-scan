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

- Rust 1.89+ (MSVC toolchain on Windows, default toolchain elsewhere)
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

### Running with the shipped example

`conf/zephyrscan.toml.example` runs as-is and cleanly, on a fresh clone, with no
warnings:

```bash
./target/debug/zephyr-scan --config conf/zephyrscan.toml.example
```

Its `include` list ships **empty** on purpose. The split `conf/*.toml.example`
files document the remaining sections, and their values are identical to the
built-in defaults, so including them changes nothing until you edit them. Listing
eleven files that are not committed (only the `.example` versions are) made the
documented start command print eleven warnings about missing files — harmless in
effect, but a first run that opens with eleven warnings teaches operators to
ignore warnings.

To actually split configuration across files, copy the templates and then list
them:

```bash
cd conf && for f in *.toml.example; do cp "$f" "${f%.example}"; done
```

```toml
# conf/zephyrscan.toml
include = ["scan.toml", "acl.toml", "rbac.toml", "tenancy.toml", "siem.toml", "slo.toml"]
```

An include naming a file that does not exist is reported at **WARN** level on
startup rather than being silently ignored, so a typo or a ConfigMap volume that
failed to mount cannot quietly revert a section to built-in defaults — which for
`acl.toml` would mean access control silently switched off.

> **Write keys directly under their table.** Inside `[acl]`, the key is
> `enabled`, **not** `acl.enabled`. Prefixing a key with its own table name
> inside that table makes it resolve to `acl.acl.enabled`, which nothing reads;
> serde ignores the unknown key, so the setting silently stays at its default.
> `conf/acl.toml.example` shipped with exactly this mistake, which meant following
> it produced a deployment with access control off and no error or warning.
> `tests/test_example_config.rs` now asserts every key in every example file
> actually takes effect.

### Production Checklist

| Config | Recommended value | Reason |
|---|---|---|
| `logging.format` | `json` | Machine-parseable, easy log ingestion |
| `logging.level` | `info` | `debug` is too verbose and may leak timing details |
| `cache.enabled` | `true` | Avoids re-scanning identical payloads |
| `scan.max_body_bytes` | As low as traffic allows | Caps worst-case memory usage |
| `server.max_concurrency` | Set per CPU core count | Prevents queue collapse under load |
| `cdr.enabled` | `false` unless deliberately wanted | CDR changes the bytes a recipient receives |
| `siem.enabled` | `true` in production, with `min_severity` set | Gets verdicts into the SIEM without exporting every clean scan |
| `slo.enabled` | `true` in production | Turns metrics into alerts instead of dashboards nobody watches |
| `acl.enabled` | `true` in production | The management API should never be open |
| `rbac.enabled` | `true` when more than one system uses the API | Stops a scanning proxy from rolling back your rules |
| `tenancy.trust_tenant_header` | `false` unless a proxy you control sets it | A caller-chosen tenant is an escalation vector |
| `rules_dist.require_signature` | `true` whenever `rules_dist.enabled` | Rule distribution is a detection-disablement channel; unsigned bundles can be replaced by anyone who can write to the source |
| `rules_dist.allow_downgrade` | `false` | Refusing an older bundle is what makes a replay of a known-weak rule set detectable |
| `tls.enabled` | `true` whenever the API is reachable beyond loopback | API keys and verdicts cross the wire in the clear otherwise, and anyone on the path can rewrite a `Block` into an `Allow` |
| `tls.client_ca_path` | set it if you can issue client certificates | mTLS authenticates at the transport layer — stronger than a bearer token, nothing on the wire to replay |
| `reload.enabled` | `false` unless you specifically need live policy edits | Enabling it lets whoever writes the config file change detection policy at runtime, ACLs and RBAC included |
| `async_tasks.store` | `redis` whenever more than one replica runs behind a load balancer | With `memory`, async task ids are only valid on the replica that issued them, so most polls return 404 for tasks that exist |

### Enabling TLS and mutual TLS

TLS is **off by default** and must be enabled deliberately, because it needs
certificate material that a fresh clone does not have.

```bash
mkdir -p conf/tls && cd conf/tls
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout server.key -out server.crt \
  -subj "/CN=zephyrscan.internal" \
  -addext "subjectAltName=DNS:zephyrscan.internal,IP:10.0.0.5"
chmod 600 server.key
```

```toml
# conf/tls.toml
[tls]
enabled = true
cert_path = "conf/tls/server.crt"
key_path  = "conf/tls/server.key"
```

Then include `tls.toml` from the main config and restart. The startup log line
tells you which mode is in force:

```json
{"level":"INFO","message":"HTTPS listener bound","chain_len":1,"client_cas":0,"mutual":false}
```

**A certificate that cannot be loaded stops the process from starting.** It
never degrades to plaintext — an operator who set this switch asked for an
encrypted listener, and starting without one would be invisible, because every
existing client would keep working. See
[Transport Security](api.md#transport-security-tls--mtls) in the API reference
for the full behaviour, including mutual TLS and the ICAP limitation.

For mutual TLS, point `client_ca_path` at the CA that signs your clients. A
configured CA makes a client certificate **mandatory** — a client presenting
none, or presenting a valid certificate from a different CA, fails the
handshake. Rejected handshakes are counted in
`zephyrscan_tls_handshake_failures_total`.

Two things to plan for:

* **Rotation requires a restart.** There is no certificate hot reload, so rotate
  certificates before they expire, or put a TLS-terminating proxy in front and
  keep ZephyrScan on loopback.
* **ICAP stays plaintext.** Terminate TLS for ICAP in a sidecar, or keep that
  listener on a trusted segment. The process warns about this at startup when
  `tls.enabled = true`.

### Async scan task state in a cluster

**If you run more than one replica behind a load balancer, this is not
optional.**

```toml
# conf/async_tasks.toml
[async_tasks]
store = "redis"
```

With the default (`memory`), `POST /api/v1/scan/async` lands on one replica and
the follow-up `GET /api/v1/scan/async/{id}` lands on another, which has never
heard of the id and answers `404`. The scan ran and the verdict exists — the
caller just cannot retrieve it. Roughly `(n-1)/n` of polls fail, and nothing
appears in the logs, because from the serving replica's point of view the id
really is unknown.

Any restart also loses every in-flight task with the default store, so a rolling
deploy returns `404` to anyone polling.

Setting `store = "redis"` makes task ids valid cluster-wide and across restarts.
The connection is taken from `[cache.redis]`, and is independent of
`cache.enabled`. Tenancy is preserved — the submitting tenant is part of the
stored record.

**It fails closed, and quickly:** a Redis that cannot be reached stops the
process from starting within about 8 seconds, with an error naming the URL,
rather than silently using process-local state.

Confirm what a running deployment is actually doing:

```bash
curl -s localhost:8080/api/v1/status | jq '{task_store, task_store_shared}'
```

`task_store_shared: false` means you are still on the process-local store.

### Live configuration reload

Off by default. Turn it on when a config edit should take effect without a
rolling restart — typically a Kubernetes ConfigMap, where nobody is going to
send a signal.

```toml
# conf/reload.toml
[reload]
enabled = true     # apply policy changes without a restart
watch = true       # re-read when the file changes on disk
interval_secs = 5
```

```bash
kill -HUP $(pidof zephyr-scan)      # or just edit the file and wait
curl -s localhost:8080/api/v1/status | jq '{config_reloads_applied, config_reloads_rejected}'
```

**What this costs you.** Enabling it means whoever can write the config file
can change this gateway's detection policy *at runtime*. `acl.*` and `rbac.*`
are reloaded, so an edit can revoke access — correct — or widen it. That is
inherent, and it is why the default is off. If the config is writable by anyone
you would not give the admin API key to, leave it disabled.

**What it will not do.** Listener addresses, TLS material, log destinations and
cache connections are never swapped at runtime; editing one is reported in a
WARN line with the reason, and the running value is kept. A config file that
fails to parse or validate is refused outright — the running configuration
stays exactly as it was, and the refusal is logged at ERROR and counted in
`config_reloads_rejected`.

For a certificate rotation, or anything in the restart-required list, you still
need a rolling restart — which the drain delay and grace period are there to
make safe. See [Live Configuration Reload](api.md#live-configuration-reload).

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

## SIEM Export

Ships one structured event per completed scan to a SIEM collector. Off by
default — it sends scan metadata off-box, which is a deliberate decision. See
`conf/siem.toml.example`.

```toml
# conf/siem.toml
[siem]
enabled = true
format = "cef"              # or "leef" (QRadar) / "syslog" (RFC 5424)
transport = "udp"           # or "tcp"
addr = "siem.internal:514"
min_severity = 4            # skip clean scans, keep SIEM volume down
```

What to expect in production:

- **The scanner cannot be taken down by your SIEM.** Events go through a
  bounded queue drained by a background task. If the collector is slow or
  down, events are dropped and counted — scans are never blocked and verdicts
  are never affected. Watch `zephyrscan_siem_events_total{outcome="dropped"}`;
  a non-zero and climbing value means you are losing visibility, not traffic.
- **No payload bytes leave the box.** Only ids, sizes, verdicts, actions,
  scores and rule ids — the same fields as the JSON audit stream.
- **Use `min_severity` to control volume.** `0` exports every scan including
  clean ones, which on a busy gateway is a lot of events and, on licensed
  SIEMs, a lot of money. `4` or `8` keeps only actionable events.
- **Prefer UDP for syslog, TCP when you need delivery guarantees.** TCP
  reconnects automatically if the collector restarts.

## SLO Alerting

Evaluates latency, error-rate and block-rate objectives over a bounded sliding
window of recent scans. Off by default. See `conf/slo.toml.example`.

```toml
# conf/slo.toml
[slo]
enabled = true
latency_p99_ms = 1000
max_error_rate = 0.01      # 1% of scans ending in Verdict::Error
max_block_rate = 0.5       # >50% blocked = attack, or a bad rule
min_samples = 100          # no evaluation on a cold window
window = 512
cooldown_secs = 300
```

Operational notes:

- **Alerts are observability only.** A breach never changes a verdict, an
  action, or a response.
- **`error_rate` deserves the tightest target.** In a fail-closed gateway a
  rising error rate is both a correctness signal and an availability problem,
  since errors block.
- **`block_rate` is a policy alarm, not a threat alarm by itself.** A jump
  means either an attack in progress or a rule set that has begun
  false-positive on legitimate traffic. Check the rule ids in the audit stream
  before assuming either.
- **Wire `zephyrscan_slo_alerts_total` into your alertmanager** alongside the
  `slo` log target, and set `min_samples` high enough that a restart does not
  page anyone.

## Detection Extras

### The imported rule library (V1)

The signature repository ships ~35,800 community YARA rules (APT, crime,
exploit families, red-team tooling, the 11.9k-rule YARA Forge family
corpus, Elastic endpoint detections) across eleven mirrors in
`yara/imported/`. They are compiled
**only** under the explicit opt-in, because they carry a real scan cost:

```toml
# conf/scan.toml
[scan]
rules_imported_enabled = true
rules_scan_timeout_ms  = 2000   # scale with library size (default 1000
                                # undersized at 28k rules)
```

Measured on the reference corpus: detection 89.0% → 92.7% with zero new
benign flags at the 2000 ms budget; at the default 1000 ms budget large
benign payloads surface fail-closed `rules.scan_timeout` blocks instead.
Incompatible upstream files are skipped individually and counted in the
load log (`imported_compiled` / `imported_skipped`, ~21%) — the engine
always starts, and loading the full library takes ~4 minutes. Measure on
your own traffic before enabling fleet-wide.

### String IOCs (V4)

Beside the digest blocklists, drop URL / domain / IP indicators into the
IOC directory — matched against extracted document text on every scan:

```
conf point (scan.ioc_dir)/
├── md5.txt, sha1.txt, sha256.txt   # digest blocklists (existing)
├── urls.txt                        # http(s)://… one per line
├── domains.txt                     # evil.example.com
└── ips.txt                         # 10.0.0.1
```

`#` comments allowed; malformed lines are rejected at load (they would
silently match nothing). Hits are **Critical** findings
(`ioc.url_match` / `ioc.domain_match` / `ioc.ip_match`).

### CDR text fallback (V5)

```toml
# conf/cdr.toml
[cdr]
text_fallback = true
```

When structural reconstruction declines (unsupported type), the engine can
still deliver the extracted **plain text** — structure and every
active-content vector dropped, human-readable content preserved — through
the same mandatory re-scan gate. Off by default: the decline-is-final
behaviour is the conservative default.

## Quarantine Storage (Y6)

Quarantined payloads are stored (XOR-obfuscated) with TTL expiry:

```toml
# conf/cdr.toml (or the main config)
[quarantine]
enabled = true
dir = "/var/lib/zephyrscan/quarantine"
ttl_secs = 604800          # 7 days
max_bytes = 1073741824      # 1 GiB
obfuscation_key = "your-secret-here"
```

**Security note**: XOR is not encryption. It prevents casual inspection
but not a determined attacker. For sensitive deployments, mount the
quarantine directory on an encrypted volume.

## Webhook Alerts (X3)

Push notifications when a scan verdict crosses the alert threshold:

```toml
# conf/zephyrscan.toml
[alerts]
enabled = true
url = "https://your-siem.example.com/hook"
hmac_key = "your-signing-key"
on_verdicts = ["malicious", "error"]
```

The alert body is HMAC-SHA-256 signed (same key derivation as rule
distribution). Delivery is non-blocking — a failed webhook never fails
the scan.

## Custom Policy Rules (X4)

```json
// conf/policies.json
[
  {
    "name": "oversized_attachment",
    "severity": "warn",
    "when": { "field": "attachment.data", "length_above": 500000 }
  },
  {
    "name": "shortener_in_message",
    "severity": "critical",
    "when": { "field_regex": "body|content", "value_contains": "http://bit.ly/" }
  }
]
```

## Multi-Tenant Deployment

Two independent switches, both off by default. See `conf/rbac.toml.example` and
`conf/tenancy.toml.example`.

### Roles on the API (`rbac`)

```toml
# conf/rbac.toml
[rbac]
enabled = true

[[rbac.keys]]
key = "…"            # openssl rand -base64 32
role = "scanner"     # what an integration proxy holds
tenant = "acme"
```

Issue each integrating system its own key with the narrowest role that works:
`scanner` for a proxy submitting payloads, `readonly` for a metrics scraper,
`operator` for day-to-day operation, and `admin` only for the break-glass path
that can replace the rule set. **Do not give an integration proxy an admin
key** — a leaked proxy key would then be able to switch detection off.

### Per-tenant policy (`tenancy`)

```toml
# conf/tenancy.toml
[tenancy]
enabled = true
trust_tenant_header = false    # keep this false

[tenancy.default_policy]       # what an unknown tenant gets — make it strict
block_threshold = 0.7

[tenancy.tenants.acme]
exception_rule_prefixes = ["heuristic.long_base64_run"]
```

Rules for running this safely:

- **Bind tenants to API keys, not headers.** Set `tenant = "acme"` on the key
  under `[rbac]`. A key binding always overrides a header, so the caller cannot
  choose its tenant. Only set `trust_tenant_header = true` if a proxy you
  control sets the header *and strips any inbound copy* — otherwise any caller
  can select your most permissive policy.
- **Make `default_policy` your strictest policy.** It is what an unknown or
  unattributable caller receives.
- **Use `require_tenant = true`** on a gateway where every request must be
  attributable; unresolved requests are then refused rather than served under
  the default.
- **Tenant policies only narrow.** A tenant cannot enable a globally disabled
  feature such as CDR, and overrides that would make thresholds incoherent are
  rejected at startup rather than producing odd verdicts later.
- **Caches are per tenant**, so enabling tenancy will not leak a permissive
  verdict into a strict tenant — but it also means each tenant warms its own
  cache.
- **Reports are not yet partitioned by tenant.** The tenant label is carried in
  the audit stream and in every SIEM record, so partition downstream there.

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

## Distributing Rules to a Cluster

Hot-reload updates one node. For a cluster, use **rule distribution**: every
node pulls the same signed bundle and installs it atomically, so nodes cannot
drift apart in what they are able to detect.

> **Rule distribution is a detection-disablement channel.** Anyone who can write
> to the distribution source can replace the fleet's rules with a set that
> matches nothing — and every node will then report `clean` for everything while
> the dashboards stay green. Set `signing_key` **and** `require_signature = true`.

### 1. Publish a bundle

A bundle is a directory of `*.yar` files plus a `manifest.json` describing them.

```text
bundle/
├── manifest.json
├── base.yar
└── webshells.yar
```

The manifest carries a monotonic `sequence`, a version, the SHA-256 and size of
every rule file, and — when a signing key is supplied — an HMAC-SHA256 over the
whole thing. `sequence` must increase with every published bundle; it is what
lets a node refuse a replay of an older rule set.

Generate it from the publishing side (any language; the format is plain JSON):

```rust
use zephyr_scan::pipeline::rule_dist::{build_manifest, write_manifest};

let manifest = build_manifest(dir, sequence, "2026-01-15.1", signing_key)?;
write_manifest(dir, &manifest)?;
```

`build_manifest` sorts entries by name, so two runs over the same directory
produce byte-identical manifests.

For `source = "http"`, publish the same directory as a `.tar.gz`:

```bash
tar -czf bundle.tar.gz -C ./bundle .
```

### 2. Configure every node

```toml
# conf/rules_dist.toml
[rules_dist]
enabled  = true
source   = "dir"              # or "http"
dir      = "/etc/zephyr/rules-dist"
interval_secs = 300

signing_key        = ""       # or ZEPHYR_RULES_DIST__SIGNING_KEY
require_signature  = true     # do not skip this in production
allow_downgrade    = false    # replay protection — leave off
```

Kubernetes, mounting a ConfigMap or an NFS share:

```yaml
volumeMounts:
  - name: rules-dist
    mountPath: /etc/zephyr/rules-dist
    readOnly: true
volumes:
  - name: rules-dist
    configMap:
      name: zephyr-rules
```

Verify the key arrives from the secret rather than the file:

```bash
kubectl set env deployment/zephyr-scan \
  ZEPHYR_RULES_DIST__SIGNING_KEY=...   # better: from secretKeyRef
```

### 3. Confirm the fleet converged

```bash
curl -s localhost:8080/metrics | grep rule_dist
# zephyrscan_rule_dist_total{outcome="installed"} 1
# zephyrscan_rule_dist_total{outcome="up_to_date"} 42
# zephyrscan_rule_dist_total{outcome="rejected"} 0
# zephyrscan_rule_dist_sequence 42
```

The engine's own rule version is still reported by `GET /api/v1/status`
(`rules_version`, `rules_loaded`), so comparing that field across nodes is the
quick way to confirm they are all running the same rule set.

**Alert on `zephyrscan_rule_dist_total{outcome="rejected"}`.** It rising means
nodes have stopped accepting rule updates, which in practice means the fleet is
drifting apart in what it can detect. The log names the reason
(`bad_signature`, `digest_mismatch`, `downgrade_refused`, …); payload and rule
contents are never logged.

### Failure behaviour

A bundle that fails **any** check is rejected and the **currently loaded rule set
is kept unchanged**. There is no partial install. Distribution failing is an
availability problem for rule updates, never a reason to weaken detection that
is already running.

A distributed update shares the rollback history with a local hot-reload, so a
bad bundle is reverted the same way:

```bash
curl -X POST http://localhost:8080/api/v1/rules/rollback
```

If you genuinely need to roll the fleet back to an older rule set, publish a new
bundle with a **higher** `sequence` containing the older rules. Only set
`allow_downgrade = true` for a deliberate, temporary rollback — it is the flag
that disables replay protection.

## Rolling Upgrades

The engine distinguishes **liveness** from **readiness**, and shutting down
properly depends on using the right one.

| Probe | Endpoint | Use for |
|---|---|---|
| Liveness | `GET /health` | Kubernetes `livenessProbe` — restart if it fails |
| Readiness | `GET /ready` | Kubernetes `readinessProbe` and load-balancer health checks |

Do **not** point both at `/health`. `/health` answers `200` while draining, so
a readiness probe aimed at it keeps sending traffic to a terminating pod.

```yaml
# Kubernetes
livenessProbe:
  httpGet: { path: /health, port: 8080 }
  periodSeconds: 10
readinessProbe:
  httpGet: { path: /ready, port: 8080 }
  periodSeconds: 2
  failureThreshold: 1      # leave the pool on the first 503
```

Shutdown sequence on `SIGTERM`:

1. state becomes `draining` and `/ready` starts returning `503`
2. the process **keeps serving** for `server.shutdown_drain_delay_ms` (default
   5000) while the load balancer notices — endpoint removal is asynchronous, so
   closing the listener immediately causes a burst of `502` on every deploy
3. the listener closes and in-flight requests run to completion, HTTP and ICAP
   alike; ICAP connections already being served are drained rather than cut off
   mid-response
4. after `server.shutdown_grace_ms` (default 30000) the process exits anyway and
   logs how many requests were abandoned — `abandoned` in the log line. The
   grace clock starts when the drain begins, so a server that has been up for
   longer than the grace period still gets its full grace at shutdown rather
   than an instantly-expired one

Set `terminationGracePeriodSeconds` above the sum of the drain delay and the
grace period, or Kubernetes will `SIGKILL` the process part-way through its own
drain and you lose the benefit of all of the above.

```toml
# conf/zephyrscan.toml — [server]
shutdown_drain_delay_ms = 5000
shutdown_grace_ms = 30000
readiness_require_rules = false   # true = never serve with built-in rules only
```

Watch an upgrade on `zephyrscan_ready`, `zephyrscan_in_flight_requests` and
`zephyrscan_lifecycle_state` rather than by scraping the probe by hand.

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

`GET /metrics` exposes Prometheus counters and gauges. The ones worth alerting on
rather than graphing:

| Metric | Alert when |
|---|---|
| `zephyrscan_rule_dist_total{outcome="rejected"}` | Rising — nodes stopped taking rule updates, so the fleet is drifting apart in what it can detect |
| `zephyrscan_rule_dist_sequence` | Differs across nodes — they are running different rule sets |
| `zephyrscan_siem_events_total{outcome="dropped"}` | Rising — verdicts are not reaching the SIEM |
| `zephyrscan_ready` | 0 for longer than a deploy should take |
| `zephyrscan_slo_alerts_total` | Any increase |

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
