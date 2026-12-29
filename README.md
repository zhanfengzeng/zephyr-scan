<div align="center">

# ⚡ ZephyrScan

### Content security scanning for gateways

Layered threat detection for structured documents and binaries — served over ICAP and HTTP.

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![CI](https://github.com/zhanfengzeng/zephyr-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/zhanfengzeng/zephyr-scan/actions/workflows/ci.yml)

[✨ Highlights](#-highlights) · [🧬 Detection](#-detection-layers) · [🎯 Coverage](#-threat-coverage) · [🚀 Quick Start](#-quick-start) · [🏗️ Architecture](#%EF%B8%8F-architecture)

</div>

---

## 🤔 Why ZephyrScan

Gateways are where untrusted content enters your network — email, web downloads, API uploads, integration traffic. Open-source options for that seat are thin: ICAP-capable scanners are mostly commercial, and signature-only tools see documents as opaque bytes, blind to entity attacks and injection carried in the structure itself.

ZephyrScan is a modern alternative, built for the gateway from the ground up:

- **Speaks your protocols** — native ICAP (RFC 3507) and HTTP, no proxy software required
- **Understands documents** — parses XML, HL7, and JSON to catch injection, entity attacks, and structural abuse that byte-matching misses
- **Understands binaries too** — PE/ELF structure, archives, Office macros, PDF threats
- **Never fails open** — a stage that errors or times out escalates the scan to `Error`/block (on by default; `scan.fail_closed_on_stage_error = false` degrades to a visible warn for operators with a trusted upstream), and a configured TLS certificate that will not load stops the process instead of serving plaintext
- **Can clean, not just block** — optional CDR rebuilds a document without its active content, and only delivers it once a full re-scan proves it clean

## ✨ Highlights

- **🧬 Layered detection** — YARA rules, structural heuristics, ONNX inference, LLM analysis, optional sandbox
- **🔌 Gateway native** — ICAP + HTTP, streaming scan with early verdict
- **📦 Binary aware** — PE/ELF heuristics, recursive archive unpacking (ZIP/TAR/GZIP/7z), VBA macros, PDF threats
- **🛡️ Fail-closed** — stage errors and timeouts block by default; degraded verdicts are visible findings, never silence
- **🧼 Disarm and reconstruct (CDR)** — strip scripts, macros, XXE and PDF actions, then deliver the rebuilt copy only if it re-scans clean; a middle **text tier** (`cdr.text_fallback`) can deliver unsupported formats as extracted plain text — structure dropped, content preserved, same mandatory re-scan gate
- **⚡ Fast and light** — 10 MB scanned in **143 ms** p50 end-to-end (full detector stack, release build), single binary
- **🔥 Hot-reload** — update YARA rules at runtime without restarting; optionally distributed to every node as a signed bundle
- **📡 SIEM native** — CEF, LEEF and RFC 5424 Syslog export over UDP/TCP, on a bounded queue so a dead collector can never stall a scan
- **📈 SLO alerting** — p99 latency, error-rate and block-rate objectives with cooldown and no cold-start paging
- **👥 Multi-tenant and role-scoped** — per-tenant policies with per-tenant caches, and admin/operator/scanner/readonly roles on API keys
- **🔄 Clean rolling upgrades** — separate readiness probe, drain delay and a grace cap, so a deploy does not drop in-flight scans
- **🚢 Fleet-wide rule distribution** — signed, digest-verified rule bundles with replay protection, installed atomically; a bundle that fails any check is refused and the running rules stay untouched
- **🔐 TLS and mutual TLS** — HTTPS on the API with optional client certificates, so the key that can rewrite your rules does not travel in the clear
- **🧵 Cluster-safe async tasks** — task ids valid on every replica and across a restart, via Redis; process-local by default and reported honestly as such in `/api/v1/status`
- **♻️ Live policy reload** — change thresholds, ACLs, RBAC keys and tenant policy without a restart, on SIGHUP or file change; a config that fails to parse or validate is refused and the running one is kept
- **🔎 Transparent verdicts** — every scan carries an `explain` section: the evidence that drove the score with fusion weights, what the exception list pardoned, which layers ran without a hit; `GET /api/v1/capabilities` declares what the engine can and cannot judge, derived from the live configuration
- **🧭 String IOCs** — besides payload-hash blocklists, match URLs, domains and IPs from the indicator corpus against extracted document text (word-boundary matching, no substring false positives)
- **📚 Opt-in rule library** — 35,000+ community YARA rules (11 mirrors) behind `scan.rules_imported_enabled`, compiled fault-tolerantly; community rules run in **observe mode** (they record, they cannot block — an explicit fusion contract)
- **🔍 Active adversarial probe** — `POST /api/v1/scan?mutation_probe=N` generates N semantic-equivalence variants of your payload and reports which mutations would escape detection: the attacker's question, asked before the attacker arrives
- **📊 Coverage transparency** — every scan carries a coverage vector (which attack families were examined, by which layer); `GET /api/v1/coverage/trend` shows whether blind spots are shrinking over time
- **🛡️ Trust-tiered rules** — provenance labels (curated / distributed / imported / unknown) on every finding; imported rules default to observe mode; `GET /api/v1/rules/reputation` ranks rules by effectiveness
- **🌐 Multi-language injection defense** — 25 prompt-injection markers in English, Chinese, Russian, Arabic — always-on, no LLM needed; a base defense layer, not an optional feature
- **🔐 Tamper-evident audit chain** — security-relevant events (rule reloads, rollbacks, redos — success and failure — and auth rejections) are HMAC-SHA-256 chained; `GET /api/v1/audit/verify` detects tampering (process-lifetime scope; key from `audit.chain_key` in the config — the empty default is a built-in constant and does not protect against an attacker who has read the source)
- **🏥 Deep health checks** — `GET /health/deep` reports per-dependency status (rules, IOC, AI model, cache, report store, alerts)
- **📋 Quarantine storage** — obfuscated-at-rest (XOR) payload storage with TTL expiry and size caps; `GET /api/v1/quarantine/list` for inspection
- **⚡ Webhook alerts** — push malicious/error verdicts as HMAC-signed webhooks; non-blocking, never fails a scan

## 🧬 Detection Layers

| Layer | Method | Speed | Catches |
|---|---|---|---|
| L1 | 📋 YARA rules | ms | Known threats, patterns |
| L1 | 🧭 String IOCs | ms | C2 URLs, bad domains, malicious IPs referenced in content |
| L1 | 🔬 Injection probe | ms | Multi-language prompt-injection markers — always on |
| L1.5 | 🔍 Heuristics | ms | Structural anomalies, encoded content, VBA, PDF |
| L2 | 🧠 ONNX inference | ms | Variants, anomalies |
| L3 | 💬 LLM analysis | s | Zero-days, social engineering |
| L3 | 🧪 Sandbox *(optional)* | min | Runtime behavior |

Every verdict ships with its evidence: the `explain` section lists each
contributing finding with its fusion weight, what the exception list
pardoned, and per-layer outcomes (`ran_hit`, `ran_no_hit`, `off`) —
so "clean" always says **which layers actually looked**.

L1 + L1.5 on by default. L2 ships a reproducible training recipe
(`scripts/build_dataset.py` → `scripts/train_model.py`; measured 99.7% detection /
0.33% FP on a held-out synthetic corpus — see [models/README.md](models/README.md)
for the exact configuration, corpus size and reproduction commands)
and is enabled by pointing `scan.model_path` at the trained artifact. L3 layers
are optional.

## 🎯 Threat Coverage

| Format | Detected threats |
|---|---|
| **XML** | XXE (external entities), XSLT injection, XInclude, entity-expansion bombs, active content (`<script>`, `<object>`) |
| **HL7 v2** | Field injection (SQL, shell), script smuggling, segment flooding |
| **JSON** | Injection payloads, depth/size anomalies |
| **PE / ELF** | Packing indicators, suspicious imports, RWX sections, overlay data |
| **Archives** (ZIP/TAR/GZIP/7z) | Zip bombs, encrypted entries, deep nesting, compression-ratio abuse |
| **Office** | VBA macros |
| **PDF** | JavaScript, embedded files, launch actions |
| **All** | EICAR, high-entropy obfuscation, control characters, oversized fields |

## 🏗️ Architecture

![Architecture](docs/engineering/architecture.svg)

**Engineering notes** (self-contained, reproducible):
[the 10× latency regression your benchmark cannot see](docs/engineering/streaming-early-verdict-quadratic.md) ·
[why verdict orchestration beats detection-rate math](docs/engineering/verdict-orchestration-over-detection.md) ·
[signed distribution's three properties](docs/engineering/signed-distribution-three-properties.md)

```mermaid
flowchart TB
    subgraph C["🌐 Clients"]
        direction LR
        ICAPC["📡 ICAP Client<br/>Proxy · Gateway · Mail"]
        HTTPC["🖥️ HTTP Client<br/>API · Service"]
    end

    subgraph Z["⚡ ZephyrScan"]
        ICAPS["🔌 ICAP Server<br/>RFC 3507"]
        HTTPS["🌐 HTTP API<br/>Scan · Management"]

        subgraph P["🔍 Scan Pipeline"]
            direction LR
            PRE["Precheck"] --> PARSE["Parse"] --> AI["AI Analyze"] --> RULES["Rules"] --> HEUR["Heuristics"] --> VERDICT["Verdict"]
        end

        SIGS[("📚 Signatures")]
        CACHE[("🗄️ Cache")]
    end

    EXT_AI["🧠 ONNX Runtime<br/>+ LLM + Sandbox"]
    EXT_CACHE["🗃️ Redis / Database"]

    ICAPC -->|RESPMOD / REQMOD| ICAPS
    HTTPC -->|"POST /api/v1/scan"| HTTPS
    ICAPS --> P
    HTTPS --> P
    RULES -.-> SIGS
    VERDICT -.-> CACHE
    AI -.-> EXT_AI
    CACHE -.-> EXT_CACHE

    classDef client fill:#e3f2fd,stroke:#1565c0,color:#0d47a1
    classDef front fill:#fff8e1,stroke:#f9a825,color:#e65100
    classDef stage fill:#e8f5e9,stroke:#2e7d32,color:#1b5e20
    classDef store fill:#f3e5f5,stroke:#6a1b9a,color:#4a148c
    classDef ext fill:#fce4ec,stroke:#ad1457,color:#880e4f

    class ICAPC,HTTPC client
    class ICAPS,HTTPS front
    class PRE,PARSE,AI,RULES,HEUR,VERDICT stage
    class SIGS,CACHE store
    class EXT_AI,EXT_CACHE ext
```

Each stage may append findings; the verdict stage fuses them into a final decision:

| Verdict | Meaning |
|---|---|
| ✅ `clean` | No findings — safe to forward |
| ⚠️ `suspicious` | Score in the suspect range — decide by policy |
| 🚫 `malicious` | A single `critical` finding, or score at the block threshold |
| ❌ `error` | Stage failure — always blocks (fail-closed) |

## 🚀 Quick Start

> **⚠️ Before you build**: the full rule set lives in a separate repository.
> Clone it **before starting** — without it the engine runs on 24 built-in
> signatures only (the log will note the fallback).
>
> ```bash
> git clone https://github.com/zhanfengzeng/zephyr-scan-signatures.git
> ```
> Place it at `./zephyr-scan-signatures` next to the engine repo.

```bash
cargo build --release
for f in conf/*.toml.example; do cp "$f" "${f%.example}"; done
./target/release/zephyr-scan --config conf/zephyrscan.toml
```

The copied section files are **not loaded until you list them** — set
`include = ["scan.toml", "acl.toml", ...]` in `conf/zephyrscan.toml` to
activate them. Everything runs sensibly without any include: built-in rules
apply, ACL is open on loopback, CDR/L3 stay off. Full YARA coverage needs
the [zephyrscan-signatures](https://github.com/zhanfengzeng/zephyr-scan-signatures)
repo cloned beside this one (`scan.rules_dir` already points at it).

A 30-second transcript (clean vs blocked) is in [docs/demo.md](docs/demo.md).
The example config listens on `127.0.0.1` with **no authentication and no
TLS** — safe on a loopback. Before any network-reachable use, configure
ACL/API keys (`conf/acl.toml.example`) and TLS (`conf/tls.toml.example`);
ICAP is plaintext by design, terminate TLS for it in a sidecar.

```bash
curl -X POST http://localhost:8080/api/v1/scan \
  -H 'Content-Type: application/xml' \
  --data-binary @tests/test_samples/malicious/xxe_passwd.xml
```

```json
{
  "verdict": "error",
  "score": 1.0,
  "findings": [
    {
      "engine": "precheck",
      "rule_id": "pipeline.error",
      "severity": "critical",
      "message": "precheck rejected input: XML document declares DTD entities (possible entity expansion attack)"
    }
  ],
  "action": "block"
}
```

`verdict: "error"` + `action: "block"` is the fail-closed contract — a payload
the engine refuses to vouch for is not delivered (see
[docs/demo.md](docs/demo.md) for a clean-vs-blocked pair).

ICAP callers receive `204` (clean) or `403` (blocked); HTTP callers read `verdict` from the JSON body. `GET /api/v1/capabilities` declares what the engine can and cannot judge — formats, live stages, limits, and the egress posture — derived from the running configuration.

## 📡 Interfaces

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Liveness probe |
| GET | `/ready` | Readiness probe — point your load balancer here |
| GET | `/api/v1/status` | Engine status, loaded rule count, active backend |
| POST | `/api/v1/scan` | Scan a raw payload (`Content-Type` drives format detection) |
| POST | `/api/v1/scan/cdr` | Scan and return a disarmed, re-scanned copy (requires `cdr.enabled`) |
| POST | `/api/v1/scan/async` | Submit a payload for background scanning |
| POST | `/api/v1/scan/batch` | Scan a batch of payloads |
| POST/GET | `/api/v1/feedback` | Record / review false-positive and false-negative labels |
| GET | `/api/v1/openapi.json` | OpenAPI 3.0 description of the scan API |
| GET | `/metrics` | Prometheus metrics |
| POST | `/api/v1/rules/reload` | Hot-reload YARA rules from `rules_dir` (admin role) |
| POST | `/api/v1/rules/rollback` | Revert to the previous rule set, distributed updates included (admin role) |

Access control is layered and off by default: IP allowlists and API keys
(`acl.toml`), per-key roles (`rbac.toml`), and per-tenant policy isolation
(`tenancy.toml`).

Rule distribution has **no API endpoint** — it is configured in
`rules_dist.toml` and observed through `/metrics`. An endpoint able to replace
the rule set is a detection-disablement channel and does not belong on the scan
API.

Management endpoints can be restricted with IP allowlists and API keys (`conf/acl.toml`).

## 📊 Reporting

Scan statistics via CLI (requires persistence storage — PostgreSQL, MySQL, or MongoDB):

```bash
zephyr-scan report              # last 24h summary
zephyr-scan report --recent 50  # last 50 scans
zephyr-scan report --json       # machine-readable output
```

## 📊 Measured Results

Single source of truth for the public numbers — other docs reference this
table rather than restating values. All rows measured on 2026-12-27
`main` (aarch64-apple-darwin, release build; latency/throughput after the
dependency-tree upgrade). Every row is reproducible with the listed
command against a locally running engine.

| Metric | Value | Configuration | Reproduce |
|---|---|---|---|
| Detection, full stack (L1+L2) | **99.7%** (299/300) | `scan.ai_enabled = true`, model from `scripts/train_model.py`; held-out corpus bank (payloads/names unseen in training) | `python3 scripts/build_dataset.py && python3 scripts/train_model.py`, then serve + `python3 scripts/evaluate_corpus.py --corpus data/test` |
| False positives, full stack | **0.33%** (3/900) | as above | as above |
| Detection, default stack (L1+heuristics+decode, no model) | **100.0%** (300/300) | shipped `conf/*.toml.example` | `python3 scripts/evaluate_corpus.py --corpus data/test --gate` |
| False positives, default stack | **0.00%** (0/900) | as above | as above |
| 10 MB XML scan latency | **143.2 ms** p50 (144.5 ms p99) | full detector stack, no cache, release build | `python3 scripts/benchmark.py --gate` |
| Throughput | **2,306 req/s** at 100 concurrent | as above | as above |
| Unit + integration tests | **1005 passing / 0 failed** | `--all-features` | `cargo test` |
| Line coverage floor | **75% enforced** (77.07% measured at `886be7d`, lcov) | CI `coverage` job | `cargo llvm-cov --all-features --workspace --lcov` |

Honest scope: the corpus is synthetic (`scripts/build_dataset.py`) — these
numbers measure generalization to unseen *variants of the generated
classes*, not field performance against real attacker tooling. The corpus
and the curated rules were also hardened in the same development loop, so
the 100.0% default-stack figure proves the regression gate holds, not
field generalization; **no independently generated holdout exists yet**,
and `docs/facts.json` keeps `holdout_detection_pct: null` until one does.
Model-only metrics and the training/threshold methodology live in
[models/README.md](models/README.md).

## ⚡ Performance History

The O(n²) streaming early-verdict fix (10 MiB p50 1905 → 187 ms) is written
up in [docs/benchmark.md](docs/benchmark.md) — the kind of regression a
single-chunk benchmark cannot see and a chunked network upload pays.

## 🙋 Known Limitations

Stated up front; the full list with reasoning lives in
[docs/architecture.md](docs/architecture.md#accepted-limitations), and
security-relevant ones additionally in [SECURITY.md](SECURITY.md).

1. **ICAP is plaintext** by design — terminate TLS for it in a sidecar.
   Inbound HTTP TLS/mTLS is supported; certificate hot-reload and
   OCSP/CRL revocation checks are not.
2. **PDF and OLE/VBA analysis is heuristic-first** (lossy string views plus
   targeted decompression), not a full object-graph parse.
3. **Archive budgets charge on actual decompressed bytes**, not
   archive-declared sizes — a forged size header cannot pre-block a payload
   (three guard layers still bound bombs; see the architecture notes).
4. **The L2 model is trained on a synthetic corpus** — the measured 99.7%
   is generalization across generated variants, not a field-tested rate
   against real attacker tooling.
5. **Callback deliveries follow redirects** (async-scan `callback_url`);
   keep the channel disabled (default) or pointed only at hosts you
   control. See SECURITY.md.
6. **RAR archives are rejected, not unpacked** (fail-closed); 7z, ZIP, TAR
   and GZIP are unpacked recursively under a request-level budget.

## 📚 Signatures

Rules and hashes live in a separate repository — **[zephyr-scan-signatures](https://github.com/zhanfengzeng/zephyr-scan-signatures)** — **3,262 YARA files (35,941 declared rules)** and **220,217 IOC digests** plus **4,741 string IOCs**. Counts below were measured on this checkout on 2026-12-28 after the corpus false-positive gate; that repo's README carries the current figures and the provenance of every entry.

| Corpus | Count | Loaded by default |
|---|---:|---|
| Curated YARA rules (`yara/documents`, `yara/binary`, `yara/office`, `yara/pdf`) | 16 | ✅ yes — can block |
| Imported third-party YARA rules (`yara/imported`) | 35,941 declared | ❌ no — `rules_imported_enabled = true`, observe mode |
| IOC hash digests (MD5 / SHA-1 / SHA-256) | 47,437 / 34,629 / 138,151 = 220,217 | ✅ yes |
| String IOCs (domains / IPs / URLs) | 4,741 | ✅ yes |

The imported tier is **opt-in and observe-mode by default**: a community rule's
`severity = "critical"` is capped to `warn` and cannot drive a block verdict on its own.
A false-positive gate was run against 204 benign Windows system binaries on 2026-12-28 and is
recorded in the signatures repository (`docs/fp-gate-2026-12-28.md`). It found and removed three
false-positive digests — `sha256("")`, `sha1("26143")` and the digest of a legitimate Windows
binary — and 37 categorisation YARA rules that matched ordinary executables rather than malware.
False positives on the same corpus went from **1,652 to 21**. Raise `rules_scan_timeout_ms` to
`2000` when the imported library is enabled: at this rule count the 1000 ms default times out on
benign payloads (fail-closed, `rules.scan_timeout` findings).

```toml
[scan]
rules_dir = "./zephyr-scan-signatures/yara"
ioc_dir   = "./zephyr-scan-signatures/hashes"

# Opt in to the third-party rule library (off by default):
rules_imported_enabled = true
imported_rules_observe  = true   # keep on unless you have audited every rule
rules_scan_timeout_ms   = 2000
```

Rules hot-reload automatically when files change. Community rules can be imported with `scripts/import_rules.py`.

For a cluster, distribute the rule set to every node as a **signed bundle** instead of copying files by hand:

```toml
[rules_dist]
enabled           = true
dir               = "/etc/zephyr/rules-dist"
signing_key       = "..."   # HMAC-SHA256 over the manifest
require_signature = true    # do not skip in production
allow_downgrade   = false   # replay protection
```

Every file's SHA-256 is verified, the manifest's HMAC is checked, and a `sequence` counter refuses a replay of an older rule set. A bundle failing any check is rejected and the currently loaded rules are kept unchanged. **Rule distribution is a detection-disablement channel** — without `signing_key` and `require_signature`, anyone who can write to the distribution source can replace the fleet's rules with ones that match nothing.

## ⚙️ Configuration

```
conf/
├── zephyrscan.toml    # Main (server + includes)
├── scan.toml          # Scan pipeline
├── llm.toml           # LLM (prompts in prompts/)
├── sandbox.toml       # Sandbox (optional)
├── redis.toml         # Redis (L1 cache + task store)
├── logging.toml       # Structured logs + rotation
├── report.toml        # Scan reporting
├── acl.toml           # IP allowlist + API keys
├── cdr.toml           # Content disarm and reconstruction
├── siem.toml          # SIEM export (CEF / LEEF / Syslog)
├── slo.toml           # SLO alerting
├── rbac.toml          # Role-based access control
├── tenancy.toml       # Multi-tenant policy isolation
├── rules_dist.toml    # Cluster rule distribution
├── tls.toml           # Inbound TLS / mTLS
└── reload.toml        # Live config reload
```

Precedence: included < main file < environment variables.

```bash
ZEPHYR_SCAN__AI_ENABLED=true
ZEPHYR_CACHE__ENABLED=true
```

## 🐳 Docker

```bash
docker compose up -d
```

Runs ZephyrScan (HTTP `:8080`, ICAP `:1344`) with a Redis cache, health-checked and restarted automatically.

## 📌 Latest CI Evidence

Each [release](https://github.com/zhanfengzeng/zephyr-scan/releases) carries the benchmark, corpus-evaluation and
SBOM artifacts generated from the tagged commit — fixed links, same gates
CI enforces per push. The table above states the numbers; the releases
prove them.

## 📖 Documentation

| | | |
|---|---|---|
| 🏗️ [Architecture](docs/architecture.md) | Pipeline, fail-closed design | **start here for the deep dive** |
| 🔌 [API Reference](docs/api.md) | Scan and management endpoints | incl. `explain` and `capabilities` |
| 🚀 [Deployment](docs/deployment.md) | Production setup, signature auto-update | Docker, TLS, SIEM, multi-tenant |
| 🧪 [Testing](docs/testing.md) | Test strategy, property tests, corpus gates | |
| 🛡️ [Supply Chain](docs/supply-chain.md) | SBOM, robustness, performance gates | |
| 📊 [Benchmark](docs/benchmark.md) | Current latency/throughput numbers | regenerated by `scripts/benchmark.py --gate` |
| 🎬 [Demo](docs/demo.md) | A reproducible end-to-end walkthrough | |
| 📝 [Audit Log](docs/audit-log.md) | One line per audit round, status and commit | full analyses in `docs/archive/` |
| 🏷️ [Family Definitions](docs/families.json) | Single source of truth for attack families | both the gate and the runtime derive from it |
| 📋 [Readiness Assessment](docs/archive/open-source-readiness-2026-12-27.md) | Open-source readiness evaluation (executed) | archived after remediation |
| 🏷️ [Family Definitions](docs/families.json) | Single source of truth for attack families | both the gate and the runtime derive from it |

## 🛠️ Development

```bash
cargo test && cargo fmt && cargo clippy
```

## 📄 License

[Apache 2.0](LICENSE)
