# AGENTS.md

This document provides development guidance for AI coding assistants working on ZephyrScan.

## Project Overview

ZephyrScan is a content-security scanning engine for **gateways**: it speaks ICAP and HTTP natively, parses structured documents (XML, HL7 v2, JSON) and binary formats (PE, ELF, archives, Office, PDF), and layers signature detection, structural heuristics, ONNX inference and optional LLM/sandbox analysis into one fail-closed verdict, with CDR on top.

## Tech Stack

- **Language**: Rust (edition 2021, MSRV 1.89)
- **Optional features**: `rar-support` (OFF by default) — RAR extraction via the
  native unrar library. See "RAR support" below.
- **Async**: tokio
- **HTTP**: axum 0.8
- **Rule Engine**: yara-x 1.25
- **AI Inference**: ort 2.0 (ONNX Runtime)
- **Databases**: sqlx 0.9 (PostgreSQL/MySQL) + mongodb 3 + redis 0.27
- **Config**: config 0.15 (TOML + env vars)

## Architecture

```
ICAP/HTTP → Pre-check → Format Detect → Parse/Unpack → AI/Rules/Heuristic → Verdict
```

| Module | Path | Responsibility |
|---|---|---|
| Pre-check | `src/pipeline/precheck.rs` | Size limits, type sniffing, bomb guards, type allowlist |
| Format Detect | `src/pipeline/binary.rs` | Binary format detection (PE/ELF/OLE/PDF/archives) |
| Parser | `src/pipeline/parser.rs` | XML/HL7/JSON structural extraction |
| Unpack | `src/pipeline/unpack.rs` | Archive extraction (ZIP/TAR/GZIP/7z, plus RAR under the `rar-support` feature) with bomb guards |
| AI Analyzer | `src/pipeline/analyzer.rs` | ONNX inference (L2), timeout degradation, drift monitoring |
| Feedback | `src/pipeline/feedback.rs` | FP/FN feedback loop |
| Rule Engine | `src/pipeline/rules.rs` | YARA matching (L1), hot reload |
| Rule Distribution | `src/pipeline/rule_dist.rs` | Verified rule bundles across a cluster (SHA-256 + HMAC + replay protection) |
| Heuristic | `src/pipeline/heuristic.rs` | Structural and content anomaly detection (L1.5) |
| Binary Heuristic | `src/pipeline/binary_heuristic.rs` | PE/ELF structural analysis |
| VBA Detection | `src/pipeline/vba.rs` | Office macro threat detection |
| PDF Detection | `src/pipeline/pdf.rs` | PDF JavaScript/embedded file detection |
| Archive Heuristic | `src/pipeline/archive_heuristic.rs` | 7z/RAR structural anomaly detection |
| Verdict | `src/pipeline/verdict.rs` | Finding fusion, threshold scoring |
| CDR | `src/pipeline/cdr.rs` | Content disarm and reconstruction, mandatory re-scan gate |
| SIEM Export | `src/util/siem.rs` | CEF / LEEF / Syslog export, bounded non-blocking queue |
| SLO Alerting | `src/util/slo.rs` | Sliding-window SLO evaluation and breach alerts |
| Cache | `src/cache/` | Redis (L1) → Persistence (L2) → Engine (L3) |
| Reporting | `src/report/` | Scan metadata recording and querying |
| ACL | `src/acl.rs` | IP filtering + API key authentication, constant-time key compare |
| Transport Security | `src/server/tls.rs` | Inbound TLS / mTLS on the HTTP listener; refuses to start rather than serve plaintext |
| Config Reload | `src/config/reload.rs` | Live policy reload on SIGHUP or file change; refuses a bad config and keeps the running one |
| Task Storage | `src/server/task_store.rs` | Async scan task state — process-local by default, or Redis shared across replicas |
| RBAC | `src/rbac.rs` | Role-based permissions per API key |
| Tenancy | `src/tenant.rs` | Per-tenant policy isolation |
| Config | `src/config/mod.rs` | Layered TOML + env vars |
| Startup | `src/startup/` | Bringing each component up: cache, detection engines, shared state, background tasks |
| Logging | `src/util/logger.rs` | Structured JSON/pretty + file rotation |
| Lifecycle | `src/util/lifecycle.rs` | Readiness, draining and graceful shutdown |

Rule distribution is a **detection-disablement channel**: whoever can write to the distribution source can replace the fleet's rules with ones that match nothing, and every node then reports `clean`. Keep `signing_key` set and `require_signature = true` — per-file SHA-256 alone only proves the files match a manifest the same attacker can rewrite. A bundle failing any check is rejected and the running rule set is kept unchanged.

## Non-Negotiable Invariants

1. **Fail-closed** — The engine never fails open. Stage errors produce `Verdict::Error` (blocked).
2. **No payload bytes in logs** — Only identifiers, sizes, verdicts, rule IDs are logged.
3. **Parser is non-validating** — Never resolves external entities, never fetches remote schemas.
4. **Resource limits** — `max_body_bytes`, `MAX_NODES = 200_000`, `MAX_DEPTH = 128`.
8. **The scan path never writes payloads to disk — with one opt-in exception.** ZIP, TAR, GZIP and 7z are unpacked entirely in memory. RAR is the sole exception: libunrar opens archives by file path, so with `--features rar-support` AND `scan.rar_unpack_enabled = true` the submitted bytes are staged to a temp file (owner-only, CSPRNG-named, deleted on every exit path). Both switches are off by default, and with either off a RAR is rejected fail-closed as before.
5. **Transport security fails closed** — with `tls.enabled = true`, an unloadable certificate stops the process from starting. Never add a plaintext fallback.
6. **Config reload never half-applies** — a file that fails to load or validate is refused and the running configuration is kept. Listener, TLS, logging and cache-connection settings are never swapped at runtime.
7. **Shared state fails closed** — `async_tasks.store = "redis"` with an unreachable Redis stops the process rather than silently falling back to process-local task state, and the connect is bounded so it fails in seconds rather than hanging.

## Development Commands

```bash
# Rust is not on the default PATH on either dev machine — add it first:
export PATH="$HOME/.cargo/bin:$PATH"              # macOS / Linux (rustup)
export PATH="/c/Users/admin/.cargo/bin:$PATH"     # Windows Git Bash

cargo build                    # debug build
cargo build --release          # release build
cargo test                     # all tests
cargo clippy --all-targets --all-features   # lint
cargo fmt --all -- --check     # format check

# Run locally
cargo build
./target/debug/zephyr-scan.exe --config conf/zephyrscan.toml.example   # runs clean on a fresh clone

# To split configuration across files, copy the templates first:
#   cd conf && for f in *.toml.example; do cp "$f" "${f%.example}"; done
# then set include = [...] in conf/zephyrscan.toml

# CLI reporting
./target/debug/zephyr-scan.exe report

# Rule import
python scripts/import_rules.py https://github.com/Yara-Rules/rules
curl -X POST http://localhost:8080/api/v1/rules/reload

# Detection and performance gates (used by CI)
cargo test --test test_corpus_regression
python scripts/benchmark.py --url http://127.0.0.1:8080 --gate

# AI model pipeline (L2) — deterministic, nothing committed to git
python3 scripts/build_dataset.py                      # corpus -> data/ (~6.5k samples, held-out test bank)
python3 scripts/train_model.py                        # -> models/zephyrscan-v1.onnx + metrics.json
python3 scripts/evaluate_corpus.py --gate             # engine-level corpus eval (Wilson CI), server must run
```

## Configuration Structure

```
conf/
├── zephyrscan.toml.example   ← Main config (server + includes)
├── scan.toml.example         ← Scan pipeline (structured + binary)
├── llm.toml.example          ← LLM
├── redis.toml.example        ← Redis: L1 verdict cache + async task store
├── logging.toml.example      ← Logging (with rotation)
├── report.toml.example       ← Reporting
├── acl.toml.example          ← Access control (IP + API key)
├── cdr.toml.example          ← Content disarm and reconstruction
├── siem.toml.example         ← SIEM export (CEF / LEEF / Syslog)
├── slo.toml.example          ← SLO alerting
├── rbac.toml.example         ← Role-based access control
├── tenancy.toml.example      ← Multi-tenant policy isolation
├── rules_dist.toml.example   ← Cluster rule distribution
├── model_dist.toml.example   ← Verified L2 model distribution
├── async_tasks.toml.example  ← Async scan callback channel hardening
├── tls.toml.example          ← Inbound TLS / mTLS
└── reload.toml.example       ← Live config reload (SIGHUP + file watch)
```

Files are included via the `include` key. Precedence: included files < main file < env vars.

`redis.toml.example` was called `cache.toml.example`. The **configuration schema
did not change** — the tables are still `[cache]` and `[cache.redis]`, so an
existing `conf/cache.toml` keeps working exactly as before. Nothing reads the
file name, only the keys inside it.

## Testing Requirements

**Code changes must be accompanied by test and documentation updates.**

Every new feature needs at least:

| Test Type | Count | Purpose |
|---|---|---|
| Positive | ≥1 | Verify feature works as expected |
| Negative | ≥1 | Verify no false positives |
| Switch | ≥1 | Verify behavior when disabled |
| Boundary | ≥1 | Empty input, oversized input, etc. |

See `docs/testing.md` for details.

### Running tests requires explicit user instruction

**Writing tests is mandatory; running them is not.** After completing a code
change, write the unit tests and the test documentation — then stop. Do **not**
run `cargo test` unless the user explicitly asks for it in their message (e.g.
"跑一下测试" / "执行单元测试" / "run the tests" / "verify"). If they say
nothing about running tests, do not run them.

- Keep writing all four test categories and keep updating `docs/testing.md`.
- In the summary, list the tests added/updated and state plainly that they were
  **written but not executed**. Never report a passing run that did not happen.
- `cargo fmt` and `cargo clippy` are not covered by this rule and may be run
  as usual.

## Key Files

| File | Description |
|---|---|
| `docs/architecture.md` | Architecture, pipeline details, invariants |
| `docs/api.md` | HTTP/ICAP API reference |
| `docs/deployment.md` | Deployment guide |
| `docs/testing.md` | Testing documentation |
| `docs/supply-chain.md` | SBOM, robustness regression, corpus and performance gates |
| `scripts/build_dataset.py` | Deterministic labeled corpus generator (held-out test bank, hard negatives) |
| `scripts/train_model.py` | L2 model training + ONNX export (parser-view aligned, threshold selection) |
| `scripts/evaluate_corpus.py` | Engine-level corpus gate with Wilson confidence intervals |
| `.skills/` | AI agent skill definitions |

## Environment Constraints

Two dev machines are in use; both constraints apply unless noted:

- Rust is installed via rustup but **not on the default PATH** on either
  machine — add `$HOME/.cargo/bin` (or `/c/Users/admin/.cargo/bin` on
  Windows Git Bash) in every shell before invoking cargo.
- **Windows box**: no administrator privileges; the git credential helper is
  broken (`git push` prints an error but the push succeeds — treat the error
  as noise, do not "fix" it); Docker is not installed.
- **macOS box**: Docker availability unknown — do not assume it; if crates.io
  / static.rust-lang.org downloads crawl, set
  `RUSTUP_DIST_SERVER=https://mirrors.ustc.edu.cn/rust-static` (the USTC
  mirror measured ~1 MB/s where the official CDN gave ~8 KB/s).

## Commit Convention

Use [Conventional Commits](https://www.conventionalcommits.org/). See `.skills/zephyr-git/SKILL.md`.

- No AI fingerprints (Co-Authored-By, etc.)
- Commit messages in English: `<type>(<scope>): <subject>`
- Before committing: `cargo fmt` and `cargo clippy` must pass; run `cargo test`
  only if the user asked for it (see "Running tests requires explicit user
  instruction" above)
