# AGENTS.md

This document provides development guidance for AI coding assistants working on ZephyrScan.

## Project Overview

ZephyrScan is a content security scanning engine for **structured documents** (XML, HL7 v2, JSON).
**Not a general-purpose antivirus** — it does not analyze PE/ELF binaries.

## Tech Stack

- **Language**: Rust (edition 2021, MSRV 1.80)
- **Async**: tokio
- **HTTP**: axum 0.8
- **Rule Engine**: yara-x 1.25
- **AI Inference**: ort 2.0 (ONNX Runtime)
- **Databases**: sqlx 0.8 (PostgreSQL/MySQL) + mongodb 3 + redis 0.27
- **Config**: config 0.15 (TOML + env vars)

## Architecture

```
ICAP/HTTP → Pre-check → Parse → AI Analyze → Rule Match → Heuristic → Verdict
```

| Module | Path | Responsibility |
|---|---|---|
| Pre-check | `src/pipeline/precheck.rs` | Size limits, type sniffing, bomb guards, type allowlist |
| Parser | `src/pipeline/parser.rs` | XML/HL7/JSON structural extraction |
| AI Analyzer | `src/pipeline/analyzer.rs` | ONNX inference (L2) |
| Rule Engine | `src/pipeline/rules.rs` | YARA matching (L1), hot reload |
| Heuristic | `src/pipeline/heuristic.rs` | Structural and content anomaly detection (L1.5) |
| Verdict | `src/pipeline/verdict.rs` | Finding fusion, threshold scoring |
| Cache | `src/cache/` | Redis (L1) → Persistence (L2) → Engine (L3) |
| Reporting | `src/report/` | Scan metadata recording and querying |
| Config | `src/config/mod.rs` | Layered TOML + env vars |
| Logging | `src/util/logger.rs` | Structured JSON/pretty + file rotation |

## Non-Negotiable Invariants

1. **Fail-closed** — The engine never fails open. Stage errors produce `Verdict::Error` (blocked).
2. **No payload bytes in logs** — Only identifiers, sizes, verdicts, rule IDs are logged.
3. **Parser is non-validating** — Never resolves external entities, never fetches remote schemas.
4. **Resource limits** — `max_body_bytes`, `MAX_NODES = 200_000`, `MAX_DEPTH = 128`.

## Development Commands

```bash
export PATH="/c/Users/admin/.cargo/bin:$PATH"  # Required in every shell

cargo build                    # debug build
cargo build --release          # release build
cargo test                     # all tests
cargo clippy --all-targets --all-features   # lint
cargo fmt --all -- --check     # format check

# Run locally
cargo build
./target/debug/zephyr-scan.exe --config conf/zephyrscan.toml.example

# CLI reporting
./target/debug/zephyr-scan.exe report

# Rule import
python scripts/import_rules.py https://github.com/Yara-Rules/rules
curl -X POST http://localhost:8080/api/v1/rules/reload
```

## Configuration Structure

```
conf/
├── zephyrscan.toml.example   ← Main config (server + includes)
├── scan.toml.example         ← Scan pipeline
├── llm.toml.example          ← LLM
├── cache.toml.example        ← Cache
├── logging.toml.example      ← Logging (with rotation)
└── report.toml.example       ← Reporting
```

Files are included via the `include` key. Precedence: included files < main file < env vars.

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

## Key Files

| File | Description |
|---|---|
| `docs/architecture.md` | Architecture, pipeline details, invariants |
| `docs/api.md` | HTTP/ICAP API reference |
| `docs/deployment.md` | Deployment guide |
| `docs/testing.md` | Testing documentation |
| `.skills/` | AI agent skill definitions |

## Environment Constraints

- No administrator privileges
- Git credential helper is broken (`git push` errors but succeeds)
- Docker is not installed
- Rust not on default PATH — must be added manually

## Commit Convention

Use [Conventional Commits](https://www.conventionalcommits.org/). See `.skills/zephyr-git/SKILL.md`.

- No AI fingerprints (Co-Authored-By, etc.)
- Commit messages in English: `<type>(<scope>): <subject>`
- Before committing: `cargo fmt`, `cargo clippy`, `cargo test` must pass
