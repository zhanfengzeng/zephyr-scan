# ZephyrScan

> AI-powered content security scanning engine

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Build](https://github.com/zhanfengzeng/zephyr-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/zhanfengzeng/zephyr-scan/actions/workflows/ci.yml)

ZephyrScan is an AI-powered, open-source content security scanning engine. It combines signature-based detection with structural heuristics and AI inference to identify threats in structured documents (XML, HL7, JSON) and binary formats (PE, ELF, archives, Office documents, PDF).

## Features

- 🔍 **Multi-layer detection** — L1 rule matching + L1.5 heuristic analysis + L2 AI inference + L3 LLM (optional)
- 📋 **YARA rule engine** — yara-x backend, hot-reload and community rule import
- 🧠 **Heuristic scanning** — structural anomalies, content anomalies, entropy detection, zero-day threat identification
- 📦 **Binary analysis** — PE/ELF structural heuristics, archive unpacking (ZIP/TAR/GZIP/7z), VBA macro detection, PDF threat detection
- 🔌 **ICAP + HTTP** — RFC 3507 compliant, Preview streaming mode
- 📡 **Streaming reception** — caller-driven, scan-as-you-receive, block on hit
- 📊 **Scan reporting** — CLI + HTTP API, reuses existing database
- 🗄️ **Multi-level cache** — Redis (L1) → Persistence (L2) → Engine (L3)
- 📁 **Modular config** — TOML split + `include` + env var overrides
- 📝 **Log rotation** — daily/hourly/size rotation, gzip compression, auto-cleanup
- 🛡️ **Fail-closed by default** — the engine never fails open
- ⚡ **High performance** — 10 MB file < 1 second

## Status

| Component | Status | Notes |
|---|---|---|
| ICAP service (RESPMOD/REQMOD/OPTIONS) | ✅ | RFC 3507 compliant, Preview support |
| HTTP scan + management API | ✅ | Streaming reception, early verdict |
| Precheck (size, type, bomb, allowlist) | ✅ | Independent switches, timeout budget |
| XML / HL7 / JSON parser | ✅ | Non-validating, resource limits |
| Rule engine (L1) | ✅ | yara-x + built-in fallback + hot-reload |
| Heuristic analysis (L1.5) | ✅ | Structural + content anomaly detection |
| Binary analysis | ✅ | PE/ELF heuristics, archive unpacking, VBA/PDF |
| AI analyzer (L2) | ✅ | ONNX Runtime, placeholder model available |
| LLM deep analysis (L3) | ✅ | OpenAI-compatible endpoint, customizable prompts |
| Verdict fusion | ✅ | Multi-level thresholds, critical force-block |
| Multi-level cache | ✅ | Redis + PostgreSQL/MySQL/MongoDB |
| Scan reporting | ✅ | CLI + HTTP API |
| Logging system | ✅ | Structured + file rotation |
| Modular config | ✅ | TOML include + env vars |
| Access control (ACL) | ✅ | IP filtering + API key authentication |

## Quick Start

### Build from source

```bash
cargo build --release
cp conf/*.toml.example conf/
# Rename to .toml and adjust as needed
./target/release/zephyr-scan --config conf/zephyrscan.toml
```

### Scan a document

```bash
curl -sS -X POST http://localhost:8080/api/v1/scan \
  -H 'Content-Type: application/xml' \
  --data-binary @sample.xml | jq
```

```json
{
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

### CLI reporting

```bash
# Last 24 hours
zephyr-scan report

# Last 50 scan records
zephyr-scan report --recent 50

# JSON output
zephyr-scan report --json
```

### Import community rules

```bash
python scripts/import_rules.py https://github.com/Yara-Rules/rules
curl -X POST http://localhost:8080/api/v1/rules/reload
```

## Signatures Repository

ZephyrScan uses a separate repository for detection signatures:

**[zephyr-scan-signatures](https://github.com/zhanfengzeng/zephyr-scan-signatures)**

```
zephyr-scan-signatures/
├── yara/
│   ├── documents/    # XML/HL7/JSON rules
│   ├── binary/       # PE/ELF rules
│   └── imported/     # Community rules (Neo23x0, etc.)
├── hashes/
│   ├── md5.txt       # Malware MD5 hashes
│   ├── sha1.txt      # Malware SHA1 hashes
│   └── sha256.txt    # Malware SHA256 hashes
└── scripts/          # Update & validation scripts
```

**Relationship:**
- `zephyr-scan` — scanning engine (this repo)
- `zephyr-scan-signatures` — detection rules and hashes

**Deployment:**

```bash
# Clone signatures alongside the engine
git clone https://github.com/zhanfengzeng/zephyr-scan-signatures.git

# Or install to system directory
git clone https://github.com/zhanfengzeng/zephyr-scan-signatures.git /opt/zephyr-scan-signatures
cd /opt/zephyr-scan-signatures
./scripts/install.sh --install-dir /opt/zephyr-scan-signatures --cron
```

**Configuration:**

```toml
[scan]
rules_dir = "./zephyr-scan-signatures/yara"  # Local clone
# rules_dir = "/opt/zephyr-scan-signatures/yara"  # System install
```

See [Deployment Guide](docs/deployment.md) for auto-update setup.

## Architecture

```
  ICAP Client / HTTP Client
          │
          ▼
  ┌─────────────────────────────────┐
  │         ZephyrScan              │
  │  ┌───────────┐  ┌───────────┐   │
  │  │ ICAP/HTTP │  │  Mgmt API │   │
  │  └─────┬─────┘  └───────────┘   │
  │        ▼                        │
  │  ┌─────────────────────────┐    │
  │  │     Scan Pipeline       │    │
  │  │  1. Precheck            │    │
  │  │  2. Format Detection    │    │
  │  │     ├─ Structured       │    │
  │  │     │  3. Parse         │    │
  │  │     │  4. AI Analyze    │    │
  │  │     └─ Binary           │    │
  │  │        3. Unpack        │    │
  │  │        4. Binary Heur.  │    │
  │  │  5. Rule Match (L1)     │    │
  │  │  6. Verdict             │    │
  │  └────────────┬────────────┘    │
  │               ▼                 │
  │  ┌─────────────────────────┐    │
  │  │  ONNX Runtime (AI)      │    │
  │  └─────────────────────────┘    │
  │               ▼                 │
  │  ┌─────────────────────────┐    │
  │  │  Cache (Redis → DB)     │    │
  │  └─────────────────────────┘    │
  └─────────────────────────────────┘
```

Detection is layered:

| Layer | Technology | Speed | Catches |
|---|---|---|---|
| **L1** | YARA rules | milliseconds | Known threats, patterns |
| **L1.5** | Heuristic analysis | milliseconds | Structural anomalies, encoded content |
| **L1.5** | Binary heuristics | milliseconds | PE/ELF anomalies, VBA macros, PDF threats |
| **L2** | ONNX inference | milliseconds | Variants, anomalies |
| **L3** | LLM analysis (optional) | seconds | Zero-days, social engineering |

L1 + L1.5 are on by default. L2 requires a model. L3 is optional.

## LLM Prompt Configuration

ZephyrScan supports customizable LLM prompts for different analysis scenarios:

```toml
[llm]
# Prompt mode: builtin | custom | hybrid
prompt_mode = "builtin"

# Prompt template: document | binary | code
prompt_template = "document"

# Custom prompt file (for custom mode)
# prompt_file = "./prompts/custom_analysis.md"

# Additional prompt content (for hybrid mode)
# prompt_additions = "Focus on detecting SQL injection"
```

Built-in prompts are located in `prompts/`:
- `document_analysis.md` — Structured document analysis
- `binary_analysis.md` — Binary file analysis
- `code_analysis.md` — Code security analysis

## Configuration

Config is split by module, pulled in via `include`:

```
conf/
├── zephyrscan.toml    ← Main config (server + includes)
├── scan.toml          ← Scan pipeline (structured + binary)
├── llm.toml           ← LLM
├── cache.toml         ← Cache
├── logging.toml       ← Logging
├── report.toml        ← Reporting
└── acl.toml           ← Access control (IP + API key)
```

Precedence: included files < main file < env vars.

```bash
# Environment variable override examples
ZEPHYR_SCAN__AI_ENABLED=true
ZEPHYR_CACHE__ENABLED=true
ZEPHYR_REPORT__API_ENABLED=true
```

## Documentation

- [Architecture](docs/architecture.md)
- [API Reference](docs/api.md)
- [Deployment Guide](docs/deployment.md)
- [Testing](docs/testing.md)
- [Project Brief](zephyr-scan-project-brief.md)

## Development

```bash
cargo test          # Unit + integration tests
cargo fmt           # Format
cargo clippy        # Lint
```

Benchmark against a running instance:

```bash
./scripts/benchmark.sh http://localhost:8080 100
```

## License

Apache 2.0 — see [LICENSE](LICENSE).
