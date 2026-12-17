# ZephyrScan

> AI-powered content security scanning engine

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Build](https://github.com/zhanfengzeng/zephyr-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/zhanfengzeng/zephyr-scan/actions/workflows/ci.yml)

ZephyrScan is an open-source content security scanning engine powered by AI.
It provides high detection rates and low false positives for XML, HL7, and
document content — designed as a better alternative to ClamAV.

**Not a general-purpose antivirus.** ZephyrScan does not analyse PE/ELF
binaries. It decides whether a *document* payload is safe to pass to a
downstream system.

## Features

- 🤖 AI-powered detection (ONNX Runtime) — *Phase 3*
- 📋 Rule engine (YARA-compatible)
- 🔌 ICAP + HTTP protocol support
- ⚡ Fast scanning (10MB in < 1 second)
- 📦 Docker support
- 🔧 Configurable pipeline
- 🛡️ Fail-closed by default

## Status

**Phase 1 — project skeleton.** The pipeline, ICAP/HTTP servers, rule engine
and verdict fusion are implemented and tested. The AI analyzer is a stub; the
seam is in place so Phase 3 only needs to drop in a model.

| Component | Status |
|---|---|
| ICAP server (RESPMOD/REQMOD/OPTIONS) | ✅ |
| HTTP scan + management API | ✅ |
| Pre-check (size, type, bomb guards) | ✅ |
| XML / HL7 / JSON parser | ✅ |
| Rule engine (L1) | ✅ built-in, yara-x in Phase 2 |
| Verdict fusion | ✅ |
| Redis result cache | ✅ |
| AI analyzer (L2) | 🚧 stub, Phase 3 |
| ONNX model | 🚧 Phase 3 |

## Quick Start

### Docker

```bash
docker compose up -d
```

### From source

```bash
cargo build --release
./target/release/zephyr-scan --config conf/zephyrscan.toml.example
```

### Scan something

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

## Architecture

```
  ICAP Client / HTTP Client
          │
          ▼
  ┌─────────────────────────────────┐
  │         ZephyrScan              │
  │  ┌───────────┐  ┌───────────┐   │
  │  │ ICAP/HTTP │  │  管理API   │   │
  │  └─────┬─────┘  └───────────┘   │
  │        ▼                        │
  │  ┌─────────────────────────┐    │
  │  │     Scan Pipeline       │    │
  │  │  1. Pre-check           │    │
  │  │  2. Parse               │    │
  │  │  3. AI Analyze          │    │
  │  │  4. Rule Match          │    │
  │  │  5. Verdict             │    │
  │  └────────────┬────────────┘    │
  │               ▼                 │
  │  ┌─────────────────────────┐    │
  │  │  ONNX Runtime (AI推理)  │    │
  │  └─────────────────────────┘    │
  │               ▼                 │
  │  ┌─────────────────────────┐    │
  │  │  Redis (结果缓存)       │    │
  │  └─────────────────────────┘    │
  └─────────────────────────────────┘
```

Detection is layered:

| Layer | Technique | Speed | Catches |
|---|---|---|---|
| **L1** | Signatures / YARA | ms | Known threats, patterns |
| **L2** | ONNX inference | ms | Variants, anomalies |
| **L3** | LLM analysis (optional) | s | Zero-day, social engineering |

L1 + L2 are on by default. L3 is opt-in.

## Documentation

- [Architecture](docs/architecture.md)
- [API Reference](docs/api.md)
- [Deployment Guide](docs/deployment.md)
- [Project Brief](zephyr-scan-project-brief.md)

## Development

```bash
cargo test          # unit + integration tests
cargo fmt           # format
cargo clippy        # lint
```

Benchmark a running instance:

```bash
./scripts/benchmark.sh http://localhost:8080 100
```

## License

Apache 2.0 — see [LICENSE](LICENSE).
