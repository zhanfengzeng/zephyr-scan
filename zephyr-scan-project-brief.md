> **HISTORICAL DOCUMENT.** This is the original project brief that started
> the engine, kept for provenance. Its scope statements predate the binary
> analysis work — the engine NOW covers PE/ELF structure, archives, Office
> macros and PDF (see README). Scope questions should be answered from the
> README, not from this file.

# ZephyrScan Project Brief

> This document provides project setup instructions for AI agents. Follow the background, architecture, and task breakdown below in order.

---

## 1. Project Background

### 1.1 Why This Project

Current open-source content scanning engines have notable weaknesses for structured documents:

- **Low detection rate**: only 60–70% for novel malware; variants/obfuscated samples mostly fail
- **High false-positive rate**: coarse signatures, normal files frequently misflagged
- **No semantic understanding**: only pattern matching, cannot understand content intent
- **Update lag**: dependent on signature DB updates, zero-day threats completely uncovered

Commercial engines (Symantec SPE, CrowdStrike, etc.) work well but are expensive (priced per node, hundreds of thousands per year), unaffordable for SMEs and open-source scenarios.

**ZephyrScan's goal**: build a **free, open-source, high-detection, low-false-positive** content security scanning engine using AI technology for structured documents.

### 1.2 Project Positioning

| Dimension | Positioning |
|---|---|
| **Type** | AI-powered content security scanning engine |
| **Protocol** | ICAP + HTTP (standalone, no c-icap dependency) |
| **Scenario** | XML/HL7/document content security (enterprise documents, data exchange) |
| **Not** | A general-purpose antivirus engine (no PE/ELF binary malware detection) |
| **License** | Apache 2.0 or MIT |

---

## 2. Technical Architecture

### 2.1 Overall Architecture

```
  ICAP Client / HTTP Client
          │
          ▼
  ┌─────────────────────────────────┐
  │         ZephyrScan              │
  │                                 │
  │  ┌───────────┐  ┌───────────┐  │
  │  │ ICAP/HTTP │  │  Mgmt API │  │
  │  │  Server   │  │  (config/ │  │
  │  │           │  │  monitor) │  │
  │  └─────┬─────┘  └───────────┘  │
  │        │                        │
  │        ▼                        │
  │  ┌─────────────────────────┐   │
  │  │     Scan Pipeline       │   │
  │  │  1. Pre-check           │   │
  │  │  2. Parse               │   │
  │  │  3. AI Analyze          │   │
  │  │  4. Rule Match          │   │
  │  │  5. Verdict             │   │
  │  └────────────┬────────────┘   │
  │               │                 │
  │               ▼                 │
  │  ┌─────────────────────────┐   │
  │  │  ONNX Runtime (AI)      │   │
  │  └─────────────────────────┘   │
  │               │                 │
  │               ▼                 │
  │  ┌─────────────────────────┐   │
  │  │  Redis (Result Cache)   │   │
  │  └─────────────────────────┘   │
  └─────────────────────────────────┘
```

### 2.2 Tech Stack

| Component | Choice | Notes |
|---|---|---|
| **Language** | Rust | Core engine, memory-safe + high-performance |
| **Network framework** | axum + tokio | ICAP + HTTP services |
| **AI inference** | ort (ONNX Runtime) | Rust bindings, mature |
| **XML parsing** | quick-xml / roxmltree | High-performance XML parsing |
| **Rule engine** | In-house / yara-x | YARA-compatible rule matching |
| **Cache** | redis-rs | Redis client |
| **Config** | config + toml | TOML config files |
| **Logging** | tracing | Structured logging |
| **Model training** | Python + PyTorch | Offline training, export ONNX |

### 2.3 Core Modules

| Module | Responsibility | Tech Choice |
|---|---|---|
| **ICAP/HTTP Server** | Receive scan requests, return results | axum + tokio |
| **Pre-check** | File type identification, size limit, format validation | infer / in-house |
| **Parser** | XML/HL7/JSON/document parsing | quick-xml / in-house |
| **AI Analyzer** | AI model inference, semantic analysis | ort (ONNX Runtime) |
| **Rule Engine** | Rule matching (YARA style) | In-house / yara-x |
| **Verdict** | Combine AI + rule results, output verdict | In-house |
| **Cache** | Scan result caching | redis-rs |
| **Logger** | Audit logging | tracing |

### 2.4 AI Detection Strategy

ZephyrScan's AI detection is three-layered:

| Layer | Technology | Speed | Detection Capability |
|---|---|---|---|
| **L1: Rule Matching** | Signature/regex/YARA | milliseconds | Known threats, pattern matching |
| **L2: Lightweight ML** | ONNX model inference | milliseconds | Variant detection, anomaly identification |
| **L3: Deep Semantic** | LLM analysis (optional) | seconds | Zero-day threats, social engineering |

**L1 + L2 enabled by default**, L3 on demand (LLM inference is slow).

### 2.5 Key Advantages

| Dimension | Signature-based tools | ZephyrScan |
|---|---|---|
| Known threats | ✅ Signature matching | ✅ Rule matching |
| Variants/obfuscation | ❌ Signatures fail | ✅ AI generalization |
| Zero-day threats | ❌ Cannot detect | ⚠️ Semantic analysis partially covers |
| False-positive rate | High | Low (AI semantic understanding) |
| Speed | Slow (seconds) | Fast (L1+L2 milliseconds) |
| Content understanding | ❌ None | ✅ XML/HL7 semantic analysis |
| Explainability | ❌ Signature name only | ✅ AI provides verdict reasoning |

---

## 3. Task Breakdown

### 3.1 Phase 1: Project Skeleton (Week 1)

| Task | Deliverable | Notes |
|---|---|---|
| 1.1 Init Git repo | GitHub repo | README, LICENSE, .gitignore |
| 1.2 Project structure | Directory layout | Per 2.2 module breakdown |
| 1.3 Build system | Cargo | Rust project config |
| 1.4 CI/CD | GitHub Actions | Auto build + test |
| 1.5 Docker support | Dockerfile | One-click deploy |

### 3.2 Phase 2: Core Engine (Weeks 2–3)

| Task | Deliverable | Notes |
|---|---|---|
| 2.1 ICAP/HTTP service | Standalone ICAP + HTTP server | Support RESPMOD/REQMOD |
| 2.2 File precheck | Type identification, size limit | Prevent zip bombs, etc. |
| 2.3 XML/HL7 parser | Structured parsing | Extract fields for AI analysis |
| 2.4 Rule engine | Rule matching engine | Support custom rules |
| 2.5 Verdict engine | Combined verdict logic | Multi-engine result fusion |

### 3.3 Phase 3: AI Capability (Weeks 4–6)

| Task | Deliverable | Notes |
|---|---|---|
| 3.1 Dataset construction | Labeled dataset | Malicious/benign XML/HL7 samples |
| 3.2 Model training | ONNX model | Lightweight classification model |
| 3.3 Model integration | ONNX Runtime inference | Integrate into scan pipeline |
| 3.4 False-positive tuning | Threshold tuning | Balance detection and false positives |
| 3.5 LLM interface (optional) | LLM analysis module | Zero-day threat deep analysis |

### 3.4 Phase 4: Ecosystem (Weeks 7–8)

| Task | Deliverable | Notes |
|---|---|---|
| 4.1 Redis cache | Result caching | Avoid repeat scans |
| 4.2 Logging system | Structured audit logs | JSON format |
| 4.3 Config system | Config files | Engine switches, thresholds, cache |
| 4.4 Documentation | User manual + API docs | English |
| 4.5 Performance testing | Benchmark report | Speed, detection, false positives |

---

## 4. Directory Structure

```
zephyr-scan/
├── Cargo.toml                # Rust project config
├── Cargo.lock                # Dependency lock
├── README.md                 # Project description (English)
├── LICENSE                   # Apache 2.0
├── Dockerfile                # Docker build
├── docker-compose.yml        # One-click deploy
├── .github/
│   └── workflows/
│       └── ci.yml            # CI/CD
├── docs/
│   ├── architecture.md       # Architecture doc
│   ├── api.md                # API doc
│   └── deployment.md         # Deployment guide
├── src/
│   ├── main.rs               # Entry
│   ├── server/               # Network services
│   │   ├── mod.rs
│   │   ├── icap.rs           # ICAP protocol
│   │   └── http.rs           # HTTP API
│   ├── pipeline/             # Scan pipeline
│   │   ├── mod.rs
│   │   ├── precheck.rs       # File precheck
│   │   ├── parser.rs         # XML/HL7 parsing
│   │   ├── analyzer.rs       # AI analysis
│   │   ├── rules.rs          # Rule engine
│   │   └── verdict.rs        # Combined verdict
│   ├── cache/                # Cache
│   │   ├── mod.rs
│   │   └── redis.rs
│   ├── config/               # Config
│   │   └── mod.rs
│   └── util/                 # Utilities
│       ├── mod.rs
│       └── logger.rs
├── models/                   # AI models
│   ├── README.md
│   └── zephyrscan-v1.onnx
├── rules/                    # Rule library
│   ├── xml_rules.yar
│   └── hl7_rules.yar
├── tests/                    # Tests
│   ├── test_parser.rs
│   ├── test_rules.rs
│   └── test_samples/
│       ├── malicious/
│       └── clean/
├── scripts/                  # Scripts
│   ├── train_model.py        # Model training
│   └── benchmark.sh          # Performance testing
└── conf/
    └── zephyrscan.toml.example
```

---

## 5. Key Requirements

### 5.1 Performance Requirements

| Metric | Target |
|---|---|
| 10 MB file scan | ≤ 1 second (L1+L2) |
| Concurrent connections | ≥ 100 |
| Memory usage | ≤ 512 MB (excluding model) |
| Model size | ≤ 100 MB (ONNX) |

### 5.2 Detection Requirements

| Metric | Target |
|---|---|
| Known threat detection rate | ≥ 99% |
| Variant detection rate | ≥ 85% |
| False-positive rate | ≤ 0.1% |
| Supported formats | XML, HL7, JSON, plain text |

### 5.3 Engineering Requirements

- **Language**: Rust (core engine), Python (model training, offline)
- **Build**: Cargo, support Linux (CentOS/Ubuntu)
- **Testing**: unit test coverage ≥ 80%
- **Documentation**: README must include quick start, architecture overview, config reference
- **Code style**: follow official Rust style (rustfmt + clippy)

### 5.4 Security Requirements

- **Fail-closed**: block by default on engine error, never pass through
- **Input validation**: validate all external inputs to prevent injection
- **Resource limits**: defend against zip bombs, XML bombs, and other DoS attacks
- **Log desensitization**: sensitive data (personal info) never written to logs

---

## 6. README Template

````markdown
# ZephyrScan

> AI-powered content security scanning engine

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Build](https://github.com/zhanfengzeng/zephyr-scan/actions/workflows/ci.yml/badge.svg)]()

ZephyrScan is an open-source content security scanning engine powered by AI.
It provides high detection rates and low false positives for XML, HL7, and
document content.

## Features

- 🤖 AI-powered detection (ONNX Runtime)
- 📋 Rule engine (YARA-compatible)
- 🔌 ICAP + HTTP protocol support
- ⚡ Fast scanning (10MB in < 1 second)
- 📦 Docker support
- 🔧 Configurable pipeline

## Quick Start

```bash
docker run -d -p 1344:1344 zephyrscan/zephyr-scan:latest
```

## Documentation

- [Architecture](docs/architecture.md)
- [API Reference](docs/api.md)
- [Deployment Guide](docs/deployment.md)

## License

Apache 2.0
````

---

## 7. Execution Instructions

Follow this order:

1. **Read this document first** to understand the project background and goals
2. **Execute Phase 1** to build the project skeleton
3. **After each task**, update the README's progress
4. **For tech-selection questions**, refer to section 2.2
5. **Code quality**: every module must have unit tests
6. **Documentation**: code and config comments always in English

### 7.1 Priorities

1. **P0 (required)**: project skeleton, ICAP interface, rule engine, basic scanning
2. **P1 (important)**: AI model integration, XML/HL7 parsing, Docker
3. **P2 (enhancement)**: Redis cache, LLM interface, performance tuning

### 7.2 Constraints

- Don't introduce unnecessary dependencies
- Don't over-engineer; get the core flow running first
- Config files in TOML format
- Logs in structured JSON format
- All external interfaces must be documented

---

## 8. References

| Resource | Purpose |
|---|---|
| [tokio](https://tokio.rs/) | Rust async runtime |
| [axum](https://github.com/tokio-rs/axum) | Rust web framework |
| [ort](https://github.com/pykeio/ort) | ONNX Runtime Rust bindings |
| [yara-x](https://github.com/VirusTotal/yara-x) | YARA rule engine (Rust) |
| [quick-xml](https://github.com/tafia/quick-xml) | XML parsing |
| [redis-rs](https://github.com/redis-rs/redis-rs) | Redis client |
