<div align="center">

# ZephyrScan

### Content security scanning for gateways

Layered threat detection for structured documents and binaries — served over ICAP and HTTP.

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![CI](https://github.com/zhanfengzeng/zephyr-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/zhanfengzeng/zephyr-scan/actions/workflows/ci.yml)

[Quick Start](#quick-start) · [Signatures](https://github.com/zhanfengzeng/zephyr-scan-signatures) · [Documentation](#documentation)

</div>

---

## Highlights

- **Layered detection** — YARA rules, structural heuristics, ONNX inference, LLM analysis, optional sandbox
- **Gateway native** — ICAP (RFC 3507) + HTTP, streaming scan with early verdict
- **Binary aware** — PE/ELF heuristics, recursive archive unpacking (ZIP/TAR/GZIP/7z), VBA macros, PDF threats
- **Fail-closed** — anything not explicitly clean is blocked
- **Fast and light** — 10 MB scanned in under 100 ms, ~22 MB RSS, single binary

## Detection Layers

| Layer | Method | Speed | Catches |
|---|---|---|---|
| L1 | YARA rules | ms | Known threats |
| L1.5 | Heuristics | ms | Structural anomalies, encoded content, VBA, PDF |
| L2 | ONNX inference | ms | Variants, anomalies |
| L3 | LLM analysis | s | Zero-days, social engineering |
| L3 | Sandbox *(optional)* | min | Runtime behavior |

L1 + L1.5 on by default. L2 requires a model. L3 layers are optional.

## Quick Start

```bash
cargo build --release
for f in conf/*.toml.example; do cp "$f" "${f%.example}"; done
./target/release/zephyr-scan --config conf/zephyrscan.toml
```

```bash
curl -X POST http://localhost:8080/api/v1/scan \
  -H 'Content-Type: application/xml' \
  --data-binary @sample.xml
```

```json
{
  "verdict": "malicious",
  "score": 1.0,
  "findings": [
    {"engine": "rule", "rule_id": "active.script_tag", "severity": "critical"}
  ]
}
```

ICAP callers receive `204` (clean) or `403` (blocked); HTTP callers read `verdict` from the JSON body.

## Signatures

Rules and hashes live in a separate repository — **[zephyr-scan-signatures](https://github.com/zhanfengzeng/zephyr-scan-signatures)** — 760+ YARA rules, 3,000+ hashes.

```toml
[scan]
rules_dir = "./zephyr-scan-signatures/yara"
```

Rules hot-reload automatically when files change.

## Configuration

```
conf/
├── zephyrscan.toml    # Main (server + includes)
├── scan.toml          # Scan pipeline
├── llm.toml           # LLM (prompts in prompts/)
├── sandbox.toml       # Sandbox (optional)
├── cache.toml         # Redis → Database
├── logging.toml       # Structured logs + rotation
├── report.toml        # Scan reporting
└── acl.toml           # IP allowlist + API keys
```

Precedence: included < main file < environment variables.

```bash
ZEPHYR_SCAN__AI_ENABLED=true
ZEPHYR_CACHE__ENABLED=true
```

## Documentation

| | |
|---|---|
| [Architecture](docs/architecture.md) | Pipeline, fail-closed design |
| [API Reference](docs/api.md) | Scan and management endpoints |
| [Deployment](docs/deployment.md) | Production setup, signature auto-update |
| [Testing](docs/testing.md) | Test strategy and samples |

## Development

```bash
cargo test && cargo fmt && cargo clippy
```

## License

[Apache 2.0](LICENSE)
