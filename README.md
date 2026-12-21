# ZephyrScan

Content security scanning engine for structured documents (XML, HL7, JSON) and binary formats (PE, ELF, archives, Office, PDF).

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

## Features

- Multi-layer detection: YARA rules + heuristics + AI inference + LLM + sandbox
- Binary analysis: PE/ELF heuristics, archive unpacking (ZIP/TAR/GZIP/7z), VBA macros, PDF threats
- ICAP + HTTP interfaces, RFC 3507 compliant
- Streaming scan with early verdict
- Redis → Database → Engine caching
- Fail-closed by default
- YARA hot-reload
- ACL (IP filtering + API key)

## Detection Layers

| Layer | Method | Speed | Catches |
|---|---|---|---|
| L1 | YARA rules | ms | Known threats |
| L1.5 | Heuristics | ms | Structural anomalies, encoded content |
| L1.5 | Binary heuristics | ms | PE/ELF anomalies, VBA, PDF threats |
| L2 | ONNX inference | ms | Variants, anomalies |
| L3 | LLM analysis | sec | Zero-days, social engineering |
| L3 | Sandbox (optional) | min | Runtime behavior |

L1 + L1.5 on by default. L2 requires model. L3 optional.

## Quick Start

```bash
cargo build --release
cp conf/*.toml.example conf/
./target/release/zephyr-scan --config conf/zephyrscan.toml
```

Scan a document:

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
    {"engine": "rule", "rule_id": "active.script_tag", "severity": "critical", "message": "script element"}
  ]
}
```

## Signatures

Detection rules live in a separate repository:

**[zephyr-scan-signatures](https://github.com/zhanfengzeng/zephyr-scan-signatures)**

```bash
git clone https://github.com/zhanfengzeng/zephyr-scan-signatures.git
```

```toml
[scan]
rules_dir = "./zephyr-scan-signatures/yara"
```

See [deployment guide](docs/deployment.md) for auto-update setup.

## Configuration

```
conf/
├── zephyrscan.toml    ← Main (server + includes)
├── scan.toml          ← Scan pipeline
├── llm.toml           ← LLM
├── sandbox.toml       ← Sandbox (optional)
├── cache.toml         ← Cache
├── logging.toml       ← Logging
├── report.toml        ← Reporting
└── acl.toml           ← Access control
```

Precedence: included < main < env vars.

```bash
ZEPHYR_SCAN__AI_ENABLED=true
ZEPHYR_CACHE__ENABLED=true
```

## LLM Prompts

```toml
[llm]
prompt_mode = "builtin"    # builtin | custom | hybrid
prompt_template = "document"  # document | binary | code
```

Built-in prompts in `prompts/`. Custom prompts via `prompt_file`.

## Documentation

- [Architecture](docs/architecture.md)
- [API Reference](docs/api.md)
- [Deployment Guide](docs/deployment.md)
- [Testing](docs/testing.md)

## Development

```bash
cargo test
cargo fmt
cargo clippy
```

## License

Apache 2.0
