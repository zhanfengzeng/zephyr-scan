# Changelog

All notable changes to ZephyrScan are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
semantic versioning (pre-1.0: minor = breaking, patch = additive/fixes).

## [0.1.0] — 2026-12-26

First public release. A content-security scanning engine for gateways:
native ICAP + HTTP, layered detection, fail-closed verdicts, CDR.

### Detection
- Layered engine: YARA rules (hot-reloadable, timeout-budgeted), structural
  heuristics, decode/normalisation views (base64/hex/percent, nested) that
  feed the FULL detector stack, ONNX L2 inference (windowed, drift-monitored),
  optional LLM L3 with prompt-injection defences, optional sandbox
- Document parsers (XML / HL7 v2 / JSON, non-validating, resource-capped);
  binary coverage: PE/ELF heuristics, VBA, PDF, archive recursion
  (ZIP/TAR/GZIP/7z) under a request-level budget; RAR rejected fail-closed
- CDR (content disarm & reconstruction) with a mandatory re-scan gate
- IOC hash blocklist (hot-reloaded with the rules, digest-length validated)

### Trust & fail-closed
- Stage errors and timeouts escalate to Error/block by default
  (`scan.fail_closed_on_stage_error`)
- Signed rule distribution and signed model distribution (SHA-256 + HMAC +
  persisted replay watermark, load-before-swap)
- Inbound TLS/mTLS that refuses to start on unloadable certificates
- Tenant-scoped policy (thresholds, shadow mode, exceptions) enforced on
  every path; tenant-scoped cache keys rotated by a policy generation

### Operations
- Async/batch scan APIs with CSPRNG task ids, tenant-scoped reads and a
  locked-down callback channel; CEF/LEEF/Syslog SIEM export; SLO alerting;
  Prometheus metrics; live config reload (SIGHUP + watch) that never
  half-applies
- Supply-chain gates in CI: cargo-deny (advisories/licenses/sources), 75%
  coverage floor, corpus detection/FP gates with Wilson intervals,
  performance gates, scheduled fuzzing, CycloneDX SBOM

### Known limitations
See README → *Known Limitations* and
[docs/architecture.md](docs/architecture.md#accepted-limitations).
