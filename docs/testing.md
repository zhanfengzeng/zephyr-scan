# Testing Documentation

## Test Structure

```
zephyr-scan/
├── src/                          # Unit tests (co-located with code)
│   ├── pipeline/
│   │   ├── precheck.rs           # 19 precheck tests
│   │   ├── parser.rs             # 18 parser tests
│   │   ├── rules.rs              # 23 rule engine tests
│   │   ├── decode.rs             # 11 decode / multi-view + base64 codec tests
│   │   ├── verdict.rs            # 14 verdict fusion tests
│   │   ├── analyzer.rs           # 35 AI analyzer tests
│   │   ├── feedback.rs           # 4 FP/FN feedback loop tests
│   │   ├── cdr.rs                # 21 CDR reconstruction tests
│   │   ├── heuristic.rs          # 13 heuristic analysis tests
│   │   ├── ioc.rs                # 7 IOC hash matching tests
│   │   ├── binary.rs             # 18 binary format detection tests
│   │   ├── unpack.rs             # 7 archive extraction tests
│   │   ├── vba.rs                # 16 VBA macro detection tests
│   │   ├── pdf.rs                # 16 PDF detection tests
│   │   ├── archive_heuristic.rs  # 8 archive anomaly tests
│   │   ├── binary_heuristic.rs   # 5 PE/ELF structural tests
│   │   ├── llm.rs                # 6 LLM analyzer tests
│   │   ├── sandbox.rs            # 25 sandbox analyzer tests
│   │   └── mod.rs                # 18 pipeline orchestration tests
│   ├── acl.rs                   # 20 ACL + constant-time compare tests
│   ├── rbac.rs                  # 17 role and permission tests
│   ├── tenant.rs                # 17 tenant isolation tests
│   ├── config/mod.rs             # 24 config loading tests
│   ├── cache/mod.rs              # 12 multi-level cache tests
│   ├── util/
│   │   ├── logger.rs            # 6 logging tests
│   │   ├── metrics.rs           # 4 metrics tests
│   │   ├── audit.rs             # 3 audit event tests
│   │   ├── lifecycle.rs         # 8 lifecycle / rolling upgrade tests
│   │   ├── siem.rs              # 12 SIEM export tests
│   │   └── slo.rs               # 12 SLO alerting tests
│   ├── report/
│   │   ├── collector.rs          # 7 report collector tests
│   │   └── mod.rs                # 4 report schema tests
│   └── server/
│       ├── http.rs               # 53 HTTP API tests
│       ├── icap.rs               # 15 ICAP protocol tests
│       └── tasks.rs              # 4 async task registry tests
│
└── tests/                        # Integration tests
    ├── test_parser.rs            # 34 end-to-end pipeline tests
    ├── test_rules.rs             # 15 rule engine integration tests
    ├── test_robustness.rs        # 7 fuzz-style no-panic robustness tests
    ├── test_cdr.rs               # 8 CDR integration tests
    └── test_samples/              # Test samples
        ├── clean/                # Benign samples
        │   ├── adt_a01.hl7       # HL7 ADT^A01 event message
        │   ├── cda_summary.xml   # CDA structured document
        │   ├── oru_r01.hl7       # HL7 ORU^R01 results message
        │   └── patient.json      # FHIR Patient resource
        └── malicious/            # Malicious samples
            ├── billion_laughs.xml    # XML entity expansion bomb
            ├── eicar.txt             # EICAR standard test file
            ├── hl7_script.hl7        # HL7 script injection
            ├── hl7_sql_injection.hl7 # HL7 SQL injection
            ├── json_injection.json   # JSON injection (SQL/XSS)
            ├── xslt_exfil.xml        # XSLT data exfiltration
            └── xxe_passwd.xml        # XXE file read
```

**Measured totals (executed 2026-12-23, `cargo test --all-features`, three
consecutive clean runs):** unit (lib) tests = 485; integration tests =
34 + 15 + 8 + 7 = 64; **549 passing, 0 failed**.

**Not yet executed (rolling upgrade, P2-5 remainder):** 8 tests in
`lifecycle.rs`, 7 in `http.rs`, 2 in `config/mod.rs`, and one added assertion in
`rbac.rs`. These are authored and compile, but the suite has **not been run**
since they landed — see the policy note under [Running Tests](#running-tests).
Re-run `cargo test` and update the totals above once executed.

| Suite | Count | Result |
|---|---|---|
| Unit (lib) | 485 | pass |
| `tests/test_parser.rs` | 34 | pass |
| `tests/test_rules.rs` | 15 | pass |
| `tests/test_cdr.rs` | 8 | pass |
| `tests/test_robustness.rs` | 7 | pass |

The P2-1 (CDR), P2-2 (SIEM export + SLO alerting) and P2-5 (RBAC + tenant
isolation) tests have now been executed and pass. One assertion was corrected
during this run: `util::siem::tests::syslog_sd_escaping_prevents_injection`
expected `[` to be escaped inside a syslog PARAM-VALUE, but RFC 5424 §6.3.3
only requires `"`, `\` and `]` to be escaped there. The implementation was
correct; the expectation was not.

## Test Coverage

### Unit Tests

| Module | Tests | Coverage |
|---|---|---|
| `precheck.rs` | 19 | Size limit, type sniffing, bomb guard, master switch, type allowlist, timeout budget, error policy, format detection |
| `parser.rs` | 18 | XML/HL7/JSON parsing, field extraction, depth limit, node limit, entity detection |
| `rules.rs` | 23 | YARA loading, built-in fallback, case-insensitive, EICAR, hot reload, scan timeout, versioning, rollback/redo |
| `decode.rs` | 11 | base64/hex/url decode, plain-text no-op, min-run false-positive guard, switch off, empty input, layer cap, volume cap, base64 encode/decode round-trip and padding |
| `verdict.rs` | 14 | Threshold scoring, critical force-block, probabilistic OR, shadow mode, exceptions, tiered action |
| `analyzer.rs` | 35 | ONNX loading, inference, multi-window tokenization, model-missing finding, threshold verdict, inference timeout degradation, score drift monitoring, observed-score drift correctness, unscored-scan boundary |
| `feedback.rs` | 4 | FP/FN feedback recording, label counters, empty summary well-formed, zero-limit boundary |
| `cdr.rs` | 21 | Markup disarm (script, DOCTYPE/ENTITY, event handlers, js URLs, stylesheet PI), JSON round-trip, PDF offset-preserving neutralisation, ZIP/OOXML macro and malicious-entry dropping, benign input delivered unchanged, re-scan gate declining a surviving threat, switch off, oversized/empty/unsupported boundaries, byte-helper edges |
| `heuristic.rs` | 13 | Nesting depth, node count, entropy, field length, control chars, encoded content, switch control |
| `ioc.rs` | 7 | IOC hash blocklist loading, digest matching, unlisted payload, switch, empty input, digest lengths |
| `binary.rs` | 18 | Binary format detection (PE/ELF/OLE/PDF/archives) |
| `unpack.rs` | 7 | ZIP/TAR/GZIP/7z extraction, entry limits, bomb guard |
| `vba.rs` | 16 | Office macro / VBA detection, MS-OVBA decompression |
| `pdf.rs` | 16 | PDF JS / embedded file detection, FlateDecode stream recovery, incremental updates |
| `archive_heuristic.rs` | 8 | 7z/RAR structural anomaly detection |
| `binary_heuristic.rs` | 5 | PE/ELF structural analysis, packing, suspicious imports |
| `llm.rs` | 6 | UTF-8-safe truncation at char boundaries, verdict parsing with and without a reason, analyzer construction from defaults |
| `sandbox.rs` | 25 | Pluggable sandbox analyzer, Cuckoo backend, poller, cache writeback |
| `mod.rs` | 18 | Pipeline orchestration, unpack depth, entry path prefixing, clean does not block, error reporting |
| `config/mod.rs` | 24 | Defaults, threshold validation, missing file fallback, include, precedence, AI engineering knob defaults and disabled values, CDR/SIEM/SLO/RBAC/tenancy off-by-default, SIEM address and SLO rate/window validation, tenant policy coherence, empty RBAC key rejection, rolling-upgrade defaults and zero values |
| `acl.rs` | 20 | IP allow/deny lists, denylist precedence, API key checks, constant-time comparison incl. shared-prefix and length-mismatch cases |
| `rbac.rs` | 17 | Role/permission matrix per role, key authentication, unknown/missing key denial, disabled switch, anonymous least-privilege, key tenant binding, route→permission mapping, unknown-route fail-closed default |
| `tenant.rs` | 17 | Key/header/default resolution, untrusted header ignored, key binding beats header, disabled switch, malformed tenant id rejection, unknown tenant gets default policy, override application, base config not mutated, CDR cannot be widened, kill switch, threshold validation |
| `logger.rs` | 6 | Init idempotency, invalid level fallback, rotation filename, directory creation, gzip compression |
| `metrics.rs` | 4 | Counter recording, Prometheus render, empty registry, latency buckets |
| `audit.rs` | 3 | Field mappers, event emission, empty-findings event |
| `lifecycle.rs` | 8 | Normal state transitions, ready cannot override a requested drain, drain idempotence, drain after stop is a no-op, stopped is terminal, in-flight guard counting, stable state identifiers, unknown stored state decodes safely |
| `siem.rs` | 12 | CEF/LEEF/syslog rendering, format selection, field-injection escaping on both CEF and syslog, severity mapping, disabled switch, severity floor, empty rule ids, missing sender no-op, metadata-only event shape |
| `slo.rs` | 12 | Nearest-rank percentile, latency/error-rate/block-rate breaches, healthy scan raises nothing, disabled switch, zero target disables an objective, min-samples boundary, window bounded, zero-capacity window clamped, cooldown suppression, stable alert ids |
| `cache/mod.rs` | 12 | Multi-level (L1/L2) lookup, hash verification, backfill, tenant-scoped key isolation and default-tenant compatibility |
| `collector.rs` | 7 | Report metadata extraction, max severity, engines, payload hash |
| `report/mod.rs` | 4 | `ScanRecord` serialization, new-field round-trip, missing-field rejection |
| `http.rs` | 53 | Health check, status query, scan endpoint, rule reload, concurrency limit, deadline, async task API, batch scan, OpenAPI, metrics, FP/FN feedback incl. switch off, limit clamping, CDR endpoint paths, RBAC per-role allow/deny incl. rule mutation, unknown and missing key 401, RBAC-off switch, health stays open under RBAC and under require_tenant, tenant policy override changes action, other tenant unaffected, untrusted header ignored, disabled tenant 403, require_tenant, tenancy-off switch, key binding beats header, readiness decision across all four lifecycle states, require_rules gating, corpus reason precedence, /ready body/status consistency, /health stays 200 while not ready, /ready exempt from RBAC and require_tenant |
| `icap.rs` | 15 | Protocol-level: OPTIONS, 204 no body, 403 res-hdr/res-body, 405, preview continue, malformed request, ISTag |
| `tasks.rs` | 4 | Task lifecycle: register/complete, failure, unknown task, running status |

### Integration Tests

| File | Tests | Coverage |
|---|---|---|
| `test_parser.rs` | 34 | End-to-end pipeline, test sample validation, heuristic analysis, precheck enhancements, decode layer, IOC matching |
| `test_rules.rs` | 15 | Rule matching, verdict fusion, threshold configuration |
| `test_robustness.rs` | 7 | Fuzz-style no-panic baseline: random bytes, malformed docs/binaries, encoded payloads, large/empty input, stages off |
| `test_cdr.rs` | 8 | CDR end to end through the public API: scripted XML disarmed and re-verified clean, XXE DTD removed, VBA project stripped from OOXML, benign document delivered unchanged, surviving threat declined by the re-scan gate, disabled switch delivers nothing, unsupported format declined, empty/oversized boundaries |

## Test Sample Descriptions

### Benign Samples (clean/)

| Sample | Format | Description |
|---|---|---|
| `adt_a01.hl7` | HL7 v2 | Standard event message (ADT^A01), with MSH/EVN/PID/NK1/PV1 segments |
| `cda_summary.xml` | XML | CDA structured document summary with entity info and records |
| `oru_r01.hl7` | HL7 v2 | Results message (ORU^R01), with structured data |
| `patient.json` | JSON | FHIR Patient resource with basic entity info |

### Malicious Samples (malicious/)

| Sample | Format | Attack type | Expected detection |
|---|---|---|---|
| `billion_laughs.xml` | XML | Entity expansion bomb | Precheck reject + rule match |
| `eicar.txt` | Text | EICAR standard test | Rule match (critical) |
| `hl7_script.hl7` | HL7 | Script injection | Rule match (critical) |
| `hl7_sql_injection.hl7` | HL7 | SQL injection | Rule match (critical) |
| `json_injection.json` | JSON | SQL/XSS injection | Rule match (critical) |
| `xslt_exfil.xml` | XML | XSLT data exfiltration | Rule match (critical) |
| `xxe_passwd.xml` | XML | XXE file read | Precheck reject + rule match |

## Running Tests

> **Policy:** code changes must always ship with test cases and updated test
> documentation, but the suite itself is only *executed* when explicitly
> requested. If no instruction to run the tests was given, write the tests and
> stop — and say plainly that they were written but not executed, rather than
> implying a passing run.

```bash
# All tests
cargo test

# Single module
cargo test --lib pipeline::precheck
cargo test --lib pipeline::heuristic

# Integration tests
cargo test --test test_parser
cargo test --test test_rules

# With output
cargo test -- --nocapture
```

## Test Authoring Guidelines

1. **Unit tests live in `#[cfg(test)] mod tests`**, co-located with the code under test
2. **Integration tests call the public entry point** (`pipeline::run`), not internal implementations
3. **Every security-related feature must have positive and negative sample tests** — positive verifies detection, negative verifies no false positives
4. **Test samples use real formats**, not arbitrarily constructed strings
5. **Config-related tests cover defaults and custom values**
6. **Switch-related tests cover both on and off states**

## Test Checklist for New Features

- [ ] Add `#[test]` covering positive behavior (what should be detected)
- [ ] Add `#[test]` covering negative behavior (what should not false-positive)
- [ ] Add `#[test]` covering behavior when the switch is off
- [ ] Add `#[test]` covering boundary conditions (empty input, oversized input)
- [ ] Add test samples to `tests/test_samples/`
- [ ] Update the test counts and coverage in this document
