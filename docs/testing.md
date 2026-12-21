# Testing Documentation

## Test Structure

```
zephyr-scan/
├── src/                          # Unit tests (co-located with code)
│   ├── pipeline/
│   │   ├── precheck.rs           # 19 precheck tests
│   │   ├── parser.rs             # 18 parser tests
│   │   ├── rules.rs              # 11 rule engine tests
│   │   ├── verdict.rs            # 5 verdict fusion tests
│   │   ├── analyzer.rs           # 6 AI analyzer tests
│   │   ├── heuristic.rs          # 13 heuristic analysis tests
│   │   └── mod.rs                # 3 pipeline orchestration tests
│   ├── config/mod.rs             # 8 config loading tests
│   ├── util/logger.rs            # 6 logging tests
│   └── server/
│       ├── http.rs               # 4 HTTP API tests
│       └── icap.rs               # 2 ICAP protocol tests
│
└── tests/                        # Integration tests
    ├── test_parser.rs            # 22 end-to-end pipeline tests
    ├── test_rules.rs             # 16 rule engine integration tests
    └── test_samples/              # Test samples
        ├── clean/                # Benign samples
        │   ├── adt_a01.hl7       # HL7 ADT^A01 admission message
        │   ├── cda_summary.xml   # CDA clinical document
        │   ├── oru_r01.hl7       # HL7 ORU^R01 lab results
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

## Test Coverage

### Unit Tests

| Module | Tests | Coverage |
|---|---|---|
| `precheck.rs` | 19 | Size limit, type sniffing, bomb guard, master switch, type allowlist, timeout budget, error policy, format detection |
| `parser.rs` | 18 | XML/HL7/JSON parsing, field extraction, depth limit, node limit, entity detection |
| `rules.rs` | 11 | YARA loading, built-in fallback, case-insensitive, EICAR, hot reload |
| `verdict.rs` | 5 | Threshold scoring, critical force-block, score normalization |
| `analyzer.rs` | 6 | ONNX loading, inference, threshold verdict |
| `heuristic.rs` | 13 | Nesting depth, node count, entropy, field length, control chars, encoded content, switch control |
| `mod.rs` | 3 | Pipeline orchestration, clean does not block, error reporting |
| `config/mod.rs` | 8 | Defaults, threshold validation, missing file fallback, include, precedence |
| `logger.rs` | 6 | Init idempotency, invalid level fallback, rotation filename, directory creation, gzip compression |
| `http.rs` | 4 | Health check, status query, scan endpoint, rule reload |
| `icap.rs` | 2 | OPTIONS response, RESPMOD scan |

### Integration Tests

| File | Tests | Coverage |
|---|---|---|
| `test_parser.rs` | 22 | End-to-end pipeline, test sample validation, heuristic analysis, precheck enhancements |
| `test_rules.rs` | 16 | Rule matching, verdict fusion, threshold configuration |

## Test Sample Descriptions

### Benign Samples (clean/)

| Sample | Format | Description |
|---|---|---|
| `adt_a01.hl7` | HL7 v2 | Standard admission message (ADT^A01), with MSH/EVN/PID/NK1/PV1 segments |
| `cda_summary.xml` | XML | CDA clinical document summary with patient info and diagnosis |
| `oru_r01.hl7` | HL7 v2 | Lab results message (ORU^R01), with CBC data |
| `patient.json` | JSON | FHIR Patient resource with basic demographics |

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
