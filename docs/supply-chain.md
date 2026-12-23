# Supply Chain & Robustness

ZephyrScan is a security component, so its own supply chain and robustness are
treated as first-class concerns.

## SBOM (Software Bill of Materials)

A CycloneDX 1.5 SBOM is generated from the Cargo dependency graph:

```bash
python scripts/generate_sbom.py --output sbom.cdx.json --pretty
```

- **No third-party Python packages, no network required.**
- Prefers `cargo metadata --offline`; if the local registry cache is incomplete
  it falls back to parsing `Cargo.lock`, which is always complete and local.
- Each component carries its name, version, and a `purl` (`pkg:cargo/...`); the
  application itself is recorded as the root component.

CI generates the SBOM on every build and uploads it as an artifact (`sbom`).

## Robustness Regression (fuzz-style no-panic baseline)

`tests/test_robustness.rs` drives the public `pipeline::run` entry point with
deterministic pseudo-random bytes and malformed inputs, asserting the engine
**never panics** — the core fuzz invariant (a panic is a denial of service).

Coverage:

| Case | Inputs |
|---|---|
| Random bytes | xorshift-seeded, lengths 0–4096, across 5 content types |
| Malformed structured docs | truncated XML/JSON/HL7, deep nesting, entity bomb, binary junk |
| Malformed binary headers | truncated PE/ELF/PDF/ZIP/GZIP/7z/OLE/RAR magic |
| Encoded payloads | long base64 run, invalid chars/percent, odd hex, padding-only (decode layer on) |
| Large payload | 512 KiB under a 1 MiB limit |
| Empty payload | across content types |
| All stages off | minimal path, 50 random inputs |

The generator is a deterministic xorshift64 PRNG — no `rand` dependency, fully
reproducible in CI.

```bash
cargo test --test test_robustness
```

CI runs this as a dedicated regression gate.

### Relation to `cargo-fuzz`

`cargo-fuzz` (libFuzzer + sanitizers) requires a nightly toolchain. This repo
targets stable, so the committed fuzz-style baseline above provides the
deterministic, always-runnable invariant check. A nightly `fuzz/` target can be
added later for coverage-guided fuzzing without changing these guarantees.

## Malicious Sample Corpus

`tests/test_samples/malicious/` holds adversarial fixtures exercised by the
integration tests (XXE, entity expansion, XSLT exfiltration, script/SQL
injection, EICAR). Each is asserted to block; benign counterparts in
`tests/test_samples/clean/` are asserted to stay clean, guarding against false
positives.
