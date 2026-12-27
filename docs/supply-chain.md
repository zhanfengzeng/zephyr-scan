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

## Dependency Advisories and Licenses (cargo-deny)

An SBOM says what you ship; it does not say whether what you ship is patched.
`deny.toml` + the CI `supply-chain` job enforce `cargo deny check advisories
licenses sources` on every push:

- **RUSTSEC advisories are hard failures.** The gate has already paid for
  itself once: its first run surfaced vulnerable `wasmtime 48.0.11` (two
  advisories, via yara-x), `rsa 0.9.10` timing side-channel (via sqlx-mysql),
  and two XML-DoS advisories in `quick-xml` — the parser crate, i.e. the exact
  attack surface this engine exists to defend. All three were remediated
  (wasmtime 48.0.12, sqlx 0.9 → rsa 0.10, quick-xml ≥ 0.41 with the `decode()`
  rename).
- **Licenses** are held to an allowlist compatible with Apache-2.0
  redistribution.
- The **ignore list is justification-carrying and expiring** (`deny.toml`):
  after the zip 2→9 and sevenz-rust2 0.13→0.30 ports it holds exactly one
  entry — the chrono-unmaintained notice (ecosystem-wide, no safe upgrade).
  The port also removed the tree's duplicate zip copies (2.6.1 + 9.10 → one
  9.x). An expired ignore turns CI red on purpose so the list is revisited,
  not forgotten.

```bash
cargo deny check advisories licenses sources
```

## Coverage Floor

The CI coverage job computes line coverage from the lcov output and enforces
**≥ 75%** (measured 77.07% lcov at `886be7d`; the CI coverage job re-measures on every push — see the README
Measured Results table). The floor is a regression guard, not an
achievement: it only moves up, and lowering it means editing the workflow
file where review will see it.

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

`tests/test_samples/malicious/` holds adversarial fixtures (XXE, entity expansion,
XSLT exfiltration, script/SQL injection, EICAR). Benign counterparts live in
`tests/test_samples/clean/`.

## Corpus Regression and False-Positive Baseline

`tests/test_corpus_regression.rs` turns that corpus into an enforced gate rather
than a set of individual per-sample assertions.

The distinction matters. Per-sample tests are necessary but are not a regression
gate, for two reasons:

1. **A new fixture does not add an assertion.** Adding a file to
   `tests/test_samples/` changes nothing unless someone also writes a test for
   it, so a fixture can sit there untested indefinitely and CI stays green.
2. **Nothing states the aggregate floor.** If detection drops from 7/7 to 5/7,
   the tests that remain still pass.

So this file walks the corpus **from disk**, not from a hard-coded list — every
fixture that exists is asserted whether or not anyone remembered it — and pins
the baselines as numbers:

| Floor | Value | Enforced by |
|---|---|---|
| Malicious corpus detected | 100% (7/7) | `every_malicious_corpus_sample_blocks`, `detection_baseline_is_one_hundred_percent` |
| Clean corpus flagged | **0%** (0/4) | `no_clean_corpus_sample_is_flagged`, `false_positive_baseline_is_zero` |
| Corpus sizes | 7 malicious, 4 clean | pinned constants, so a shrinking corpus fails rather than improving the ratio |

The corpus sizes are asserted deliberately: deleting a fixture makes the
detection ratio trivially perfect, so the counts are pinned and a removal has to
update the constant in the same commit, where review will see it.

**The two directions are not symmetric.** A missed malicious sample is a false
negative — the threat is delivered. A flagged clean sample is a false positive,
and because this engine is fail-closed and sits in front of a gateway, that is
not a line in a log: it is a legitimate clinical message being blocked from
delivery. The FP floor is therefore **zero**, not "a small percentage", and the
assertion names the offending file and the rules that fired so nobody has to
bisect to find the cause.

```bash
cargo test --test test_corpus_regression
```

CI runs this as a dedicated step on both Linux and Windows.

## Scaled Corpus Evaluation (held-out, Wilson-interval reported)

The 7+4 fixture corpus pins exact behaviour on hand-written samples, but it
cannot say anything statistical: "100% (3/3)" is not evidence of a detection
rate. `scripts/build_dataset.py` generates a deterministic labeled corpus
(~6.5k XML/HL7/JSON documents, 16 malicious families including
base64/hex/percent/nested obfuscation variants, benign documents with
deliberate hard negatives: benign SQL in slow-query logs, legitimate Base64
blobs, prose mentioning "script"/"select"), with **disjoint banks between
train/val and test** so evaluation measures generalization, not memorization.

The corpus is not committed — the script is the corpus: the same seed always
reproduces the same bytes, and CI regenerates it on demand (`--preset ci`
for a ~150-doc gate-sized subset).

`scripts/evaluate_corpus.py` scans a corpus split through the running engine
and reports detection per family/format and false positives with **Wilson 95%
confidence intervals** — a rate measured on N samples is an estimate, and the
interval is the honest statement of what N supports.

```bash
python scripts/build_dataset.py                 # full corpus -> data/
python scripts/evaluate_corpus.py --gate        # against a running engine
```

| Gate | Value |
|---|---|
| Overall detection (malicious test docs) | ≥ 60% |
| Core family detection (structural attacks: XXE, entity expansion, XSLT, script, prototype pollution, deserialization) | ≥ 90% each |
| Variant family detection (payload classes: SQLi, XSS, command/SOAP injection, traversal, SSRF) | ≥ 40% each without the AI model — catching unseen variants is L2's job, not L1's |
| False positives (benign test docs) | ≤ 3% |
| Corpus size floor | ≥ 30 malicious, ≥ 100 benign |

**Measured baseline — default config, no AI model, on the corpus bank
(disjoint from the L2 train split, but generated in the same development
loop as the curated rules, so it proves the gate rather than field
generalization; see README "Honest scope"): 100.0% detection, 0.00% false positives (0/900 — README Measured Results).** All core families at 100%;
variant families between 47% and 82% — the gap the L2 model closes. **With
the trained model installed (`scan.ai_enabled = true`): 99.7% detection,
0.33% false positives (3/900)** — the AI layer's contribution lands almost
entirely on the held-out variants (see [models/README.md](../models/README.md)).

The same corpus trains the L2 model (`scripts/train_model.py`); model-only
metrics land in `models/zephyrscan-v1-metrics.json`, engine-level metrics in
the CI artifact `corpus-eval-ci.md`.

### Imported-Rules Observe Gate (CI)

The corpus gate above runs against the default profile. A second CI job
(`observe-gate` in `ci.yml`) runs the **same corpus** against an engine
started with `rules_imported_enabled = true` — the ~28k-rule community
library compiled in and joined to every scan — and asserts:

| Assertion | Value | What breaks it |
|---|---|---|
| Imported tier loaded (`/api/v1/status` → `rules_tiers`) | > 0 rules | A missing checkout or a fully-skipped compile — without this check the gate would pass vacuously, running an engine identical to the default profile |
| Observe-only rule total | ≥ imported tier count | Imported rules gaining blocking authority in the status accounting |
| Detection floor | same as the default gate | The imported tier breaking the engine (e.g. scan-budget exhaustion starving curated rules) |
| False positives | **exactly 0** (`--max-fp-rate 0`) | The observe-mode contract itself: the default-profile gate proves the curated stack is FP-clean on this corpus, so any benign block appearing only under this profile is imported evidence crossing into blocking |

This is the standing evidence for the observe-mode contract: imported
rules record, they do not block. The moment that contract breaks, this
gate goes red while the default-profile gate stays green — the two jobs
together isolate *which* tier regressed. Results land in the CI artifact
`corpus-eval-observe-ci.md`.

## Performance and Detection Thresholds

Targets were documented and printed in `docs/benchmark.md`, but **nothing enforced
them** — detection could regress to 60% and the benchmark script would still
exit 0. `scripts/benchmark.py --gate` turns those targets into a gate:

```bash
# Terminal: measure, write the report, and fail if any target is breached
python scripts/benchmark.py --url http://127.0.0.1:8080 --gate
```

| Threshold | Gate | Measured baseline |
|---|---|---|
| Detection rate | `>= 100%` | 100% (7/7) |
| False-positive rate | `== 0%` | 0% (0/4) |
| 10 MB payload p99 | `<= 2000 ms` | 189 ms (see README Measured Results) |
| 1 KB payload p99 | `<= 250 ms` | 27 ms |
| Throughput at concurrency 50 | `>= 200 req/s` | 2411 req/s (README Measured Results) |
| Server RSS | `<= 512 MB` | 22.3 MB |

Two deliberate choices in those numbers:

- **Detection and FP thresholds are exact, latency ones are loose.** A shared CI
  runner fluctuates; a gate set near the measured baseline goes red at random,
  and a gate people learn to ignore protects nothing. The latency numbers catch
  regressions of *magnitude* — a rule introducing catastrophic backtracking that
  takes 10 MB from ~190 ms to 30 s — rather than 15% jitter.
- **An unavailable measurement does not fail the gate.** RSS is only implemented
  for Windows, so on the Linux runner it is always absent; counting that as a
  failure would make the gate permanently red. The same applies to a missing
  measurement row, which is reported as such rather than silently skipped.

Each failure message states the measured value and the threshold, so the CI log
alone locates the problem:

```text
✗ 检出率 85.7% 低于门槛 100.0%（漏检：eicar.txt）
✗ 10 MB 载荷 p99 延迟 5000.0 ms 超过门槛 2000.0 ms
```

`--json <path>` additionally writes the raw measurements, thresholds and
failures, so a run can be archived and compared against previous ones.

The `performance` CI job builds the release binary, starts it, waits for
`/health` to answer rather than sleeping a fixed interval, runs the benchmark with
`--gate`, and uploads both the report and the JSON as artifacts (the server log
too, on failure).
