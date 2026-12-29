| `cache/mod.rs` | 15 || `sandbox.rs` | 30 || `ioc.rs` | 14 || `cdr.rs` | 25 || `analyzer.rs` | 43 || `unpack.rs` | 7 || `rules.rs` | 25 || `pdf.rs` | 29 |# Testing Documentation

## Test Structure

```
zephyr-scan/
├── src/                          # Unit tests (co-located with code)
│   ├── pipeline/
│   │   ├── precheck.rs           # 19 precheck tests
│   │   ├── parser.rs             # 18 parser tests
│   │   ├── rules.rs              # 23 rule engine tests
│   │   ├── rule_dist.rs          # 26 rule distribution tests
│   │   ├── decode.rs             # 13 decode / multi-view + base64 codec tests
│   │   ├── verdict.rs            # 14 verdict fusion tests
│   │   ├── analyzer.rs           # 43 AI analyzer tests
│   │   ├── feedback.rs           # 6 FP/FN feedback loop + label parse tests
│   │   ├── cdr.rs                # 21 CDR reconstruction tests
│   │   ├── heuristic.rs          # 17 heuristic analysis tests
│   │   ├── ioc.rs                # 22 IOC hash matching + string-indicator denylist tests
│   │   ├── binary.rs             # 18 binary format detection tests
│   │   ├── unpack.rs             # 7 archive extraction tests
│   │   ├── vba.rs                # 22 VBA macro detection tests
│   │   ├── pdf.rs                # 19 PDF detection tests
│   │   ├── archive_heuristic.rs  # 8 archive anomaly tests
│   │   ├── binary_heuristic.rs   # 5 PE/ELF structural tests
│   │   ├── llm.rs                # 11 LLM analyzer tests
│   │   ├── model_dist.rs         # 9 verified model distribution tests
│   │   ├── sandbox.rs            # 25 sandbox analyzer tests
│   │   └── mod.rs                # 30 pipeline orchestration + engine parse tests
│   ├── acl.rs                   # 20 ACL + constant-time compare tests
│   ├── rbac.rs                  # 17 role and permission tests
│   ├── tenant.rs                # 17 tenant isolation tests
│   ├── config/mod.rs             # 44 config loading tests
│   ├── cache/mod.rs              # 13 multi-level cache tests
│   ├── util/
│   │   ├── logger.rs            # 6 logging tests
│   │   ├── metrics.rs           # 4 metrics tests
│   │   ├── audit.rs             # 3 audit event tests
│   │   ├── lifecycle.rs         # 11 lifecycle / rolling upgrade tests
│   │   ├── siem.rs              # 12 SIEM export tests
│   │   └── slo.rs               # 12 SLO alerting tests
│   ├── report/
│   │   ├── collector.rs          # 7 report collector tests
│   │   └── mod.rs                # 4 report schema tests
│   └── server/
│       ├── http.rs               # 53 HTTP API tests
│       ├── icap.rs               # 15 ICAP protocol tests
│       └── tasks.rs              # 11 async task registry + callback validation tests
│
└── tests/                        # Integration tests
    ├── test_parser.rs            # 34 end-to-end pipeline tests
    ├── test_rules.rs             # 15 rule engine integration tests
    ├── test_robustness.rs        # 7 fuzz-style no-panic robustness tests
    ├── test_corpus_regression.rs # 11 corpus regression + FP baseline tests
    ├── test_example_config.rs    # 7 shipped-example-config tests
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

**Current totals: 1011 tests passing / 0 failed** (lib + integration,
`--all-features`, 2026-12-27 main). This is the number the README's
Measured Results table carries; per-file counts below stay for navigation.
Batch history moved to the appendix at the end of this file.

> 31 tests were added after that run (feedback persistence switch ×4 in
> `http.rs`, label/engine parse round-trips ×4, config switch ×1, an
> `#[ignore]` database round-trip in `report/store.rs` gated on
> `ZEPHYRSCAN_TEST_DB_URL`, declared-encoding exemption ×4 in
> `heuristic.rs`, drift-decoupling ×2 in `analyzer.rs`, LLM injection
> defence ×5 in `llm.rs`, plus one updated `test_parser` expectation for the
> declared-encoding semantics). The full suite — including all of these —
> was **executed 2026-12-26** as part of the coverage-baseline measurement
> (`cargo llvm-cov`, aarch64-apple-darwin): **626 unit + 103 integration
> passing, 0 failed, 77.07% line coverage** (CI floor: 75%).

Nothing is pending execution except the `#[ignore]`d database round-trip,
which requires a live PostgreSQL/MySQL via `ZEPHYRSCAN_TEST_DB_URL`.

**R1–R8 fix batch (executed 2026-12-26, same llvm-cov toolchain): 756 tests
passing, 0 failed**; **O1–O6 optimisation batch (executed 2026-12-26): 705
tests passing, 0 failed**, corpus gate after the view-detection change:
88.0% / 0.00% FP, PASS. across all suites — including the new tenant-deep-path,
async-channel isolation, rule-distribution signed-scope, ICAP fail-closed
streaming, fail-closed escalation, fusion dedup + cache generation, metrics/SLO
accounting and multi-section encapsulation coverage. The scaled corpus gate
re-ran after the fusion change (its mandated regression): 88.0% detection /
0.00% FP, PASS.

| Suite | Count | Result |
|---|---|---|
| Unit (lib) | 857 | pass |
| `tests/test_parser.rs` | 34 | pass |
| `tests/test_rules.rs` | 15 | pass |
| `tests/test_cdr.rs` | 8 | pass |
| `tests/test_robustness.rs` | 7 | pass |
| `tests/test_corpus_regression.rs` | 11 | pass |
| `tests/test_example_config.rs` | 8 | pass |
| `tests/test_tls.rs` | 9 | pass |
| `tests/test_config_reload.rs` | 12 | pass |
| `tests/property_invariants.rs` | 4 | pass |

**857 unit + 108 integration = 965 passing, 0 failed** (executed 2026-12-28,
`cargo test -j1 -- --test-threads=4`, and the unit suite also at
`--test-threads=8` to prove the shared-state tests are isolated). `cargo fmt
--check` clean and `cargo clippy --all-targets --all-features` clean under
`RUSTFLAGS="-D warnings"`, which is the command CI runs.

The 2026-12-24 run covered everything written since the previous run, in
batches: rule distribution (24 in `rule_dist.rs`), lifecycle and the shutdown
grace clock (11 in `lifecycle.rs`), config validation and missing includes (40
in `config/mod.rs`), the rolling-upgrade HTTP probes (53 in `http.rs`), the
corpus regression gate (11), the example-configuration sentinels (7), and
inbound TLS — 19 unit tests in `server/tls.rs` plus 9 end-to-end tests in
`tests/test_tls.rs`. No test was flaky across consecutive runs, despite several
modules touching process-global state — each such test uses a local instance
where one exists.

Inbound TLS is the only feature in this repository whose tests open real
listening sockets. They bind `127.0.0.1:0` so they never collide, and each
mint its own throwaway certificate authority in a temp directory, so they are
independent of the machine and of each other.

**One assertion was faulty and was corrected during this run.**
`pipeline::rule_dist::tests::tampered_file_is_rejected` rewrote a rule file
with content of a *different length* and then asserted `DigestMismatch`. The
implementation checks size before hashing — deliberately, as a cheap first check
— so it correctly returned `SizeMismatch`. The implementation was right and the
expectation was wrong.

The fix made the test stronger rather than merely correct: the tamper fixture now
replaces a single character (`needle` → `needlX`), preserving the length exactly,
so the size check passes and the digest check is genuinely exercised. A
same-length edit is what a targeted tamper actually looks like, and this now
proves the digest is being verified rather than the file merely being checked for
truncation. A separate test, `truncated_file_is_rejected_by_the_size_check`,
covers the length-changing case and its distinct `SizeMismatch` reason.

This is the second assertion found wrong by executing the suite rather than by
reading it; the first was `util::siem::tests::syslog_sd_escaping_prevents_injection`,
which expected `[` to be escaped inside a syslog PARAM-VALUE when RFC 5424 §6.3.3
only requires `"`, `\` and `]` there. Both implementations were correct. This is
the concrete cost of write-but-not-run, and it is why the policy below requires
the suite to be executed before a result is ever reported as passing.

**Defects found by running the binary rather than the tests.** Starting the
server against the example config and watching its log found a shutdown bug the
unit tests could not see: the grace period was applied by wrapping `axum::serve`
in `tokio::time::timeout(grace + drain_delay, …)`, whose timer is armed on first
poll — i.e. at *process start*. Any process alive longer than
`shutdown_grace_ms + shutdown_drain_delay_ms` therefore hit the expiry branch on a
perfectly ordinary shutdown, logged "HTTP grace period expired; exiting with
requests still in flight" with `in_flight: 0`, and had its real drain running
under an already-expired timer. In production that is every deployment, since
the defaults are 30 s + 5 s and real processes run for days. The observed run
confirmed the arithmetic exactly: ready at `01:42:21.317`, expiry logged at
`01:42:56.322` — 35.004 s later.

Fixed by arming the grace timer when the drain begins (`Lifecycle::wait_for_drain`)
and by reporting the real `abandoned` count, logging at `info` when nothing was in
flight. The three `wait_for_drain` tests above include the regression guard
(`wait_for_drain_does_not_resolve_while_serving`). Both expiry branches and the
long-uptime path were additionally exercised out-of-tree against a faithful model
of the shutdown sequence, since this environment cannot deliver a graceful
SIGTERM to a child process.

A second defect was found the same way, while adding the CI performance job:
**`include` entries naming files that do not exist were silently ignored.**
`Settings::load` registers each include with `required(false)`, so a missing file
is not an error — correct for an optional override — but the `config` crate
ignores it entirely, and the whole section falls back to built-in defaults with
nothing anywhere to say so. A misspelled `acl.toml`, or a ConfigMap volume that
failed to mount, silently disables access control while the process starts
cleanly and logs `ready`. Confirmed by running the binary against a config whose
includes were all absent: no warning of any kind, `zephyr-scan ready`.

It cannot simply be `tracing::warn!` inside `Settings::load`, because loading
the config is what tells the process where to log — `logger::init` runs
afterwards, so anything logged during load is discarded. (An intermediate attempt
that initialised logging twice was worse: `logger::init` uses `try_init` and
discards the error, so the first call wins and the configured `[logging]` section
would have been ignored — verified by checking that `output = "file"` still
produces a file and leaves stdout empty.) The fix is `Settings::missing_includes`,
which reports the absent entries so `main` can warn *after* logging is up.
Confirmed: the warnings now appear, correctly including for `conf/scan.toml` on a
fresh checkout where only the `.example` files exist.

**A third defect, and the most serious of the three.** Acting on the open question
about `conf/zephyrscan.toml.example`'s `include` list led to measuring rather than
reasoning, and the measurement found something worse than the question itself.

First, the measurement: resolving `Settings` from the documented start command
versus a config that really includes every `conf/*.toml.example` gives **zero
differing settings**. The example files contain exactly the built-in defaults, so
the `include` question had no behavioural consequence at all — only eleven
misleading warnings on a fresh clone. That is why the list now ships empty.

Second, the reason the example files looked correct is the same reason a bug in
one of them was invisible. `conf/acl.toml.example` was written as:

```toml
[acl]
acl.enabled = false
acl.allow_ips = []
```

Keys prefixed with their own table name *inside* that table resolve to
`acl.acl.enabled` — a path nothing reads. Serde ignores unknown keys, so there
was no error and no warning. Verified by following the example exactly and
setting `enabled = true`, `allow_ips`, `api_key`: the resolved configuration was
`acl.enabled = false`, `acl.allow_ips = []`, `acl.api_key = ""`. **An operator who
followed the shipped example got access control silently switched off**, and the
process started cleanly and reported ready. In a fail-closed engine that is the
precise failure the first invariant exists to prevent, in a file whose entire
purpose is to be copied into production.

It hid because every example value equals its default: a misspelled key is
ignored, the field falls back to the default, and the default is the value
written in the file. "Read my setting" and "ignored my setting and defaulted to
the same thing" are indistinguishable unless the value is changed.

`conf/acl.toml.example` is corrected, and `tests/test_example_config.rs` now makes
the class of defect impossible to reintroduce: every key in every shipped example
file is replaced with a non-default sentinel and the exact resolved path is
compared against the default. Verified by fault injection — restoring the old
`acl.` prefixes makes the test fail with
`acl.toml.example: keys silently ignored: acl.acl.enabled (written as true), …`,
naming each wrong path.

**Turning detection on by default, and the measurement that justified it.**
`ioc_enabled` and `decode_enabled` were flipped from `false` to `true`. They had
been off while the corpus and the code both shipped: `zephyr-scan-signatures/hashes`
holds about 3,000 digests and `ioc_dir` already pointed at it, and the decode
layer was implemented and tested — so the default configuration carried detection
assets it never consulted and was bypassable by a single base64 pass.

Enabling detection in a fail-closed gateway is only acceptable if it does not
raise the false-positive rate, because there a false positive blocks legitimate
traffic instead of logging. That was measured before the change, not after:

| Configuration | Corpus detection | Corpus FP | New FP on benign battery |
|---|---|---|---|
| previous defaults | 7/7 | 0/4 | — |
| `ioc_enabled` | 7/7 | 0/4 | 0 |
| `decode_enabled` | 7/7 | 0/4 | 0 |
| both | 7/7 | 0/4 | 0 |

The benign battery is base64 of plain text, base64 of JSON, a URL-encoded query,
a hex digest, a long base64 attachment, clinical XML and an HL7 message. The one
already-`Suspicious` result in it comes from the existing entropy heuristic and
was unchanged by the new layers.

`enabling_ioc_and_decode_adds_no_false_positives` keeps that true, and was itself
validated by fault injection — twice, because the first two attempts used the
wrong lever and passed when they should have failed:

- Lowering `decode_min_run` to 1 changed nothing, since every encoded run in the
  battery is already longer than 16. Wrong lever, guard not exercised.
- Adding base64 of `<script>alert(1)</script>` also did not trip it, because that
  content is already flagged `Suspicious` by the entropy heuristic *without* the
  decode layer, so it is not a *new* false positive. The guard's condition is
  correct; the injection was wrong.

The injection that does exercise it is a URL-encoded script: clean without the
decode layer, `Malicious` with it (`decoder.active.script_tag`). Adding that to
the battery makes the guard fail with a message naming the sample and the rule,
which is the proof that it works.

**A fourth defect, found while working the detection-capability gap.** The
repository ships a 370-byte *placeholder* ONNX model, and `models/README.md`
tells users to generate it. The README states plainly that it is "not a
classifier" — it computes `sigmoid(mean(input_ids) / 1000)` — but the engine had
no way to tell a placeholder from a trained model. Measured behaviour with
`scan.ai_enabled = true`:

| Payload | With the placeholder loaded | With no model |
|---|---|---|
| `<patient><name>ok</name></patient>` | **Malicious, score 1.000, action Block** | Clean, Allow |
| ordinary clinical text | **Malicious, score 1.000, action Block** | Clean, Allow |

So a documented, supported setting plus a model the documentation tells you to
generate produced a gateway that blocked all legitimate traffic, with no warning
at runtime. `ai_enabled` defaults to `false`, which is why nobody had hit it.

`Analyzer::load` now refuses any model below `analyzer::MIN_MODEL_BYTES` (1024).
The bound is derived rather than chosen: the documented contract is input
`[batch, 512]` int64 to output `[batch, 1]` f32, and the smallest possible such
model needs one f32 weight per input feature — 2048 bytes — before any graph
overhead, so nothing genuine can fall below the floor while the 370-byte
placeholder is excluded. Measured after the change, the same benign payloads give
Suspicious / Monitor via the existing `ai.model_missing` degradation — visible,
and traffic still flowing. `ai_fast_mode = true` is unaffected and still returns
Clean / Allow.

Two clippy findings came out of writing these tests and both were real: an
`unwrap_err()` that could not compile because `Analyzer` is not `Debug` (it owns
an ONNX session), and two `assert!` calls on constant expressions, which are
always true at runtime. The latter became compile-time `const _ = assert!(…)`
assertions, so the bound now fails the build rather than a test.

## Test Coverage

### Unit Tests

| Module | Tests | Coverage |
|---|---|---|
| `precheck.rs` | 19 | Size limit, type sniffing, bomb guard, master switch, type allowlist, timeout budget, error policy, format detection |
| `parser.rs` | 18 | XML/HL7/JSON parsing, field extraction, depth limit, node limit, entity detection |
| `rules.rs` | 23 | YARA loading, built-in fallback, case-insensitive, EICAR, hot reload, scan timeout, versioning, rollback/redo |
| `rule_dist.rs` | 26 | Bundle verification, same-length tamper rejected by the digest check, truncated file rejected by the size check, signature refusal under a wrong key, unsigned bundle refused when a key is configured, require-signature without key, missing manifest and missing listed file, empty bundle, unsupported schema, file-count and byte limits, path-traversal rejection on manifest names and archive members, downgrade refusal, HMAC-SHA256 against the RFC 4231 vector incl. long keys, order-independent signing payload, publish/verify round trip, off-by-default switch, empty-directory boundary, digest stability |
| `decode.rs` | 20 | base64/hex/url decode, plain-text no-op, min-run false-positive guard, switch off, empty input, layer cap, volume cap, base64 encode/decode round-trip and padding |
| `mime.rs` | 4 | MIME multipart expansion (P2-2): base64 part with filename, quoted-printable part, non-MIME extracts nothing, multipart content-type routes here |
| `verdict.rs` | 17 | Threshold scoring, critical force-block, probabilistic OR, shadow mode, exceptions, tiered action |
| `analyzer.rs` | 43 | ONNX loading, inference, multi-window tokenization, model-missing finding, threshold verdict, inference timeout degradation, drift decoupled from verdicts (drifted distribution never pollutes scan findings; drift metric rendered), observed-score drift correctness, unscored-scan boundary, **placeholder-model refusal**, refusal degrades instead of blocking benign traffic, exact size boundary, large invalid file not misreported as a placeholder, missing file not misreported as a placeholder, minimum-size bound derived from the model contract |
| `feedback.rs` | 6 | FP/FN feedback recording, label counters, empty summary well-formed, zero-limit boundary, label string round-trip, unknown label rejected |
| `cdr.rs` | 21 | Markup disarm (script, DOCTYPE/ENTITY, event handlers, js URLs, stylesheet PI), JSON round-trip, PDF offset-preserving neutralisation, ZIP/OOXML macro and malicious-entry dropping, benign input delivered unchanged, re-scan gate declining a surviving threat, switch off, oversized/empty/unsupported boundaries, byte-helper edges |
| `heuristic.rs` | 18 | Nesting depth, node count, entropy, field length, control chars, encoded content, switch control, declared-encoding exemption (HL7 ED `^Base64^`, JSON Attachment.data) incl. name-alone boundary and short-attachment boundary |
| `ioc.rs` | 22 | IOC hash blocklist loading, digest matching, unlisted payload, switch, empty input, digest lengths; **string-indicator loader denylist** (added 2026-12-29). **Positive (2)**: an ordinary malicious domain, IP and URL are accepted by the loader; an unusual but legitimate host such as `corp-microsoft.com` still loads while `payload.dll` and `evil.onion` are rejected on shape. **Negative (3)**: a well-shaped vendor domain (`microsoft.com`, `e673.dsce9.akamaiedge.net`, `cloudflarecdn.com`, `smtp-mail.outlook.com`, `api.twitter.com`, and a subdomain of one) is rejected despite its shape; reserved, private, loopback, CGNAT, multicast and public-resolver addresses are rejected; a URL whose *host* is denylisted is rejected even though the URL is well-formed. **Switch (1)**: with `ioc_enabled = false` the string layer matches nothing, so a denylist miss cannot block traffic either. **Boundary (1)**: empty, whitespace, single-label, non-IP, scheme-less and unknown-kind inputs are rejected without panicking. **End-to-end (1)**: a corpus file containing a mix of legitimate and denylisted entries loads only the legitimate ones, so a hand-edited `domains.txt` cannot produce a finding while a real indicator in the same file still matches |
| `binary.rs` | 18 | Binary format detection (PE/ELF/OLE/PDF/archives) |
| `unpack.rs` | 7 | ZIP/TAR/GZIP/7z extraction, entry limits, bomb guard; corrupt ZIP/GZIP assert the fail-closed Critical severity for undecidable containers (P0-4) |
| `vba.rs` | 22 | Office macro / VBA detection, MS-OVBA decompression, file-system API (dropper) detection incl. single-API false-positive guard and inclusive threshold; compressed-container scan is wall-clock bounded with a visible timeout finding (P1-3) |
| `pdf.rs` | 29 | PDF JS / embedded file detection, FlateDecode stream recovery, incremental updates |
| `archive_heuristic.rs` | 12 | 7z/RAR structural anomaly detection |
| `binary_heuristic.rs` | 5 | PE/ELF structural analysis, packing, suspicious imports |
| `llm.rs` | 11 | UTF-8-safe truncation at char boundaries, verdict parsing with and without a reason, analyzer construction from defaults, unknown-verdict rejection, prompt-injection tripwire (markers detected, benign text clean), delimiter neutralisation (payload cannot break out of the data block), reason cap + control-char stripping, untrusted-content contract appended in all prompt modes |
| `model_dist.rs` | 9 | Signed bundle verifies; tampered digest / wrong signature / unsigned / no-model / empty rejections; replay against the persisted watermark (incl. allow_downgrade switch); unloadable model rejected without touching the install dir; safe defaults |
| `sandbox.rs` | 30 | Pluggable sandbox analyzer, Cuckoo backend, poller, cache writeback; merged results recompute action/shadowed via `decide` + stage-error escalation (P0-1): malicious-from-cache blocks, shadow mode still records not enforces, sandbox failure escalates under fail-closed and only monitors when the operator opted out |
| `mod.rs` | 30 | Pipeline orchestration, unpack depth, entry path prefixing, clean does not block, error reporting, engine-name round-trip and unknown-value rejection (feedback persistence storage form) |
| `config/mod.rs` | 44 | Defaults, threshold validation, feedback-persistence switch representable, missing file fallback, include, precedence, AI engineering knob defaults and disabled values, CDR/SIEM/SLO/RBAC/tenancy/rules_dist off-by-default, SIEM address and SLO rate/window validation, tenant policy coherence, empty RBAC key rejection, rolling-upgrade defaults and zero values, rule-distribution interval/limit/URL validation, plain-http-without-signature rejection, require-signature-without-key rejection, disabled section not validated, missing-include detection (present/absent/mixed/no-path/malformed) |
| `acl.rs` | 25 | IP allow/deny lists, denylist precedence, API key checks, constant-time comparison incl. shared-prefix and length-mismatch cases; client-IP resolution (P0-2): XFF ignored without trusted proxies, ignored from an untrusted peer, right-most untrusted hop behind a trusted proxy, all-trusted chain falls back to the first hop, garbage/missing chain falls back to the peer |
| `rbac.rs` | 17 | Role/permission matrix per role, key authentication, unknown/missing key denial, disabled switch, anonymous least-privilege, key tenant binding, route→permission mapping, unknown-route fail-closed default |
| `tenant.rs` | 17 | Key/header/default resolution, untrusted header ignored, key binding beats header, disabled switch, malformed tenant id rejection, unknown tenant gets default policy, override application, base config not mutated, CDR cannot be widened, kill switch, threshold validation |
| `logger.rs` | 10 | Init idempotency, invalid level fallback, rotation filename, directory creation, gzip compression; time-based rotation actually fires (P0-8): Daily rotates across a period boundary, stays put within one period, Hourly uses the hour index, disabled never rotates |
| `metrics.rs` | 5 | Counter recording, Prometheus render, empty registry, latency buckets, TLS handshake-failure counter and its exposition line |
| `audit.rs` | 3 | Field mappers, event emission, empty-findings event |
| `util/audit_chain.rs` | 3 | Hash-chain append/verify round trip; mid-chain tampering breaks at the exact seq; empty chain verifies (as a chain — the endpoint's null-vs-true distinction is pinned in `ops.rs`) |
| `server/ops.rs` | 4 | `/api/v1/audit/verify` response shape via the shared `audit_verify_json` (P0-C): intact chain → `verified: true` / `state: intact`; empty chain → `verified: null` / `state: empty` (the P0-1 semantic — "never recorded" stays distinguishable from "recorded and intact"); tampered chain → `verified: false` / `state: tampered` / `break_at` at the edited link; the `recent` window is capped at 10 |
| `server/quarantine.rs` | 3 |
| `pipeline/policy.rs` | 12 | Policy DSL (P2): value_contains/length_above/node_count rules fire on matching documents; severity mapping falls back to Warn for unknown and missing values; non-matching rules, other fields and half-matching conjunctive conditions stay quiet (the false-positive direction); length threshold is strictly above; empty documents and clause-less conditions never fire; field names match the local name of a nested path; malformed policy file keeps previously loaded rules, an empty array legitimately clears them, a missing file is a no-op |
| `pipeline/mutation.rs` | 7 | Mutation probe (P2): full round-robin matrix over the five families for a text payload with escaped families named; benign payloads manufacture no blocks; binary (non-UTF-8) payloads are not probed at all; empty payload probes cleanly; variant count is capped at MAX_VARIANTS and zero is honoured |
| `server/alerts.rs` | 6 | Webhook alerts (P2): the gate opens only for subscribed verdicts and stays closed when disabled, URL-less or with an empty trigger list; default is off and set/current round-trip; firing on the disabled default is a no-op; end-to-end delivery against a real one-shot loopback HTTP server — the webhook arrives HMAC-signed with the configured key, carries scan metadata only (no payload bytes) |
| `server/diff.rs` | 4 | Scan diff endpoint (P2): benign vs detectably-malicious reports verdict_changed with per-side rule attribution and sizes; identical benign payloads report no change; invalid base64 on either side is 400; the COMBINED payload bound is a 413 |
| `server/deep_health.rs` | 4 | Deep health (P2): built-in rules with rules_enabled=true is an honest 503/degraded naming the fallback; disabling the rule layer is not a degradation (200/healthy, component still visible); report API without a store degrades naming report_store; disabled optional components are absent while the structural ones are always present | Quarantine store: store/list round trip through the real directory, disabled store returns Err without writing, total-size cap refuses new writes |
| `config/reload.rs` | 30 | Policy change reported by section, several sections at once, identical config reported as unchanged, listener address change reported as needing a restart, `merge` keeps the running listener/TLS/logging/reload settings and still takes the policy change, an ignored change stops being reported once merged, missing/malformed/incoherent config refused with the running config returned, refusal does not leak a configured value, redaction strips quoted values and leaves plain messages readable, disabled section not validated, enabled-and-watching needs a nonzero interval, signal-only ignores the interval, off by default, file watcher reports an edit once, watches a missing file without error, no config file is a no-op, restart-required list and reasons table agree, `plan` reports exactly the declared settings, reloadable settings have no restart reason; the audit section is startup-frozen (P0-A: a reloaded chain key never re-binds the live chain) |
| `lifecycle.rs` | 14 | Normal state transitions, ready cannot override a requested drain, drain idempotence, drain after stop is a no-op, stopped is terminal, in-flight guard counting, stable state identifiers, unknown stored state decodes safely, `wait_for_drain` resolves once draining, resolves immediately when already draining, and **stays pending while merely serving** (the regression guard for the shutdown grace clock). Plus config-reload signalling: a reload request increments the generation, `wait_for_reload` resolves once it advances, and stays pending when nothing has been requested |
| `siem.rs` | 12 | CEF/LEEF/syslog rendering, format selection, field-injection escaping on both CEF and syslog, severity mapping, disabled switch, severity floor, empty rule ids, missing sender no-op, metadata-only event shape |
| `slo.rs` | 12 | Nearest-rank percentile, latency/error-rate/block-rate breaches, healthy scan raises nothing, disabled switch, zero target disables an objective, min-samples boundary, window bounded, zero-capacity window clamped, cooldown suppression, stable alert ids |
| `cache/mod.rs` | 15 | Multi-level (L1/L2) lookup, hash verification, backfill, tenant-scoped key isolation and default-tenant compatibility; singleflight gates serialize per key while different keys stay independent (P1-6) |
| `cache/redis.rs` | 2 | TTL jitter stays within the ±10% band; zero TTL stays zero and a 1-second TTL never rounds to 0 (P1-6) |
| `collector.rs` | 7 | Report metadata extraction, max severity, engines, payload hash |
| `report/mod.rs` | 4 | `ScanRecord` serialization, new-field round-trip, missing-field rejection |
| `http.rs` (mod + tests.rs) | 85 | Health check, status query, scan endpoint, rule reload, concurrency limit, deadline, async task API, batch scan, OpenAPI, metrics, FP/FN feedback incl. switch off, limit clamping, feedback persistence without database 503 (submit + summary), persistence precedence under disabled switch, memory-mode acceptance, CDR endpoint paths, RBAC per-role allow/deny incl. rule mutation, unknown and missing key 401, RBAC-off switch, health stays open under RBAC and under require_tenant, tenant policy override changes action, other tenant unaffected, untrusted header ignored, disabled tenant 403, require_tenant, tenancy-off switch, key binding beats header, readiness decision across all four lifecycle states, require_rules gating, corpus reason precedence, /ready body/status consistency, /health stays 200 while not ready, /ready exempt from RBAC and require_tenant; peer-address ACL (P0-2): denied peer rejected with no XFF, allowed peer passes, spoofed XFF cannot satisfy an allowlist, trusted-proxy XFF honored, missing peer fails closed under ACL-on and passes with ACL-off; live-settings auth (P0-3): a revoked API key fails on the next request after a settings swap; ops-endpoint contracts (P2): rules sandbox fires on the matching sample only with severity-meta surfacing and the "warn" default, rejects 0/11-sample lists, reports invalid rules as 422 with detail, quarantine list answers its full shape when disabled, key generation returns unique `zeph_`-prefixed CSPRNG keys with role/tenant echo, lint degrades to the manifest shape, alerts status reports disabled defaults, config drift reports zero against the reference and names a changed field with both values, replay without a report store is a visible 503 |
| `icap.rs` | 28 | Protocol-level: OPTIONS, 204 no body, 403 res-hdr/res-body, 405, preview continue, malformed request, ISTag; fail-closed parsing (P0-5/P0-6): preview `ieof` answers directly without 100 Continue (terminating chunk and data-chunk forms), malformed chunk-size rejected rather than treated as end-of-stream, huge Encapsulated offset rejected before allocating, endless chunk-size line capped, null-body answers 204 and preserves keep-alive framing for the next request, missing Encapsulated rejected, connection closed mid-body never scans clean |
| `server/task_store.rs` | 8 | Memory is the default, well-formed and pipeline-generated ids pass the validator, malformed ids rejected (traversal shape, foreign namespace, control characters, glob metacharacters, over-length, and the inclusive 128 bound), stats counters independent, memory backend builds without a connection, **an unreachable Redis is an error and not a silent fallback**, **an unreachable Redis fails fast instead of hanging**, a silently dropped connection also fails fast |
| `server/tls.rs` | 19 | Off by default, disabled section ignores its own fields, enabled-without-cert and enabled-without-key rejected, cert and key must differ, empty `client_ca_path` rejected rather than read as "mTLS off", zero handshake timeout means unbounded, mode summary names the CA without leaking material, missing certificate names the path, empty/non-PEM certificate rejected distinctly, empty CA bundle named explicitly; and against real `rcgen` certificates: a valid pair loads and reports its chain length, a client CA turns on mTLS, a mismatched key is refused, a certificate file used as the key is reported as a missing key, disabled TLS never touches the files, `require_tls13` still loads, a full chain reports every certificate |
| `tasks.rs` | 24 | Task lifecycle: register/complete, failure, unknown task, running status, tenant-scoped lookup, callback URL validation (allowlist pass, non-allowlist/credentials/suffix-confusion refuse, infrastructure IP literals refuse, empty allowlist refuses all), CSPRNG task ids, callbacks-off defaults. Plus shared-backend behaviour via a mock: **a task is visible from another replica**, an update is visible from another replica, **tenancy is enforced across replicas**, a local hit does not query the backend, the store reports whether it is shared, a failed backend write is counted and the local copy survives, a failed backend read is counted separately from a genuine miss, a malformed id never reaches the backend, with no backend the store is purely local, the default config is process-local, zero and unbounded retention refused, key prefix derivation |
| `server/ratelimit.rs` | 5 | Per-IP token bucket (P1-1): within-limit allows, over-limit refuses, zero disables, buckets are per-IP, refill over time |

### Integration Tests

| File | Tests | Coverage |
|---|---|---|
| `test_parser.rs` | 34 | End-to-end pipeline, test sample validation, heuristic analysis, precheck enhancements, decode layer, IOC matching |
| `test_rules.rs` | 15 | Rule matching, verdict fusion, threshold configuration; escalation uses distinct rule ids and repeated views of one rule stay Suspicious (aligned with the R6 view-dedup in the lib tests) |
| `test_robustness.rs` | 7 | Fuzz-style no-panic baseline: random bytes, malformed docs/binaries, encoded payloads, large/empty input, stages off |
| `test_cdr.rs` | 8 | CDR end to end through the public API: scripted XML disarmed and re-verified clean, XXE DTD removed, VBA project stripped from OOXML, benign document delivered unchanged, surviving threat declined by the re-scan gate, disabled switch delivers nothing, unsupported format declined, empty/oversized boundaries |
| `test_example_config.rs` | 8 | Every key declared in every shipped `conf/*.toml.example` actually takes effect (each value replaced by a non-default sentinel and the resolved path compared against the default); the main example loads on its own; it declares no missing includes; every split example file loads individually; the ACL example really enables access control when followed; the include mechanism still works when used; no config file yields defaults and reports nothing missing; every Settings section except `server` ships a dedicated example file (P1-D guard — a section operators cannot discover from `conf/` fails here) |
| `test_config_reload.rs` | 11 | Live config reload end to end: a reloaded detection policy changes the next request's verdict through the real router with no restart; the settings accessor sees the replacement; a malformed file leaves the running policy untouched; an incoherent threshold pair is refused at runtime; a snapshot is always one whole configuration across interleaved swaps; reload is off by default and `/api/v1/status` says so; applied and rejected reloads are reported as separate counters; a restart-required change is named and not applied; reloading an unchanged file reports no change; an empty file reloads to defaults; the watcher sees edits to *included* files |
| `test_tls.rs` | 9 | Inbound TLS end to end over a real socket against the real router: a TLS client gets a real HTTP response; under mTLS a client with a certificate from the configured CA is accepted; a client that does not trust the CA is refused; **an mTLS listener refuses a client presenting no certificate**; **an mTLS listener refuses a valid certificate signed by an untrusted CA**; a plaintext client gets no plaintext 200 from the TLS port; the plaintext listener still works with TLS off (the shipped default); a silent client is dropped when the handshake bound expires and increments `zephyrscan_tls_handshake_failures_total`; mTLS with TLS 1.3 required still serves a conforming client |
| `test_cache_backends.rs` | 5 | Real-backend round-trips (P1-7), skipped without `ZEPHYRSCAN_TEST_REDIS_URL`/`ZEPHYRSCAN_TEST_DB_URL` and run in CI against redis+postgres service containers: Redis set/get, custom-table relational round-trip (P0-7 regression), TTL expiry invisibility (P1-5), singleflight over a real manager, report tenant scoping (P1-4) |
| `test_corpus_regression.rs` | 11 | Corpus walked from disk rather than a hard-coded list, so a new fixture is asserted automatically; every malicious sample blocks; detection pinned at 100% with the corpus size pinned; every malicious sample produces an attributable finding; no clean sample is flagged (FP floor zero) with the corpus size pinned; both floors asserted together; disabling rules must not increase detection; empty-payload boundary; **the shipped defaults add no false positives on a battery of realistic benign content**; an encoded threat is caught by default; turning decode off loses that detection |
| `test_signature_corpus.rs` | 22 | The external `zephyr-scan-signatures` checkout, asserted through the engine's own loaders and skipped with a named reason when the checkout is absent or too small. **Positive (5)**: every shipped digest is a well-formed MD5/SHA-1/SHA-256 (the loader silently drops malformed lines, so without this a corpus could report a large count and match nothing); the IOC loader's count equals the count on disk; a listed payload yields exactly one Critical `ioc.hash_match` finding; the imported YARA tier compiles and exceeds its rule floor; the corpus is at least the documented 200,000 digests so a silent truncation of the blocklist is caught. **Negative (6)**: benign HL7/XML/JSON/text payloads are not flagged; malformed digests are rejected; no corpus file contains duplicate digests; **no digest of trivial content appears in the corpus** (the first import shipped 71, including `md5("0")` and `md5("443")` — a file containing only `443` would have been blocked as Critical); **trivial payloads are not flagged by the matcher**, exercised end to end; **the imported rules do not fire on ordinary benign content** (the upstream Yara-Rules categorisation directories produced 2,403 matches on 204 benign binaries) and the named categorisation rules are provably absent from disk. **Switch (3)**: `ioc_enabled = false` disables matching entirely; the imported third-party tier is off by default and observe mode is on; observe mode caps an imported rule's Critical severity. **Boundary (6)**: empty payload; missing corpus directory preserves the loaded blocklist rather than clearing it; empty corpus directory likewise; a 50,001-entry corpus whose control digest sits on the last line is still found; an 8 MiB payload is digested and matched correctly; **and two string-indicator guards added 2026-12-29** — no indicator in the corpus names vendor, CDN or reserved infrastructure (verified end to end before the fix: a document containing `e673.dsce9.akamaiedge.net`, an Akamai CDN edge hostname, came back `Malicious / Block`), and every domain indicator ends in a label that has actually been delegated to IANA. Both assert the corpus FILE; the loader's own denylist in `pipeline::ioc` rejects such entries at load time, so a hand-edited corpus is caught twice |

## Property Tests

`tests/property_invariants.rs` states the non-negotiable invariants over
arbitrary inputs (direction B1), so an implementation drift fails without
anyone thinking to test the new boundary:

| Property | Invariant | Cases |
|---|---|---|
| `prop_stage_error_always_escalates` | Any finding set containing a stage-error id escalates to Error/Block under the default policy | 256 |
| `prop_merge_freezes_every_restart_required_field` | For ANY current/candidate pair, every restart-required setting in the merged config equals the running one — reload never half-applies | 128 |
| `prop_parser_respects_node_and_depth_limits` | Arbitrarily nested/large XML never exceeds `MAX_NODES`/`MAX_DEPTH` | 128 |
| `prop_finding_messages_never_quote_payload` | No finding message quotes a marker carried by an arbitrary binary payload | 64 |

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

## Verify a new test can actually fail

A test that has never been seen to fail is not evidence. For every guard added
to this project, the behaviour it protects has been deliberately broken and the
test confirmed to catch it. Recent examples, and what each injection proved:

| Guard | Fault injected | Result |
|---|---|---|
| `test_example_config::every_example_config_key_takes_effect` | `acl.enabled = false` nested inside `[acl]` — the original shipped bug | Failed: `keys silently ignored: acl.acl.enabled` |
| Same test, `tls.toml.example` | `tls.enabled = false` nested inside `[tls]` | Failed: `keys silently ignored: tls.tls.enabled` |
| `test_tls::an_mtls_listener_refuses_a_client_with_no_certificate` | Added `.allow_unauthenticated()` to the client-cert verifier — "mTLS" that verifies a certificate only if offered | Failed immediately |
| `test_tls::a_silent_client_is_dropped_when_the_handshake_times_out` | Removed the handshake bound | Failed after 5s instead of ~0.3s |
| TLS startup must not degrade to plaintext | Deleted the `return Err(...)` in `main.rs` | **Did not compile** — the fallback cannot be written without breaking the types |
| `test_config_reload::a_reloaded_policy_applies_to_the_next_request` | Made `AppState::replace_settings` discard its argument — "reload applied" with nothing changed | Failed on two tests |
| `test_config_reload::a_deleted_config_file_does_not_reset_policy_to_defaults` | Removed the missing-config guard in `reload::attempt` | Failed: `got Applied { changed: ["scan", "acl"] }` — the silent policy reset it exists to prevent |
| `config::reload::redaction_strips_quoted_values` | Restored the original redaction loop | **Hung rather than failed** — the loop never terminated. Exit 124 under a 25s timeout |
| `test_corpus_regression::enabling_ioc_and_decode_adds_no_false_positives` | Lowered `decode_min_run` to 1 | **Passed** — the injection was wrong, every run in the battery already exceeded the threshold |
| Same test | base64-encoded a script tag | **Passed** — already flagged by the entropy heuristic, so not a *new* false positive |
| Same test | URL-encoded a script tag | Failed: benign sample reported `Malicious` via `decoder.active.script_tag` |

The last three are the reason this practice matters. Two of my own attempts to
break that test passed, and had I taken the green run at face value I would have
shipped a guard I believed in and had never exercised.

When an injection does not produce a failure, the conclusion is **not** "the test
is robust" — it is either that the test is weak, or that the fault you injected
was not the fault you thought. Establish which before moving on.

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
