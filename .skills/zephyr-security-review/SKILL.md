---
name: zephyr-security-review
description: Review changes to ZephyrScan for security regressions. Use when reviewing a diff, auditing a new pipeline stage, checking that fail-closed behaviour is preserved, or verifying that logging does not leak payload content.
version: 1.0.0
---

# Security Review Checklist for ZephyrScan

ZephyrScan is itself a security control. A regression here silently disables protection for everything behind it. Review with that in mind.

## 1. Fail-closed preserved

The single most important property. Check every error path.

- [ ] Does a new stage return `Result` rather than swallowing errors?
- [ ] On error, does the pipeline produce `Verdict::Error` (which blocks)?
- [ ] Does `ScanReport::is_blocking()` still return `true` for anything not explicitly `Clean`?
- [ ] Does a cache failure degrade to a fresh scan, not to a cached answer?
- [ ] Does a missing/failed AI model produce a `warn` finding, not a silent pass?
- [ ] Does rule hot-reload failure preserve the old engine unchanged?

**Red flag:** any `unwrap_or_default()`, `unwrap_or(false)`, or `Ok(default)` on a path that decides whether to block.

## 2. No payload content in logs

Payloads carry sensitive data. Check every `tracing::` call and every `Finding::message`.

- [ ] No `body`, `payload`, `content`, or `text` fields in log events
- [ ] No `Debug` formatting of `ScanRequest` or `Bytes` into logs
- [ ] Error messages that get logged do not embed payload bytes
- [ ] `Finding::message` describes the *construct*, not the *content*

**Red flag:** `tracing::info!(body = ?req.body, ...)` or `format!("failed to parse: {text}")`.

## 3. No payload content in reporting

Reporting records metadata only.

- [ ] `ScanRecord` contains no payload bytes
- [ ] `rule_ids` contains only rule identifiers, not content
- [ ] `body_size` is a number, not the body itself

## 4. Resource ceilings intact

- [ ] `scan.max_body_bytes` still enforced before parsing
- [ ] `MAX_NODES` and `MAX_DEPTH` still enforced in the parser
- [ ] New loops over payload bytes are bounded
- [ ] No unbounded allocation derived from attacker-controlled lengths
- [ ] Streaming window size has a reasonable default and cap

**Red flag:** `vec![0u8; attacker_supplied_length]` without a cap.

## 5. Parser stays non-validating

- [ ] No external entity resolution
- [ ] No remote schema fetching
- [ ] No network calls from the parser
- [ ] Constructs requiring either become `Finding`s instead

## 6. Verdict logic

- [ ] A single `critical` still forces `malicious`
- [ ] `suspect_threshold <= block_threshold` still validated on config load
- [ ] Score normalization still clamps to `0.0..=1.0`
- [ ] New severities are handled in `fuse()` — the match must be exhaustive

## 7. Rule changes

- [ ] New `critical` rules have no benign interpretation in valid documents
- [ ] Each new rule has both a positive and a negative test
- [ ] Rule ids are stable — renaming breaks API consumers

## 8. Dependencies

- [ ] No new dependency without justification
- [ ] `cargo clippy --all-targets --all-features` is clean
- [ ] No `unsafe` without a comment explaining the invariant

## 9. Tests

- [ ] New behaviour has a test (positive + negative + switch + boundary)
- [ ] Security-relevant changes have a test that would fail if the property regressed
- [ ] New test samples added to `tests/test_samples/`
- [ ] `docs/testing.md` updated (test counts, coverage)
- [ ] `cargo test` passes

## Quick verification

```bash
export PATH="/c/Users/admin/.cargo/bin:$PATH"
cargo fmt --all -- --check
cargo clippy --all-targets --all-features
cargo test
```

Then smoke-test the fail-closed path:

```bash
./target/debug/zephyr-scan.exe --config conf/zephyrscan.toml.example &
curl -sS -X POST http://localhost:8080/api/v1/scan \
  -H 'Content-Type: application/xml' \
  --data-binary @tests/test_samples/malicious/xxe_passwd.xml
# expect: "verdict":"error"  (pre-check rejected, fail-closed)
```
