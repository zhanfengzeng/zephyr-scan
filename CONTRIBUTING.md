# Contributing to ZephyrScan

Thanks for the interest. This is a security component: the bar for
correctness is "would I route production mail through this?", and the
process below exists to keep that bar cheap to meet.

## Setup

```bash
git clone <this repo>
git clone git@github.com:zhanfengzeng/zephyr-scan-signatures.git   # optional: full YARA set
cargo build
cargo test
```

Rust toolchain: stable, MSRV 1.80. The engine runs (and its tests pass)
without any external services — Redis/Postgres are optional integrations.

## The non-negotiable invariants

Before anything else, read `AGENTS.md` → *Non-Negotiable Invariants*:
fail-closed, no payload bytes in logs, non-validating parser, resource
limits, TLS-fails-closed, reload-never-half-applies. A PR that weakens any
of these will not merge, whatever else it improves.

## What every change needs

1. **Four test categories** for new behaviour (see `docs/testing.md`):
   positive, negative (no false positives), switch-off, boundary (empty /
   oversized / malformed input). Integration tests go through
   `pipeline::run` — the same entry the server uses.
2. **Docs updated in the same change**: `docs/testing.md` test counts, and
   whichever of `docs/api.md` / `docs/architecture.md` /
   `conf/*.toml.example` your change touches.
3. **Gates**: `cargo fmt --all -- --check` and
   `cargo clippy --all-targets --all-features` must pass. If your change
   affects verdicts or fusion, expect the corpus and benchmark gates
   (`scripts/evaluate_corpus.py --gate`, `scripts/benchmark.py --gate`,
   CI-enforced) to be re-run — a detection improvement that regresses the
   false-positive floor is not an improvement.

## Claims discipline

Numbers in README/docs carry their configuration, corpus size and
reproduction command. Don't add an absolute claim ("never", "always",
"all") that the default configuration does not exercise — that contract is
enforced socially here and by the release checklist.

## Commits

Conventional Commits (`feat(scope): ...`, `fix(scope): ...`), subject in
English, imperative mood. Keep commits bisectable: each one builds and its
tests pass.

## Reporting detections that fail

A malicious sample that scans clean, or a benign document that gets
blocked, is a bug of the highest kind — open an issue with the sample (or
a minimized version), the verdict, the findings list and the engine
version from `/api/v1/status`. For security-sensitive reports see
`SECURITY.md` instead of a public issue.
