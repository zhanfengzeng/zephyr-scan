---
name: zephyr-dev
description: Build, test, lint, and run the ZephyrScan Rust project. Use when compiling, running tests, fixing clippy warnings, formatting code, starting the server locally, or troubleshooting the Rust toolchain on this machine.
version: 2.0.0
---

# ZephyrScan Development Workflow

## Toolchain setup (required every shell)

Rust is **not** on the default PATH on this machine. Prefix every cargo command:

```bash
export PATH="/c/Users/admin/.cargo/bin:$PATH"
```

`$USERPROFILE` expands to the Windows-style `C:\Users\admin`, which bash does not resolve in `PATH`. Always use the POSIX form above.

Toolchain: `stable-x86_64-pc-windows-msvc` (rustc 1.100.1), with clippy and rustfmt.
VS Build Tools 2022 17.14 provides the MSVC linker.

## Common commands

```bash
export PATH="/c/Users/admin/.cargo/bin:$PATH"

cargo build                    # debug build
cargo build --release          # release build
cargo test                     # all tests (unit + integration)
cargo test test_parser         # one integration test file
cargo clippy --all-targets --all-features   # lint — must be clean
cargo fmt --all                # format
cargo fmt --all -- --check     # verify formatting (CI does this)
```

## Before committing

All three must pass — CI runs them with `RUSTFLAGS: -D warnings`:

```bash
cargo fmt --all -- --check     # format check (equivalent to Prettier)
cargo clippy --all-targets --all-features   # lint (equivalent to ESLint)
cargo test                     # tests
```

### Rust toolchain vs Node.js

| Rust | Node.js | Purpose |
|---|---|---|
| `cargo clippy` | ESLint | Static analysis, code quality |
| `cargo fmt` | Prettier | Code formatting |
| `cargo check` | TypeScript `tsc --noEmit` | Type checking (no output) |
| `cargo test` | Jest / Mocha | Unit tests |
| `cargo build` | webpack / vite | Build |
| `cargo doc` | TypeDoc | Documentation generation |

**`cargo clippy` is Rust's ESLint** — checks code quality, potential bugs, and non-idiomatic code. `--all-targets` includes test code; `--all-features` includes all feature combinations. `RUSTFLAGS: -D warnings` treats warnings as errors.

## Running locally

```bash
cargo build
# Copy config files (first time)
cp conf/zephyrscan.toml.example conf/zephyrscan.toml
cp conf/*.toml.example conf/  # then rename to remove .example

./target/debug/zephyr-scan.exe --config conf/zephyrscan.toml
```

### Scan test

```bash
curl -sS http://localhost:8080/health
curl -sS http://localhost:8080/api/v1/status
curl -sS -X POST http://localhost:8080/api/v1/scan \
  -H 'Content-Type: application/xml' \
  --data-binary @tests/test_samples/clean/cda_summary.xml
```

### ICAP test

```python
import socket
s = socket.create_connection(('127.0.0.1', 1344), timeout=5)
s.sendall(b'OPTIONS icap://localhost/respmod ICAP/1.0\r\nHost: localhost\r\n\r\n')
print(s.recv(4096).decode())
```

### Report test

```bash
# CLI reporting
./target/debug/zephyr-scan.exe report
./target/debug/zephyr-scan.exe report --recent 50
./target/debug/zephyr-scan.exe report --json

# HTTP reporting (requires report.api_enabled = true)
curl http://localhost:8080/api/v1/report/summary
curl http://localhost:8080/api/v1/report/recent?limit=20
```

### Rule import

```bash
python scripts/import_rules.py https://github.com/Yara-Rules/rules
curl -X POST http://localhost:8080/api/v1/rules/reload
```

## Environment constraints

- **No administrator rights.** Installs needing elevation require the user to approve a UAC prompt. Prefer user-scoped installs.
- **Git credential helper is broken.** Every `git push` prints
  `git-credential-manager.exe: No such file or directory`. The push still
  succeeds — this is cosmetic, not a failure.
- **Docker is not installed.** The Dockerfile and docker-compose.yml exist but
  cannot be built or run locally.

## Test layout

| Path | Contents |
|---|---|
| `src/**/*.rs` `#[cfg(test)]` | Unit tests, colocated with the code |
| `tests/test_parser.rs` | Integration: parsing + end-to-end pipeline + heuristics + precheck + streaming |
| `tests/test_rules.rs` | Integration: rule engine + verdict fusion |
| `tests/test_samples/clean/` | Benign XML/HL7/JSON samples |
| `tests/test_samples/malicious/` | XXE, XSLT, script-injection, EICAR, bomb samples |

Integration tests exercise the **public** pipeline entry point (`pipeline::run`), not internals — so they survive parser implementation changes.

Full testing documentation: `docs/testing.md`.

## Code change testing requirements

**Code changes must be accompanied by test and documentation updates.**

1. **New feature** — Add unit tests + integration tests + test samples (if needed)
2. **Modified feature** — Update corresponding unit and integration tests
3. **Bug fix** — Add regression test (write failing test first, then fix)
4. **Removed feature** — Delete corresponding tests and samples
5. **Update `docs/testing.md`** — Test counts, coverage, sample descriptions

Every new feature needs at least:

| Test Type | Count | Purpose |
|---|---|---|
| Positive | ≥1 | Verify feature works as expected |
| Negative | ≥1 | Verify no false positives |
| Switch | ≥1 | Verify behavior when disabled |
| Boundary | ≥1 | Empty input, oversized input, etc. |

## Adding a dependency

The brief forbids unnecessary dependencies. Before adding one, check whether the standard library or an existing dependency covers it. `tower-http` was removed for exactly this reason.
