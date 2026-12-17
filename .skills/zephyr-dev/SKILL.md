---
name: zephyr-dev
description: Build, test, lint, and run the ZephyrScan Rust project. Use when compiling, running tests, fixing clippy warnings, formatting code, starting the server locally, or troubleshooting the Rust toolchain on this machine.
version: 1.0.0
---

# ZephyrScan Development Workflow

## Toolchain setup (required every shell)

Rust is **not** on the default PATH on this machine. Prefix every cargo command:

```bash
export PATH="/c/Users/admin/.cargo/bin:$PATH"
```

`$USERPROFILE` expands to the Windows-style `C:\Users\admin`, which bash does not
resolve in `PATH`. Always use the POSIX form above.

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
cargo fmt --all -- --check
cargo clippy --all-targets --all-features
cargo test
```

## Running locally

```bash
cargo build
./target/debug/zephyr-scan.exe --config conf/zephyrscan.toml.example
```

Then:

```bash
curl -sS http://localhost:8080/health
curl -sS http://localhost:8080/api/v1/status
curl -sS -X POST http://localhost:8080/api/v1/scan \
  -H 'Content-Type: application/xml' \
  --data-binary @tests/test_samples/clean/cda_summary.xml
```

ICAP listens on `1344`. Test it with a raw socket:

```python
import socket
s = socket.create_connection(('127.0.0.1', 1344), timeout=5)
s.sendall(b'OPTIONS icap://localhost/respmod ICAP/1.0\r\nHost: localhost\r\n\r\n')
print(s.recv(4096).decode())
```

## Environment constraints

- **No administrator rights.** Installs needing elevation require the user to
  approve a UAC prompt. Prefer user-scoped installs.
- **Git credential helper is broken.** Every `git push` prints
  `git-credential-manager.exe: No such file or directory`. The push still
  succeeds — this is cosmetic, not a failure.
- **Docker is not installed.** The Dockerfile and docker-compose.yml exist but
  cannot be built or run locally.

## Test layout

| Path | Contents |
|---|---|
| `src/**/*.rs` `#[cfg(test)]` | Unit tests, colocated with the code |
| `tests/test_parser.rs` | Integration: parsing + end-to-end pipeline |
| `tests/test_rules.rs` | Integration: rule engine + verdict fusion |
| `tests/test_samples/clean/` | Benign XML/HL7 samples |
| `tests/test_samples/malicious/` | XXE, XSLT, script-injection samples |

Integration tests exercise the **public** pipeline entry point
(`pipeline::run`), not internals — so they survive parser implementation changes.

## Adding a dependency

The brief forbids unnecessary dependencies. Before adding one, check whether
the standard library or an existing dependency covers it. `tower-http` was
removed for exactly this reason.
