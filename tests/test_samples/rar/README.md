# RAR test fixtures

Small, valid RAR archives used by the `rar-support` tests. They are NOT used by
the default build, which has no RAR unpacker compiled in.

| File | What it exercises |
|---|---|
| `version.rar` | A single entry (`VERSION`) — the basic extraction path |
| `unicode.rar` | A non-ASCII entry name, so filename handling is covered |
| `crypted.rar` | An encrypted entry — must fail CLOSED, never be skipped silently |

## Provenance and licence

These files are test data from the `unrar` crate
(<https://github.com/muja/unrar.rs>), which is licensed **MIT OR Apache-2.0**.
They are redistributed here under those terms and are unmodified.

They are used to prove that extraction genuinely works end to end, rather than
only that malformed input is rejected. A pure-negative test suite would pass
against an unpacker that could never successfully extract anything.
