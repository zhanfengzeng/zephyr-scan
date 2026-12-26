# Audit Log

One line per finding across every audit round; full analyses live in
`docs/archive/`. Status: **fixed** (verified in the same round's follow-up
commit), **registered** (deliberately not done, recorded in the
limitations), or **open**.

| Round | IDs | Scope | Status | Commit |
|---|---|---|---|---|
| Code audit (2026-12-26) | P0-1…P0-9 | Fail-closed contract, ICAP parsing, ACL/auth, dead config | fixed | `fe3068f` |
| Code audit | P1-1…P1-8 | Blocking pool, singleflight, TTL/retention, tenancy, rate limit, backend CI tests | fixed | `fe3068f` |
| Code audit | P2-1…P2-6 | PDF /Length + name escapes, SFX/RTF/MIME, decode runs, observability, fuzz | fixed | `fe3068f` |
| Code audit | P3-1…P3-6 | http.rs split, sniffer map, L3-over-binary, supply chain, lifecycle, cleanup | fixed | `7665295` |
| Code audit | B6 | Decompression pre-charge by declared size | registered — `docs/architecture.md` Accepted Limitations #4 | `9f76ac7` (entry repaired) |
| Stage findings #1 (2026-12-26) | H1–H4 | analyze_binary dead path, deep-path escalation skips, reload consistency, type-guard case | fixed | `c2de374` |
| Stage findings #1 | M1–M10, L1–L3 | Reload tables, SIEM drain, validation, format maps, docs | fixed | `c2de374` |
| Stage findings #2 (2026-12-27) | R1, R2 | async_tasks arm deleted by cleanup; test made real outbound requests | fixed | `9f76ac7` |
| Stage findings #2 | R3–R13 | Trigger width, metric anchors, list splices, sniffer unification, run caps | fixed | `9f76ac7` |
| Direction (2026-12-27) | A1–A3 | Facts generator, anchor ban, audit-doc consolidation | fixed | this commit |
| Direction | C1 | Capability declaration endpoint | fixed | this commit |
| Direction | B1 | Invariant property tests | fixed | this commit |
| Direction | B2 | Config metadata derivation (macro-generated reload tables) | open — next structural change, after the property baseline stabilizes | — |
| Direction | C2, C3 | Verdict explain field; miss-transparency gate metric | open — next | — |

Verification carried per round: full `cargo test`, clippy clean, and the
corpus gate re-run (detection/FP) whenever a change touched detection or
fusion — the loop documented in `docs/testing.md`.
