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
| Direction | C2 | Verdict explain field | fixed | `a2b494f` |
| Direction | C3 | Miss-transparency gate metric | fixed | this commit |
| Direction | B2 | Config metadata derivation | fixed — policy table, not macros (see below) | this commit |

Verification carried per round: full `cargo test`, clippy clean, and the
corpus gate re-run (detection/FP) whenever a change touched detection or
fusion — the loop documented in `docs/testing.md`.

## B2 note (implementation shape)

The macros sketched in the direction doc became a plain policy table:
`SECTION_POLICIES` in `src/config/reload.rs` is the single declaration —
RELOADABLE_SECTIONS, RESTART_REQUIRED, RESTART_REASONS, FIELD_RELOADABLE,
the section diff and the merge freeze all derive from it, and
`every_section_has_a_policy` fails when a Settings section has no row.
Object-valued frozen fields expand to `section.field.*` wildcards; scalars
to exact names; whole-frozen sections to `section.*` (server is now
reported as `server.*` rather than five exact names — same behaviour,
coarser report). The merge itself stays hand-written field assignments,
guarded by the `prop_merge_freezes_every_restart_required_field` property
over the DERIVED name list.

| Direction v2 (2026-12-27) | D1 | Rule provenance tiers, observe mode, per-source manifest | fixed | `ff2d701` |
| Direction v2 | D2 | NFKC normalization view (Unicode-obfuscation defense) | fixed | `abfa915` |
| Direction v2 | D3 | Adversarial mutation corpus gate | fixed | `33db685` |
| Direction v2 | D4 | FP attribution per detection engine | fixed | `1ecd173` |
| Direction v2 | D5 | Runtime coverage profile (negative-information vector) | fixed | `9660231` |

| Direction v3 (2026-12-27) | E1 | Provenance from compiler output (text parser deleted) | fixed | `86bd261` |
| Direction v3 | E2-E6 | Unknown default, Distributed label, observe config, fusion contract, tiered attribution | fixed | `ba66bda` |
| Direction v3 | F1-F2 | SIEM coverage + not_applicable third state | fixed | `b898b23` |
| Direction v3 | G1 | Mutation probe (active adversarial self-testing) | fixed | `0b4ae8e` |
| Direction v3 | H1-H3 | Coverage trend endpoint, multi-language injection, trusted count | fixed | `5433dc9` |
| 5-version round | V1-V3 | Rule reputation, families single-truth, CDR disposition | fixed | `d8d1e2f` |
| 5-version round | V4-V5 | Always-on injection probe, monitor-with-expiry window | fixed | `18ba670` |

| W-round (2026-12-27) | W1-W5 | Coverage persistence, escape attribution, families JSON, IOC correlation, LLM evidence | fixed | `b054f41` |

| X-round (2026-12-27) | X1+X7+X10 | Scan replay, rule sandbox, config drift | fixed | `b930441` |
| X-round | X3 | Webhook alert system | fixed | `2983d87` |
| X-round | X2+X5+X6 | Per-stage timings, ClamAV import, scan diffing | fixed | `7b2ca4f` |
| X-round | X4+X8+X9 | Policy DSL, TI feed ingestion, batch streaming | fixed | `ff08cbf` |

| Y-round (2026-12-27) | Y1-Y5 | Deep health, fuzzy hashing, audit chain, rule lint, tenant rate limit | fixed | `bd232eb` |
| Y-round | Y6-Y10 | Quarantine storage, op metrics, key lifecycle, latency histograms | fixed | `5c08703` |
