---
name: zephyr-rule-authoring
description: Write or modify detection rules for ZephyrScan — YARA rules in rules/*.yar and built-in signatures in src/pipeline/rules.rs. Use when adding detection coverage, tuning severity, or debugging why a payload was or was not flagged.
version: 1.0.0
---

# Writing ZephyrScan Detection Rules

## Two rule layers

| Layer | Location | Status |
|---|---|---|
| YARA corpus | `rules/xml_rules.yar`, `rules/hl7_rules.yar` | **Active** — compiled by yara-x at startup |
| Built-in signatures | `src/pipeline/rules.rs` | Fallback when no corpus is loaded |

The yara-x engine compiles every `*.yar` file in `scan.rules_dir` at startup. If compilation fails, the scanner logs a warning and falls back to the built-in set — it does not refuse to start. Check `GET /api/v1/status` → `rules_backend` to see which is active.

Keep the two in sync: a rule that exists only in the built-in set will not fire in production, and vice versa.

## Built-in rule format

```rust
Rule {
    id: "xml.xxe.external_entity",       // stable, dot-separated, namespaced
    needle: b"<!entity",                  // lowercase; matching is case-insensitive
    severity: Severity::Critical,
    message: "XML entity declaration (possible XXE / entity expansion)",
}
```

Rules live in the `RULES` static slice in `src/pipeline/rules.rs`.

**Matching is case-insensitive** — the haystack is lowercased once before all rules run. Write needles in lowercase.

**Matching is on raw bytes**, so rules fire even when the parser could not handle the payload. This is deliberate: a payload that breaks the parser is still worth scanning.

## Severity convention

| Severity | Meaning | Effect |
|---|---|---|
| `critical` | Confirmed malicious construct | Always blocks, regardless of score |
| `warn` | Suspicious, contributes to score | 1 warn = suspicious, 2 warns = malicious |
| `info` | Informational only | 3 infos = suspicious |

Reserve `critical` for constructs with no benign interpretation in a document payload — XXE entity declarations, embedded XSLT, `<script>` tags, `javascript:` URIs, SQL injection sequences.

Use `warn` for things that are suspicious but can appear legitimately — `<iframe>`, `xi:include`, shell-substitution sequences.

## Rule id namespacing

`<format>.<category>.<specifics>`:

- `xml.xxe.external_entity`
- `xml.xslt.stylesheet`
- `xml.active_content`
- `hl7.sql_injection`
- `active.javascript_uri`
- `eicar.test_file`
- `heuristic.high_entropy`
- `heuristic.depth_exceeded`

Ids are stable identifiers — they appear in API responses and logs. Do not rename them casually.

## YARA rule format

```yara
rule xml_external_entity
{
    meta:
        severity = "critical"
        description = "XML entity declaration, the vehicle for XXE and entity-expansion attacks"
        reference = "CWE-611"

    strings:
        $entity = "<!ENTITY" nocase
        $doctype = "<!DOCTYPE" nocase

    condition:
        $entity and $doctype
}
```

Always populate `meta.severity` — the loader maps it to `Severity`.

## Adding a rule — checklist

1. Add the `Rule` entry to `RULES` in `src/pipeline/rules.rs`.
2. Add the equivalent YARA rule to the appropriate `rules/*.yar`.
3. Add a test in `tests/test_rules.rs` that the rule fires on a positive sample.
4. Add a test that it does **not** fire on a clean sample — false positives are the main risk.
5. If the rule targets a new attack class, add a sample to `tests/test_samples/malicious/`.

## Debugging "why wasn't this flagged?"

1. Check the verdict in the API response — `findings` lists every rule that fired.
2. If `findings` is empty, no rule matched. Test the needle against the raw bytes — remember matching is on bytes, not parsed structure.
3. If the verdict is `error`, pre-check rejected the payload before rules ran. Check `findings[0].rule_id == "pipeline.error"`.
4. If the verdict is `clean` but you expected `suspicious`, check the score ladder in the `zephyr-architecture` skill.

## False positive discipline

A rule that fires on legitimate clinical documents is worse than a missing rule — it trains operators to ignore the scanner. Before adding a `critical` rule, ask: *can this construct appear in a valid HL7/CDA document?*

If yes, it is a `warn`, not a `critical`.

## Hot reload

Rules support runtime hot reload without restart:

```bash
# 1. Import community rules
python scripts/import_rules.py https://github.com/Yara-Rules/rules

# 2. Hot reload
curl -X POST http://localhost:8080/api/v1/rules/reload
```

Hot reload uses `RwLock` to replace the global engine. On compilation failure, the old engine is preserved unchanged — updates must never weaken existing protection.
