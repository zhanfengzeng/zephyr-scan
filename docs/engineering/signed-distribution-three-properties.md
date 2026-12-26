# Signed Rule Distribution: Three Properties Your Threat Model Actually Needs

> Engineering note 3 of 3. The design of `src/pipeline/rule_dist.rs` and
> `src/pipeline/model_dist.rs`, argued from the attack it defends against.

## The claim

Distributing detection rules (or models) to a fleet of scanners is a
**detection-disablement channel**: whoever can write to the distribution
source can replace the fleet's rules with ones that match nothing, and
every node then reports `clean` with a straight face. Digests alone do not
defend this — **SHA-256 only proves the files match a manifest the same
attacker can rewrite.** Three properties do, and each one maps to a line of
threat modelling:

| Property | What it kills | Mechanism here |
|---|---|---|
| **Authenticity** | rewritten manifests (attacker controls both files and list) | HMAC-SHA256 over a canonical manifest payload, key held off the distribution path |
| **Completeness** | the unlisted-extra-file hole (signed manifest, unsigned `.yar` dropped beside it) | the installer compiles **exactly the manifest's file list** — directory contents never reach the compiler |
| **Replay resistance** | re-serving a known-stale bundle whose gaps are already known | monotonic `sequence` with a **persisted** high-water mark; downgrades refused |

## The hole that motivated completeness

The obvious implementation verifies every file the manifest lists, then
calls `RuleEngine::from_dir(dir)` — which walks the directory and compiles
every `*.yar` it finds. An attacker with write access to the source drops
`evil.yar` next to the bundle: not in the manifest, never digest-checked,
**compiled anyway**. The signature passes; the fleet now runs the
attacker's rule.

This repository's fix is structural, not procedural: `from_file_list` —
the compiler receives the verified list and nothing else
(`src/pipeline/rules.rs`). A file that skipped the manifest cannot reach
the compiler no matter what the directory looks like. The regression test
(`unsigned_extra_file_is_never_compiled`) pins it.

## Canonical signing payloads (why format matters)

The signature covers a **canonical** serialization, not the JSON as it
arrived:

```
zephyrscan-rules-v1\n
sequence=12\n
version=2026.12-26-a1b2c3\n
a.yar 2411 <sha256>\n     ← files sorted by name
b.yar 8807 <sha256>\n
```

Field order fixed, file list sorted. Two nodes verifying the same bundle
compute identical payloads regardless of JSON key ordering on the wire —
and model bundles use a **different domain tag** (`zephyrscan-model-v1`)
so a model manifest cannot be re-signed as a rule manifest with the same
key. Domain separation costs one line and removes a whole class of
confusion.

## Persisted replay watermarks

An in-process "installed sequence" counter resets on restart — at 03:00
after a crash, yesterday's stale bundle is suddenly installable again.
The watermark lives **on disk beside the installed set**
(`model_dist.rs`: `.model-dist-watermark`; `rule_dist.rs`:
`rules_dist.watermark_file`), so the restart re-arms replay protection
before the first poll. The test simulates the restart directly: fresh
process counter at zero, watermark at 10, offered sequence 9 →
`RejectReason::Downgrade`.

## Enablement requires a key (the default is the defence)

`rules_dist.enabled = true` with an empty `signing_key` fails
configuration validation with the reason in the error. Unsigned
distribution is not a supported configuration you can drift into; it is a
boot-time refusal. The ignore-everything alternative — per-file digests, no
HMAC — remains exactly as strong as the attacker's inability to edit two
files that live next to each other.

## The seven-step verify order

Order matters for the failure message an operator sees at 3 a.m.
(`rule_dist.rs`): manifest present → parseable → schema → **signature
(before digest work — an unsigned bundle reports "unsigned", not a
misleading digest mismatch)** → per-file size → per-file SHA-256
(constant-time compare) → total budget → replay watermark. Only then does
anything touch the compiler, and a failure at *any* step leaves the
running rule set byte-identical.

## Count the fleet's exposure yourself

```bash
git clone https://github.com/zhanfengzeng/zephyr-scan-signatures
find zephyr-scan-signatures/yara -name '*.yar' | wc -l          # 758 files
grep -h -c '^rule ' $(find zephyr-scan-signatures/yara -name '*.yar') | \
  awk '{s+=$1} END {print s}'                                   # ~5,988 rules
wc -l zephyr-scan-signatures/hashes/*.txt | tail -1             # ~3,076 hashes
```

Every one of those rules reaching a node through the signed path carries
all three properties; reaching one through an unsigned path is a
configuration the engine refuses to boot with.

## Reproduce the rejections

```bash
cargo test --lib rule_dist    # tampered digest / wrong key / unsigned /
                              # extra-file / replay-watermark cases
cargo test --lib model_dist   # same shape for verified model delivery
```
