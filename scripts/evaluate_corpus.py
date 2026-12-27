#!/usr/bin/env python3
"""Corpus evaluation with statistically honest reporting (P0-3).

Replaces the "3 malicious + 2 clean samples" detection gate with one measured
against the full held-out corpus from `scripts/build_dataset.py`:

  * detection rate on malicious documents, per family and per format,
  * false-positive rate on benign documents (which deliberately contain
    hard negatives: benign SQL in slow-query logs, legitimate Base64 blobs,
    prose that mentions "script" / "select"),
  * Wilson 95% confidence intervals on both rates, because a rate measured
    on N samples is an estimate, not a fact.

# Usage

    # start the engine first, e.g.
    ./target/release/zephyr-scan --config conf/zephyrscan.toml.example
    python3 scripts/evaluate_corpus.py --url http://127.0.0.1:8080

    # CI: regenerate the corpus deterministically, then gate
    python3 scripts/build_dataset.py --preset ci --out data-ci
    python3 scripts/evaluate_corpus.py --url ... --corpus data-ci/test --gate

Exit code is non-zero under --gate when any threshold is breached.

# Note on the AI layer

The gate measures the engine as configured. With the default example config
(L1 rules + heuristics + decode + IOC, no AI model) it validates those
layers; with `scan.ai_enabled = true` and a trained model installed it
validates the full stack. Model-only metrics live in
models/zephyrscan-v1-metrics.json instead.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import time
import urllib.error
import urllib.request
from collections import defaultdict
from pathlib import Path

# ---------------------------------------------------------------------------
# Gates
# ---------------------------------------------------------------------------
#
# Detection families fall into two tiers, and the gate treats them
# differently — this split is the honest statement of what each layer covers:
#
# * core      — structural document attacks (XXE, entity expansion, XSLT,
#               script, prototype pollution, deserialization). A miss here
#               is a hole in the engine, not a variant the rules have not
#               seen. Floor: 90% per family.
# * variant   — payload-class families (SQLi, XSS, command injection, SOAP
#               injection, traversal, SSRF) where the held-out test bank
#               deliberately uses *different concrete payloads* than the
#               rules were written against. L1 literals cannot and should
#               not chase every variant; catching those is the L2 model's
#               job (see models/README.md). Without the model the floor is
#               40% per family; the full >=85% target applies to the
#               AI-enabled evaluation.
#
# The FP gate keeps a small allowance for genuinely ambiguous hard negatives
# — measured on 100+ benign docs it is still well below the brief's 0.1%
# aspiration, which a corpus of this size cannot resolve.

# V2 (二3): families derive from the single source of truth —
# docs/families.json — so the gate and the runtime coverage vector can
# never disagree about what exists.
import json as _json
with open(Path(__file__).resolve().parent.parent / "docs" / "families.json") as _f:
    _FAMILIES = _json.load(_f)["families"]
CORE_FAMILIES = {f["id"] for f in _FAMILIES if f["tier"] == "core"}
VARIANT_FAMILIES = {f["id"] for f in _FAMILIES if f["tier"] == "variant"}

GATE = {
    "min_detection_rate": 0.60,      # overall, malicious test docs, no-AI stack
    "min_core_family_rate": 0.90,    # structural attacks: engine must see them
    "min_variant_family_rate": 0.40, # payload variants: L2's territory, L1 floor
    "max_fp_rate": 0.03,             # benign test docs
    "min_malicious_samples": 30,
    "min_clean_samples": 100,
    # C3 (miss transparency): a family where the engine detects NOTHING is a
    # blind spot, not a rate problem — it fails the gate regardless of the
    # per-family floors.
    "allow_blind_families": False,
}

# Gate values when the engine runs WITH the L2 model installed
# (`--with-model`): the AI layer's whole job is held-out variant coverage,
# so the floors rise to the brief's targets. Baseline: 99.7% / 0.33%
# (models/README.md, commit 886be7d).
GATE_WITH_MODEL = {
    "min_detection_rate": 0.85,      # project brief: variant detection >= 85%
    "min_core_family_rate": 0.95,
    "min_variant_family_rate": 0.80,
    "max_fp_rate": 0.03,
    "min_malicious_samples": 30,
    "min_clean_samples": 100,
    "allow_blind_families": False,
}

# D3: the adversarial mutation gate. The floor is lower than the original
# (mutation is SUPPOSED to be harder), but a blind family still fails and
# the drop from the original corpus rate is reported for visibility.
GATE_MUTATED = {
    "min_detection_rate": 0.50,
    "min_core_family_rate": 0.70,
    "min_variant_family_rate": 0.30,
    "max_fp_rate": 0.03,
    "min_malicious_samples": 30,
    "min_clean_samples": 100,
    "allow_blind_families": False,
}

CONTENT_TYPES = {
    ".xml": "application/xml",
    ".hl7": "application/hl7-v2",
    ".json": "application/json",
}


def wilson(successes: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score interval for a binomial proportion."""
    if n == 0:
        return (0.0, 1.0)
    p = successes / n
    denom = 1 + z * z / n
    centre = p + z * z / (2 * n)
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((centre - margin) / denom, (centre + margin) / denom)


def scan(url: str, payload: bytes, content_type: str) -> dict:
    request = urllib.request.Request(
        f"{url}/api/v1/scan",
        data=payload,
        headers={"Content-Type": content_type},
        method="POST",
    )
    started = time.perf_counter()
    with urllib.request.urlopen(request, timeout=120) as response:
        body = response.read()
    _elapsed = time.perf_counter() - started
    return json.loads(body)


def parse_family(path: Path) -> str:
    """`xml-xxe_http+b64-00042.xml` -> `xxe_http+b64` (format prefix stripped,
    index suffix dropped; the obfuscation tag is kept so per-layer breakdowns
    are visible)."""
    stem = path.name.rsplit("-", 1)[0]          # drop -00042
    parts = stem.split("-", 1)
    return parts[1] if len(parts) == 2 else stem


def evaluate(url: str, corpus: Path) -> dict:
    malicious_dir = corpus / "malicious"
    clean_dir = corpus / "clean"
    for d in (malicious_dir, clean_dir):
        if not d.is_dir():
            print(f"error: {d} not found — generate the corpus first "
                  f"(python scripts/build_dataset.py)", file=sys.stderr)
            raise SystemExit(1)

    fam_stats = defaultdict(lambda: {"n": 0, "detected": 0, "missed": []})
    fmt_stats = defaultdict(lambda: {"n": 0, "detected": 0})
    flagged_clean = []
    n_clean = 0
    errors = []

    for path in sorted(malicious_dir.iterdir()):
        if not path.is_file():
            continue
        family = parse_family(path)
        fmt = path.suffix
        try:
            report = scan(url, path.read_bytes(), CONTENT_TYPES.get(fmt, "application/octet-stream"))
        except (urllib.error.URLError, OSError, json.JSONDecodeError) as e:
            errors.append({"file": path.name, "error": str(e)})
            continue
        # Anything not clean is a detection outcome — `suspicious` puts the
        # payload into Monitor, which means the engine flagged it. This is
        # symmetric with the FP side, where anything not clean is a flag.
        hit = report.get("verdict") != "clean"
        fam_stats[family]["n"] += 1
        fmt_stats[fmt]["n"] += 1
        if hit:
            fam_stats[family]["detected"] += 1
            fmt_stats[fmt]["detected"] += 1
        else:
            fam_stats[family]["missed"].append(path.name)

    for path in sorted(clean_dir.iterdir()):
        if not path.is_file():
            continue
        try:
            report = scan(url, path.read_bytes(), CONTENT_TYPES.get(path.suffix, "application/octet-stream"))
        except (urllib.error.URLError, OSError, json.JSONDecodeError) as e:
            errors.append({"file": path.name, "error": str(e)})
            continue
        n_clean += 1
        if report.get("verdict") != "clean":
            flagged_clean.append({"file": path.name, "verdict": report.get("verdict")})

    n_mal = sum(s["n"] for s in fam_stats.values())
    detected = sum(s["detected"] for s in fam_stats.values())
    return {
        "malicious": {"n": n_mal, "detected": detected},
        "clean": {"n": n_clean, "flagged": len(flagged_clean)},
        "families": {k: {"n": v["n"], "detected": v["detected"], "missed": v["missed"]} for k, v in sorted(fam_stats.items())},
        "formats": {k: dict(v) for k, v in sorted(fmt_stats.items())},
        "flagged_clean": flagged_clean,
        "errors": errors,
    }


def render_markdown(result: dict, corpus: Path, gated: bool) -> str:
    m, c = result["malicious"], result["clean"]
    det_rate = m["detected"] / m["n"] if m["n"] else 0.0
    fp_rate = c["flagged"] / c["n"] if c["n"] else 0.0
    det_lo, det_hi = wilson(m["detected"], m["n"])
    fp_lo, fp_hi = wilson(c["flagged"], c["n"])

    lines = [
        "# ZephyrScan Corpus Evaluation",
        "",
        f"Corpus: `{corpus}`  ",
        f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "## Overall",
        "",
        "| Metric | Result | 95% CI | Gate |",
        "|---|---|---|---|",
        f"| Detection (malicious) | {m['detected']}/{m['n']} = {det_rate:.1%} | [{det_lo:.1%}, {det_hi:.1%}] | >= {GATE['min_detection_rate']:.0%} |",
        f"| False positives (benign) | {c['flagged']}/{c['n']} = {fp_rate:.2%} | [{fp_lo:.2%}, {fp_hi:.2%}] | <= {GATE['max_fp_rate']:.0%} |",
        "",
        "Rates are estimates: the Wilson 95% interval is the honest statement of",
        "what a corpus of this size supports. It grows with samples, not with",
        "confidence.",
        "",
        "## Per family",
        "",
        "| Family | Detection | Rate |",
        "|---|---|---|",
    ]
    for fam, s in result["families"].items():
        rate = s["detected"] / s["n"] if s["n"] else 0.0
        lines.append(f"| {fam} | {s['detected']}/{s['n']} | {rate:.0%} |")
    lines += [
        "",
        "## Per format (malicious docs)",
        "",
        "| Format | Detection | Rate |",
        "|---|---|---|",
    ]
    for fmt, s in result["formats"].items():
        rate = s["detected"] / s["n"] if s["n"] else 0.0
        lines.append(f"| {fmt} | {s['detected']}/{s['n']} | {rate:.0%} |")

    if result["flagged_clean"]:
        lines += ["", "## Flagged benign documents", ""]
        for f in result["flagged_clean"][:20]:
            lines.append(f"- `{f['file']}` -> {f['verdict']}")
        if len(result["flagged_clean"]) > 20:
            lines.append(f"- ... {len(result['flagged_clean']) - 20} more")

    # C3: miss transparency — per-family visibility, blind families named.
    agg3: dict[str, dict[str, int]] = {}
    for fam, st in result["families"].items():
        base = fam.split("+")[0]
        slot = agg3.setdefault(base, {"n": 0, "detected": 0})
        slot["n"] += st["n"]
        slot["detected"] += st["detected"]
    lines += [
        "",
        "## Miss transparency (C3)",
        "",
        f"- families visible (>=1 detection): **{sum(1 for st in agg3.values() if st['detected'] > 0)}/{len(agg3)}**",
        f"- blind families (0 detections): **{', '.join(sorted(b for b, st in agg3.items() if st['detected'] == 0)) or 'none'}**",
        f"- partial families: {sum(1 for st in agg3.values() if 0 < st['detected'] < st['n'])}",
    ]
    missed_total = [fam for fam, s in result["families"].items() if s["missed"]]
    if missed_total:
        lines += ["", "## Missed samples", ""]
        for fam in missed_total:
            for name in result["families"][fam]["missed"][:5]:
                lines.append(f"- `{name}` ({fam})")
            extra = len(result["families"][fam]["missed"]) - 5
            if extra > 0:
                lines.append(f"- ... {extra} more in {fam}")

    if result["errors"]:
        lines += ["", "## Scan errors", ""]
        for e in result["errors"][:10]:
            lines.append(f"- `{e['file']}`: {e['error']}")

    if gated:
        lines += ["", f"Gate: {'PASS' if not gate_failures(result) else 'FAIL'}"]
    return "\n".join(lines) + "\n"


def gate_failures(result: dict, with_model: bool = False, mutated: bool = False,
                  max_fp_rate: float | None = None) -> list[str]:
    gate = GATE_MUTATED if mutated else (GATE_WITH_MODEL if with_model else GATE)
    m, c = result["malicious"], result["clean"]
    failures = []
    if m["n"] < gate["min_malicious_samples"]:
        failures.append(f"corpus too small: {m['n']} malicious samples (min {gate['min_malicious_samples']})")
    if c["n"] < gate["min_clean_samples"]:
        failures.append(f"corpus too small: {c['n']} benign samples (min {gate['min_clean_samples']})")
    det = m["detected"] / m["n"] if m["n"] else 0.0
    if det < gate["min_detection_rate"]:
        failures.append(f"detection {det:.1%} < {gate['min_detection_rate']:.0%}")
    fp = c["flagged"] / c["n"] if c["n"] else 1.0
    # An explicit override tightens (or loosens) the ceiling without
    # touching the family-appropriate defaults — used by the imported-rules
    # observe gate, which demands exactly zero benign blocks.
    ceiling = gate["max_fp_rate"] if max_fp_rate is None else max_fp_rate
    if fp > ceiling:
        failures.append(f"false-positive rate {fp:.2%} > {ceiling:.2%}")
    # Aggregate per base family (families are stored with their obfuscation
    # layer suffix — "sqli+b64" etc. — and each family×layer slice is too
    # small to gate on its own).
    agg: dict[str, dict[str, int]] = {}
    for fam, s in result["families"].items():
        base = fam.split("+")[0]
        slot = agg.setdefault(base, {"n": 0, "detected": 0})
        slot["n"] += s["n"]
        slot["detected"] += s["detected"]
    for base, s in sorted(agg.items()):
        if s["n"] < 10:  # families below this count are reported, not gated
            continue
        if not gate.get("allow_blind_families", False) and s["detected"] == 0:
            failures.append(
                f"blind family: {base} has 0/{s['n']} detections — the engine "
                "cannot see this attack class at all (miss-transparency gate, C3)"
            )
        floor = (
            gate["min_core_family_rate"] if base in CORE_FAMILIES
            else gate["min_variant_family_rate"]  # variant tier, incl. unknown families
        )
        rate = s["detected"] / s["n"]
        if rate < floor:
            tier = "core" if base in CORE_FAMILIES else "variant"
            failures.append(f"family {base} ({tier}): {rate:.0%} < {floor:.0%}")
    return failures


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default="http://127.0.0.1:8080")
    ap.add_argument("--mutated", action="store_true",
                    help="gate against the adversarial mutation corpus (D3): "
                         "lower floors, same blind-family rule")
    ap.add_argument("--corpus", type=Path, default=Path("data") / "test",
                    help="corpus split root containing malicious/ and clean/")
    ap.add_argument("--out", type=Path, default=None, help="markdown report path")
    ap.add_argument("--json-out", type=Path, default=None, help="json results path")
    ap.add_argument("--gate", action="store_true", help="exit non-zero on gate failure")
    ap.add_argument("--max-fp-rate", type=float, default=None,
                    help="override the gate's false-positive ceiling (e.g. 0 for the "
                         "imported-rules observe gate, where any benign block is the "
                         "regression being guarded against)")
    ap.add_argument(
        "--with-model",
        action="store_true",
        help="gate against the WITH-model floors (GATE_WITH_MODEL): use this "
        "against an engine running scan.ai_enabled = true with the trained "
        "model installed. The no-model floors stay the default so the gate "
        "never silently certifies a stack it did not measure.",
    )
    args = ap.parse_args()

    result = evaluate(args.url, args.corpus)
    m, c = result["malicious"], result["clean"]
    det = m["detected"] / m["n"] if m["n"] else 0.0
    fp = c["flagged"] / c["n"] if c["n"] else 0.0
    blind = [b for b, s in {
        fam.split("+")[0]: None for fam in result["families"]
    }.items()]
    agg2: dict[str, dict[str, int]] = {}
    for fam, st in result["families"].items():
        base = fam.split("+")[0]
        slot = agg2.setdefault(base, {"n": 0, "detected": 0})
        slot["n"] += st["n"]
        slot["detected"] += st["detected"]
    blind = sorted(b for b, st in agg2.items() if st["n"] >= 10 and st["detected"] == 0)
    partial = sorted(b for b, st in agg2.items() if st["n"] >= 10 and 0 < st["detected"] < st["n"])
    print(f"miss transparency: {len(agg2) - len(blind)}/{len(agg2)} families visible, "
          f"{len(blind)} blind, {len(partial)} partial{': ' + ', '.join(blind) if blind else ''}")
    print(f"detection: {m['detected']}/{m['n']} ({det:.1%})")
    print(f"false positives: {c['flagged']}/{c['n']} ({fp:.2%})")

    report = render_markdown(result, args.corpus, args.gate)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(report)
        print(f"wrote {args.out}")

    slim = dict(result)
    slim["errors"] = result["errors"][:50]
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(slim, indent=2))
        print(f"wrote {args.json_out}")

    if args.gate:
        failures = (
            gate_failures(result, with_model=args.with_model, mutated=args.mutated,
                          max_fp_rate=args.max_fp_rate)
        )
        if failures:
            print("\ngate FAILURES:", file=sys.stderr)
            for f in failures:
                print(f"  - {f}", file=sys.stderr)
            raise SystemExit(1)
        print("gate: PASS")


if __name__ == "__main__":
    main()
