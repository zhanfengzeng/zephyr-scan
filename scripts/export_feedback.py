#!/usr/bin/env python3
"""Export FP/FN feedback into tuning inputs (N7).

The feedback loop's raw material is labels: which scans were false
positives (engine flagged, operator says benign) and which were false
negatives (engine passed, operator says malicious). This script pulls them
from a running engine and produces TWO concrete tuning artifacts:

1. exception candidates — for repeated FP labels, the rule/engine
   prefixes worth adding to `scan.exception_rule_prefixes` (the engine
   already has the finding list per scan via the report API; this script
   only aggregates what operators labeled).
2. a hard-negative manifest — scan ids labeled FP with their payload
   hashes, ready to be added to the training corpus as negatives
   (`scripts/build_dataset.py` consumers keep the payloads themselves;
   this file never contains payload bytes, only ids/hashes — the
   no-payload-bytes invariant applies to offline artifacts too).

Usage:
    python3 scripts/export_feedback.py --url http://127.0.0.1:8080 \
        [--out-prefix tuning] [--min-count 3]

Requires the management API (`server.api_enabled = true`).
"""

from __future__ import annotations

import argparse
import json
import urllib.request
from collections import Counter
from pathlib import Path


def get_json(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=15) as r:
        return json.loads(r.read())


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default="http://127.0.0.1:8080")
    ap.add_argument("--out-prefix", default="tuning",
                    help="output files: <prefix>-exception-candidates.md, "
                         "<prefix>-hard-negatives.json")
    ap.add_argument("--min-count", type=int, default=3,
                    help="a rule prefix is suggested only after this many FP labels")
    args = ap.parse_args()

    fb = get_json(f"{args.url}/api/v1/feedback")
    recent = fb.get("recent", [])
    fps = [r for r in recent if r.get("label") == "false_positive"]
    fns = [r for r in recent if r.get("label") == "false_negative"]
    print(f"labels: {len(fps)} false positives, {len(fns)} false negatives "
          f"(counters: {fb.get('false_positives', 0)} / {fb.get('false_negatives', 0)})")

    # 1. Exception candidates: aggregate FP labels per engine.
    #    (Findings per scan are operator-side knowledge at label time; the
    #    engine field on the record names which detector to exempt.)
    engine_counts: Counter = Counter(
        r.get("engine") or "unknown" for r in fps
    )
    candidates = [
        (engine, count)
        for engine, count in engine_counts.most_common()
        if count >= args.min_count and engine != "unknown"
    ]

    md = ["# Feedback-derived tuning inputs", "",
          f"Labels at export: {len(fps)} FP / {len(fns)} FN.", "",
          "## Exception candidates (`scan.exception_rule_prefixes`)", "",
          "Engines whose findings were labeled false-positive at least "
          f"{args.min_count} times. Review BEFORE adding: an exception "
          "downgrades findings to Info — it is the engine's escape hatch, "
          "not a mute button.", ""]
    if candidates:
        md += ["| Engine | FP labels |", "|---|---|"]
        md += [f"| `{e}` | {c} |" for e, c in candidates]
    else:
        md.append(f"*No engine reached {args.min_count} FP labels yet.*")
    md += ["", "## False negatives", "",
           "Scans the operator labeled as misses — feed the payloads (from "
           "your own capture) into the malicious side of the training "
           "corpus.", ""]
    if fns:
        md += ["| scan id | engine |", "|---|---|"]
        md += [f"| `{r['scan_id']}` | {r.get('engine') or '-'} |" for r in fns]

    prefix = Path(args.out_prefix)
    md_path = prefix.with_name(prefix.name + "-exception-candidates.md")
    md_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.write_text("\n".join(md) + "\n", encoding="utf-8")
    print(f"wrote {md_path}")

    # 2. Hard-negative manifest: ids only, no payload bytes ever.
    manifest = {
        "kind": "zephyrscan-hard-negatives",
        "note": "scan ids labeled false_positive; add the corresponding "
                "payloads (held by the operator) to the benign side of the "
                "training corpus",
        "scan_ids": sorted(r["scan_id"] for r in fps),
        "count": len(fps),
    }
    json_path = prefix.with_name(prefix.name + "-hard-negatives.json")
    json_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {json_path}")


if __name__ == "__main__":
    main()
