#!/usr/bin/env python3
"""Single source of truth for the public numbers (direction A1).

The measured values (test count, detection/FP on the corpus gate) live in
docs/facts.json; the README Measured Results table, docs/testing.md and
docs/supply-chain.md all repeat them for humans — and this tool verifies
the repeats match the one truth, so a number that drifts in one file
fails CI instead of misleading a reader.

Usage:
  facts.py --set tests=849 detection=89.0 ...   # update the truth
  facts.py --check                               # verify every doc matches
  facts.py                                        # print the truth
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FACTS = ROOT / "docs" / "facts.json"

DEFAULTS = {
    "tests": 848,
    "detection_pct": 89.0,
    "detection_frac": "267/300",
    "fp_pct": 0.0,
    "fp_frac": "0/900",
    "anchor": "2026-12-27 main (audit-fix series)",
}


def load() -> dict:
    if FACTS.exists():
        return json.loads(FACTS.read_text(encoding="utf-8"))
    return dict(DEFAULTS)


def save(facts: dict) -> None:
    FACTS.write_text(json.dumps(facts, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def check(facts: dict) -> list[str]:
    """Every documented repeat of a fact must match the truth."""
    problems: list[str] = []

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    m = re.search(r"\| Detection, default stack .*?\| \*\*([\d.]+)%\*\* \((\d+)/(\d+)\)", readme)
    if not m:
        problems.append("README: default-stack detection row not found")
    else:
        if float(m.group(1)) != facts["detection_pct"]:
            problems.append(f"README detection {m.group(1)}% != facts {facts['detection_pct']}%")
        if m.group(2) != facts["detection_frac"].split("/")[0]:
            problems.append(f"README detection numerator {m.group(2)} != facts")

    m = re.search(r"\| False positives, default stack .*?\| \*\*([\d.]+)%\*\* \((\d+)/(\d+)\)", readme)
    if not m:
        problems.append("README: default-stack FP row not found")
    else:
        if float(m.group(1)) != facts["fp_pct"]:
            problems.append(f"README FP {m.group(1)}% != facts {facts['fp_pct']}%")
        if m.group(2) != facts["fp_frac"].split("/")[0]:
            problems.append(f"README FP numerator {m.group(2)} != facts")

    m = re.search(r"\| Unit \+ integration tests \| \*\*(\d+) passing / 0 failed\*\*", readme)
    if not m:
        problems.append("README: tests row not found")
    elif int(m.group(1)) != facts["tests"]:
        problems.append(f"README tests {m.group(1)} != facts {facts['tests']}")

    testing = (ROOT / "docs" / "testing.md").read_text(encoding="utf-8")
    m = re.search(r"Current totals: (\d+) tests passing / 0 failed", testing)
    if not m:
        problems.append("docs/testing.md: totals line not found")
    elif int(m.group(1)) != facts["tests"]:
        problems.append(f"docs/testing.md tests {m.group(1)} != facts {facts['tests']}")

    supply = (ROOT / "docs" / "supply-chain.md").read_text(encoding="utf-8")
    m = re.search(r"([\d.]+)% detection, ([\d.]+)% false positives", supply)
    if not m:
        problems.append("docs/supply-chain.md: detection sentence not found")
    else:
        if float(m.group(1)) != facts["detection_pct"]:
            problems.append(f"supply-chain detection {m.group(1)}% != facts")
        if float(m.group(2)) != facts["fp_pct"]:
            problems.append(f"supply-chain FP {m.group(2)}% != facts")

    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--set", nargs="*", default=[], help="key=value updates")
    ap.add_argument("--check", action="store_true", help="verify docs match facts.json")
    args = ap.parse_args()

    facts = load()
    for kv in args.set:
        key, _, value = kv.partition("=")
        if key not in DEFAULTS:
            print(f"unknown fact: {key} (known: {', '.join(DEFAULTS)})", file=sys.stderr)
            return 2
        if key in ("tests",):
            facts[key] = int(value)
        elif key in ("detection_pct", "fp_pct"):
            facts[key] = float(value)
        else:
            facts[key] = value
    if args.set:
        save(facts)
        print(f"facts updated: {json.dumps(facts, sort_keys=True)}")
        return 0

    if args.check:
        problems = check(facts)
        if problems:
            print(f"facts --check: {len(problems)} mismatch(es):")
            for p in problems:
                print(f"  {p}")
            print("\nUpdate docs/facts.json (--set) or the documents to agree.")
            return 1
        print("facts --check: all documented numbers agree with docs/facts.json")
        return 0

    print(json.dumps(facts, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
