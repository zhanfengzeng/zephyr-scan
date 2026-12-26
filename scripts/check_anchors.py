#!/usr/bin/env python3
"""Forbid line-number anchors in live documentation (direction A2).

`src/xxx.rs:123` references rot silently on every refactor — they do not
fail, they mislead. Live docs must reference SYMBOLS
(`src/pipeline/mod.rs::run_deep`) or test names instead; historical
snapshots under docs/archive/ are exempt (they describe a frozen commit).

Exit 0 = clean; exit 1 = offenders listed.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ANCHOR = re.compile(r"\bsrc/[A-Za-z0-9_/]+\.rs:\d+")
EXEMPT_DIRS = ("docs/archive",)
ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    offenders: list[tuple[Path, int, str]] = []
    candidates = [ROOT / "README.md", ROOT / "AGENTS.md", ROOT / "CHANGELOG.md"]
    candidates += sorted((ROOT / "docs").rglob("*.md"))
    for path in candidates:
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT).as_posix()
        if rel.startswith(EXEMPT_DIRS):
            continue
        for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for hit in ANCHOR.findall(line):
                offenders.append((path, i, hit))
    if offenders:
        print(f"check_anchors: {len(offenders)} line-number anchor(s) in live docs:")
        for path, i, hit in offenders:
            print(f"  {path.relative_to(ROOT)}:{i}: {hit}")
        print(
            "\nReference symbols (src/pipeline/mod.rs::run_deep) or test names "
            "instead; historical snapshots belong under docs/archive/."
        )
        return 1
    print("check_anchors: clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
