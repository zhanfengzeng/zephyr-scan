#!/usr/bin/env python3
"""Import YARA rules from community repositories into ZephyrScan.

Supports two sources:
  1. Git repository URL (e.g. https://github.com/Yara-Rules/rules)
  2. Local directory path

Usage:
    python scripts/import_rules.py https://github.com/Yara-Rules/rules
    python scripts/import_rules.py /path/to/local/rules
    python scripts/import_rules.py --list   # List imported rule files

    # Import into signatures repository
    python scripts/import_rules.py https://github.com/Neo23x0/signature-base \\
        --out ../zephyr-scan-signatures/yara/imported

After import, call hot-reload API to activate new rules:
    curl -X POST http://localhost:8080/api/v1/rules/reload
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

RULES_DIR = Path("rules")
IMPORTED_DIR = RULES_DIR / "imported"


def is_git_url(source: str) -> bool:
    """Check if source is a Git URL."""
    return source.startswith(("https://", "http://", "git@", "git://"))


def import_from_git(url: str, dest: Path) -> int:
    """Clone Git repository and import .yar files."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        print(f"Cloning {url} ...")
        result = subprocess.run(
            ["git", "clone", "--depth", "1", url, str(tmp / "repo")],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if result.returncode != 0:
            print(f"Error: git clone failed\n{result.stderr}", file=sys.stderr)
            return 0

        repo_dir = tmp / "repo"
        return copy_yar_files(repo_dir, dest)


def import_from_local(source: Path, dest: Path) -> int:
    """Import .yar files from local directory."""
    if not source.is_dir():
        print(f"Error: {source} is not a directory", file=sys.stderr)
        return 0
    return copy_yar_files(source, dest)


def copy_yar_files(source: Path, dest: Path) -> int:
    """Recursively find .yar files and copy to destination.

    Files are flattened into the destination directory to avoid
    deeply nested structures from third-party repositories.
    """
    dest.mkdir(parents=True, exist_ok=True)
    count = 0

    for yar_file in sorted(source.rglob("*.yar")):
        # Flatten: copy all .yar files directly to destination.
        # Handle name conflicts by prefixing with parent directory.
        target = dest / yar_file.name
        if target.exists():
            # Conflict: prefix with parent directory name.
            parent_name = yar_file.parent.name
            target = dest / f"{parent_name}_{yar_file.name}"
        shutil.copy2(yar_file, target)
        print(f"  Imported: {target.name}")
        count += 1

    return count


def list_rules() -> None:
    """List all rule files."""
    if not RULES_DIR.exists():
        print("rules/ directory does not exist")
        return

    yar_files = sorted(RULES_DIR.rglob("*.yar"))
    if not yar_files:
        print("No .yar files found")
        return

    print(f"Total {len(yar_files)} rule files:")
    for f in yar_files:
        size = f.stat().st_size
        print(f"  {f.relative_to(RULES_DIR)}  ({size:,} bytes)")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Import YARA rules from community repositories",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Import from Yara-Rules community
  python scripts/import_rules.py https://github.com/Yara-Rules/rules

  # Import from signature-base
  python scripts/import_rules.py https://github.com/Neo23x0/signature-base

  # Import into signatures repository
  python scripts/import_rules.py https://github.com/Neo23x0/signature-base \\
      --out ../zephyr-scan-signatures/yara/imported

  # Import from local directory
  python scripts/import_rules.py /path/to/rules

  # List imported rules
  python scripts/import_rules.py --list

  # Hot-reload after import
  curl -X POST http://localhost:8080/api/v1/rules/reload
""",
    )
    parser.add_argument("source", nargs="?", help="Git URL or local directory path")
    parser.add_argument("--list", action="store_true", help="List rule files")
    parser.add_argument("--out", type=Path, default=IMPORTED_DIR, help="Import destination directory")

    args = parser.parse_args()

    if args.list:
        list_rules()
        return 0

    if not args.source:
        parser.print_help()
        return 1

    if is_git_url(args.source):
        count = import_from_git(args.source, args.out)
    else:
        count = import_from_local(Path(args.source), args.out)

    if count == 0:
        print("No .yar files found")
        return 1

    print(f"\nImported {count} rule files to {args.out}")
    print(f"Call hot-reload to activate new rules:")
    print(f"  curl -X POST http://localhost:8080/api/v1/rules/reload")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
