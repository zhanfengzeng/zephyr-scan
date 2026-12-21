#!/usr/bin/env python3
"""Import malware hashes from MalwareBazaar into ZephyrScan signatures.

Downloads recent malware samples' hashes from MalwareBazaar and adds them
to the signatures repository's hash files.

Usage:
    python scripts/import_hashes.py --output ../zephyr-scan-signatures/hashes/
    python scripts/import_hashes.py --output hashes/ --days 7
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from datetime import datetime, timedelta
from pathlib import Path

MALWAREBAZAAR_API = "https://bazaar.abuse.ch/api/v1/"


def fetch_recent_hashes(days: int = 1) -> dict[str, list[str]]:
    """Fetch recent malware hashes from MalwareBazaar."""
    print(f"Fetching hashes from the last {days} day(s)...")

    # Query recent samples
    query = f"get_recent&selector={days}d"

    try:
        req = urllib.request.Request(
            MALWAREBAZAAR_API,
            data=f"query={query}".encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        with urllib.request.urlopen(req, timeout=30) as response:
            data = json.loads(response.read().decode())
    except Exception as e:
        print(f"Error fetching from MalwareBazaar: {e}", file=sys.stderr)
        return {"sha256": [], "sha1": [], "md5": []}

    hashes: dict[str, list[str]] = {"sha256": [], "sha1": [], "md5": []}

    if data.get("query_status") != "ok":
        print(f"API returned status: {data.get('query_status')}", file=sys.stderr)
        return hashes

    for sample in data.get("data", []):
        if sha256 := sample.get("sha256_hash"):
            hashes["sha256"].append(sha256)
        if sha1 := sample.get("sha1_hash"):
            hashes["sha1"].append(sha1)
        if md5 := sample.get("md5_hash"):
            hashes["md5"].append(md5)

    return hashes


def update_hash_file(path: Path, new_hashes: list[str]) -> int:
    """Update hash file with new hashes. Returns count of added hashes."""
    if not new_hashes:
        return 0

    # Read existing hashes
    existing: set[str] = set()
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                existing.add(line.split()[0])

    # Add new hashes
    added = 0
    with path.open("a", encoding="utf-8") as f:
        for hash_value in new_hashes:
            if hash_value not in existing:
                f.write(f"{hash_value}\n")
                added += 1
                existing.add(hash_value)

    return added


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Import malware hashes from MalwareBazaar"
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("../zephyr-scan-signatures/hashes"),
        help="Output directory for hash files",
    )
    parser.add_argument(
        "--days",
        type=int,
        default=1,
        help="Fetch hashes from last N days (default: 1)",
    )
    args = parser.parse_args()

    args.output.mkdir(parents=True, exist_ok=True)

    hashes = fetch_recent_hashes(args.days)

    total_added = 0
    for hash_type, hash_list in hashes.items():
        if not hash_list:
            continue
        hash_file = args.output / f"{hash_type}.txt"
        added = update_hash_file(hash_file, hash_list)
        print(f"  {hash_type}: {added} new hashes added")
        total_added += added

    if total_added == 0:
        print("No new hashes to add")
    else:
        print(f"\nTotal: {total_added} hashes added")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
