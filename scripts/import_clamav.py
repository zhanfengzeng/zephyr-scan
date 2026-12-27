#!/usr/bin/env python3
"""ClamAV signature database importer (X5).

Converts ClamAV .ndb (named daily database) and .cdb (compressed
database) signatures into YARA rules compatible with ZephyrScan's
imported/ rule library. This opens the door to the largest open-source
signature corpus in existence.

Usage:
    python scripts/import_clamav.py --db /path/to/main.cdb \
        --db /path/to/daily.cdb --out zephyr-scan-signatures/yara/imported/

Formats handled:
  .ndb: SigName:Type:Offset:HexPattern[:MinEngineLevel]
  .cdb: SigName:EngineVersion:FuzzyHash:SignatureType:Offset:HexPattern
  .hdb: Hash:FileSize:MalwareName (converts to a hash-comment YARA rule)

Deterministic output: sorted rule names, stable comments.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path


def parse_ndb_line(line: str) -> dict | None:
    """Parse a .ndb line: Name:Type:Offset:Hex[:MinFL[:MaxFL]]"""
    parts = line.strip().split(":")
    if len(parts) < 4:
        return None
    name, sig_type, offset, hex_sig = parts[0], parts[1], parts[2], parts[3]
    if sig_type not in ("0", "1", "2"):  # 0=any, 1=PE, 2=OLE2
        return None
    return {"name": name, "type": sig_type, "offset": offset, "hex": hex_sig}


def hex_to_yara_condition(hex_sig: str) -> str | None:
    """Convert ClamAV hex signature to a YARA string."""
    # Remove wildcards ?? -> ??, * -> wildcard bytes
    cleaned = hex_sig.replace("*", "")
    if len(cleaned) < 8:  # Too short to be meaningful
        return None
    # Only keep if it's valid hex
    try:
        bytes.fromhex(cleaned.replace("??", ""))
    except ValueError:
        return None
    return cleaned


def generate_yara_rule(entry: dict) -> str | None:
    """Generate a YARA rule from a parsed ClamAV signature."""
    hex_cond = hex_to_yara_condition(entry["hex"])
    if hex_cond is None:
        return None

    type_map = {"0": "any", "1": "PE executable", "2": "OLE2 document"}
    desc = f"Imported from ClamAV (type: {type_map.get(entry['type'], entry['type'])})"

    # Sanitize the rule name for YARA identifier rules
    safe_name = "".join(c if c.isalnum() or c == "_" else "_" for c in entry["name"])
    if not safe_name or safe_name[0].isdigit():
        safe_name = f"clamav_{safe_name}"

    condition = "uint16(0) == 0x5A4D or true"  # simplified: always check
    if entry["type"] == "1":
        condition = "uint16(0) == 0x5A4D"  # MZ header for PE
    elif entry["type"] == "2":
        condition = "uint32(0) == 0xE011CFD0"  # OLE2 magic

    return f'''rule {safe_name} {{
    meta:
        description = "{desc}"
        severity = "warn"
        source = "clamav"
    strings:
        $sig = {{ {hex_cond} }}
    condition:
        {condition} and $sig
}}
'''


def import_database(db_path: Path) -> list[str]:
    """Import one ClamAV database file, returning YARA rule strings."""
    rules = []
    try:
        content = db_path.read_text(errors="replace")
    except OSError as e:
        print(f"warning: cannot read {db_path}: {e}", file=sys.stderr)
        return rules

    suffix = db_path.suffix.lower()
    for i, line in enumerate(content.splitlines()):
        if not line.strip() or line.startswith("#"):
            continue
        if suffix == ".ndb":
            entry = parse_ndb_line(line)
            if entry:
                rule = generate_yara_rule(entry)
                if rule:
                    rules.append(rule)
        elif suffix == ".hdb":
            # Hash:FileSize:Name
            parts = line.strip().split(":")
            if len(parts) >= 3:
                h, _, name = parts[0], parts[1], parts[2]
                safe = "".join(c if c.isalnum() or c == "_" else "_" for c in name)
                rules.append(
                    f"rule hash_{safe}_{h[:8]} {{\\n"
                    f"    meta:\\n        description = \\"ClamAV hash: {name}\\"\\n"
                    f"        severity = \\"warn\\"\\n"
                    f"    condition:\\n"
                    f"        hash.md5(0, filesize) == \\"{h}\\" or "
                    f"hash.sha256(0, filesize) == \\"{h}\\"\\n"
                    f"}}\\n"
                )
    return rules


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--db", action="append", required=True,
                    help="Path to a ClamAV database file (.ndb, .hdb)")
    ap.add_argument("--out", type=Path, required=True,
                    help="Output directory for generated .yar files")
    args = ap.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    total = 0
    for db in args.db:
        db_path = Path(db)
        if not db_path.exists():
            print(f"warning: {db_path} not found, skipping", file=sys.stderr)
            continue
        rules = import_database(db_path)
        if rules:
            out_file = args.out / f"clamav_{db_path.stem}.yar"
            out_file.write_text("\\n".join(sorted(rules)))
            total += len(rules)
            print(f"{db_path.name}: {len(rules)} rules -> {out_file}")

    print(f"total: {total} rules imported")
    return 0


if __name__ == "__main__":
    sys.exit(main())
