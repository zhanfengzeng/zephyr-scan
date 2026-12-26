#!/usr/bin/env python3
"""Generate a CycloneDX 1.5 SBOM from the Cargo dependency graph.

Uses only the Python standard library and `cargo metadata` — no third-party
packages, no network. Emits a CycloneDX JSON document listing every crate in
the resolved dependency graph (name, version, license, purl).

Usage:
    python scripts/generate_sbom.py                    # writes sbom.cdx.json
    python scripts/generate_sbom.py --output build/sbom.json
    python scripts/generate_sbom.py --pretty           # indented output

The output is suitable for release artifacts and supply-chain review.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

CYCLONEDX_SPEC_VERSION = "1.5"


def run_cargo_metadata(offline: bool) -> dict | None:
    """Resolve the dependency graph via `cargo metadata`.

    Defaults to `--offline` so the SBOM can be generated from the local
    Cargo cache without network access. Pass `--online` to allow fetching.
    Returns None when metadata cannot be resolved, signalling the caller to
    fall back to parsing Cargo.lock.
    """
    cmd = ["cargo", "metadata", "--format-version", "1"]
    if offline:
        cmd.append("--offline")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    except FileNotFoundError:
        sys.exit("error: cargo not found on PATH")
    except subprocess.CalledProcessError:
        return None
    return json.loads(proc.stdout)


def parse_cargo_lock(lock_path: Path) -> dict:
    """Fallback: build a metadata-shaped dict from Cargo.lock.

    `cargo metadata` may be unavailable offline (incomplete registry cache);
    Cargo.lock is always local and complete. This parses the `[[package]]`
    entries into the same shape `build_sbom` consumes, so the SBOM can always
    be generated.
    """
    if not lock_path.exists():
        sys.exit(f"error: cannot read {lock_path}")

    packages = []
    current: dict | None = None
    for raw in lock_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line == "[[package]]":
            if current:
                packages.append(current)
            current = {"name": "", "version": ""}
        elif current is not None and "=" in line:
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip('"')
            if key in ("name", "version"):
                current[key] = value
    if current:
        packages.append(current)

    # Identify the root package (the one named in Cargo.toml) by exclusion:
    # Cargo.lock lists every package; the application is the first entry whose
    # name matches the manifest name.
    manifest = Path("Cargo.toml").read_text(encoding="utf-8")
    root_name = ""
    root_version = "0.0.0"
    for line in manifest.splitlines():
        stripped = line.strip()
        if stripped.startswith("name") and "=" in stripped:
            root_name = stripped.partition("=")[2].strip().strip('"')
        elif stripped.startswith("version") and "=" in stripped and not root_name == "":
            root_version = stripped.partition("=")[2].strip().strip('"')
            break

    for pkg in packages:
        if pkg.get("name") == root_name:
            root_version = pkg.get("version", root_version)
            break

    shaped = [
        {
            "id": f"{p['name']} {p['version']}",
            "name": p["name"],
            "version": p["version"],
            "license": None,
        }
        for p in packages
        if p.get("name")
    ]

    root_id = f"{root_name} {root_version}"
    return {
        "packages": shaped,
        "resolve": {"root": root_id},
    }


def purl(name: str, version: str) -> str:
    """Package URL for a crates.io dependency."""
    return f"pkg:cargo/{name}@{version}"


def component_from_package(pkg: dict) -> dict:
    """Map a cargo metadata package to a CycloneDX component."""
    name = pkg["name"]
    version = pkg["version"]
    license_expr = pkg.get("license") or "unknown"

    component = {
        "type": "library",
        "name": name,
        "version": version,
        "purl": purl(name, version),
    }

    # CycloneDX accepts a simple license name/expression.
    if license_expr and license_expr != "unknown":
        component["licenses"] = [{"expression": license_expr}]

    # Optional: repository / homepage.
    repository = pkg.get("repository")
    if repository:
        component["externalReferences"] = [
            {"type": "vcs", "url": repository}
        ]

    return component


def build_sbom(metadata: dict) -> dict:
    """Assemble a CycloneDX 1.5 SBOM document."""
    packages = {p["id"]: p for p in metadata["packages"]}

    # The root package (the application itself). Fall back to a placeholder if
    # it is absent from the resolved set.
    root_id = metadata["resolve"]["root"]
    root = packages.get(root_id, {"name": "zephyr-scan", "version": "0.0.0"})

    components = [
        component_from_package(pkg)
        for pkg in packages.values()
        if pkg["id"] != root_id
    ]
    components.sort(key=lambda c: (c["name"], c["version"]))

    return {
        "bomFormat": "CycloneDX",
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [{"name": "generate_sbom.py"}],
            "component": {
                "type": "application",
                "name": root["name"],
                "version": root["version"],
                "purl": purl(root["name"], root["version"]),
            },
        },
        "components": components,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a CycloneDX SBOM from Cargo metadata.")
    parser.add_argument("--output", default="sbom.cdx.json", help="output file path")
    parser.add_argument("--pretty", action="store_true", help="indent the JSON output")
    parser.add_argument(
        "--online",
        action="store_true",
        help="allow cargo to fetch dependencies (default: offline, use local cache)",
    )
    args = parser.parse_args()

    metadata = run_cargo_metadata(offline=not args.online)
    degraded = False
    if metadata is None:
        # cargo metadata unavailable (e.g. incomplete offline registry cache) —
        # fall back to the local Cargo.lock, which is always complete for
        # names+versions, but carries NO licenses and NO dependency graph.
        # The degradation is recorded IN the document (properties), not only
        # on stderr: a consumer must be able to tell a full SBOM from a
        # names-only one without watching CI logs.
        print("warning: cargo metadata unavailable; Cargo.lock fallback used — "
              "licenses and dependency relationships are absent in this SBOM",
              file=sys.stderr)
        metadata = parse_cargo_lock(Path("Cargo.lock"))
        degraded = True
    sbom = build_sbom(metadata)
    if degraded:
        sbom.setdefault("properties", []).append({
            "name": "zephyrscan:sbom:degraded",
            "value": "cargo-metadata-unavailable; cargo-lock-fallback; "
                     "no-license-data; no-dependency-graph",
        })

    out_path = Path(args.output)
    if out_path.parent and not out_path.parent.exists():
        out_path.parent.mkdir(parents=True, exist_ok=True)

    indent = 2 if args.pretty else None
    out_path.write_text(json.dumps(sbom, indent=indent) + "\n", encoding="utf-8")

    count = len(sbom["components"])
    print(f"wrote {out_path} ({count} components, CycloneDX {CYCLONEDX_SPEC_VERSION})")


if __name__ == "__main__":
    main()
