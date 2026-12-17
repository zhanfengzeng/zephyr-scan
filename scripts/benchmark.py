#!/usr/bin/env python3
"""ZephyrScan benchmark suite.

Measures the metrics the project brief commits to:

    | Metric              | Target            |
    |---------------------|-------------------|
    | 10 MB file scan     | <= 1 s (L1+L2)    |
    | Concurrent conns    | >= 100            |
    | Memory (excl model) | <= 512 MB         |
    | Known-threat detect | >= 99%            |
    | False positive rate | <= 0.1%           |

Usage:
    python scripts/benchmark.py [--url http://localhost:8080] [--out docs/benchmark.md]

The server must already be running. Start it with:
    ./target/release/zephyr-scan --config conf/zephyrscan.toml.example
"""

from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLES = REPO_ROOT / "tests" / "test_samples"

# Payload sizes to benchmark, in bytes.
SIZES = [
    ("1 KB", 1024),
    ("100 KB", 100 * 1024),
    ("1 MB", 1024 * 1024),
    ("10 MB", 10 * 1024 * 1024),
]

# Iterations per size. Fewer for large payloads to keep the run bounded.
ITERATIONS = {"1 KB": 200, "100 KB": 100, "1 MB": 30, "10 MB": 10}

CONCURRENCY_LEVELS = [1, 10, 50, 100]


# ---------------------------------------------------------------------------
# Payload generation
# ---------------------------------------------------------------------------

def make_xml(size: int) -> bytes:
    """Build a benign XML document of approximately `size` bytes.

    Uses a small number of large elements rather than many small ones, so the
    payload stays under the parser's 200,000-node ceiling at every size.
    """
    header = b'<?xml version="1.0" encoding="UTF-8"?>\n<clinicalDocument>\n'
    footer = b"\n</clinicalDocument>"

    body = bytearray(header)
    # Each observation carries ~4 KB of text, so 10 MB needs ~2,500 elements.
    text = b"x" * 4000
    chunk = b"  <observation><code>12345</code><value>" + text + b"</value></observation>\n"

    while len(body) + len(chunk) + len(footer) < size:
        body.extend(chunk)
    body.extend(footer)
    return bytes(body[:size]) if len(body) > size else bytes(body)


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

def scan(url: str, payload: bytes, content_type: str = "application/xml") -> tuple[float, dict]:
    """POST a payload and return (elapsed_ms, response_json)."""
    request = urllib.request.Request(
        f"{url}/api/v1/scan",
        data=payload,
        headers={"Content-Type": content_type},
        method="POST",
    )

    started = time.perf_counter()
    with urllib.request.urlopen(request, timeout=120) as response:
        body = response.read()
    elapsed_ms = (time.perf_counter() - started) * 1000

    return elapsed_ms, json.loads(body)


def health(url: str) -> bool:
    try:
        with urllib.request.urlopen(f"{url}/health", timeout=5) as response:
            return response.status == 200
    except (urllib.error.URLError, OSError):
        return False


# ---------------------------------------------------------------------------
# Benchmarks
# ---------------------------------------------------------------------------

def bench_latency(url: str) -> list[dict]:
    """Measure scan latency across payload sizes."""
    results = []

    for label, size in SIZES:
        payload = make_xml(size)
        iterations = ITERATIONS[label]
        timings = []

        # Warm-up
        scan(url, payload)

        for _ in range(iterations):
            elapsed_ms, _ = scan(url, payload)
            timings.append(elapsed_ms)

        timings.sort()
        results.append(
            {
                "size": label,
                "bytes": len(payload),
                "iterations": iterations,
                "p50": statistics.median(timings),
                "p95": timings[int(len(timings) * 0.95)],
                "p99": timings[int(len(timings) * 0.99)],
                "mean": statistics.mean(timings),
            }
        )
        print(f"  {label:>8}: p50={results[-1]['p50']:.1f}ms p95={results[-1]['p95']:.1f}ms")

    return results


def bench_throughput(url: str) -> list[dict]:
    """Measure requests/second at increasing concurrency."""
    payload = make_xml(1024)
    results = []

    for concurrency in CONCURRENCY_LEVELS:
        # Warm-up
        scan(url, payload)

        def one(_: int) -> float:
            elapsed_ms, _ = scan(url, payload)
            return elapsed_ms

        started = time.perf_counter()
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            timings = list(pool.map(one, range(concurrency * 10)))
        wall = time.perf_counter() - started

        results.append(
            {
                "concurrency": concurrency,
                "requests": len(timings),
                "wall_secs": wall,
                "rps": len(timings) / wall,
                "p50": statistics.median(timings),
                "p95": sorted(timings)[int(len(timings) * 0.95)],
            }
        )
        print(f"  concurrency={concurrency:>3}: {results[-1]['rps']:.0f} req/s")

    return results


def bench_detection(url: str) -> dict:
    """Measure detection rate on malicious samples and false positives on clean ones."""
    malicious_dir = SAMPLES / "malicious"
    clean_dir = SAMPLES / "clean"

    detected = 0
    malicious_total = 0
    missed = []

    for path in sorted(malicious_dir.glob("*")):
        if not path.is_file():
            continue
        malicious_total += 1
        _, report = scan(url, path.read_bytes(), "application/octet-stream")
        if report["verdict"] in ("malicious", "error"):
            detected += 1
        else:
            missed.append(path.name)

    false_positives = 0
    clean_total = 0
    flagged = []

    for path in sorted(clean_dir.glob("*")):
        if not path.is_file():
            continue
        clean_total += 1
        _, report = scan(url, path.read_bytes(), "application/octet-stream")
        if report["verdict"] != "clean":
            false_positives += 1
            flagged.append(path.name)

    detection_rate = (detected / malicious_total * 100) if malicious_total else 0.0
    fp_rate = (false_positives / clean_total * 100) if clean_total else 0.0

    print(f"  detection: {detected}/{malicious_total} ({detection_rate:.1f}%)")
    print(f"  false positives: {false_positives}/{clean_total} ({fp_rate:.1f}%)")

    return {
        "malicious_total": malicious_total,
        "detected": detected,
        "detection_rate": detection_rate,
        "missed": missed,
        "clean_total": clean_total,
        "false_positives": false_positives,
        "fp_rate": fp_rate,
        "flagged": flagged,
    }


def bench_memory(url: str) -> dict:
    """Measure server RSS after a burst of scans."""
    payload = make_xml(100 * 1024)

    # Burst to reach steady state
    for _ in range(50):
        scan(url, payload)

    # Find the server process
    try:
        output = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq zephyr-scan.exe", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        for line in output.stdout.strip().splitlines():
            parts = [p.strip('"') for p in line.split('","')]
            if len(parts) >= 5:
                # Memory column looks like "12,345 K"
                mem_kb = int(parts[4].replace(",", "").replace(" K", "").strip())
                print(f"  RSS: {mem_kb / 1024:.1f} MB")
                return {"rss_mb": mem_kb / 1024}
    except (subprocess.SubprocessError, ValueError, OSError) as err:
        print(f"  (memory measurement unavailable: {err})")

    return {"rss_mb": None}


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def write_report(
    out: Path,
    latency: list[dict],
    throughput: list[dict],
    detection: dict,
    memory: dict,
) -> None:
    lines = [
        "# ZephyrScan Benchmark Report",
        "",
        f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "## Environment",
        "",
        "| | |",
        "|---|---|",
        "| Build | release |",
        "| Rule backend | yara-x |",
        "| AI layer | disabled (L1 only) |",
        "",
        "## Scan latency",
        "",
        "| Payload | Bytes | Iterations | p50 (ms) | p95 (ms) | p99 (ms) |",
        "|---|---|---|---|---|---|",
    ]

    for row in latency:
        lines.append(
            f"| {row['size']} | {row['bytes']:,} | {row['iterations']} "
            f"| {row['p50']:.1f} | {row['p95']:.1f} | {row['p99']:.1f} |"
        )

    lines += [
        "",
        "## Throughput",
        "",
        "| Concurrency | Requests | Wall (s) | req/s | p50 (ms) | p95 (ms) |",
        "|---|---|---|---|---|---|",
    ]

    for row in throughput:
        lines.append(
            f"| {row['concurrency']} | {row['requests']} | {row['wall_secs']:.2f} "
            f"| {row['rps']:.0f} | {row['p50']:.1f} | {row['p95']:.1f} |"
        )

    lines += [
        "",
        "## Detection",
        "",
        "| Metric | Result | Target |",
        "|---|---|---|",
        f"| Known-threat detection | {detection['detection_rate']:.1f}% ({detection['detected']}/{detection['malicious_total']}) | >= 99% |",
        f"| False positive rate | {detection['fp_rate']:.1f}% ({detection['false_positives']}/{detection['clean_total']}) | <= 0.1% |",
        "",
    ]

    if detection["missed"]:
        lines += ["Missed samples: " + ", ".join(detection["missed"]), ""]
    if detection["flagged"]:
        lines += ["False positives: " + ", ".join(detection["flagged"]), ""]

    lines += ["## Memory", ""]
    if memory["rss_mb"] is not None:
        lines += [
            f"Server RSS after a 50-scan burst: **{memory['rss_mb']:.1f} MB** (target <= 512 MB)",
            "",
        ]
    else:
        lines += ["Memory measurement unavailable on this platform.", ""]

    lines += [
        "## Notes",
        "",
        "- Latency is measured end to end over HTTP, including JSON serialization.",
        "- The AI layer is disabled; L2 inference adds per-scan cost once a model is loaded.",
        "- Detection is measured against the sample corpus in `tests/test_samples/`.",
        "  This is a small corpus — the rates are indicative, not statistically significant.",
        "",
    ]

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"\nreport written to {out}")


# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8080")
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "docs" / "benchmark.md")
    args = parser.parse_args()

    if not health(args.url):
        print(f"error: {args.url}/health is not reachable — is zephyr-scan running?", file=sys.stderr)
        return 1

    print(f"benchmarking {args.url}\n")

    print("latency:")
    latency = bench_latency(args.url)

    print("\nthroughput:")
    throughput = bench_throughput(args.url)

    print("\ndetection:")
    detection = bench_detection(args.url)

    print("\nmemory:")
    memory = bench_memory(args.url)

    write_report(args.out, latency, throughput, detection, memory)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
