#!/usr/bin/env bash
# Benchmark ZephyrScan against a corpus of sample files.
#
# Usage:
#   ./scripts/benchmark.sh [base_url] [iterations]
#
# Defaults: http://localhost:8080, 100 iterations per sample.
#
# Reports p50/p95/p99 latency per sample and the verdict distribution.

set -euo pipefail

BASE_URL="${1:-http://localhost:8080}"
ITERATIONS="${2:-100}"
SAMPLES_DIR="${SAMPLES_DIR:-tests/test_samples}"

if ! command -v curl >/dev/null 2>&1; then
    echo "error: curl is required" >&2
    exit 1
fi

if ! curl -fsS "${BASE_URL}/health" >/dev/null 2>&1; then
    echo "error: ${BASE_URL}/health is not reachable — is zephyr-scan running?" >&2
    exit 1
fi

echo "benchmarking ${BASE_URL} with ${ITERATIONS} iterations per sample"
echo

shopt -s nullglob
samples=("${SAMPLES_DIR}"/clean/* "${SAMPLES_DIR}"/malicious/*)

if [ ${#samples[@]} -eq 0 ]; then
    echo "error: no samples found under ${SAMPLES_DIR}" >&2
    exit 1
fi

printf "%-40s %8s %8s %8s %10s\n" "sample" "p50(ms)" "p95(ms)" "p99(ms)" "verdict"
printf "%-40s %8s %8s %8s %10s\n" "----------------------------------------" "--------" "--------" "--------" "----------"

for sample in "${samples[@]}"; do
    [ -f "${sample}" ] || continue

    times_file="$(mktemp)"
    verdict="unknown"

    for _ in $(seq 1 "${ITERATIONS}"); do
        # %{time_total} is seconds; convert to milliseconds.
        t="$(curl -sS -o /tmp/zephyr_resp.json -w '%{time_total}' \
            -X POST "${BASE_URL}/api/v1/scan" \
            -H 'Content-Type: application/octet-stream' \
            --data-binary "@${sample}")"
        awk -v t="${t}" 'BEGIN { printf "%.3f\n", t * 1000 }' >> "${times_file}"
    done

    verdict="$(grep -o '"verdict":"[a-z]*"' /tmp/zephyr_resp.json 2>/dev/null | head -1 | cut -d'"' -f4 || echo unknown)"

    p50="$(sort -n "${times_file}" | awk '{a[NR]=$1} END {print a[int(NR*0.50)]}')"
    p95="$(sort -n "${times_file}" | awk '{a[NR]=$1} END {print a[int(NR*0.95)]}')"
    p99="$(sort -n "${times_file}" | awk '{a[NR]=$1} END {print a[int(NR*0.99)]}')"

    printf "%-40s %8.2f %8.2f %8.2f %10s\n" "$(basename "${sample}")" "${p50}" "${p95}" "${p99}" "${verdict}"

    rm -f "${times_file}"
done

echo
echo "done"
