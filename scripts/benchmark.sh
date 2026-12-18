#!/usr/bin/env bash
# 针对样本文件语料库对 ZephyrScan 做基准测试。
#
# 用法：
#   ./scripts/benchmark.sh [base_url] [iterations]
#
# 默认值：http://localhost:8080，每个样本 100 次迭代。
#
# 报告每个样本的 p50/p95/p99 延迟和判定分布。

set -euo pipefail

BASE_URL="${1:-http://localhost:8080}"
ITERATIONS="${2:-100}"
SAMPLES_DIR="${SAMPLES_DIR:-tests/test_samples}"

if ! command -v curl >/dev/null 2>&1; then
    echo "错误：需要 curl" >&2
    exit 1
fi

if ! curl -fsS "${BASE_URL}/health" >/dev/null 2>&1; then
    echo "错误：${BASE_URL}/health 不可达 —— zephyr-scan 是否在运行？" >&2
    exit 1
fi

echo "正在基准测试 ${BASE_URL}，每个样本 ${ITERATIONS} 次迭代"
echo

shopt -s nullglob
samples=("${SAMPLES_DIR}"/clean/* "${SAMPLES_DIR}"/malicious/*)

if [ ${#samples[@]} -eq 0 ]; then
    echo "错误：在 ${SAMPLES_DIR} 下未找到样本" >&2
    exit 1
fi

printf "%-40s %8s %8s %8s %10s\n" "样本" "p50(ms)" "p95(ms)" "p99(ms)" "判定"
printf "%-40s %8s %8s %8s %10s\n" "----------------------------------------" "--------" "--------" "--------" "----------"

for sample in "${samples[@]}"; do
    [ -f "${sample}" ] || continue

    times_file="$(mktemp)"
    verdict="unknown"

    for _ in $(seq 1 "${ITERATIONS}"); do
        # %{time_total} 是秒；转换为毫秒。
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
echo "完成"
