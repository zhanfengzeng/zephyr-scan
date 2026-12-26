#!/usr/bin/env python3
"""ZephyrScan 基准测试套件。

测量项目简介中承诺的指标：

    | 指标                | 目标              |
    |---------------------|-------------------|
    | 10 MB 文件扫描      | <= 1 s（L1+L2）   |
    | 并发连接数          | >= 100            |
    | 内存（不含模型）    | <= 512 MB         |
    | 已知威胁检出率      | >= 99%            |
    | 误报率              | <= 0.1%           |

用法：
    python scripts/benchmark.py [--url http://localhost:8080] [--out docs/benchmark.md]

服务端必须已在运行。启动方式：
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

# 要基准测试的载荷大小，单位字节。
SIZES = [
    ("1 KB", 1024),
    ("100 KB", 100 * 1024),
    ("1 MB", 1024 * 1024),
    ("10 MB", 10 * 1024 * 1024),
]

# 每种大小的迭代次数。大载荷次数较少，以控制运行时间。
ITERATIONS = {"1 KB": 200, "100 KB": 100, "1 MB": 30, "10 MB": 10}

CONCURRENCY_LEVELS = [1, 10, 50, 100]

# ---------------------------------------------------------------------------
# 性能门槛
# ---------------------------------------------------------------------------
#
# 目标值此前只写在文档和报告里，没有任何东西强制执行它们 —— 报告打印
# "目标 >= 99%"，但回归到 60% 时脚本仍然返回 0。这些常量把目标变成门槛：
# `--gate` 下任何一条被突破即以非零码退出，供 CI 作为门禁。
#
# 延迟门槛刻意比 docs/benchmark.md 中的实测基线宽松得多。CI runner 共享
# 且性能波动很大，把门槛设在基线附近会得到一个随机变红的门禁，而人们很快
# 就会学会忽略它。这里的数字用于捕捉**量级**的回归（例如某个规则引入了
# 灾难性回溯，10 MB 扫描从 ~190 ms 变成 30 s），而不是 15% 的抖动。
GATE = {
    # 恶意样本必须全部检出。语料库很小，因此这里可以要求 100% 而非 99% ——
    # 允许漏检就意味着接受一个已知缺口被放行。
    "min_detection_rate": 100.0,
    # 误报必须为零。引擎是 fail-closed 且位于网关位置，误报不是日志里的
    # 警告，而是合法业务报文被拦截。
    "max_fp_rate": 0.0,
    # 10 MB 载荷的 p99 扫描延迟上限（毫秒）。实测基线约 189 ms（README Measured Results）。
    "max_p99_ms_10mb": 2000.0,
    # 1 KB 载荷的 p99 扫描延迟上限（毫秒）。实测基线约 27 ms。
    "max_p99_ms_1kb": 250.0,
    # 50 并发下的最小吞吐（req/s）。实测基线约 2411 req/s（README Measured Results）。
    "min_rps_50": 200.0,
    # 服务端 RSS 上限（MB）。目标 512 MB，CI runner 上放宽到同一数量级。
    "max_rss_mb": 512.0,
}


# ---------------------------------------------------------------------------
# 载荷生成
# ---------------------------------------------------------------------------

def make_xml(size: int) -> bytes:
    """构建约 `size` 字节的良性 XML 文档。

    使用少量大元素而非大量小元素，使载荷在每种大小下都保持在解析器
    200,000 节点上限之内。
    """
    header = b'<?xml version="1.0" encoding="UTF-8"?>\n<clinicalDocument>\n'
    footer = b"\n</clinicalDocument>"

    body = bytearray(header)
    # 每个 observation 携带约 4 KB 文本，因此 10 MB 需要约 2,500 个元素。
    text = b"x" * 4000
    chunk = b"  <observation><code>12345</code><value>" + text + b"</value></observation>\n"

    while len(body) + len(chunk) + len(footer) < size:
        body.extend(chunk)
    body.extend(footer)
    return bytes(body[:size]) if len(body) > size else bytes(body)


# ---------------------------------------------------------------------------
# HTTP 辅助
# ---------------------------------------------------------------------------

def scan(url: str, payload: bytes, content_type: str = "application/xml") -> tuple[float, dict]:
    """POST 一份载荷，返回 (elapsed_ms, response_json)。"""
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
# 基准测试
# ---------------------------------------------------------------------------

def bench_latency(url: str) -> list[dict]:
    """测量不同载荷大小下的扫描延迟。"""
    results = []

    for label, size in SIZES:
        payload = make_xml(size)
        iterations = ITERATIONS[label]
        timings = []

        # 预热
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
    """测量递增并发下的每秒请求数。"""
    payload = make_xml(1024)
    results = []

    for concurrency in CONCURRENCY_LEVELS:
        # 预热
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
        print(f"  并发={concurrency:>3}: {results[-1]['rps']:.0f} req/s")

    return results


def bench_detection(url: str) -> dict:
    """测量恶意样本的检出率和干净样本的误报率。"""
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

    print(f"  检出：{detected}/{malicious_total}（{detection_rate:.1f}%）")
    print(f"  误报：{false_positives}/{clean_total}（{fp_rate:.1f}%）")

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
    """测量突发扫描后的服务端 RSS。"""
    payload = make_xml(100 * 1024)

    # 突发以达到稳态
    for _ in range(50):
        scan(url, payload)

    # 查找服务进程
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
                # 内存列形如 "12,345 K"
                mem_kb = int(parts[4].replace(",", "").replace(" K", "").strip())
                print(f"  RSS：{mem_kb / 1024:.1f} MB")
                return {"rss_mb": mem_kb / 1024}
    except (subprocess.SubprocessError, ValueError, OSError) as err:
        print(f"  （内存测量不可用：{err}）")

    return {"rss_mb": None}


# ---------------------------------------------------------------------------
# 门槛评估
# ---------------------------------------------------------------------------

def evaluate_gates(
    latency: list[dict],
    throughput: list[dict],
    detection: dict,
    memory: dict,
) -> list[str]:
    """对照 GATE 逐项检查，返回被突破的条目说明列表（空列表 = 全部通过）。

    每个失败项都说明测得的数值和门槛值，因此 CI 的日志本身就足以定位问题，
    不需要再去翻报告。
    """
    failures: list[str] = []

    # 检测能力。这两项最重要：检出率下降意味着威胁被放行，误报上升意味着
    # 合法流量被拦截 —— 两个方向都是直接的生产事故。
    if detection["malicious_total"] == 0:
        failures.append("恶意语料库为空 —— 检出率门槛无法评估")
    elif detection["detection_rate"] < GATE["min_detection_rate"]:
        missed = ", ".join(detection["missed"]) or "?"
        failures.append(
            f"检出率 {detection['detection_rate']:.1f}% 低于门槛 "
            f"{GATE['min_detection_rate']:.1f}%（漏检：{missed}）"
        )

    if detection["clean_total"] == 0:
        failures.append("良性语料库为空 —— 误报率门槛无法评估")
    elif detection["fp_rate"] > GATE["max_fp_rate"]:
        flagged = ", ".join(detection["flagged"]) or "?"
        failures.append(
            f"误报率 {detection['fp_rate']:.1f}% 高于门槛 "
            f"{GATE['max_fp_rate']:.1f}%（误报：{flagged}）"
        )

    # 延迟。按标签查找而非按位置，因此 SIZES 的顺序变化不会静默地检查错行。
    by_size = {row["size"]: row for row in latency}
    for label, key in (("1 KB", "max_p99_ms_1kb"), ("10 MB", "max_p99_ms_10mb")):
        row = by_size.get(label)
        if row is None:
            failures.append(f"缺少 {label} 的延迟测量 —— 门槛无法评估")
            continue
        limit = GATE[key]
        if row["p99"] > limit:
            failures.append(
                f"{label} 载荷 p99 延迟 {row['p99']:.1f} ms 超过门槛 {limit:.1f} ms"
            )

    # 吞吐。
    by_concurrency = {row["concurrency"]: row for row in throughput}
    row = by_concurrency.get(50)
    if row is None:
        failures.append("缺少并发=50 的吞吐测量 —— 门槛无法评估")
    elif row["rps"] < GATE["min_rps_50"]:
        failures.append(
            f"并发=50 吞吐 {row['rps']:.0f} req/s 低于门槛 {GATE['min_rps_50']:.0f} req/s"
        )

    # 内存。测不到时不算失败 —— 该测量只在 Windows 上实现（见 bench_memory），
    # 在 Linux CI runner 上始终为 None，把它算作失败会让门禁永远为红。
    if memory.get("rss_mb") is not None and memory["rss_mb"] > GATE["max_rss_mb"]:
        failures.append(
            f"服务端 RSS {memory['rss_mb']:.1f} MB 超过门槛 {GATE['max_rss_mb']:.1f} MB"
        )

    return failures


# ---------------------------------------------------------------------------
# 报告
# ---------------------------------------------------------------------------

def write_report(
    out: Path,
    latency: list[dict],
    throughput: list[dict],
    detection: dict,
    memory: dict,
) -> None:
    lines = [
        "# ZephyrScan 基准测试报告",
        "",
        f"生成时间：{time.strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "## 环境",
        "",
        "| | |",
        "|---|---|",
        "| 构建 | release |",
        "| 规则后端 | yara-x |",
        "| AI 层 | 已禁用（仅 L1） |",
        "",
        "## 扫描延迟",
        "",
        "| 载荷 | 字节数 | 迭代次数 | p50 (ms) | p95 (ms) | p99 (ms) |",
        "|---|---|---|---|---|---|",
    ]

    for row in latency:
        lines.append(
            f"| {row['size']} | {row['bytes']:,} | {row['iterations']} "
            f"| {row['p50']:.1f} | {row['p95']:.1f} | {row['p99']:.1f} |"
        )

    lines += [
        "",
        "## 吞吐量",
        "",
        "| 并发数 | 请求数 | 耗时 (s) | req/s | p50 (ms) | p95 (ms) |",
        "|---|---|---|---|---|---|",
    ]

    for row in throughput:
        lines.append(
            f"| {row['concurrency']} | {row['requests']} | {row['wall_secs']:.2f} "
            f"| {row['rps']:.0f} | {row['p50']:.1f} | {row['p95']:.1f} |"
        )

    lines += [
        "",
        "## 检测能力",
        "",
        "| 指标 | 结果 | 目标 |",
        "|---|---|---|",
        f"| 已知威胁检出率 | {detection['detection_rate']:.1f}% ({detection['detected']}/{detection['malicious_total']}) | >= 99% |",
        f"| 误报率 | {detection['fp_rate']:.1f}% ({detection['false_positives']}/{detection['clean_total']}) | <= 0.1% |",
        "",
    ]

    if detection["missed"]:
        lines += ["漏检样本：" + ", ".join(detection["missed"]), ""]
    if detection["flagged"]:
        lines += ["误报样本：" + ", ".join(detection["flagged"]), ""]

    lines += ["## 内存", ""]
    if memory["rss_mb"] is not None:
        lines += [
            f"50 次扫描突发后的服务端 RSS：**{memory['rss_mb']:.1f} MB**（目标 <= 512 MB）",
            "",
        ]
    else:
        lines += ["此平台不支持内存测量。", ""]

    lines += [
        "## 说明",
        "",
        "- 延迟通过 HTTP 端到端测量，包含 JSON 序列化。",
        "- AI 层已禁用；加载模型后 L2 推理会增加每次扫描的开销。",
        "- 检测能力基于 `tests/test_samples/` 中的样本语料测量。",
        "  这是一个小语料库 —— 比率仅供参考，不具备统计显著性。",
        "",
    ]

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"\n报告已写入 {out}")


# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8080")
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "docs" / "benchmark.md")
    parser.add_argument(
        "--gate",
        action="store_true",
        help="检查性能门槛，任一项被突破即以非零码退出（供 CI 门禁使用）",
    )
    parser.add_argument(
        "--json",
        type=Path,
        default=None,
        help="同时把原始测量结果写入该路径（便于 CI 归档与跨次比较）",
    )
    args = parser.parse_args()

    if not health(args.url):
        print(f"错误：{args.url}/health 不可达 —— zephyr-scan 是否在运行？", file=sys.stderr)
        return 1

    print(f"正在基准测试 {args.url}\n")

    print("延迟：")
    latency = bench_latency(args.url)

    print("\n吞吐量：")
    throughput = bench_throughput(args.url)

    print("\n检测能力：")
    detection = bench_detection(args.url)

    print("\n内存：")
    memory = bench_memory(args.url)

    write_report(args.out, latency, throughput, detection, memory)

    failures = evaluate_gates(latency, throughput, detection, memory)

    if args.json is not None:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(
            json.dumps(
                {
                    "latency": latency,
                    "throughput": throughput,
                    "detection": detection,
                    "memory": memory,
                    "gates": GATE,
                    "failures": failures,
                },
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        print(f"测量结果已写入 {args.json}")

    if args.gate:
        print("\n性能门槛：")
        if failures:
            for line in failures:
                print(f"  ✗ {line}", file=sys.stderr)
            print(
                f"\n{len(failures)} 项门槛被突破。",
                file=sys.stderr,
            )
            return 1
        print("  ✓ 全部通过")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
