# ZephyrScan 基准测试报告

生成时间：2026-12-26 12:38:02

## 环境

| | |
|---|---|
| 构建 | release |
| 规则后端 | yara-x |
| AI 层 | 已禁用（仅 L1） |

## 扫描延迟

| 载荷 | 字节数 | 迭代次数 | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---|---|---|---|---|
| 1 KB | 78 | 200 | 0.9 | 1.0 | 1.2 |
| 100 KB | 101,653 | 100 | 4.6 | 4.8 | 6.2 |
| 1 MB | 1,048,332 | 30 | 20.6 | 21.0 | 21.0 |
| 10 MB | 10,482,618 | 10 | 178.5 | 179.5 | 179.5 |

## 吞吐量

| 并发数 | 请求数 | 耗时 (s) | req/s | p50 (ms) | p95 (ms) |
|---|---|---|---|---|---|
| 1 | 10 | 0.01 | 948 | 1.0 | 1.3 |
| 10 | 100 | 0.04 | 2372 | 3.7 | 6.3 |
| 50 | 500 | 0.21 | 2435 | 14.6 | 28.0 |
| 100 | 1000 | 0.41 | 2460 | 20.8 | 46.8 |

## 检测能力

| 指标 | 结果 | 目标 |
|---|---|---|
| 已知威胁检出率 | 100.0% (7/7) | >= 99% |
| 误报率 | 0.0% (0/4) | <= 0.1% |

## 内存

此平台不支持内存测量。

## 说明

- 延迟通过 HTTP 端到端测量，包含 JSON 序列化。
- AI 层已禁用；加载模型后 L2 推理会增加每次扫描的开销。
- 检测能力基于 `tests/test_samples/` 中的样本语料测量。
  这是一个小语料库 —— 比率仅供参考，不具备统计显著性。

## Case Study: The Streaming Early-Verdict O(n²) Regression

The headline numbers above hide a regression class worth naming, because it
is invisible to the benchmark that produced them.

**The bug.** The streaming early-verdict attempt re-ran the FULL pipeline on
the accumulated buffer on every chunk once the window filled. The comment
said "attempt once"; the code had no state. A body arriving as one chunk —
which is exactly what a benchmark client sends — executes the loop once and
cannot show it. A body arriving as many network-sized chunks pays
O(n²/chunk): each attempt rescans everything that arrived before it.

**Measured.** 10 MiB payload, p50 end-to-end: **1905 ms** before the fix,
**187 ms** after (~10.2×). The per-push performance gate stayed green the
whole time — its 2000 ms threshold had been calibrated around the
regression it was supposed to catch.

**The fix, in two steps.** (1) ONE attempt per request, when the first
window fills — the documented semantics; anything it misses is caught by
the authoritative final scan. An intermediate per-window cadence was
measured and still quadratic over the growing buffer. (2) The attempt scans
at most `scan.stream_early_max_bytes` (default 1 MiB) of the arrived head —
a body that arrives in one piece would otherwise pay a second full scan
here.

**The lesson.** A single-shot benchmark client and a chunked production
upload exercise different code paths. Latency gates need a chunked-upload
case, or they certify a path nobody uses. The regression test
(`early_verdict_attempts_once`, `src/server/http.rs`) pins the cadence.
