# ZephyrScan Benchmark Report

Generated: 2026-12-27 (post streaming-quadratic fix)

## Environment

| | |
|---|---|
| Build | release |
| Rules backend | yara-x |
| AI layer | disabled (L1 only) |

## Scan Latency

| Payload | Bytes | Iterations | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---|---|---|---|---|
| 1 KB | 78 | 200 | 0.9 | 1.1 | 1.2 |
| 100 KB | 101,653 | 100 | 4.8 | 5.0 | 5.1 |
| 1 MB | 1,048,332 | 30 | 21.7 | 22.1 | 22.1 |
| 10 MB | 10,482,618 | 10 | 186.9 | 188.6 | 188.6 |

## Throughput

| Concurrency | Requests | Duration (s) | req/s | p50 (ms) | p95 (ms) |
|---|---|---|---|---|---|
| 1 | 10 | 0.12 | 80 | 15.1 | 15.6 |
| 10 | 100 | 0.04 | 2674 | 3.1 | 4.9 |
| 50 | 500 | 0.18 | 2820 | 13.1 | 21.3 |
| 100 | 1000 | 0.42 | 2356 | 21.9 | 38.6 |

## Detection Capability

| Metric | Result | Target |
|---|---|---|
| Known threat detection rate | 100.0% (3/3) | >= 99% |
| False positive rate | 0.0% (0/2) | <= 0.1% |

## Memory

Server RSS after a burst of 50 scans: **22.3 MB** (target <= 512 MB)

## Notes

- Latency measured end-to-end over HTTP, including JSON serialization.
- AI layer disabled; loading a model will add L2 inference overhead per scan.
- 2026-12-27: the streaming early-verdict re-scanned the growing buffer per
  window (O(n²/window)); 10 MiB measured 1905 ms before the fix, 187 ms
  after. Current figures reflect the wider detection stack (decode views
  through the full detector set, per-scan recording) — the pre-R/O/U 77 ms
  baseline predates those layers.
- Detection capability measured against the sample corpus in `tests/test_samples/`. This is a small corpus — ratios are indicative only and not statistically significant.
