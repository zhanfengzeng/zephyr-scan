# ZephyrScan Benchmark Report

Generated: 2026-12-17 22:13:31

## Environment

| | |
|---|---|
| Build | release |
| Rule backend | yara-x |
| AI layer | disabled (L1 only) |

## Scan latency

| Payload | Bytes | Iterations | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---|---|---|---|---|
| 1 KB | 78 | 200 | 13.8 | 18.9 | 27.3 |
| 100 KB | 101,653 | 100 | 15.1 | 31.2 | 42.8 |
| 1 MB | 1,048,332 | 30 | 29.8 | 45.9 | 50.2 |
| 10 MB | 10,482,618 | 10 | 77.3 | 94.4 | 94.4 |

## Throughput

| Concurrency | Requests | Wall (s) | req/s | p50 (ms) | p95 (ms) |
|---|---|---|---|---|---|
| 1 | 10 | 0.12 | 80 | 15.1 | 15.6 |
| 10 | 100 | 0.04 | 2674 | 3.1 | 4.9 |
| 50 | 500 | 0.18 | 2820 | 13.1 | 21.3 |
| 100 | 1000 | 0.42 | 2356 | 21.9 | 38.6 |

## Detection

| Metric | Result | Target |
|---|---|---|
| Known-threat detection | 100.0% (3/3) | >= 99% |
| False positive rate | 0.0% (0/2) | <= 0.1% |

## Memory

Server RSS after a 50-scan burst: **22.3 MB** (target <= 512 MB)

## Notes

- Latency is measured end to end over HTTP, including JSON serialization.
- The AI layer is disabled; L2 inference adds per-scan cost once a model is loaded.
- Detection is measured against the sample corpus in `tests/test_samples/`.
  This is a small corpus — the rates are indicative, not statistically significant.
