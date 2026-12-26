# The 10× Latency Regression Your Benchmark Cannot See

> Engineering note 1 of 3. Every number here is reproducible from this
> repository: the commands, the commit anchors and the regression test are
> linked inline.

## The claim

A streaming "early verdict" feature — scan data as it arrives, block
malicious uploads before the body finishes — re-ran the **entire detection
pipeline on every network chunk** once its trigger window filled. On a
10 MiB upload it multiplied latency by ~10×: **p50 1905 ms before the fix,
187 ms after**. No benchmark caught it, because of a structural blind spot:
**benchmark clients send bodies in one chunk; production uploads arrive in
many.**

## The code shape that did it

```rust
// read_body_streaming — before
while let Some(chunk) = stream.next().await {
    buf.extend_from_slice(&chunk);
    if buf.len() > max_bytes { return StreamOutcome::TooLarge; }
    if cfg.stream_early_verdict && buf.len() >= window_size {
        let report = pipeline::run(&req_from(&buf), cfg);   // FULL scan
        if report.should_block() { return EarlyVerdict(buf, report); }
    }
}
```

The comment above it said *"attempt once enough data has arrived"*. The
code had no state: every chunk past the window threshold paid a full
pipeline run over the **accumulated buffer**. Sum over chunks:

```
total work ≈ Σ scan(i × chunk)  =  O(n² / chunk)
```

A 10 MiB body over ~64 KiB writes is ~160 full scans averaging 5 MiB each.

## Why the gates stayed green

Three layers of assurance all missed it:

1. **The latency benchmark** builds a `Bytes` body and POSTs it — the HTTP
   framework delivers it as one frame. The loop runs once; the early
   attempt fires once. Fast path certified ✅.
2. **The performance gate** (`scripts/benchmark.py --gate`) enforces
   p99 ≤ 2000 ms for 10 MiB. During the regression the measured p99 was
   ~1991 ms — **the threshold had silently re-calibrated around the bug it
   existed to catch.** A gate with no memory of its baseline is a rubber
   stamp.
3. **The detection gates** passed — the bug cost time, not correctness.

The regression surfaced only when a routine benchmark re-run landed on a
machine where the numbers could not be explained, and a layer-by-layer
bisection (decode off / heuristics off / early-verdict off) isolated the
growing-buffer rescan.

## The fix, and why the obvious version is still quadratic

Step 1 attempt: keep `last_attempt_len`, re-attempt **once per window** of
new data. Still wrong:

```
attempts = n / window,   scan size grows linearly   →   O(n² / window)
```

Measured: better, still 25× over baseline. The quadratic is in the *design*
(scanning the whole arrived buffer), not the frequency.

The shipped fix takes the semantics the comment always claimed:

1. **One attempt per request**, when the first window fills (`src/server/http.rs`,
   `early_attempted`). "Early" means early in the stream — where malicious
   headers and fast threats live. Everything else is caught by the
   authoritative final scan, which the code already runs.
2. **The attempt scans at most `scan.stream_early_max_bytes`** (default
   1 MiB) of the arrived head — otherwise a body arriving in one piece
   pays a *second full scan* here.

Both are pinned by `early_verdict_attempts_once` in `src/server/http.rs`
tests: the guard fires when the window fills and, by construction, only
once.

## Reproduce

```bash
./target/release/zephyr-scan --config conf/zephyrscan.toml.example &
python3 scripts/benchmark.py --url http://127.0.0.1:8080 --gate
# 10 MiB row: p50 ≈ 187 ms (was 1905 ms before the fix — see git history
# of src/server/http.rs around commit 4649f41)
```

## The lessons

- **A single-shot client and a chunked client exercise different code.**
  Any streaming feature needs a chunked-upload latency case in its gate,
  or the gate certifies a path nobody uses.
- **Comments are specifications.** "Attempt once" written above a loop with
  no once-enforcement is a bug with documentation.
- **Gates need baselines with provenance.** When a gate threshold drifts
  to "just under whatever we currently measure", it stops being a gate.
  This repository's answer: the README *Measured Results* table pins each
  number to a commit and a reproduction command, and thresholds cite it.
