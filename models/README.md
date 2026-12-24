# Models

ONNX models used by the L2 AI analyzer.

## Status

**No trained model has been released yet.** `scan.ai_enabled` defaults to `false`.

You can generate a **placeholder** model to run the full inference pipeline end-to-end:

```bash
pip install onnx
python scripts/make_placeholder_model.py
```

It computes `sigmoid(mean(input_ids) / 1000)` — not a classifier, but it matches the contract and produces different outputs for different inputs, so it validates the full path (load → tokenize → infer → verdict).

> **The engine refuses to score against it.** The placeholder is 370 bytes, and
> the documented contract (input `[batch, 512]` int64, output `[batch, 1]` f32)
> needs at least one f32 weight per input feature — 2048 bytes — before any graph
> overhead. `Analyzer::load` therefore rejects anything below
> `analyzer::MIN_MODEL_BYTES` (1024) and says so.
>
> This guard exists because without it the placeholder's output was treated as a
> classification: with `scan.ai_enabled = true`, ordinary benign documents were
> scored 1.000 and the engine returned **Malicious, action Block** — a gateway
> that blocked all legitimate traffic, from a setting the documentation supports
> and a model the documentation tells you to generate. The refusal degrades to
> `ai.model_missing` (Warn → Suspicious → Monitor), so the engine reports the
> layer as unavailable instead of asserting nonsense with confidence.

## Expected File

```
models/zephyrscan-v1.onnx
```

Point to it via `scan.model_path` in `conf/zephyrscan.toml`.

## Contract

The model must match the shape assumed by `src/pipeline/analyzer.rs` and produced by `scripts/train_model.py`:

| | |
|---|---|
| Input | `input_ids`, `int64`, shape `[batch, 512]` |
| Output | `malicious_prob`, `float32`, shape `[batch, 1]`, range `0..1` |
| Size | ≤ 100 MB |

Changing either side requires updating the other.

## Training

```bash
pip install torch
python scripts/train_model.py --data data --out models/zephyrscan-v1.onnx
```

See the docstring in `scripts/train_model.py` for the expected dataset layout.

## Distribution

Models are **not** committed to git — `*.onnx` is in `.gitignore`. Release them as build artifacts or distribute via Git LFS, and document the download steps in the release notes.
