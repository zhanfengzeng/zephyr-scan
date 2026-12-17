# Models

ONNX models used by the L2 AI analyzer.

## Status

**No trained model ships yet.** `scan.ai_enabled` defaults to `false`.

A **placeholder** model can be generated to exercise the inference pipeline
end to end:

```bash
pip install onnx
python scripts/make_placeholder_model.py
```

It computes `sigmoid(mean(input_ids) / 1000)` — not a classifier, but it
matches the contract and produces different outputs for different inputs, so
the full path (load → tokenize → infer → verdict) can be verified.

## Expected file

```
models/zephyrscan-v1.onnx
```

Point at it with `scan.model_path` in `conf/zephyrscan.toml`.

## Contract

The model must match the shape assumed by `src/pipeline/analyzer.rs` and
produced by `scripts/train_model.py`:

| | |
|---|---|
| Input | `input_ids`, `int64`, shape `[batch, 512]` |
| Output | `malicious_prob`, `float32`, shape `[batch, 1]`, range `0..1` |
| Size | ≤ 100 MB |

Changing either side requires changing both.

## Training

```bash
pip install torch
python scripts/train_model.py --data data --out models/zephyrscan-v1.onnx
```

See the docstring in `scripts/train_model.py` for the expected dataset layout.

## Distribution

Models are **not** committed to git — `*.onnx` is in `.gitignore`. Publish
them as release artifacts or via Git LFS, and document the download step in
the release notes.
