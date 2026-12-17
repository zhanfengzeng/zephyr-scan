# Models

ONNX models used by the L2 AI analyzer.

## Status

**No model ships with Phase 1.** `scan.ai_enabled` defaults to `false`, and
`src/pipeline/analyzer.rs` is a stub. The pipeline, config and verdict fusion
are already wired so that dropping a model in here and flipping the flag is
the only integration step.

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
