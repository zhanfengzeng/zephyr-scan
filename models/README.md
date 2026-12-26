# Models

ONNX models used by the L2 AI analyzer.

## Status

**A trained model exists and has a validated recipe** (`zephyrscan-v1`,
~0.4 MB). It is not committed to git — regenerate it deterministically:

```bash
# 1. Python deps (torch CPU is enough)
python3 -m pip install --user torch --index-url https://download.pytorch.org/whl/cpu

# 2. Generate the corpus (deterministic; held-out test bank)
python3 scripts/build_dataset.py                 # -> data/, ~6.5k samples

# 3. Train + export + metrics
python3 scripts/train_model.py                   # -> models/zephyrscan-v1.onnx
                                                #    models/zephyrscan-v1-metrics.json
```

### Measured performance (v1, synthetic corpus)

| Split | AUC | Detection | False positives |
|---|---|---|---|
| val | 0.9782 | 97.8% (176/180) | 0% (0/600) |
| **test (held-out bank)** | 0.9788 | **97.7% (293/300)** | **0.67% (6/900)** |

Model-only numbers, scored on the parser's extracted text view (the same
`Parsed.text` the engine tokenizes — training on raw documents while the
engine scores extracted text is a distribution mismatch that cost 7% extra
engine-level false positives before it was fixed).

### Engine-level (full stack, `scripts/evaluate_corpus.py`)

| Configuration | Detection | False positives |
|---|---|---|
| L1 + decode + heuristics (no model, shipped default) | 88.0% (264/300) | **≤0.1%** (0–1/900) |
| Full stack with this model (`scan.ai_enabled = true`, threshold 0.05) | **99.7% (299/300)** | 0.33% (3/900) |

The AI layer's entire contribution is on the held-out payload variants —
exactly the "variant detection ≥ 85%" claim in the project brief, measured
against strings the rules never saw.

The test split uses **disjoint payload strings, names and value banks** from
training, so these numbers measure generalization to unseen variants — the
property the project brief calls "variant detection" — not memorization.

**Honest scope:** the corpus is synthetic (`scripts/build_dataset.py`). These
numbers say the model learned the classes this generator produces and
generalizes across their variants; they do **not** claim field performance
against real-world attacker tooling. Closing that gap needs real labeled data
(see `docs/supply-chain.md` for the corpus roadmap). The engine-level gate
(`scripts/evaluate_corpus.py`) keeps the full L1+decode+heuristic+L2 stack
honest in CI.

The recipe is fully reproducible: same corpus seed + same training seed →
same model bytes. `models/zephyrscan-v1-metrics.json` records the threshold,
hyperparameters and metrics of the artifact you deployed.

> **The engine still refuses the placeholder.** `scripts/make_placeholder_model.py`
> generates a 370-byte dummy that `Analyzer::load` rejects below
> `analyzer::MIN_MODEL_BYTES` (1024). This guard exists because the placeholder's
> output was once treated as a classification: with `scan.ai_enabled = true`,
> benign documents scored 1.000 and the engine blocked all legitimate traffic.
> The refusal degrades to `ai.model_missing` (Warn → Suspicious → Monitor)
> instead of asserting nonsense with confidence.

## Expected File

```
models/zephyrscan-v1.onnx
```

Point to it via `scan.model_path` in `conf/zephyrscan.toml`, enable
`scan.ai_enabled = true`, and set `scan.ai_threshold` to the value recorded in
`models/zephyrscan-v1-metrics.json` (v1 selected **0.05**).

## Contract

The model must match the shape assumed by `src/pipeline/analyzer.rs` and produced by `scripts/train_model.py`:

| | |
|---|---|
| Input | `input_ids`, `int64`, shape `[batch, 512]` (byte-level tokens, 0..255) |
| Output | `malicious_prob`, `float32`, shape `[batch, 1]`, range `0..1` |
| Size | ≤ 100 MB |

The engine scores every 512-byte window of the payload (stride 256, ~1 MiB
coverage) and takes the maximum probability against `scan.ai_threshold`.
Training mirrors this exactly: windows overlapping the embedded payload are
labeled malicious, surrounding windows of the same document benign.

Changing either side requires updating the other.

## Training

```bash
pip install torch
python scripts/train_model.py --data data --out models/zephyrscan-v1.onnx
```

See the docstring in `scripts/train_model.py` for the dataset layout and the
threshold-selection policy (smallest threshold whose validation false-positive
rate stays within `--fp-target`, default 1%).

## Distribution

Models are **not** committed to git — `*.onnx` is in `.gitignore`. Release them as build artifacts or distribute via Git LFS, and document the download steps in the release notes.
