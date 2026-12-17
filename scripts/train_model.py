#!/usr/bin/env python3
"""Train the ZephyrScan content classifier and export it to ONNX.

Phase 3 deliverable. This script is a scaffold: it defines the expected data
layout, model shape and export path so the Rust side can be built against a
stable contract before training data exists.

Expected dataset layout:

    data/
      train/
        malicious/   *.xml, *.hl7, *.json
        clean/       *.xml, *.hl7, *.json
      val/
        malicious/
        clean/

Usage:

    python scripts/train_model.py --data data --out models/zephyrscan-v1.onnx

The exported model takes a fixed-length token-id tensor and emits a single
malicious-probability score. Keep the model under 100 MB (see the brief).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Fixed contract shared with src/pipeline/analyzer.rs. Changing either side
# requires changing both.
MAX_TOKENS = 512
VOCAB_SIZE = 8192
MODEL_NAME = "zephyrscan-v1.onnx"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=Path, default=Path("data"), help="dataset root")
    parser.add_argument("--out", type=Path, default=Path("models") / MODEL_NAME, help="ONNX output path")
    parser.add_argument("--epochs", type=int, default=10)
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--lr", type=float, default=1e-3)
    parser.add_argument("--seed", type=int, default=42)
    return parser.parse_args()


def check_dataset(root: Path) -> None:
    """Fail early with a clear message if the dataset is missing."""
    required = [root / "train" / "malicious", root / "train" / "clean", root / "val" / "malicious", root / "val" / "clean"]
    missing = [p for p in required if not p.is_dir()]
    if missing:
        print("error: dataset directories not found:", file=sys.stderr)
        for p in missing:
            print(f"  {p}", file=sys.stderr)
        print("\nSee the module docstring for the expected layout.", file=sys.stderr)
        raise SystemExit(1)


def build_model():
    """Build the classifier.

    Phase 3 replaces this with a real architecture. Kept as a separate
    function so the export path can be tested independently of the model.
    """
    try:
        import torch
        from torch import nn
    except ImportError:
        print("error: PyTorch is required — pip install torch", file=sys.stderr)
        raise SystemExit(1)

    class ContentClassifier(nn.Module):
        def __init__(self) -> None:
            super().__init__()
            self.embed = nn.Embedding(VOCAB_SIZE, 64)
            self.encoder = nn.TransformerEncoder(
                nn.TransformerEncoderLayer(d_model=64, nhead=4, batch_first=True),
                num_layers=2,
            )
            self.head = nn.Linear(64, 1)

        def forward(self, input_ids):
            x = self.embed(input_ids)
            x = self.encoder(x)
            # Mean-pool over the sequence, then classify.
            return torch.sigmoid(self.head(x.mean(dim=1)))

    return ContentClassifier()


def export_onnx(model, out: Path) -> None:
    """Export the trained model to ONNX."""
    import torch

    out.parent.mkdir(parents=True, exist_ok=True)
    dummy = torch.zeros(1, MAX_TOKENS, dtype=torch.long)

    model.eval()
    torch.onnx.export(
        model,
        dummy,
        out,
        input_names=["input_ids"],
        output_names=["malicious_prob"],
        dynamic_axes={"input_ids": {0: "batch"}, "malicious_prob": {0: "batch"}},
        opset_version=17,
    )
    print(f"exported {out} ({out.stat().st_size / 1e6:.1f} MB)")


def main() -> None:
    args = parse_args()
    check_dataset(args.data)

    print(f"dataset: {args.data}")
    print(f"output:  {args.out}")
    print(f"epochs:  {args.epochs}, batch: {args.batch_size}, lr: {args.lr}")

    model = build_model()

    # Phase 3: replace with a real training loop over the dataset.
    print("\nnote: training loop not implemented yet — exporting an untrained model")
    print("      so the ONNX contract can be validated end to end.")

    export_onnx(model, args.out)


if __name__ == "__main__":
    main()
