#!/usr/bin/env python3
"""Create a placeholder ONNX model matching the ZephyrScan inference contract.

This is NOT a trained classifier. It exists so the inference pipeline can be
exercised end to end before a real model is trained (Phase 3.2).

Contract (see models/README.md):
    input:  input_ids      int64    [batch, 512]
    output: malicious_prob float32  [batch, 1]   range 0..1

The placeholder computes sigmoid(mean(input_ids) / 1000), so different inputs
produce different outputs — enough to verify that inference actually runs.

Usage:
    python scripts/make_placeholder_model.py [--out models/zephyrscan-v1.onnx]
"""

from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np
import onnx
from onnx import TensorProto, helper

MAX_TOKENS = 512
MODEL_NAME = "zephyrscan-v1.onnx"


def build_model() -> onnx.ModelProto:
    # input_ids: [batch, 512] int64
    input_ids = helper.make_tensor_value_info(
        "input_ids", TensorProto.INT64, ["batch", MAX_TOKENS]
    )
    # malicious_prob: [batch, 1] float32
    malicious_prob = helper.make_tensor_value_info(
        "malicious_prob", TensorProto.FLOAT, ["batch", 1]
    )

    # Constants
    scale = helper.make_tensor("scale", TensorProto.FLOAT, [1], [1000.0])
    shape = helper.make_tensor("shape", TensorProto.INT64, [2], [-1, 1])

    nodes = [
        # Cast int64 -> float32
        helper.make_node("Cast", ["input_ids"], ["ids_float"], to=TensorProto.FLOAT),
        # Mean over the token axis -> [batch]
        # (opset 13: axes is an attribute, not an input)
        helper.make_node("ReduceMean", ["ids_float"], ["mean"], axes=[1], keepdims=0),
        # Scale down so the sigmoid is not saturated
        helper.make_node("Div", ["mean", "scale"], ["scaled"]),
        # Reshape [batch] -> [batch, 1]
        helper.make_node("Reshape", ["scaled", "shape"], ["reshaped"]),
        # Sigmoid -> 0..1
        helper.make_node("Sigmoid", ["reshaped"], ["malicious_prob"]),
    ]

    graph = helper.make_graph(
        nodes,
        "zephyrscan_placeholder",
        [input_ids],
        [malicious_prob],
        initializer=[scale, shape],
    )

    model = helper.make_model(
        graph,
        producer_name="zephyr-scan",
        opset_imports=[helper.make_opsetid("", 17)],
    )
    model.ir_version = 9
    onnx.checker.check_model(model)
    return model


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("models") / MODEL_NAME)
    args = parser.parse_args()

    model = build_model()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    onnx.save(model, args.out)

    size_kb = args.out.stat().st_size / 1024
    print(f"wrote {args.out} ({size_kb:.1f} KB)")

    # Sanity check: run the model through reference evaluation.
    try:
        from onnx.reference import ReferenceEvaluator

        sess = ReferenceEvaluator(model)
        for value in (0, 500, 1000):
            ids = np.full((1, MAX_TOKENS), value, dtype=np.int64)
            out = sess.run(None, {"input_ids": ids})[0]
            print(f"  input={value:>5} -> malicious_prob={float(out[0][0]):.6f}")
    except ImportError:
        print("  (onnx.reference unavailable; skipping sanity check)")


if __name__ == "__main__":
    main()
