#!/usr/bin/env python3
"""创建一个符合 ZephyrScan 推理契约的占位 ONNX 模型。

这**不是**训练好的分类器。它的存在是为了在真实模型训练完成之前（Phase 3.2）
端到端跑通推理管线。

契约（见 models/README.md）：
    输入：  input_ids      int64    [batch, 512]
    输出：  malicious_prob float32  [batch, 1]   范围 0..1

占位模型计算 sigmoid(mean(input_ids) / 1000)，因此不同输入产生不同输出 ——
足以验证推理确实在运行。

用法：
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

    # 常量
    scale = helper.make_tensor("scale", TensorProto.FLOAT, [1], [1000.0])
    shape = helper.make_tensor("shape", TensorProto.INT64, [2], [-1, 1])

    nodes = [
        # int64 -> float32
        helper.make_node("Cast", ["input_ids"], ["ids_float"], to=TensorProto.FLOAT),
        # 沿 token 轴求均值 -> [batch]
        # （opset 13：axes 是属性，不是输入）
        helper.make_node("ReduceMean", ["ids_float"], ["mean"], axes=[1], keepdims=0),
        # 缩小比例，避免 sigmoid 饱和
        helper.make_node("Div", ["mean", "scale"], ["scaled"]),
        # 重塑 [batch] -> [batch, 1]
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
    print(f"已写入 {args.out}（{size_kb:.1f} KB）")

    # 健全性检查：通过参考求值器运行模型。
    try:
        from onnx.reference import ReferenceEvaluator

        sess = ReferenceEvaluator(model)
        for value in (0, 500, 1000):
            ids = np.full((1, MAX_TOKENS), value, dtype=np.int64)
            out = sess.run(None, {"input_ids": ids})[0]
            print(f"  输入={value:>5} -> malicious_prob={float(out[0][0]):.6f}")
    except ImportError:
        print("  （onnx.reference 不可用；跳过健全性检查）")


if __name__ == "__main__":
    main()
