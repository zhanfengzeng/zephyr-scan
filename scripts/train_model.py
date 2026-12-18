#!/usr/bin/env python3
"""训练 ZephyrScan 内容分类器并导出为 ONNX。

Phase 3 交付物。此脚本是一个脚手架：它定义了预期的数据布局、模型形状和
导出路径，使 Rust 侧可以在训练数据存在之前就基于稳定的契约进行构建。

预期数据集布局：

    data/
      train/
        malicious/   *.xml, *.hl7, *.json
        clean/       *.xml, *.hl7, *.json
      val/
        malicious/
        clean/

用法：

    python scripts/train_model.py --data data --out models/zephyrscan-v1.onnx

导出的模型接收固定长度的 token-id 张量，输出单个恶意概率分数。
模型大小需保持在 100 MB 以内（见项目简介）。
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# 与 src/pipeline/analyzer.rs 共享的固定契约。修改任一侧都需要同步修改另一侧。
MAX_TOKENS = 512
VOCAB_SIZE = 8192
MODEL_NAME = "zephyrscan-v1.onnx"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=Path, default=Path("data"), help="数据集根目录")
    parser.add_argument("--out", type=Path, default=Path("models") / MODEL_NAME, help="ONNX 输出路径")
    parser.add_argument("--epochs", type=int, default=10)
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--lr", type=float, default=1e-3)
    parser.add_argument("--seed", type=int, default=42)
    return parser.parse_args()


def check_dataset(root: Path) -> None:
    """如果数据集缺失，尽早以清晰的消息失败。"""
    required = [root / "train" / "malicious", root / "train" / "clean", root / "val" / "malicious", root / "val" / "clean"]
    missing = [p for p in required if not p.is_dir()]
    if missing:
        print("错误：未找到数据集目录：", file=sys.stderr)
        for p in missing:
            print(f"  {p}", file=sys.stderr)
        print("\n预期布局见模块文档字符串。", file=sys.stderr)
        raise SystemExit(1)


def build_model():
    """构建分类器。

    Phase 3 会将其替换为真实架构。保留为独立函数，以便导出路径可以独立于
    模型进行测试。
    """
    try:
        import torch
        from torch import nn
    except ImportError:
        print("错误：需要 PyTorch —— pip install torch", file=sys.stderr)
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
            # 对序列做均值池化，然后分类。
            return torch.sigmoid(self.head(x.mean(dim=1)))

    return ContentClassifier()


def export_onnx(model, out: Path) -> None:
    """将训练好的模型导出为 ONNX。"""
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
    print(f"已导出 {out}（{out.stat().st_size / 1e6:.1f} MB）")


def main() -> None:
    args = parse_args()
    check_dataset(args.data)

    print(f"数据集：{args.data}")
    print(f"输出：  {args.out}")
    print(f"轮数：  {args.epochs}，批大小：{args.batch_size}，学习率：{args.lr}")

    model = build_model()

    # Phase 3：替换为对数据集的真实训练循环。
    print("\n注意：训练循环尚未实现 —— 导出未训练的模型")
    print("      以便端到端验证 ONNX 契约。")

    export_onnx(model, args.out)


if __name__ == "__main__":
    main()
