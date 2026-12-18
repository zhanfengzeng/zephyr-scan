# 模型

L2 AI 分析器使用的 ONNX 模型。

## 状态

**尚未发布训练好的模型。** `scan.ai_enabled` 默认为 `false`。

可以生成一个**占位**模型来端到端跑通推理管线：

```bash
pip install onnx
python scripts/make_placeholder_model.py
```

它计算 `sigmoid(mean(input_ids) / 1000)` —— 不是分类器，但符合契约，且对不同输入产生不同输出，因此可以验证完整路径（加载 → 分词 → 推理 → 判定）。

## 预期文件

```
models/zephyrscan-v1.onnx
```

在 `conf/zephyrscan.toml` 中通过 `scan.model_path` 指向它。

## 契约

模型必须匹配 `src/pipeline/analyzer.rs` 所假设、并由 `scripts/train_model.py` 产出的形状：

| | |
|---|---|
| 输入 | `input_ids`，`int64`，形状 `[batch, 512]` |
| 输出 | `malicious_prob`，`float32`，形状 `[batch, 1]`，范围 `0..1` |
| 大小 | ≤ 100 MB |

修改任一侧都需要同步修改另一侧。

## 训练

```bash
pip install torch
python scripts/train_model.py --data data --out models/zephyrscan-v1.onnx
```

预期的数据集布局见 `scripts/train_model.py` 中的文档字符串。

## 分发

模型**不**提交到 git —— `*.onnx` 已在 `.gitignore` 中。请将其作为发布产物发布，或通过 Git LFS 分发，并在发布说明中记录下载步骤。
