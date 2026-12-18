# ZephyrScan

> AI 驱动的内容安全扫描引擎

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Build](https://github.com/zhanfengzeng/zephyr-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/zhanfengzeng/zephyr-scan/actions/workflows/ci.yml)

ZephyrScan 是一个由 AI 驱动的开源内容安全扫描引擎。它为 XML、HL7 和文档内容提供高检出率和低误报率 —— 设计目标是成为 ClamAV 的更优替代方案。

**不是通用杀毒软件。** ZephyrScan 不分析 PE/ELF 二进制文件。它判定一份*文档*载荷是否可以安全地传递给下游系统。

## 特性

- 🤖 AI 驱动检测（ONNX Runtime）—— *Phase 3*
- 📋 规则引擎（兼容 YARA）
- 🔌 ICAP + HTTP 协议支持
- ⚡ 快速扫描（10MB 文件 < 1 秒）
- 📦 Docker 支持
- 🔧 可配置管线
- 🛡️ 默认 fail-closed

## 状态

**Phase 1 —— 项目骨架。** 管线、ICAP/HTTP 服务、规则引擎和判定融合已实现并通过测试。AI 分析器目前是桩实现；接缝已就位，Phase 3 只需放入模型即可。

| 组件 | 状态 |
|---|---|
| ICAP 服务（RESPMOD/REQMOD/OPTIONS） | ✅ |
| HTTP 扫描 + 管理 API | ✅ |
| 预检（大小、类型、炸弹防护） | ✅ |
| XML / HL7 / JSON 解析器 | ✅ |
| 规则引擎（L1） | ✅ yara-x + 内置回退 |
| 判定融合 | ✅ |
| Redis 结果缓存 | ✅ |
| AI 分析器（L2） | 🚧 桩实现，Phase 3 |
| ONNX 模型 | 🚧 Phase 3 |

## 快速开始

### Docker

```bash
docker compose up -d
```

### 从源码构建

```bash
cargo build --release
./target/release/zephyr-scan --config conf/zephyrscan.toml.example
```

### 扫描一份文档

```bash
curl -sS -X POST http://localhost:8080/api/v1/scan \
  -H 'Content-Type: application/xml' \
  --data-binary @sample.xml | jq
```

```json
{
  "verdict": "malicious",
  "score": 1.0,
  "findings": [
    {
      "engine": "rule",
      "rule_id": "active.script_tag",
      "severity": "critical",
      "message": "script element in payload"
    }
  ],
  "elapsed_ms": 2,
  "cached": false
}
```

## 架构

```
  ICAP 客户端 / HTTP 客户端
          │
          ▼
  ┌─────────────────────────────────┐
  │         ZephyrScan              │
  │  ┌───────────┐  ┌───────────┐   │
  │  │ ICAP/HTTP │  │  管理API   │   │
  │  └─────┬─────┘  └───────────┘   │
  │        ▼                        │
  │  ┌─────────────────────────┐    │
  │  │     Scan Pipeline       │    │
  │  │  1. 预检                │    │
  │  │  2. 解析                │    │
  │  │  3. AI 分析             │    │
  │  │  4. 规则匹配            │    │
  │  │  5. 判定                │    │
  │  └────────────┬────────────┘    │
  │               ▼                 │
  │  ┌─────────────────────────┐    │
  │  │  ONNX Runtime (AI推理)  │    │
  │  └─────────────────────────┘    │
  │               ▼                 │
  │  ┌─────────────────────────┐    │
  │  │  Redis (结果缓存)       │    │
  │  └─────────────────────────┘    │
  └─────────────────────────────────┘
```

检测是分层的：

| 层 | 技术 | 速度 | 捕获目标 |
|---|---|---|---|
| **L1** | 特征 / YARA | 毫秒级 | 已知威胁、模式 |
| **L2** | ONNX 推理 | 毫秒级 | 变种、异常 |
| **L3** | LLM 分析（可选） | 秒级 | 零日、社会工程 |

L1 + L2 默认开启。L3 为可选启用。

## 文档

- [架构设计](docs/architecture.md)
- [API 参考](docs/api.md)
- [部署指南](docs/deployment.md)
- [项目简介](zephyr-scan-project-brief.md)

## 开发

```bash
cargo test          # 单元 + 集成测试
cargo fmt           # 格式化
cargo clippy        # 静态检查
```

对运行中的实例做基准测试：

```bash
./scripts/benchmark.sh http://localhost:8080 100
```

## 许可证

Apache 2.0 —— 见 [LICENSE](LICENSE)。
