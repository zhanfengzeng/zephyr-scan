# ZephyrScan

> AI 驱动的内容安全扫描引擎

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Build](https://github.com/zhanfengzeng/zephyr-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/zhanfengzeng/zephyr-scan/actions/workflows/ci.yml)

ZephyrScan 是一个由 AI 驱动的开源内容安全扫描引擎。它为 XML、HL7 和 JSON 文档内容提供高检出率和低误报率 —— 设计目标是成为 ClamAV 的更优替代方案。

**不是通用杀毒软件。** ZephyrScan 不分析 PE/ELF 二进制文件。它判定一份*文档*载荷是否可以安全地传递给下游系统。

## 特性

- 🔍 **多层检测** —— L1 规则匹配 + L1.5 启发式分析 + L2 AI 推理 + L3 LLM（可选）
- 📋 **YARA 规则引擎** —— yara-x 后端，支持热重载和社区规则导入
- 🧠 **启发式扫描** —— 结构异常、内容异常、熵值检测，识别零日威胁
- 🔌 **ICAP + HTTP** —— RFC 3507 合规，支持 Preview 流式模式
- 📡 **流式接收** —— 调用方驱动，边收边扫，命中即拦截
- 📊 **扫描报表** —— 命令行 + HTTP API，复用现有数据库
- 🗄️ **多级缓存** —— Redis（L1）→ 持久化（L2）→ 引擎（L3）
- 📁 **模块化配置** —— TOML 拆分 + `include` 引入 + 环境变量覆盖
- 📝 **日志轮转** —— 按天/小时/大小轮转，gzip 压缩，自动清理
- 🛡️ **默认 fail-closed** —— 引擎从不 fail-open
- ⚡ **高性能** —— 10MB 文件 < 1 秒

## 状态

| 组件 | 状态 | 说明 |
|---|---|---|
| ICAP 服务（RESPMOD/REQMOD/OPTIONS） | ✅ | RFC 3507 合规，支持 Preview |
| HTTP 扫描 + 管理 API | ✅ | 流式接收，早期判定 |
| 预检（大小、类型、炸弹、白名单） | ✅ | 可独立开关，超时预算 |
| XML / HL7 / JSON 解析器 | ✅ | 非验证型，资源上限 |
| 规则引擎（L1） | ✅ | yara-x + 内置回退 + 热重载 |
| 启发式分析（L1.5） | ✅ | 结构 + 内容异常检测 |
| AI 分析器（L2） | ✅ | ONNX Runtime，桩模型可用 |
| LLM 深度分析（L3） | ✅ | OpenAI 兼容端点 |
| 判定融合 | ✅ | 多级阈值，critical 强制拦截 |
| 多级缓存 | ✅ | Redis + PostgreSQL/MySQL/MongoDB |
| 扫描报表 | ✅ | 命令行 + HTTP API |
| 日志系统 | ✅ | 结构化 + 文件轮转 |
| 模块化配置 | ✅ | TOML include + 环境变量 |

## 快速开始

### 从源码构建

```bash
cargo build --release
cp conf/*.toml.example conf/
# 重命名为 .toml 并按需调整
./target/release/zephyr-scan --config conf/zephyrscan.toml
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
      "message": "载荷中的 script 元素"
    }
  ],
  "elapsed_ms": 2,
  "cached": false
}
```

### 命令行报表

```bash
# 最近 24 小时统计
zephyr-scan report

# 最近 50 条扫描记录
zephyr-scan report --recent 50

# JSON 格式输出
zephyr-scan report --json
```

### 导入社区规则

```bash
python scripts/import_rules.py https://github.com/Yara-Rules/rules
curl -X POST http://localhost:8080/api/v1/rules/reload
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
  │  │  3. AI 分析（L2）       │    │
  │  │  4. 规则匹配（L1）      │    │
  │  │  4.5 启发式（L1.5）     │    │
  │  │  5. 判定                │    │
  │  └────────────┬────────────┘    │
  │               ▼                 │
  │  ┌─────────────────────────┐    │
  │  │  ONNX Runtime (AI推理)  │    │
  │  └─────────────────────────┘    │
  │               ▼                 │
  │  ┌─────────────────────────┐    │
  │  │  缓存 (Redis → DB)      │    │
  │  └─────────────────────────┘    │
  └─────────────────────────────────┘
```

检测是分层的：

| 层 | 技术 | 速度 | 捕获目标 |
|---|---|---|---|
| **L1** | YARA 规则 | 毫秒级 | 已知威胁、模式 |
| **L1.5** | 启发式分析 | 毫秒级 | 结构异常、编码内容 |
| **L2** | ONNX 推理 | 毫秒级 | 变种、异常 |
| **L3** | LLM 分析（可选） | 秒级 | 零日、社会工程 |

L1 + L1.5 默认开启。L2 需要模型。L3 可选启用。

## 配置

配置按模块拆分，通过 `include` 引入：

```
conf/
├── zephyrscan.toml    ← 主配置（服务器 + include）
├── scan.toml          ← 扫描管线
├── llm.toml           ← LLM
├── cache.toml         ← 缓存
├── logging.toml       ← 日志
└── report.toml        ← 报表
```

优先级：引入文件 < 主文件 < 环境变量。

```bash
# 环境变量覆盖示例
ZEPHYR_SCAN__AI_ENABLED=true
ZEPHYR_CACHE__ENABLED=true
ZEPHYR_REPORT__API_ENABLED=true
```

## 文档

- [架构设计](docs/architecture.md)
- [API 参考](docs/api.md)
- [部署指南](docs/deployment.md)
- [测试文档](docs/testing.md)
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
