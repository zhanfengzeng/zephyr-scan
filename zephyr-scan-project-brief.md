# ZephyrScan 项目搭建任务书

> 本文档是给 AI Agent 的项目搭建指令。请按本文档的背景、架构、任务拆分逐步执行。

---

## 一、项目背景

### 1.1 为什么做这个项目

当前开源杀毒/内容扫描引擎（以 ClamAV 为代表）存在明显短板：

- **检出率低**：对新型恶意软件检出率仅 60-70%，变种/混淆样本基本失效
- **误报率高**：签名粗糙，正常文件常被误判
- **无语义理解**：只能做模式匹配，无法理解内容意图
- **更新滞后**：依赖签名库更新，零日威胁完全无法覆盖

商业引擎（Symantec SPE、CrowdStrike 等）效果好但价格昂贵（按节点收费，一年几十万），中小企业和开源场景用不起。

**ZephyrScan 的目标**：用 AI 技术做一款**免费、开源、检出率高、误报率低**的内容安全扫描引擎，比 ClamAV 优秀，媲美商业引擎的核心能力。

### 1.2 项目定位

| 维度 | 定位 |
|---|---|
| **类型** | AI 驱动的内容安全扫描引擎 |
| **协议** | ICAP + HTTP（独立部署，不依赖 c-icap） |
| **场景** | XML/HL7/文档内容安全（医疗数据、企业文档） |
| **不是** | 通用杀毒引擎（不做 PE/ELF 二进制恶意软件检测） |
| **开源协议** | Apache 2.0 或 MIT |

---

## 二、技术架构

### 2.1 整体架构

```
  ICAP Client / HTTP Client
          │
          ▼
  ┌─────────────────────────────────┐
  │         ZephyrScan              │
  │                                 │
  │  ┌───────────┐  ┌───────────┐  │
  │  │ ICAP/HTTP │  │  管理API   │  │
  │  │  Server   │  │  (配置/    │  │
  │  │           │  │   监控)    │  │
  │  └─────┬─────┘  └───────────┘  │
  │        │                        │
  │        ▼                        │
  │  ┌─────────────────────────┐   │
  │  │     Scan Pipeline       │   │
  │  │  1. Pre-check           │   │
  │  │  2. Parse               │   │
  │  │  3. AI Analyze          │   │
  │  │  4. Rule Match          │   │
  │  │  5. Verdict             │   │
  │  └────────────┬────────────┘   │
  │               │                 │
  │               ▼                 │
  │  ┌─────────────────────────┐   │
  │  │  ONNX Runtime (AI推理)  │   │
  │  └─────────────────────────┘   │
  │               │                 │
  │               ▼                 │
  │  ┌─────────────────────────┐   │
  │  │  Redis (结果缓存)       │   │
  │  └─────────────────────────┘   │
  └─────────────────────────────────┘
```

### 2.2 技术栈

| 组件 | 选型 | 说明 |
|---|---|---|
| **语言** | Rust | 核心引擎，内存安全 + 高性能 |
| **网络框架** | axum + tokio | ICAP + HTTP 服务 |
| **AI 推理** | ort (ONNX Runtime) | Rust 绑定，成熟 |
| **XML 解析** | quick-xml / roxmltree | 高性能 XML 解析 |
| **规则引擎** | 自研 / yara-x | YARA 兼容规则匹配 |
| **缓存** | redis-rs | Redis 客户端 |
| **配置** | config + toml | TOML 配置文件 |
| **日志** | tracing | 结构化日志 |
| **模型训练** | Python + PyTorch | 离线训练，导出 ONNX |

### 2.3 核心模块

| 模块 | 职责 | 技术选型 |
|---|---|---|
| **ICAP/HTTP Server** | 接收扫描请求，返回结果 | axum + tokio |
| **Pre-check** | 文件类型识别、大小限制、格式校验 | infer / 自研 |
| **Parser** | XML/HL7/JSON/文档解析 | quick-xml / 自研 |
| **AI Analyzer** | AI 模型推理，语义分析 | ort (ONNX Runtime) |
| **Rule Engine** | 规则匹配（YARA 风格） | 自研 / yara-x |
| **Verdict** | 综合 AI + 规则结果，输出判定 | 自研 |
| **Cache** | 扫描结果缓存 | redis-rs |
| **Logger** | 审计日志 | tracing |

### 2.4 AI 检测策略

ZephyrScan 的 AI 检测分三层：

| 层 | 技术 | 速度 | 检测能力 |
|---|---|---|---|
| **L1: 规则匹配** | 签名/正则/YARA | 毫秒级 | 已知威胁、模式匹配 |
| **L2: 轻量 ML** | ONNX 模型推理 | 毫秒级 | 变种检测、异常识别 |
| **L3: 深度语义** | LLM 分析（可选） | 秒级 | 零日威胁、社工攻击 |

**默认启用 L1 + L2**，L3 按需开启（因为 LLM 推理较慢）。

### 2.5 与 ClamAV 的对比优势

| 维度 | ClamAV | ZephyrScan |
|---|---|---|
| 已知威胁 | ✅ 签名匹配 | ✅ 规则匹配 |
| 变种/混淆 | ❌ 签名失效 | ✅ AI 泛化 |
| 零日威胁 | ❌ 无法检测 | ⚠️ 语义分析可部分覆盖 |
| 误报率 | 高 | 低（AI 语义理解） |
| 速度 | 慢（秒级） | 快（L1+L2 毫秒级） |
| 内容理解 | ❌ 无 | ✅ XML/HL7 语义分析 |
| 可解释性 | ❌ 只有签名名 | ✅ AI 给出判定理由 |

---

## 三、任务拆分

### 3.1 阶段一：项目骨架（第 1 周）

| 任务 | 产出 | 说明 |
|---|---|---|
| 1.1 初始化 Git 仓库 | GitHub 仓库 | README、LICENSE、.gitignore |
| 1.2 项目结构搭建 | 目录结构 | 按 2.2 模块划分 |
| 1.3 构建系统 | Cargo | Rust 项目配置 |
| 1.4 CI/CD | GitHub Actions | 自动构建 + 测试 |
| 1.5 Docker 支持 | Dockerfile | 一键部署 |

### 3.2 阶段二：核心引擎（第 2-3 周）

| 任务 | 产出 | 说明 |
|---|---|---|
| 2.1 ICAP/HTTP 服务 | 独立 ICAP + HTTP 服务器 | 支持 RESPMOD/REQMOD |
| 2.2 文件预检 | 类型识别、大小限制 | 防止 zip bomb 等 |
| 2.3 XML/HL7 解析器 | 结构化解析 | 提取字段供 AI 分析 |
| 2.4 规则引擎 | 规则匹配引擎 | 支持自定义规则 |
| 2.5 判定引擎 | 综合判定逻辑 | 多引擎结果融合 |

### 3.3 阶段三：AI 能力（第 4-6 周）

| 任务 | 产出 | 说明 |
|---|---|---|
| 3.1 数据集构建 | 标注数据集 | 恶意/正常 XML/HL7 样本 |
| 3.2 模型训练 | ONNX 模型 | 轻量分类模型 |
| 3.3 模型集成 | ONNX Runtime 推理 | 集成到扫描管线 |
| 3.4 误报优化 | 阈值调优 | 平衡检出率和误报率 |
| 3.5 LLM 接口（可选） | LLM 分析模块 | 零日威胁深度分析 |

### 3.4 阶段四：生态建设（第 7-8 周）

| 任务 | 产出 | 说明 |
|---|---|---|
| 4.1 Redis 缓存 | 结果缓存 | 避免重复扫描 |
| 4.2 日志系统 | 结构化审计日志 | JSON 格式 |
| 4.3 配置系统 | 配置文件 | 引擎开关、阈值、缓存 |
| 4.4 文档 | 用户手册 + API 文档 | 中英文 |
| 4.5 性能测试 | 基准测试报告 | 速度、检出率、误报率 |

---

## 四、目录结构

```
zephyr-scan/
├── Cargo.toml                # Rust 项目配置
├── Cargo.lock                # 依赖锁定
├── README.md                 # 项目说明（中英文）
├── LICENSE                   # Apache 2.0
├── Dockerfile                # Docker 构建
├── docker-compose.yml        # 一键部署
├── .github/
│   └── workflows/
│       └── ci.yml            # CI/CD
├── docs/
│   ├── architecture.md       # 架构文档
│   ├── api.md                # API 文档
│   └── deployment.md         # 部署指南
├── src/
│   ├── main.rs               # 入口
│   ├── server/               # 网络服务
│   │   ├── mod.rs
│   │   ├── icap.rs           # ICAP 协议
│   │   └── http.rs           # HTTP API
│   ├── pipeline/             # 扫描管线
│   │   ├── mod.rs
│   │   ├── precheck.rs       # 文件预检
│   │   ├── parser.rs         # XML/HL7 解析
│   │   ├── analyzer.rs       # AI 分析
│   │   ├── rules.rs          # 规则引擎
│   │   └── verdict.rs        # 综合判定
│   ├── cache/                # 缓存
│   │   ├── mod.rs
│   │   └── redis.rs
│   ├── config/               # 配置
│   │   └── mod.rs
│   └── util/                 # 工具
│       ├── mod.rs
│       └── logger.rs
├── models/                   # AI 模型
│   ├── README.md
│   └── zephyrscan-v1.onnx
├── rules/                    # 规则库
│   ├── xml_rules.yar
│   └── hl7_rules.yar
├── tests/                    # 测试
│   ├── test_parser.rs
│   ├── test_rules.rs
│   └── test_samples/
│       ├── malicious/
│       └── clean/
├── scripts/                  # 脚本
│   ├── train_model.py        # 模型训练
│   └── benchmark.sh          # 性能测试
└── conf/
    └── zephyrscan.toml.example
```

---

## 五、关键要求

### 5.1 性能要求

| 指标 | 目标 |
|---|---|
| 10MB 文件扫描 | ≤ 1 秒（L1+L2） |
| 并发连接 | ≥ 100 |
| 内存占用 | ≤ 512MB（不含模型） |
| 模型大小 | ≤ 100MB（ONNX） |

### 5.2 检测要求

| 指标 | 目标 |
|---|---|
| 已知威胁检出率 | ≥ 99% |
| 变种检出率 | ≥ 85% |
| 误报率 | ≤ 0.1% |
| 支持格式 | XML、HL7、JSON、纯文本 |

### 5.3 工程要求

- **语言**：Rust（核心引擎），Python（模型训练，离线）
- **构建**：Cargo，支持 Linux（CentOS/Ubuntu）
- **测试**：单元测试覆盖率 ≥ 80%
- **文档**：README 必须包含快速开始、架构说明、配置参考
- **代码规范**：遵循 Rust 官方编码风格（rustfmt + clippy）

### 5.4 安全要求

- **fail-closed**：引擎异常时默认拦截，不放行
- **输入校验**：所有外部输入必须校验，防止注入
- **资源限制**：防止 zip bomb、XML bomb 等 DoS 攻击
- **日志脱敏**：敏感数据（患者信息）不写入日志

---

## 六、README 模板

````markdown
# ZephyrScan

> AI-powered content security scanning engine

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Build](https://github.com/zhanfengzeng/zephyr-scan/actions/workflows/ci.yml/badge.svg)]()

ZephyrScan is an open-source content security scanning engine powered by AI.
It provides high detection rates and low false positives for XML, HL7, and
document content — designed as a better alternative to ClamAV.

## Features

- 🤖 AI-powered detection (ONNX Runtime)
- 📋 Rule engine (YARA-compatible)
- 🔌 ICAP + HTTP protocol support
- ⚡ Fast scanning (10MB in < 1 second)
- 📦 Docker support
- 🔧 Configurable pipeline

## Quick Start

```bash
docker run -d -p 1344:1344 zephyrscan/zephyr-scan:latest
```

## Documentation

- [Architecture](docs/architecture.md)
- [API Reference](docs/api.md)
- [Deployment Guide](docs/deployment.md)

## License

Apache 2.0
````

---

## 七、执行指令

请按以下顺序执行：

1. **先读本文档**，理解项目背景和目标
2. **按阶段一执行**，搭建项目骨架
3. **每完成一个任务**，更新 README 的进度
4. **遇到技术选型问题**，参考 2.2 节的技术栈
5. **代码质量要求**：每个模块必须有单元测试
6. **文档要求**：代码和配置注释一律用英文

### 7.1 优先级

1. **P0（必须）**：项目骨架、ICAP 接口、规则引擎、基础扫描
2. **P1（重要）**：AI 模型集成、XML/HL7 解析、Docker
3. **P2（增强）**：Redis 缓存、LLM 接口、性能优化

### 7.2 约束

- 不要引入不必要的依赖
- 不要过度设计，先跑通核心流程
- 配置文件用 TOML 格式
- 日志用结构化 JSON 格式
- 所有对外接口必须有文档

---

## 八、参考资源

| 资源 | 用途 |
|---|---|
| [tokio](https://tokio.rs/) | Rust 异步运行时 |
| [axum](https://github.com/tokio-rs/axum) | Rust Web 框架 |
| [ort](https://github.com/pykeio/ort) | ONNX Runtime Rust 绑定 |
| [yara-x](https://github.com/VirusTotal/yara-x) | YARA 规则引擎（Rust） |
| [quick-xml](https://github.com/tafia/quick-xml) | XML 解析 |
| [redis-rs](https://github.com/redis-rs/redis-rs) | Redis 客户端 |
| [ClamAV](https://www.clamav.net/) | 对比基准，学习其架构 |
