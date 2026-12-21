# AGENTS.md

本文档为 AI 编程助手提供 ZephyrScan 项目的开发指南。

## 项目概述

ZephyrScan 是面向**结构化文档**（XML、HL7 v2、JSON）的内容安全扫描引擎。
**不是通用杀毒软件** —— 不分析 PE/ELF 二进制文件。

## 技术栈

- **语言**: Rust (edition 2021, MSRV 1.80)
- **异步**: tokio
- **HTTP**: axum 0.8
- **规则引擎**: yara-x 1.25
- **AI 推理**: ort 2.0 (ONNX Runtime)
- **数据库**: sqlx 0.8 (PostgreSQL/MySQL) + mongodb 3 + redis 0.27
- **配置**: config 0.15 (TOML + 环境变量)

## 架构

```
ICAP/HTTP → 预检 → 解析 → AI 分析 → 规则匹配 → 启发式分析 → 判定融合
```

| 模块 | 路径 | 职责 |
|---|---|---|
| 预检 | `src/pipeline/precheck.rs` | 大小限制、类型嗅探、炸弹防护、类型白名单 |
| 解析器 | `src/pipeline/parser.rs` | XML/HL7/JSON 结构提取 |
| AI 分析器 | `src/pipeline/analyzer.rs` | ONNX 推理 (L2) |
| 规则引擎 | `src/pipeline/rules.rs` | YARA 特征匹配 (L1)，支持热重载 |
| 启发式分析 | `src/pipeline/heuristic.rs` | 结构与内容异常检测 (L1.5) |
| 判定 | `src/pipeline/verdict.rs` | 发现融合、阈值判定 |
| 缓存 | `src/cache/` | Redis (L1) → 持久化 (L2) → 引擎 (L3) |
| 报表 | `src/report/` | 扫描元数据记录与查询 |
| 配置 | `src/config/mod.rs` | 分层 TOML + 环境变量 |
| 日志 | `src/util/logger.rs` | 结构化 JSON/pretty + 文件轮转 |

## 不可违反的不变量

1. **Fail-closed** —— 引擎从不 fail-open。阶段错误产生 `Verdict::Error`（拦截）。
2. **载荷字节永不进入日志** —— 只记录标识符、大小、判定、规则 id。
3. **解析器非验证型** —— 从不解析外部实体，从不获取远程 schema。
4. **资源上限** —— `max_body_bytes`、`MAX_NODES = 200_000`、`MAX_DEPTH = 128`。

## 开发命令

```bash
export PATH="/c/Users/admin/.cargo/bin:$PATH"  # 每个 shell 都需要

cargo build                    # debug 构建
cargo build --release          # release 构建
cargo test                     # 所有测试
cargo clippy --all-targets --all-features   # 静态检查
cargo fmt --all -- --check     # 格式检查

# 本地运行
cargo build
./target/debug/zephyr-scan.exe --config conf/zephyrscan.toml.example

# 命令行报表
./target/debug/zephyr-scan.exe report

# 规则导入
python scripts/import_rules.py https://github.com/Yara-Rules/rules
curl -X POST http://localhost:8080/api/v1/rules/reload
```

## 配置结构

```
conf/
├── zephyrscan.toml.example   ← 主配置（服务器 + include 指令）
├── scan.toml.example         ← 扫描管线（预检/规则/启发式/流式/AI/阈值）
├── llm.toml.example          ← LLM 配置
├── cache.toml.example        ← 缓存配置
├── logging.toml.example      ← 日志配置（含轮转）
└── report.toml.example       ← 报表配置
```

通过 `include` 键引入外部文件。优先级：引入文件 < 主文件 < 环境变量。

## 测试要求

**修改代码后必须同步更新测试和文档。**

每个新增功能至少需要：

| 测试类型 | 数量 | 说明 |
|---|---|---|
| 正向测试 | ≥1 | 验证功能按预期工作 |
| 负向测试 | ≥1 | 验证不误报 |
| 开关测试 | ≥1 | 验证开关关闭时的行为 |
| 边界测试 | ≥1 | 空输入、超大输入等 |

详见 `docs/testing.md`。

## 关键文件

| 文件 | 说明 |
|---|---|
| `docs/architecture.md` | 架构设计、管线详解、不变量 |
| `docs/api.md` | HTTP/ICAP API 参考 |
| `docs/deployment.md` | 部署指南 |
| `docs/testing.md` | 测试文档 |
| `.skills/` | AI 代理技能定义 |

## 环境约束

- 无管理员权限
- Git 凭据助手损坏（`git push` 报错但仍成功）
- Docker 未安装
- Rust 不在默认 PATH，需手动添加

## 提交规范

使用 [Conventional Commits](https://www.conventionalcommits.org/) 规范，详见 `.skills/zephyr-git/SKILL.md`。

- 不添加 AI 指纹（Co-Authored-By 等）
- 提交信息使用英文，格式：`<type>(<scope>): <subject>`
- 提交前确保 `cargo fmt`、`cargo clippy`、`cargo test` 通过
