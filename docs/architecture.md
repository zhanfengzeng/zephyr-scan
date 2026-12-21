# 架构设计

## 概述

ZephyrScan 是一个面向结构化文档的内容安全扫描引擎 —— 支持 XML、HL7 v2 和 JSON。它**不是**通用杀毒软件：不分析 PE/ELF 二进制文件。它的职责是判定一份文档载荷是否可以安全地传递给下游系统。

```
  ICAP 客户端 / HTTP 客户端
          │
          ▼
  ┌─────────────────────────────────┐
  │         ZephyrScan              │
  │                                 │
  │  ┌───────────┐  ┌───────────┐   │
  │  │ ICAP/HTTP │  │  管理API   │   │
  │  │  Server   │  │  (配置/    │   │
  │  │           │  │   监控)    │   │
  │  └─────┬─────┘  └───────────┘   │
  │        │                        │
  │        ▼                        │
  │  ┌─────────────────────────┐    │
  │  │     Scan Pipeline       │    │
  │  │  1. 预检                │    │
  │  │  2. 解析                │    │
  │  │  3. AI 分析             │    │
  │  │  4. 规则匹配            │    │
  │  │  5. 判定                │    │
  │  └────────────┬────────────┘    │
  │               │                 │
  │               ▼                 │
  │  ┌─────────────────────────┐    │
  │  │  ONNX Runtime (AI推理)  │    │
  │  └─────────────────────────┘    │
  │               │                 │
  │               ▼                 │
  │  ┌─────────────────────────┐    │
  │  │  Redis (结果缓存)       │    │
  │  └─────────────────────────┘    │
  └─────────────────────────────────┘
```

## 模块地图

| 模块 | 路径 | 职责 |
|---|---|---|
| ICAP 服务 | `src/server/icap.rs` | RFC 3507 监听器，RESPMOD/REQMOD/OPTIONS |
| HTTP API | `src/server/http.rs` | 扫描端点、健康检查、状态查询 |
| 管线 | `src/pipeline/mod.rs` | 阶段编排，`ScanRequest`/`ScanReport` |
| 预检 | `src/pipeline/precheck.rs` | 大小限制、类型嗅探、炸弹防护 |
| 解析器 | `src/pipeline/parser.rs` | XML / HL7 / JSON 结构提取 |
| AI 分析器 | `src/pipeline/analyzer.rs` | ONNX 推理（Phase 3） |
| 规则引擎 | `src/pipeline/rules.rs` | L1 特征匹配 |
| 启发式分析 | `src/pipeline/heuristic.rs` | L1.5 结构与内容异常检测 |
| 判定 | `src/pipeline/verdict.rs` | 发现融合、阈值判定 |
| 缓存 | `src/cache/` | Redis 结果缓存，FNV-1a 键生成 |
| 配置 | `src/config/mod.rs` | 分层 TOML + 环境变量加载 |
| 日志 | `src/util/logger.rs` | 结构化 JSON / 美化输出 |

## 扫描管线

各阶段按固定顺序执行。每个阶段都可能追加 `Finding`；除预检外，任何阶段都不得短路 —— 预检在拒绝时是终态的。

### 1. 预检

在任何解析之前运行的廉价防护：

- **大小限制** —— 超过 `scan.max_body_bytes` 的载荷直接拒绝。始终生效。
- **类型白名单** —— `precheck_allowed_types` 拒绝不在允许列表内的格式。
- **类型一致性** —— 声明为 XML/HL7/JSON 但嗅探为二进制归档的载荷被拒绝。
- **DTD 实体防护** —— 字节级启发式检测，在解析器看到文档之前捕获 `<!DOCTYPE ... <!ENTITY`。
- **超时预算** —— `precheck_timeout_ms` 控制预检耗时上限，超时跳过剩余检查。
- **失败策略** —— `precheck_on_error` 决定预检自身出错时 `skip`（放行）还是 `reject`（拒绝）。

### 2. 解析

产出一个 `Parsed` 视图：格式、字段名、节点数、最大深度，以及解析期间产生的任何发现。

解析器是**非验证型**的。它从不解析外部实体，也从不获取远程 schema。需要这两者的构造会被报告为发现：

| 构造 | 规则 id | 严重度 |
|---|---|---|
| `<!DOCTYPE ... SYSTEM/PUBLIC` | `xml.doctype` | critical |
| `<!DOCTYPE ...>`（仅内部） | `xml.doctype` | warn |
| `<xsl:stylesheet>` | `xml.xslt.stylesheet` | critical |
| `<xi:include>` | `xml.xinclude` | warn |
| `<script>` / `<object>` / `<embed>` | `xml.active_content` | critical |

两个硬性上限独立于字节大小约束病态输入：`MAX_NODES = 200_000` 和 `MAX_DEPTH = 128`。

解析失败**不是**致命的 —— 它被记录为 `parser.failed` 发现，管线继续进入规则匹配阶段，该阶段操作原始字节。

### 3. AI 分析（L2）

对解析后的载荷运行 ONNX 分类器。模型契约是固定的：

| | |
|---|---|
| 输入 | `input_ids`，`int64`，形状 `[batch, 512]` |
| 输出 | `malicious_prob`，`float32`，形状 `[batch, 1]`，范围 `0..1` |

分词目前是**字节级**的 —— 每个字节变成其数值，用零填充并截断到 512。这样设计是为了在真实词表训练完成之前就能跑通管线；Phase 3.2 会替换为随训练模型一起发布的分词器。

概率超过 `scan.ai_threshold` 的载荷会产生一个 `critical` 发现。推理失败产生 `warn` 发现而非静默放行 —— 该层从不 fail-open。

模型在启动时加载一次并不可变共享。如果加载失败，扫描器记录警告并以降级模式运行；它不会拒绝启动。

### 4. 规则匹配（L1）

针对原始字节匹配，因此规则仍能在解析器无法处理的载荷上触发。

两个后端：

| 后端 | 何时使用 | 来源 |
|---|---|---|
| **yara-x** | `rules_dir` 加载成功 | `rules/*.yar` |
| **内置** | 回退，或未加载规则库 | `src/pipeline/rules.rs` |

yara-x 引擎在启动时编译 `scan.rules_dir` 中的每个 `*.yar` 文件。编译失败的规则库会记录警告并回退到内置规则集 —— 扫描器继续运行而非拒绝启动。当前生效的后端由 `GET /api/v1/status` 以 `rules_backend` 字段报告。

#### 规则管理与热重载

规则支持运行时热重载，无需重启服务：

```bash
# 1. 导入社区 YARA 规则
python scripts/import_rules.py https://github.com/Yara-Rules/rules

# 2. 热重载
curl -X POST http://localhost:8080/api/v1/rules/reload
```

热重载使用 `RwLock` 替换全局引擎。编译失败时保留旧引擎不变 —— 更新绝不能削弱现有防护。

推荐的社区规则来源：

| 仓库 | 说明 |
|---|---|
| [Yara-Rules/rules](https://github.com/Yara-Rules/rules) | 通用 YARA 规则集 |
| [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) | 高质量 YARA 规则（Florian Roth） |

严重度来自每条规则的 `meta.severity`；`meta.description` 成为发现消息。

### 4.5 启发式分析（L1.5）

不依赖已知特征码，通过分析**结构异常**和**内容异常**识别未知威胁。总开关 `heuristic_enabled` 默认开启。

#### 结构启发式

| 检测项 | 配置键 | 默认值 | 说明 |
|---|---|---|---|
| 嵌套深度异常 | `heuristic_max_depth` | 20 | 文档嵌套层数超过阈值时告警 |
| 节点数异常 | `heuristic_max_nodes` | 100000 | 文档节点数超过阈值时告警 |

#### 内容启发式

| 检测项 | 配置键 | 默认值 | 说明 |
|---|---|---|---|
| 高熵内容 | `heuristic_entropy_threshold` | 4.5 | 字段值熵值过高（可能编码/混淆） |
| 超长字段 | `heuristic_max_field_len` | 4096 | 单个字段值长度超过阈值 |
| 控制字符 | — | — | 不可见控制字符（`\x00`-`\x08` 等） |
| 编码内容 | — | — | 连续 base64/hex 编码超过 200 字符 |

熵值检测原理：正常英文文本熵约 3.5-4.0，随机数据熵约 7.5-8.0。超过阈值表示字段内容可能是编码、加密或混淆的载荷。

### 5. 判定融合

发现按严重度加权并归一化为 `0.0..=1.0` 分数：

| 严重度 | 权重 |
|---|---|
| `info` | 0.1 |
| `warn` | 0.4 |
| `critical` | 1.0 |

单个 `critical` 发现是决定性的 —— 无论分数如何，判定为 `malicious`。否则分数与 `scan.block_threshold` 和 `scan.suspect_threshold` 比较。

## 故障关闭（Fail-closed）

引擎**从不 fail-open**：

- 阶段错误产生 `Verdict::Error`，即拦截。
- `ScanReport::is_blocking()` 对任何非明确 `Clean` 的结果返回 `true`。
- 缓存失败降级为重新扫描，绝不降级为缓存的错误答案。
- 缺失 AI 模型产生 `warn` 发现和降级运行，而非静默放行。

唯一刻意的例外：Redis 不可用被视为性能问题，而非正确性问题。扫描仍然运行。

## 流式接收

流式是**传输层的事，不是扫描层的事** —— 服务端收到多少就处理多少，调用方通过协议机制自行决定。

### ICAP

调用方通过 `Preview` 头自行决定：

| 调用方行为 | 服务端行为 |
|---|---|
| 发送 `Preview: 1024` | 读 1KB → 早期判定 → 命中直接返回 204/403；未命中回 `100 Continue` 继续 |
| 不发送 `Preview` | 读完完整封装体 → 完整扫描 |

无需服务端配置。

### HTTP

调用方通过传输编码自行决定：

| 调用方行为 | 服务端行为 |
|---|---|
| `Transfer-Encoding: chunked` | 边收边扫，命中即返回 |
| `Content-Length: N` | 边收边扫，命中即返回（不等 N 字节收完） |

无需服务端配置。

### 早期判定

| 配置项 | 默认值 | 作用 |
|---|---|---|
| `scan.stream_window_kb` | 64 | 首次判定窗口大小（KB） |
| `scan.stream_early_verdict` | true | 是否允许早期判定 |

**可早期判定的威胁**：XML 炸弹、XXE、EICAR、脚本注入、格式不匹配。
**需要完整文件的威胁**：深层嵌套异常、末尾注入、AI 语义分析。

## 日志与脱敏

生产环境日志为结构化 JSON。**载荷字节永不进入日志。** 记录标识符、大小、判定和规则 id —— 绝不记录内容。这一点很重要，因为载荷经常携带患者数据。

### 日志轮转

文件输出支持自动轮转，按行业标准设计：

| 功能 | 配置键 | 默认值 |
|---|---|---|
| 启用轮转 | `logging.file.rotation_enabled` | `true` |
| 轮转策略 | `logging.file.rotation` | `daily`（按天） |
| 单文件上限 | `logging.file.max_size_mb` | 100 MB（按大小轮转时生效） |
| 保留文件数 | `logging.file.max_files` | 30 |
| 保留天数 | `logging.file.max_age_days` | 90 |
| 压缩历史 | `logging.file.compress` | `true`（gzip） |

轮转后文件名格式：`zephyr-scan.2026-01-01.log`，压缩后为 `zephyr-scan.2026-01-01.log.gz`。超过保留数量或天数的历史日志自动删除。轮转开关关闭时日志持续追加到同一文件，永不轮转。

## 缓存

缓存键为 `{prefix}:scan:{fnv1a(body)}`。使用 FNV-1a 是因为它跨进程和重启稳定。理论上可能发生碰撞；后果是对另一份载荷返回过期判定，因此 TTL 保持较短（默认 1 小时）。

## 性能目标

| 指标 | 目标 |
|---|---|
| 10 MB 文件扫描 | ≤ 1 s（L1+L2） |
| 并发连接数 | ≥ 100 |
| 内存（不含模型） | ≤ 512 MB |
| 模型大小 | ≤ 100 MB（ONNX） |

## 路线图

| 阶段 | 范围 |
|---|---|
| 1 | 骨架、ICAP/HTTP、规则引擎、基础扫描 |
| 2 | yara-x 后端、完整 XML/HL7 解析、判定调优 |
| 3 | 数据集、ONNX 模型、推理集成 |
| 4 | Redis 缓存、审计日志、配置、文档、基准测试 |
| 4.5 | 启发式扫描、预检增强、配置模块化 |

## 测试

完整的测试文档见 [docs/testing.md](testing.md)。涵盖单元测试、集成测试、测试样本说明和测试编写规范。
