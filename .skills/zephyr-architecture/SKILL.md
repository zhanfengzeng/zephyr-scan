---
name: zephyr-architecture
description: 解释 ZephyrScan 的扫描管线、模块边界和不可协商的不变量。适用于添加管线阶段、修改判定逻辑、修改解析器，或不确定哪个模块负责某项职责时。
version: 2.0.0
---

# ZephyrScan 架构

## 本项目是什么

一个面向**结构化文档**的内容安全扫描引擎 —— XML、HL7 v2、JSON。它判定一份文档载荷是否可以安全地传递给下游。

它**不是**通用杀毒软件。不分析 PE/ELF 二进制文件。不要添加二进制恶意软件检测。

## 模块地图

| 模块 | 路径 | 职责 |
|---|---|---|
| ICAP 服务 | `src/server/icap.rs` | RFC 3507 监听器，RESPMOD/REQMOD/OPTIONS，Preview 模式 |
| HTTP API | `src/server/http.rs` | `/health`、`/api/v1/status`、`/api/v1/scan`、`/api/v1/rules/reload`、`/api/v1/report/*` |
| 管线 | `src/pipeline/mod.rs` | 阶段编排，`ScanRequest`/`ScanReport` |
| 预检 | `src/pipeline/precheck.rs` | 大小限制、类型嗅探、炸弹防护、类型白名单、超时预算 |
| 解析器 | `src/pipeline/parser.rs` | XML / HL7 / JSON 结构提取 |
| AI 分析器 | `src/pipeline/analyzer.rs` | ONNX 推理（L2） |
| 规则引擎 | `src/pipeline/rules.rs` | L1 特征匹配，热重载，社区规则导入 |
| 启发式分析 | `src/pipeline/heuristic.rs` | L1.5 结构与内容异常检测 |
| 判定 | `src/pipeline/verdict.rs` | 发现融合、阈值判定 |
| 缓存 | `src/cache/` | 多级缓存：Redis（L1）→ 持久化（L2）→ 引擎（L3） |
| 报表 | `src/report/` | 扫描元数据记录、命令行查询、HTTP API |
| 配置 | `src/config/mod.rs` | 分层 TOML + 环境变量 + `include` 引入 |
| 日志 | `src/util/logger.rs` | 结构化 JSON/pretty + 文件轮转 + gzip 压缩 |

## 管线阶段

各阶段按固定顺序执行。每个阶段都可能追加 `Finding`。只有预检在拒绝时是终态的。

1. **预检** —— 大小限制、类型白名单、类型嗅探、DTD 实体防护、超时预算。
2. **解析** —— 产出 `Parsed { format, fields, node_count, max_depth, findings }`。
3. **AI 分析**（L2）—— ONNX 推理，未加载模型时跳过。
4. **规则匹配**（L1）—— 在原始字节上运行，支持热重载。
5. **启发式分析**（L1.5）—— 结构异常、内容异常、熵值检测。
6. **判定** —— 将发现融合为 `(Verdict, score)`。

解析失败**不是**致命的。它记录 `parser.failed` 发现，管线继续进入规则匹配。

## 不变量 —— 不要破坏这些

### 故障关闭（Fail-closed）

引擎从不 fail-open。

- 阶段错误产生 `Verdict::Error`，即拦截。
- `ScanReport::is_blocking()` 对任何非明确 `Clean` 的结果返回 `true`。
- 缓存失败降级为重新扫描，绝不降级为缓存的错误答案。
- 缺失 AI 模型产生 `warn` 发现和降级运行，而非静默放行。
- 规则热重载失败保留旧引擎不变。

唯一刻意的例外：Redis 不可用是性能问题，而非正确性问题。扫描仍然运行。

### 载荷字节永不进入日志

记录标识符、大小、判定和规则 id —— **绝不记录内容**。载荷经常携带患者数据。这适用于 `tracing` 调用、被记录的错误消息和 `Finding::message`。

### 载荷字节永不进入报表

报表仅记录元数据（格式、判定、发现数、耗时、大小），**绝不存储载荷内容**。

### 解析器是非验证型的

解析器从不解析外部实体，也从不获取远程 schema。需要这两者的任何内容都变成 `Finding`。

### 资源上限

独立于字节大小，用于约束病态输入：

- `MAX_NODES = 200_000`
- `MAX_DEPTH = 128`
- `scan.max_body_bytes`（默认 32 MiB）

## 流式接收

流式是**传输层的事，不是扫描层的事** —— 调用方通过协议机制自行决定。

### ICAP

调用方通过 `Preview: N` 头自行决定：

- **发送 `Preview: 1024`**：服务端读 1KB → 早期判定 → 命中直接返回 204/403；未命中回 `100 Continue` 继续。
- **不发送 `Preview`**：服务端读完完整封装体 → 完整扫描。

### HTTP

调用方通过传输编码自行决定：

- **`Transfer-Encoding: chunked`**：边收边扫，命中即返回。
- **`Content-Length: N`**：边收边扫，命中即返回（不等 N 字节收完）。

### 配置

| 配置项 | 默认值 | 作用 |
|---|---|---|
| `scan.stream_window_kb` | 64 | 首次判定窗口大小（KB） |
| `scan.stream_early_verdict` | true | 是否允许早期判定 |

## ICAP 合规

- OPTIONS 通告 `Allow: 204` 和 `Preview: 1024`
- 204 响应带 `Encapsulated: null-body=0`
- 403 响应带 `X-Infection-Found` 头和 JSON 说明体
- 响应使用 `Transfer-Encoding: chunked`
- 支持 `Connection: close`

## 判定评分

发现按严重度加权，总分钳制到 `0.0..=1.0`：

| 严重度 | 权重 |
|---|---|
| `info` | 0.1 |
| `warn` | 0.4 |
| `critical` | 1.0 |

单个 `critical` 是决定性的 —— 无论分数如何，判定为 `malicious`。否则分数与 `scan.block_threshold`（0.8）和 `scan.suspect_threshold`（0.3）比较。

默认阈值下的结果阶梯：

| 发现 | 分数 | 判定 |
|---|---|---|
| 1 × info | 0.1 | clean |
| 3 × info | 0.3 | suspicious |
| 1 × warn | 0.4 | suspicious |
| 2 × warn | 0.8 | malicious |
| 1 × critical | 1.0 | malicious |

## 启发式分析

不依赖已知特征码，通过分析结构异常和内容异常识别未知威胁。

| 类别 | 检测项 | 配置键 | 默认值 |
|---|---|---|---|
| 结构 | 嵌套深度异常 | `heuristic_max_depth` | 20 |
| 结构 | 节点数异常 | `heuristic_max_nodes` | 100000 |
| 内容 | 高熵内容 | `heuristic_entropy_threshold` | 4.5 |
| 内容 | 超长字段 | `heuristic_max_field_len` | 4096 |
| 内容 | 控制字符 | — | — |
| 内容 | 编码内容 | — | — |

总开关 `heuristic_enabled` 默认开启。关闭后零开销。

## 配置结构

配置按模块拆分，通过 `include` 引入：

```
conf/
├── zephyrscan.toml    ← 主配置（服务器 + include）
├── scan.toml          ← 扫描管线
├── llm.toml           ← LLM
├── cache.toml         ← 缓存
├── logging.toml       ← 日志（含轮转）
└── report.toml        ← 报表
```

优先级：引入文件 < 主文件 < 环境变量。

## ICAP 偏移语义

`Encapsulated: req-hdr=0, res-hdr=137, res-body=274` —— 请求体偏移是**从封装段开始的绝对偏移**，因此精确跳过 274 字节。不要减去前面的请求头偏移。

## 命名说明

`src/cache/redis_cache.rs` 刻意**不**命名为 `redis.rs` —— 那会遮蔽 `redis` crate 并破坏路径解析。
