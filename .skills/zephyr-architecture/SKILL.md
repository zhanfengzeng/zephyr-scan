---
name: zephyr-architecture
description: 解释 ZephyrScan 的扫描管线、模块边界和不可协商的不变量。适用于添加管线阶段、修改判定逻辑、修改解析器，或不确定哪个模块负责某项职责时。
version: 1.0.0
---

# ZephyrScan 架构

## 本项目是什么

一个面向**结构化文档**的内容安全扫描引擎 —— XML、HL7 v2、JSON。它判定一份文档载荷是否可以安全地传递给下游。

它**不是**通用杀毒软件。不分析 PE/ELF 二进制文件。不要添加二进制恶意软件检测。

## 模块地图

| 模块 | 路径 | 职责 |
|---|---|---|
| ICAP 服务 | `src/server/icap.rs` | RFC 3507 监听器，RESPMOD/REQMOD/OPTIONS |
| HTTP API | `src/server/http.rs` | `/health`、`/api/v1/status`、`/api/v1/scan` |
| 管线 | `src/pipeline/mod.rs` | 阶段编排，`ScanRequest`/`ScanReport` |
| 预检 | `src/pipeline/precheck.rs` | 大小限制、类型嗅探、炸弹防护 |
| 解析器 | `src/pipeline/parser.rs` | XML / HL7 / JSON 结构提取 |
| AI 分析器 | `src/pipeline/analyzer.rs` | ONNX 推理（Phase 3 前为桩） |
| 规则引擎 | `src/pipeline/rules.rs` | L1 特征匹配 |
| 判定 | `src/pipeline/verdict.rs` | 发现融合、阈值判定 |
| 缓存 | `src/cache/` | Redis 结果缓存，FNV-1a 键生成 |
| 配置 | `src/config/mod.rs` | 分层 TOML + 环境变量加载 |
| 日志 | `src/util/logger.rs` | 结构化 JSON / 美化输出 |

## 管线阶段

各阶段按固定顺序执行。每个阶段都可能追加 `Finding`。只有预检在拒绝时是终态的。

1. **预检** —— 大小限制、声明类型与实际类型对比、DTD 实体防护。
2. **解析** —— 产出 `Parsed { format, fields, node_count, max_depth, findings }`。
3. **AI 分析**（L2）—— 桩实现；接缝对 Phase 3 稳定。
4. **规则匹配**（L1）—— 在原始字节上运行，因此即使解析失败也会触发。
5. **判定** —— 将发现融合为 `(Verdict, score)`。

解析失败**不是**致命的。它记录 `parser.failed` 发现，管线继续进入规则匹配。

## 不变量 —— 不要破坏这些

### 故障关闭（Fail-closed）

引擎从不 fail-open。

- 阶段错误产生 `Verdict::Error`，即拦截。
- `ScanReport::is_blocking()` 对任何非明确 `Clean` 的结果返回 `true`。
- 缓存失败降级为重新扫描，绝不降级为缓存的错误答案。
- 缺失 AI 模型产生 `warn` 发现和降级运行，而非静默放行。

唯一刻意的例外：Redis 不可用是性能问题，而非正确性问题。扫描仍然运行。

### 载荷字节永不进入日志

记录标识符、大小、判定和规则 id —— **绝不记录内容**。载荷经常携带患者数据。这适用于 `tracing` 调用、被记录的错误消息和 `Finding::message`。

### 解析器是非验证型的

解析器从不解析外部实体，也从不获取远程 schema。需要这两者的任何内容都变成 `Finding`。

### 资源上限

独立于字节大小，用于约束病态输入：

- `MAX_NODES = 200_000`
- `MAX_DEPTH = 128`
- `scan.max_body_bytes`（默认 32 MiB）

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

## ICAP 偏移语义

`Encapsulated: req-hdr=0, res-hdr=137, res-body=274` —— 请求体偏移是**从封装段开始的绝对偏移**，因此精确跳过 274 字节。不要减去前面的请求头偏移。

## 命名说明

`src/cache/redis_cache.rs` 刻意**不**命名为 `redis.rs` —— 那会遮蔽 `redis` crate 并破坏路径解析。
