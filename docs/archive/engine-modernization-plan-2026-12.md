> **ARCHIVED 2026-12-26.** Historical planning document, superseded by
> `docs/next-phase-plan.md`. Everything in its P0 list is closed (verified
> item by item during the 2026-12 P0/P1 push series); its P1/P2 items landed
> with the AI-enablement work (corpus, trained model, evaluation gate,
> feedback persistence, supply-chain gates). Kept for provenance. The
> workspace paths below reference the original Windows machine.

# 任务：ZephyrScan 扫描引擎能力补齐与现代化开发

## 0. 上下文与硬性约束

- 工作区：`E:/coding/zephyr-scan`。Rust 2021 / MSRV 1.80，tokio + axum 0.8 + yara-x 1.25 + ort 2.0。
- 开工前必读：`AGENTS.md`、`docs/architecture.md`、`docs/api.md`、`docs/testing.md`、`conf/scan.toml.example`。
- 每项开发前先 `export PATH="/c/Users/admin/.cargo/bin:$PATH"`（Rust 不在默认 PATH）。
- 不可破坏的不变量：
  1. Fail-closed——任何阶段错误产生 `Verdict::Error`（阻断），不允许静默通过。
  2. 日志中禁止出现载荷字节，只允许 id、大小、判定、rule_id。
  3. Parser 为非校验型，永不解析外部实体、永不拉取远程 schema。
  4. 资源上限：`max_body_bytes`、`MAX_NODES=200_000`、`MAX_DEPTH=128`。
- 交付纪律（最高优先级）：
  - **禁止擅自执行 `git add` / `git commit` / `git push`**。只读 git 命令（status/diff/log/show）可随时执行。完成一个阶段后停下来报告改了什么，由用户决定是否提交。
  - 不擅自扩大范围：不引入用户未要求的外部集成（如 AD/域账号、特定云厂商服务）。
  - 提交信息若用户要求提交，使用 Conventional Commits、英文、不带 AI 指纹（无 Co-Authored-By）。
  - 每个任务完成后必须通过 `cargo fmt --all -- --check`、`cargo clippy --all-targets --all-features`、`cargo test`。
- 测试要求（`docs/testing.md`）：每个新功能至少 4 类测试——正向、负向（无误报）、开关关闭、边界（空输入/超长输入）。集成测试调用 `pipeline::run` 公共入口。同步更新 `docs/testing.md` 的测试计数与 `docs/` 相关文档。

## 1. 三类工作范围（本次分析结论）

### A. 缺失功能（当前完全没有，需新增）
1. 内容规范化/递归解码层：base64、hex、URL/HTML 实体、Unicode/UTF-16、嵌套编码后重新扫描。当前 `rules::match_all` 只匹配原始字节，一次编码即可绕过。
2. 深度文件解析：`src/pipeline/pdf.rs` 仅 `String::from_utf8_lossy` + `contains("/JS")`，不解析对象/xref/流、不解压 FlateDecode；`src/pipeline/vba.rs` 仅明文字符串扫描，未解 OLE 复合文档目录与 `vbaProject.bin` 压缩容器；OOXML 未解析关系/DDE/XLM 宏。
3. 哈希黑名单与 IOC 情报匹配、URL/域名/IP 提取；签名仓库的 3000+ hashes 在引擎内无消费路径。
4. 多引擎并行扫描与结果投票/置信度校准；静态行为分析（导入表、字符串、仿真）；yara-x 已启用 pe/elf/macho 模块但未利用外部变量与模块数据。
5. 分级处置动作与 CDR（内容解除与重建）、隔离区；当前只有 allow/block 二值。
6. 策略引擎：按来源/租户/文件类型差异化策略、白名单与例外、audit-only 影子模式、策略版本与灰度。
7. 结果语义扩展：威胁家族、MITRE ATT&CK、命中偏移与证据片段、引擎/规则集版本、sha256/filename/client IP/URL、时间戳、处置动作。
8. 可观测与服务化：Prometheus metrics、OpenTelemetry trace、SIEM 导出（CEF/LEEF/Syslog/STIX）、异步任务 API + 回调、批量接口、OpenAPI、健康检查细分。
9. 集群与安全：mTLS/RBAC/租户隔离、密钥轮换、配置热更新、规则/情报分发与回滚、SBOM、cargo-fuzz、恶意语料回归与 FP 基线评估。

### B. 目前有但不完整 / 实现断点（优先修复，不新增架构）
| 位置 | 事实 |
|---|---|
| `src/server/http.rs:236-257` `read_body_streaming` | 超 `max_body_bytes` 或流读取出错时 `break`，随后用**截断前缀**继续扫描，存在放行风险；早判请求 `ScanRequest::new(..., None, ...)` 使 precheck 类型一致性校验失效 |
| `src/config/mod.rs:195` | `binary_unpack_max_depth` 从未被读取；递归解包靠 `run()` 隐式递归，无深度计数 |
| `src/pipeline/mod.rs:336-346` | 解包出条目即 return，**归档外壳本身不做 YARA 匹配**（`rules::match_all` 在 376 行）；`ExtractedEntry.path` 未带入 findings，无法定位恶意条目 |
| `src/pipeline/analyzer.rs:315` | `model_missing_finding()` 定义后从未调用；`ai_enabled=true` 且模型加载失败时 `analyze()` 返回空向量 → 静默通过 |
| `src/pipeline/analyzer.rs:277` | byte-level `tokenize` 截断至 512 tokens（≈512 字节），32 MiB 载荷只看开头 |
| `src/config/mod.rs:46` | `server.max_concurrency` 仅校验 >0，无 semaphore/ConcurrencyLimitLayer 实现 |
| `src/report/collector.rs:11` 与 `src/report/store.rs:73` | `from_report` / `insert` 无调用方 → 元数据未落库，CLI/API 报表恒为空 |
| `src/server/icap.rs` | 丢弃封装 HTTP 头（拿不到 URL/filename/client IP）；204 误带 `Transfer-Encoding: chunked` 与终止 chunk；403 用 `res-body=0` 却无 `res-hdr` 封装；ISTag 硬编码 `"zephyrscan-0.1"`；无 ICAPS/TLS 与 `X-Client-IP` 解析；ICAP 路径不走缓存、不走 L3，与 HTTP 路径能力不对等 |
| `src/pipeline/rules.rs:112` | YARA `Scanner::scan` 无超时预算，恶意规则可致 CPU 耗尽 |
| `src/pipeline/verdict.rs:47` | severity 权重求和，无去重/衰减、无规则权重与置信度 |
| `src/server/http.rs:264` | `status_for()` 定义未使用 |
| `docs/architecture.md:379` | 称缓存 key 为 FNV-1a、碰撞可能返回错误判定；实际 `src/cache/mod.rs:171-181` 已是 SHA-256 + 二次 hash 校验（实现优于文档，属文档滞后） |
| `docs/deployment.md:52,122` | 称 `server.max_concurrency` 是 in-flight 限制，实现不生效 |
| `docs/api.md:70` | `Engine` 枚举文档未含 `sandbox`，`docs/testing.md` 的测试计数已过时 |

### C. 上一轮已建议补充的现代化能力（按优先级落地）
即第 2 节 P0/P1/P2 的全部任务；P0 对应 B 类修复，P1/P2 对应 A 类新增。不要跳过 P0 直接做 P1/P2。

## 2. 开发计划（按阶段推进，一次只做一个任务编号，完成后先报告再继续）

### P0 — 正确性与接线（阻断后续所有工作）
| 编号 | 任务 | 涉及文件 | 验收 |
|---|---|---|---|
| P0-1 | 超限/流错误显式 reject；早判透传 `content_type` | `src/server/http.rs` | 超限载荷返回 413 或 `Verdict::Error`；早判路径 precheck 类型校验生效；4 类测试齐全 |
| P0-2 | 解包深度计数、entry 路径透传、归档外壳也跑 YARA | `src/config/mod.rs`、`src/pipeline/mod.rs`、`src/pipeline/unpack.rs` | 超深嵌套被拒；findings 含条目路径；ZIP 外壳命中规则能检出 |
| P0-3 | YARA 扫描超时、全局并发限流、单请求 deadline | `src/pipeline/rules.rs`、`src/config/mod.rs`、`src/server/` | `max_concurrency` 真实限流；超时产生 finding 而非 fail-open |
| P0-4 | 模型缺失产生 `Warn` finding；tokenizer 契约与模型版本管理 | `src/pipeline/analyzer.rs`、`src/pipeline/mod.rs`、`src/main.rs` | `ai_enabled=true` 且无模型时判定不静默 pass |
| P0-5 | 报表采集接线到 HTTP/ICAP 两条路径，扩充 `ScanRecord`/`Finding` schema | `src/report/*`、`src/server/http.rs`、`src/server/icap.rs`、`src/pipeline/mod.rs` | `zephyr-scan report` 能查到真实扫描记录；新增字段有序列化测试 |
| P0-6 | ICAP 协议完整性 + 与 HTTP 路径能力对等（缓存、L3） | `src/server/icap.rs`、`docs/api.md` | 协议级交互测试（非字符串断言）；204 无 chunked body；403 含 `res-hdr` 封装；动态 ISTag |
| P0-7 | 文档与实现对齐 | `docs/architecture.md`、`docs/deployment.md`、`docs/api.md`、`docs/testing.md` | 文档描述与代码一致，无夸大表述 |
| P0-8 | 回归测试补齐 | `tests/`、`src/**/*tests*` | 截断流、超深归档、模型缺失、真实 ICAP 交互、对抗绕过用例 |

### P1 — 成熟引擎能力补齐
| 编号 | 任务 | 验收要点 |
|---|---|---|
| P1-1 | 有限预算的递归解码/归一化层，多视图匹配 | 层数与总量上限；每层产物独立扫描；编码绕过样本可检出；无误报回归 |
| P1-2 | 深度解析器：PDF 对象/流/增量更新、OLE/OOXML 容器、RAR5/ISO/CAB | 压缩对象流内 JS、内嵌文件、宏可检出 |
| P1-3 | 检测资产体系：YARA meta 规范、IOC 情报匹配、规则集签名/版本/原子回滚、规则性能基线 | 热更失败保留旧引擎；规则集可回滚；`GET /api/v1/status` 上报版本 |
| P1-4 | 策略引擎：分级动作、例外与影子模式、置信度融合替代求和 | 影子模式只记录不阻断；例外生效；FP 可闭环 |
| P1-5 | 服务化：异步任务 API + 回调、批量扫描、OpenAPI | 任务状态可查询；结果不重复扫描 |

### P2 — 现代化差异化
| 编号 | 任务 |
|---|---|
| P2-1 | CDR 内容重建与净化投放 |
| P2-2 | Prometheus + OTel + 结构化审计事件/SIEM 导出 + SLO 告警 |
| P2-3 | 多引擎编排与 WASM/进程隔离插件 |
| P2-4 | 模型工程：tokenizer 随模型分发、漂移监控、推理超时降级、FP/FN 反馈回路 |
| P2-5 | 集群化：规则分发、租户隔离、mTLS/RBAC、滚动升级 |
| P2-6 | 供应链：SBOM、cargo-fuzz、CI 恶意语料回归与性能门槛 |

## 3. 关键取舍（必须在设计中体现）

- 在网关位置 fail-closed 是双刃剑：检测能力提升若无策略层配套，误报上升直接转化为业务中断。因此 P1-4 策略引擎与 P0 正确性修复优先于新增检测层。
- L3 的 LLM/沙箱会外发完整载荷，保留现有显式开关与隐私提示，不默认开启。
- 新增解码/解析层必须与现有 `max_body_bytes`、`MAX_NODES`、`MAX_DEPTH` 共用预算模型，避免引入新的资源耗尽面。

## 4. 完成后报告格式

每个任务完成后输出：任务编号、改动文件清单、新增/修改的测试、三条命令的执行结果、未解决的风险或待决策项。然后**停下来等待用户指令**，不要自行开始下一个任务，不要执行任何 git 提交动作。
