> **ARCHIVED 2026-12-26 — executed to completion; see `docs/release-plan.md` for the successor.**
> **执行状态(2026-12-26)**:S0 已由 P1 推送关闭;R1–R8 全部完成并验证
> (提交 720f492,756 测试通过,语料门禁 88.0%/0.00% PASS);O1–O6 全部完成
> (提交 e66d34e,705 测试通过);U1–U6 按有界切片完成并记录取舍
> (提交 74290a2,U5/U6 的决策见 docs/architecture.md「Accepted
> Limitations」)。后续夜间批次修复了流式早判的 O(n²) 重扫(提交
> 4649f41,10MiB p50 1905→187ms)。唯一遗留:feed 由环形缓冲/DB 落库,
> 再训练管道与例外规则生成未接(见 U4);cargo-fuzz 仅 CI(ubuntu)可跑,
> macOS 本地 sancov 链接失败。

# ZephyrScan 下一阶段升级 / 优化 / 修复计划

> 分析基线：`main` @ `5f8d290`。分析方式为只读代码与文档审查，**未运行 `cargo test`、`cargo clippy` 或 `cargo fmt`**，也未修改任何代码。
> 工作区当前有未提交内容：`M Cargo.lock`、`M conf/llm.toml.example`、`M src/pipeline/llm.rs`、`?? deny.toml`。
> 本文是 `prompts/engine-modernization-plan.md`（P0/P1/P2）的接续与收敛，不重复已完成的工作。

## 0. 结论先行

旧计划的 P0 八项中 5 项已关闭、3 项部分关闭；P1/P2 的解码层、CDR、SIEM/SLO、TLS/mTLS、RBAC/租户隔离、规则分发、热重载、L2 真实模型、异步/批量 API、供应链语料门槛均已落地。**当前主要矛盾不是"缺功能"，而是"策略一致性与 fail-closed 收口"**：租户策略在深度路径被绕过、异步/批量缓存键未按租户隔离、规则分发签名未覆盖实际编译的规则集、ICAP 截断前缀仍被扫描。这些是检测能力继续扩张之前必须先修的通道级缺陷。

执行顺序：**阶段 0 收口未提交工作 → 阶段 1 修复（P0）→ 阶段 2 优化（P1）→ 阶段 3 升级（P2）**。阶段 1 未完成前不启动阶段 3 的检测层扩展。

---

## 1. 现状基线

### 1.1 已具备的能力（不再列入计划）

| 领域 | 落地情况 |
|---|---|
| 检测层 | L1 YARA（超时/热更）、L1.5 启发式与二进制启发式、解码/规范化层、IOC、PDF/VBA/归档启发式、L2 ONNX（真实模型 + 窗口化推理 + 漂移监控）、L3 LLM/沙箱（可选） |
| 策略层 | 概率 OR 融合、例外、分级动作、影子模式、租户覆盖、FP/FN 反馈落库 |
| 服务化 | HTTP + ICAP 双通道、缓存 L1→L2→L3、异步任务/回调、批量、CDR 强制再扫描、OpenAPI |
| 安全与运维 | ACL/RBAC、租户隔离、入站 TLS/mTLS、规则分发（SHA-256 + HMAC + 回放保护）、SIGHUP 热重载、就绪/排空/优雅关闭、SIEM 导出、SLO 告警、Prometheus `/metrics` |
| 工程化 | 恶意语料回归、确定性语料 + Wilson 区间评估、性能门槛、no-panic 基线、CycloneDX SBOM、CI 四 job |

### 1.2 旧 P0 计划完成度核对

| 编号 | 状态 | 说明 |
|---|---|---|
| P0-1 HTTP 截断/早判 | 已关闭 | `src/server/http.rs:1113-1176` 四类 `StreamOutcome`；413/400 拒绝；早判透传 `content_type` |
| P0-2 解包深度/路径/外壳 | 已关闭 | `src/pipeline/mod.rs:419-525` 深度计数、路径前缀、外壳 YARA |
| P0-3 超时/限流/deadline | **部分** | YARA 超时、HTTP 限流、deadline 已做；超时仅 Warn 不阻断、ICAP 无限流、`=0` 禁用语义未实现 |
| P0-4 模型缺失/tokenize | 已关闭 | `analyze_or_degraded_budgeted` 返回 model_missing finding；`tokenize_windows` 覆盖多窗口 |
| P0-5 报表接线 | 已关闭 | `server/mod.rs:100-162` 统一 `record_scan`，HTTP/ICAP 各三处调用；schema 已扩 `ScanRecord` |
| P0-6 ICAP 协议与对等 | **部分** | 204/403 封装、动态 ISTag、缓存/L3、15 个真实 TCP 交互测试已做；封装头元数据、ICAPS、截断拒绝未做 |
| P0-7 文档对齐 | **部分** | 缓存 key、max_concurrency、Engine 枚举已对齐；`docs/testing.md` 计数与若干表述仍漂移 |
| P0-8 回归补齐 | 已关闭 | 截断流、超深归档、模型缺失、ICAP 交互、对抗绕过五类用例齐备（仅核实用例存在，未执行） |

---

## 2. 阶段 0：收口当前未提交工作（先行）

| 编号 | 问题（证据） | 动作 | 验收 |
|---|---|---|---|
| S0-1 | `src/pipeline/llm.rs` 新增的注入防护有 6 个新单测，但 `:320-372` 的请求错误/HTTP 错误/解析错误/空响应/非法 verdict 五处均为 `return vec![Finding]`，把 `:282-291` 的 `llm.prompt_injection_suspected` 整体丢弃；`:174-186` `sanitize_reason` 仅去控制符与截断，与 `src/pipeline/mod.rs:129-131`「message 绝不含载荷字节」不变量不符；`:73-84` 10 个英文短语 + 大小写折叠匹配易被同义改写绕过 | 所有返回路径合并 `findings`；reason 做白名单/脱敏；补变形短语与错误分支测试；在 `docs/architecture.md`、`docs/api.md` 登记 L3 信任边界 | 错误分支仍上报注入嫌疑；`docs/testing.md` 中 `llm.rs` 计数由 6 更正为 12+；补一条 mock LLM 端到端注入用例 |
| S0-2 | `deny.toml:3-4` 声称 `.github/workflows/ci.yml` 有 `supply-chain` job 执行 `cargo deny check advisories licenses`，实际 ci.yml 仅 `test/performance/coverage/docker` 四 job，全库无 `cargo deny`；`deny.toml` 本身未跟踪。`Cargo.lock` 未提交 diff 含约 50 处版本变更（cranelift/wasmtime 系 0.135.11→0.135.12 等），无审计门禁 | 新增 `supply-chain` job 并把 `deny.toml` 入库，或修正注释；合并前跑一次 `cargo deny check advisories licenses bans sources`；`docs/supply-chain.md` 补该门禁说明 | CI 中存在可执行的 cargo-deny 步骤；注释与 CI 一致；依赖升级有记录在案的审计结论 |

---

## 3. 阶段 1：修复（P0，阻断后续所有工作）

### R1 — 深度路径绕过租户策略（最高优先）
`src/server/http.rs:550-557` 在 `llm.enabled || sandbox.enabled` 时把 `state.settings().scan`（全局配置）传给 `pipeline::run_deep`，而不是 `:460` 由 `effective_scan_cfg` 算出的租户 `cfg`；`src/pipeline/mod.rs:543` 内部据此调 `run()`。结果：`src/tenant.rs:36-38` 允许的 `block_threshold` / `shadow_mode` / `exception_rule_prefixes` / `max_body_bytes` 覆盖全部失效。

- 动作：把租户 `cfg` 透传进 `run_deep`，并让 `http.rs:577/601/613` 的二次 `decide` 使用同一份快照。
- 验收：开启 L3 后，租户覆盖仍能改变判定；同一请求不混用新旧配置。
- 测试：正向（租户阈值生效）、负向（其他租户不受影响）、开关（L3 关闭时行为不变）、边界（空覆盖 / 重载中提交）。

### R2 — 异步 / 批量 / 任务通道的一致性
一组同根问题，建议同批处理：

- `src/server/tasks.rs:292` 用 `cache::key_for`，而 `http.rs:522` 用 `key_for_tenant`；`src/cache/mod.rs:184-200` 已明示共享键会把宽松租户的判定交给严格租户。
- `src/server/http.rs:627-638` `scan_async_status` 不接收 `extensions`，只凭 ID 返回整份 report；`src/server/tasks.rs:57-71` `Task` 无 owner/tenant；`src/pipeline/mod.rs:629-637` 的 `uuid_v4()` 实为纳秒时间戳 + 计数器。
- `src/server/tasks.rs:337-347` `fire_callback` 直接 POST 调用方任意 URL，无 scheme/主机白名单、无签名、先发回调再标记完成，构成 SSRF 与报告外发通道。
- `src/server/tasks.rs:303` 与批量路径调 `pipeline::run`（非 `run_deep`），与 `docs/api.md:151-156`「适合慢 L3 分析」不符；`tasks.rs:241-334` 与 CDR handler（`http.rs:815-903`）也不调用 `record_scan`，这些扫描不进任何计数器/审计/SIEM/SLO/报表。

- 动作：统一 `key_for_tenant`；Task 记录租户/密钥标识并在读取时比对，ID 改用 CSPRNG；回调默认关闭 + 目标白名单 + 结果 HMAC；明确异步是否走 `run_deep`（见待决策 D4），或改正文档；统一调用 `record_scan`。
- 验收：跨租户查询被拒；回调拒绝内网/非白名单目标；异步/批量扫描出现在 `/metrics` 与报表中。

### R3 — 规则分发的签名范围与回放水位
`src/pipeline/rule_dist.rs:333-395` 只校验 `manifest.files` 列出的文件、`:186-197` 签名载荷也只含这些文件；但 `:608` 安装时调用 `rules::RuleEngine::from_dir(dir)`，而 `src/pipeline/rules.rs:217-247` 会**递归编译目录下所有 `*.yar`**。能写分发源的人可放入未列入 manifest 的 `.yar`，签名照样通过 —— 与 `AGENTS.md:55` 的"detection-disablement channel"防护目标直接冲突。另外 `:311` `INSTALLED_SEQUENCE` 是进程内 `AtomicU64`，重启归零；`:139-141` 默认 `signing_key=""` / `require_signature=false`。

- 动作：从 `VerifiedBundle.files` 精确编译，或在 `verify_bundle` 拒绝任何未列入 manifest 的 `.yar`；持久化 sequence 高水位并在启动/安装时读取；`rules_dist.enabled=true` 时强制 `require_signature`。
- 验收：未签名文件导致整包拒绝且运行中规则集不变；重启后旧 sequence 仍被拒。

### R4 — ICAP 流式接收仍是 fail-open
`src/server/icap.rs:627-645` `read_chunked` 达 `max_body_bytes` 即 `break` 返回前缀，`:344-345` 随即送入 `scan_body`（HTTP 路径的同类缺陷已在 P0-1 修掉）；`:615` `size.min(max_bytes)` 截断单 chunk 并破坏分块帧；`:446` `max_body_bytes - full_body.len()` 有下溢风险；`:115-120` accept 循环直接 `tokio::spawn`，无 `max_concurrency` 限流。

- 动作：与 HTTP 对齐，超限/流错误显式拒绝并返回 `Verdict::Error`，不做截断扫描；不破坏分块帧；ICAP 侧引入 semaphore；修正减法。
- 验收：超限时 ICAP 返回 403/错误判定而非 204；真实 TCP 交互测试覆盖该路径。

### R5 — 阶段错误、超时与 `deadline=0` 语义（含一个待决策）
`src/pipeline/rules.rs:167-175` 超时 finding 为 `Warn` → `src/pipeline/verdict.rs:96-137` score 0.4 → `Action::Monitor` → `src/pipeline/mod.rs:178-180` `should_block()==false`，因此恶意规则触发超时后 HTTP 200 / ICAP 204 放行；`ai.model_missing` 与 `ai.inference_timeout` 同属此类。`src/config/mod.rs:291-293` 注释称 `request_deadline_ms=0` 禁用 deadline，但 `http.rs:65` 与 `icap.rs:166` 直接 `Duration::from_millis` 无零值分支。

- 动作：先定策略（待决策 D1）：把"阶段错误/超时"升级为阻断并向不变量 1 靠拢，还是新增 `fail_closed_on_stage_error` 开关并保留影子模式兼容；实现 `0` 的零值特判。
- 验收：选定策略下有明确、可测的执行层结果，而非仅"产生 finding"；`0` 时请求不被立刻 408。

### R6 — 融合去重与缓存代际
`src/pipeline/verdict.rs:99-117` 概率 OR 假设证据独立，但 `src/pipeline/decode.rs:56-65` 对每个解码视图各产生一条同规则 finding，`src/pipeline/pdf.rs:65` 声称由调用方 dedup 而全流水线并无该 pass —— 4 条重复 `Warn(0.4)` → 0.8704 ≥ `block_threshold=0.8`，16 条 `Info` 亦可堆到 Malicious。缓存键 `src/cache/mod.rs:180-201` 不含配置代际或规则版本，TTL 3600s，规则热更/策略变更后最长陈旧 1 小时。

- 动作：按 `(engine, rule_id, view)` 去重并设单规则贡献上限，加入相关性折扣；把 config generation / `rules_version` 纳入键或在 reload 与规则热更时按前缀失效。
- 验收：重复视图不推高判定；规则热更后同内容立即重算；**语料检出率/FP 门槛不得回归**（`docs/supply-chain.md` 的 100% / 0% fixture 与 60% / 3% scaled 门槛）。

### R7 — 度量、SLO 与汇聚正确性
`src/util/metrics.rs:121-125` 对每个 `ms <= bound` 的桶累加，`:264-274` 渲染时又做累积，导致 `le=10000` 大于 `+Inf`（现有 `:474-483` 测试抓不到）；`src/util/slo.rs:210` 只把 `Action::Block` 记为 block，漏掉 `should_block()` 中的 `Quarantine`；`record_scan` 覆盖缺口已在 R2 列出。

- 动作：直方图改为单桶计数或直接渲染累积值；SLO 改用 `should_block()` 等价判定；补多延迟样本下 `+Inf == count` 的回归测试。

### R8 — ICAP 封装头元数据与文档不符
`src/server/icap.rs:529-564` 只提取 `Content-Type` 并丢弃其余封装头，`:551-554` 在第一个空行即 break，典型 RESPMOD 多段封装下连 `res-hdr` 段的 `Content-Type` 也拿不到；`:264-277` `parse_request` 忽略 `X-Client-IP`。但 `docs/architecture.md:552-555` 声称封装 Content-Type 已喂给 precheck 类型校验，`docs/api.md:848` 建议开启 `icap_send_client_ip`。此外 `:368/:497/:518` 固定 `default` 租户、无租户缓存键、用全局 `settings.scan`。

- 动作：按 `Encapsulated` 偏移分段解析头，透传 URL/filename/client IP 到审计/SIEM/报表；ICAP 租户身份（或明确登记为已知限制）；修正上述文档表述。

---

## 4. 阶段 2：优化（P1）

| 编号 | 问题（证据） | 动作与验收 |
|---|---|---|
| O1 | 预算各自为政：`decode.rs:84-115` 的层数/8 MiB、`config/mod.rs:453` 32 MiB、`parser.rs:79-86` 硬编码 `MAX_NODES/DEPTH/MAX_TEXT`、PDF/VBA 各 16 MiB、unpack/CDR 各 64 MiB；解包预算**按每个归档**独立计算（`unpack.rs:71,181-192,268-279,324-335,432-443,492-503`），`max_entries=1000` × 深度 3 可乘性放大 | 建立单一请求级 budget（字节/层数/视图数/时间），各层从中支取；递归解包累计计数；验收：嵌套炸弹在全局预算内被拒，不触发 OOM |
| O2 | 解码视图只跑 YARA（`decode.rs:57`），启发式/AI/IOC/PDF/VBA 不看视图；`mod.rs:365-516` 二进制路径完全跳过 decode/启发式/L2；`decode.rs:122-160` 只支持 base64/hex/url 且只取最长一段 run；每个视图各享 1s YARA 超时，无跨视图总 deadline | 视图接入启发式与 AI（至少覆盖二进制路径的 decode/启发式）；补视图数上限与规范化种类（UTF-16/HTML 实体等）；验收：编码绕过样本在二进制容器内也能检出，无误报回归 |
| O3 | 热更声称与实现不符：`config/reload.rs:449,452` 称 `siem.*`/`sandbox.*` 可热更，但 `main.rs:283` `siem::start` 一次性固化 addr/format/transport/queue（`siem.rs:467-485` `OnceLock`），`main.rs:205` sandbox 客户端一次性装入，`slo.rs:158-162` `tracker(cfg.window)` 也是 `OnceLock` | 把不可热更字段加入 `RESTART_REQUIRED`（`reload.rs:61-74`）或实现运行时重建；验收：reload 日志不谎报 changed |
| O4 | 死配置与文档漂移：`config/mod.rs:156` `reload.log_resolved` 全库无读取；`docs/testing.md:45` 记 `http.rs` 53（实际 58）、`:26` 记 `llm.rs` 6（实际 12）、`:77-85` 自相矛盾、`:111` 与 `icap.rs:991-1021` 真实 socket 测试冲突；`docs/api.md:370` 示例 `engine: heuristic` 不在枚举内；`tests/test_parser.rs:300-307` 注释称"当前不做解码"与同段 `:363-424` 解码断言冲突；`http.rs:912-1110` 手写 OpenAPI 缺 `/ready`、`/metrics`、report 路由、`securitySchemes` | 实现或删除 `log_resolved`；同步 `docs/testing.md` 计数与覆盖说明、修正注释与示例、补全 OpenAPI（最好由路由生成） |
| O5 | `src/util/audit.rs:155-171` 是 `tracing::info!(target:"audit")`，`logger.rs:27-29` 用 `EnvFilter` 且无 `audit=info` 定向指令，调高 level 即丢审计；无 OpenTelemetry trace（`Cargo.toml:90-91` 只有 tracing 基础件）；`scripts/generate_sbom.py:50-105,195-198` 的 Cargo.lock 回退把 `license` 置空、无依赖关系，只打印 stderr 仍 exit 0；`docs/supply-chain.md:20` 称每个 build 生成 SBOM，实际只在 `test` 矩阵 | 为 audit 设独立 target 指令与 sink；评估引入 `tracing-opentelemetry` + OTLP 并在入口传播 trace context；SBOM 回退显式标记降级；更正文档 |
| O6 | 覆盖缺口：`report.enabled` 默认 false，唯一 DB 往返测试 `report/store.rs:510-540` 为 `#[ignore]`；无早判 `content_type` 透传测试（`http.rs:2730,2741` 均传 None）；无 ICAP 封装头/`X-Client-IP` 测试；无 cargo-fuzz（`docs/supply-chain.md:49-54` 已登记为后续项） | 补非 ignored 的 `record_scan → insert` 落库验证、早判类型透传、ICAP 头解析测试；把 nightly fuzz job 纳入或正式登记为已接受风险 |

---

## 5. 阶段 3：升级（P2，依赖阶段 1/2 完成）

| 编号 | 内容 | 关键证据与要点 |
|---|---|---|
| U1 | PDF / OLE / VBA 深度解析 | `pdf.rs:43` 仍是 lossy 字符串主路径，`:277-280` 明示不解析 `/Length`/xref，`:197-210` 增量更新只数 `%%EOF`，无 `/ObjStm`、`/Filter` 数组与其它解码器，`:245-247` 解压视图只重跑三项检查，`:13` 声称的 `pdf.suspicious_stream` 全库无实现，`:250-261` 有死代码；`vba.rs:260-304` 只查 5 个固定路径、`:310-334` 把整个含 `VBA` 字节的 OLE 当宏文本，MS-OVBA 解压 `:130-138` 的 `consumed_len` 为估计、`:240-254` copy-token 用总输出长度推窗口。引入 PDF 对象/xref 解析（或 `lopdf`）与 OLE 目录解析，统一对所有视图跑全部检查，删除或实现 `pdf.suspicious_stream` |
| U2 | 归档覆盖真实化 | `binary.rs:55-57` `is_archive()` 只含 Zip/Tar/Gzip，而 `mod.rs:418` 以它为前置条件，使 `:434` 的 `unpack_7z` 不可达；`binary.rs:278-287` 对 Rar 直接给 Critical 并提前返回，使 `mod.rs:479-484` RAR 启发式不可达；`archive_heuristic.rs:11-14` 声称的压缩比检查在 `:61-117` 中不存在；全库无 RAR5/ISO/CAB 头解析。让 7z 进入递归路径（或明确标注拒绝），补压缩比检查，修正 `README.md:68` 与 `docs/architecture.md` 中"7z 已支持"的描述 |
| U3 | 策略运营体系 | `verdict.rs:63-159` 已有例外/概率 OR/影子模式/动作阶梯，但 `shadow_mode` 是全局布尔（`config/mod.rs:367`），无 `policy_version`/canary/百分比/回滚链。引入带版本的策略文档、按租户/比例灰度与可回滚版本链，并把策略版本写进 `ScanReport` 与缓存键（与 R6 衔接） |
| U4 | L2 / L3 / 反馈闭环 | `analyzer.rs:573` `MAX_WINDOWS=2048` × 256 步长 ≈ 覆盖前 512 KiB 文本，而 `parser.rs:86` 允许 4 MiB，超出无"覆盖不足" finding；`feedback.rs:105-108` 只是 1000 条环形缓冲/DB 表，无例外规则生成或再训练流水线；`ioc.rs:51-62` `OnceLock` 语料仅启动加载、无热更，`is_hex` 不校验摘要长度。暴露 coverage 指标、参数配置化、feedback 接离线训练、IOC 纳入签名分发并校验 32/40/64 长度 |
| U5 | 传输与集群安全 | `docs/architecture.md:773,805` 与 `api.md:656` 已写明的已知限制：ICAP 恒明文、无证书热更、无 OCSP/CRL 吊销检查、出站与节点间 mTLS 未覆盖、ICAP 无租户身份、报表不做 per-tenant 过滤；`server/tls.rs:44` 建议 TLS-terminating sidecar。按待决策 D3 决定是否纳入本轮 |
| U6 | CDR 动作阶梯 | `cdr.rs:183-201` 只有 `Sanitized`/`Declined` 二元结果，`:24-30` 对 OLE/PE/ELF/Mach-O/7z/RAR/TAR/HL7/unknown 一律 Declined；`:360-389` 强制再扫描门禁真实且不可关闭，但用的是 `pipeline::run`（不含 L3）。设计净化/转纯文本/隔离/拒绝阶梯并补 Office/OLE 净化策略 |

---

## 6. 排序、依赖与完成定义

```
S0-1 ─┐
S0-2 ─┴→ R1 → R2 → R3 → R4 → R5(需 D1) → R6(语料门槛) → R7 → R8
                                              ↓
                          O1 → O2 → O3 → O4 → O5 → O6
                                              ↓
                          U1/U2 (依赖 O1) ; U3 (依赖 R6) ; U4 ; U5 ; U6
```

- R1–R4 属同一"策略一致性"修复批，建议连续完成再统一验证；R6 改判定数学，必须紧接语料/性能门槛回归。
- U1/U2 引入新解析面，必须在 O1 的全局预算落地之后，否则违反不变量 4。
- 每个编号的 **Definition of Done**：
  1. `cargo fmt --all -- --check`、`cargo clippy --all-targets --all-features` 通过；
  2. 正向 / 负向（无误报）/ 开关关闭 / 边界 四类测试齐备，且同步更新 `docs/testing.md` 计数与覆盖说明、`docs/` 对应文档；
  3. 涉及检测行为的改动跑 `cargo test --test test_corpus_regression` 与 `scripts/benchmark.py --gate`（**仅在用户明确要求执行测试时**）；
  4. 完成后停下报告：编号、改动文件清单、新增/修改的测试、命令结果、未解决风险；**不执行 `git add`/`commit`/`push`**，由用户决定是否提交。

---

## 7. 不可破坏的不变量与取舍

沿用 `AGENTS.md`：fail-closed（阶段错误产生 `Verdict::Error`）、日志不含载荷字节、parser 非校验型（永不解析外部实体/拉取远程 schema）、资源上限（`max_body_bytes`/`MAX_NODES=200_000`/`MAX_DEPTH=128`）、TLS 失败即拒绝启动、reload 绝不半应用。

本轮额外强调三条取舍：

1. **fail-closed 是双刃剑**：把超时/降级改成阻断会直接把误报转成业务中断，须与影子模式、例外规则配套（R5 + U3）。
2. **L3 不外发默认**：LLM/沙箱会外发完整载荷，保持显式开关；R2 的回调白名单与 U4 的反馈闭环不得改变这一点。
3. **新增解析/解码层必须与现有预算共用账本**（O1），避免引入新的资源耗尽面；不得为提升检出率绕过语料 FP 门槛。

---

## 8. 待决策项

| 编号 | 决策 | 影响 |
|---|---|---|
| D1 | 阶段错误/推理超时是否默认升级为阻断（不变量 1 的严格解释），还是新增 `fail_closed_on_stage_error` 开关并默认兼容现状？ | 决定 R5 的实现与误报风险敞口 |
| D2 | 是否引入新依赖（`lopdf`、OLE 解析库、`tracing-opentelemetry`）？ | 决定 U1/O5 范围；需过 cargo-deny 许可与 advisories 门禁（S0-2） |
| D3 | ICAPS / 证书热更 / 吊销检查是否纳入本轮，还是继续以 TLS sidecar 作为部署约定？ | 决定 U5 是否立项 |
| D4 | 异步/批量任务是否走 `run_deep`（L3）？ | 决定 R2 是改代码还是改文档；涉及成本、隐私与任务超时 |

---

## 9. 执行纪律

- 一次只做一个编号，完成后停下来报告，不自行开始下一个。
- 代码变更必须伴随四类测试与 `docs/testing.md` 更新。
- **未经用户明确指示不运行 `cargo test`**（`AGENTS.md` 规定）；`cargo fmt`/`clippy` 不受此限。
- 提交（若用户要求）使用 Conventional Commits、英文、无 AI 指纹。
