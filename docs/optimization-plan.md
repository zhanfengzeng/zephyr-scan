# ZephyrScan 代码缺陷分析与优化计划（2026-12-26）

> **执行状态（2026-12-26 第四轮，P0–P3 全部完成）**：**P3 全部 6 项落地** —— 12 套件全绿、clippy 0、corpus gate 复跑保持 89.0% / FP 0。内容：http.rs（3389 行）拆为 `server/http/` 目录 9 文件（行为零变化，测试原样迁移）；Content-Type→结构化格式映射收敛为 parser 的单一实现（precheck 复用，消除别名漂移）；L3 覆盖二进制（`llm.analyze_binary`，默认关 —— 二进制载荷缩减为可打印字符串视图后送 LLM，出网是显式决定）；供应链（MSRV 1.80 job + `--locked`、Trivy 镜像扫描入 CI、`scripts/requirements.txt` 锁定、dependabot 三通道、Dockerfile 基镜像策略注记）；生命周期（`apply_defaults_for_missing` 补 sandbox/model_dist/async_tasks、规则目录 (count,bytes,mtime) 指纹使删除可见、SIEM 导出关停排空入 drain 序列）；杂项（report 错误不再透内部串、`status_for` 删除、`Max-Connections` 读配置、preview hit 后半关连接、`X-Scan-Verdict` 小写对齐 JSON、回调共享 Client、7z 目标路径平台无关、`ai_threshold` 示例注明 0.05）。**B6（解压 declared-size 预扣）正式登记为不做**：现有 per-archive / 请求级预算 / 压缩比三层防线覆盖该面，而预扣在 declared 头可伪造时会把误判放大为误 block —— 记入 Accepted Limitations 语义。
>
> **执行状态（2026-12-26 更新，第三轮）**：**P2 全部 6 项也已落地** —— `cargo test` 12 套件全绿（732 lib + 103 integration），clippy 0 warning，且按纪律重跑了 corpus gate：**检出 89.0%（267/300，较 no-model 基线 88.0% +1pt）、FP 0/900（FP floor 0 保持）**。P2 内容：PDF 流以 `/Length` 为权威定界（内嵌 `endstream` 无法再截断流）、PDF 名字 hex 转义归一化（`/J#53`→`/JS`，CDR 对含转义关键字的文档直接 Decline）、ASCIIHexDecode 流解码；SFX 自解压归档（PE 内嵌 ZIP 偏移探测 + 条目递归扫描 + 压缩比/预算双守卫）、RTF `\objdata` 提取递归、MIME multipart 展开为 stage 1.7（`scan.mime_enabled`，默认开）、CAB/LNK 类型拒绝；decode 全 run 枚举（每层 16 run 上限）+ quoted-printable；豁免收紧为「字段名 ∧ 兄弟类型声明」双条件（样本验证：16 个 FHIR 附件误报归零，同时无兄弟声明的 `content` 载荷保持受检）；gzip 多成员；YARA 回退计数指标（`zephyrscan_rules_fallback_total`）；precheck DTD 全量扫描 + 超时守卫真正 return；RAR 加密检测结构化（RAR4 header flag 位 + RAR5 vint header 链，vint 偏移 bug 被测试抓住）；`build_info`、`scans_by_source_total{source}`、缓存分层命中/丢失/后端错误指标；rules 管理动作与 API-key 拒绝进 audit target；fuzz 新增 4 个 target（pdf/vba/decode+mime/archive heuristic）+ 成功 run 上传演化语料。
>
> **执行状态（2026-12-26 更新，第二轮）**：**P0 全部 9 项 + P1 全部 8 项已修复并验证** —— `cargo test` 819 通过 / 0 失败（716 lib + 103 integration，另 5 个真库集成测试由 CI service 容器执行），`cargo clippy --all-targets --all-features` 0 warning，`cargo fmt` 已应用。P0 明细见前次注记（保留于下段）。
>
> **P1 落地内容**：`pipeline::run_blocking`（CPU 密集扫描上阻塞池，5 个调用点，panic 转 fail-closed Error）；ICAP 每请求 SHA-256 从 3–4 次降为 1 次 + body 零拷贝；报表端点复用启动时共享 ReportStore（不再每请求建池重跑 DDL）+ `limit` clamp ≤500；TaskStore 读操作读锁化 + 驱逐摊销到 register；per-key singleflight（HTTP/ICAP/async 三入口 get-gate-double-check）；Redis TTL ±10% 抖动；L2 `expires_at` 写入 + 读取过滤 + Mongo 原生 TTL index + 小时级缓存清理 / 6 小时级报表保留后台任务；decode 视图推理接入与主路径一致的超时预算；VBA 压缩容器扫描 2s 墙钟预算（超时为 stage-error 升级）；sandbox 待决任务 1000 上限；租户 `max_body_bytes` 覆盖 async/batch/CDR 入口；`scan_records` 增 tenant 列（含 ALTER 迁移）+ 全部报表查询租户过滤；MySQL 索引创建去静默化（可建上、失败可见）；ICAP permit 获取与 shutdown 竞速 + 30s 头读超时（含 keep-alive 空闲）；HTTP 每 IP 令牌桶限流（`server.rate_limit_per_min`，默认关、热更生效）。
>
> **P1 执行中的两处判断修正**：① hyper 1.13 的 http1 Builder **默认已带 30s header 读超时**（`axum::serve` 与 TLS auto Builder 均继承），审查报告 B5 的 slowloris 判断过时，故 P1-1 仅补限流与 ICAP 侧超时；② B6（解压前按 declared size 预扣预算）评估后**延后至 P2** —— 需重构解压读循环且有误判风险（declared 头可造假导致过度预扣），现有 per-archive / 请求级 / 压缩比三层防线已覆盖该面。（后续轮次已执行 P2–P3，B6 正式登记于 docs/architecture.md#accepted-limitations 第 4 条。）
>
> **（前次注记）** P0 全部 9 项已修复并验证。P0-3 实施中有一处方案修正：`scan.max_body_bytes` 保持 reloadable（handler 流式检查用活配置，router 层 `DefaultBodyLimit` 只是启动硬顶 —— 运行时可收紧、放宽以启动值为上限），仅 `scan.request_deadline_ms` 进 RESTART_REQUIRED；依据是两个既有集成测试表达的契约（空文件 reload 回默认值 / 同文件二次 reload 报 Unchanged）。修 `test_rules.rs` 时发现其与 R6 视图去重语义漂移（集成孪生测试漏改），已对齐。

> **定位**：本文是对 `main` @ `9a4efba` 的一次**代码工程维度**审查 —— 安全正确性、资源安全、检测能力、基础设施可靠性、工程化。与 `docs/post-release-tasks.md`（发布/可见性/口径维度，N1–N7 已执行）互补，不与其重叠。
> **方法**：三路并行审查（检测管线 / 服务端与接口层 / 基础设施与工程化）+ 交叉验证。标注 ✅ 的发现已由第二轮逐行核对源码确认；未标注的来自审查报告（附行号，可信度较高，动手前建议再核对一次）。
> **未运行测试**：本轮为只读审查，未运行 `cargo test` / `clippy` / `fmt`，未修改任何代码。

## 0. 总体结论

项目的基本盘是好的：fail-closed 升级机制、`policy_generation` 缓存代际、请求级预算账户（ScanBudget）、常量时间密钥比较、回调 SSRF 白名单、优雅退出序列、CI 双 job（含 corpus gate / SBOM / coverage floor）在同类工程中均高于平均。生产代码 `unwrap/panic` 仅 6 处（logger.rs 4、main.rs 2）。

但审查发现 **4 个已验证的高危正确性缺陷**（其中 2 个直接违反项目自己宣称的 fail-closed 契约）、一批资源安全 / DoS 面缺口、系统性的检测盲区（SFX 归档、RTF、邮件 MIME、PDF 编码流），以及多个「配置承诺了但实现是死代码」的基础设施问题（L2 TTL、日志轮换、报表保留期、自定义表名）。另有一处**测试与实现互相矛盾**（binary.rs），说明该文件最近的修复未同步测试 —— 正是 AGENTS.md「测试写而不跑」纪律的风险显形。

优先级判断：**先修正确性（P0，约 1–2 周），再补资源边界（P1），然后才是检测能力扩展（P2）**。检测能力提升建立在可被绕过的传输/裁决层之上是空中楼阁。

---

## 1. 缺陷清单

严重度：🔴 高（可利用的正确性/安全缺陷）· 🟡 中（可靠性/性能/覆盖缺口）· ⚪ 低（整洁性/一致性）。

### 1.1 安全正确性（fail-closed 违反 / 认证授权）

| # | 严重度 | 缺陷 | 位置 | 验证 |
|---|---|---|---|---|
| A1 | 🔴 | **Sandbox 结果写回缓存时 `action`/`shadowed` 未重算**：`merge_findings`/`merge_failure` 只调 `verdict::fuse` 更新 verdict/score，`action` 保留首扫的 `Allow`。写回的又是扫描路径同一 cache key，缓存命中方以 `should_block()`（读 `action`）做拦截决策 → **首扫 Clean、sandbox 异步判恶意的 payload，后续命中直接放行**。`merge_failure` 也不走 `escalate_stage_errors` | `src/pipeline/sandbox.rs:1076-1101`、`write_back` :1104-1120；消费方 `http.rs:543-562`、`icap.rs:553`；`should_block` 定义 `pipeline/mod.rs:179-181` | ✅ |
| A2 | 🔴 | **HTTP 路径 IP ACL 依赖可伪造的 XFF，且无 XFF 时整个 IP 检查被跳过**。全仓库未用 `ConnectInfo`（`axum::serve(listener, app)` 裸 serve），真实对端地址从未进入 HTTP 认证链。不带 XFF 头即可绕过 IP 黑白名单 | `src/server/http.rs:171-189`（`None` 分支直接放行）、`main.rs:458`；对照正确做法：ICAP/TLS 用 peer address（`icap.rs:109-117`、`tls.rs:586-595`） | ✅ |
| A3 | 🔴 | **HTTP 认证中间件持有启动时的 `Arc<Settings>` 快照**：router 构建时 `state.settings().clone()` 传入 `from_fn_with_state`，之后 `replace_settings` 换不掉它 → **API key 吊销、RBAC 角色变更、租户策略收紧对 HTTP 认证层永不生效（需重启）**，与 `reload.rs:17-19` 承诺的「per connection/request」直接矛盾。ICAP 路径是活的，两个前端行为不一致。同类冻结：`DefaultBodyLimit`（http.rs:80）、deadline 层（:71-77）的 `max_body_bytes`/`request_deadline_ms` 既不在 `RESTART_REQUIRED` 清单也不被 merge 回填 | `src/server/http.rs:32,81-84`；`src/config/reload.rs:62-80`（清单缺失） | ✅ |
| A4 | 🔴 | **加密/损坏容器的"不可判定"结果多为 Warn → Suspicious → Monitor（照常转发）**：`unpack_7z` 失败仅 Warn 且 7z 分支无加密检测（ZIP 有 → Critical，行为不一致）；ZIP 打不开/entry 读失败均 Warn。这些 rule_id 都不在 `STAGE_ERROR_RULES` 升级清单里 → `fail_closed_on_stage_error=true` 也救不了 | `src/pipeline/unpack.rs:561-568`（7z Warn）、`:63-76,99-107`（ZIP）；`verdict.rs:142-149`（Monitor=转发）；`mod.rs:782-799`（清单） |  |
| A5 | 🔴 | **`sandbox.submit_error` 不在 `STAGE_ERROR_RULES` 16 项清单内**：sandbox 服务不可用时提交失败仅 Warn → 载荷在零 L3 分析下放行。`parser.failed` 同样缺席（post-release-tasks.md N 系列已指出，至今未修） | `src/pipeline/mod.rs:713-719`（产生）、`:782-799`（清单缺项） | ✅（清单内容已核对） |
| A6 | 🔴 | **ICAP chunk-size 行解析失败被静默当作流结束**：返回 `(空, 0)` → `read_chunked` 当终止块 break → **截断的前缀被当完整 body 扫描并可能回 204**（与 :702-711 注释宣称的 fail-closed 自相矛盾）。同一机制造成帧错位：`null-body`/缺失 `Encapsulated` 时会把 keep-alive 下一请求的请求行当 chunk-size 吃掉（请求走私向原语） | `src/server/icap.rs:664-668`；`parse_body_offset` :625-647 | ✅ |
| A7 | 🟡 | 租户 `max_body_bytes` 只在 `/api/v1/scan` 生效：async/batch/CDR 入口无租户级大小校验（只受全局 DefaultBodyLimit），收紧策略可被旁路 | `src/server/tasks.rs:340-405`、`http.rs:853-891` |  |
| A8 | 🟡 | report/feedback 端点无租户隔离（跨租户读取），且 `ScanRecord` 根本没有 tenant 列（audit/SIEM 事件有，三套数据不对齐） | `http.rs:1393-1480`、`:795-834`；`src/report/mod.rs:25-56` |  |

### 1.2 资源安全 / DoS 面

| # | 严重度 | 缺陷 | 位置 | 验证 |
|---|---|---|---|---|
| B1 | 🔴 | **ICAP `Encapsulated: res-body=N` 的 N 无上限直接 `vec![0u8; body_offset]`**（分配发生在 `read_exact` 之前）→ 一条头即触发任意大小内存分配（远程 OOM）。`MAX_HEADER_BYTES` 只约束 ICAP 头块，不覆盖此处 | `src/server/icap.rs:597`、`parse_body_offset` :625-647 | ✅ |
| B2 | 🔴 | ICAP 请求行/chunk-size 行 `read_line` 向 String 无限追加（无长度上限）→ 不换行的超长流撑爆内存 | `src/server/icap.rs:256-257`、`:658-659` |  |
| B3 | 🔴 | **ICAP preview 未实现 `ieof`**（RFC 3507 §4.5）：`read_one_chunk` 用 `split(';')` 丢弃 chunk 扩展。body 小于 preview（默认 1024B，即所有小文件）时：`0; ieof` 被当终止块吃掉 → 回 100 Continue → `read_chunked` 永久阻塞 → 挂到 30s deadline 后 408。一笔本应 204 的事务失败 | `src/server/icap.rs:482`、`:426-442`、`:665` |  |
| B4 | 🟡 | `parse_request` 在 deadline 包装之外 + 并发 permit 获取不在 shutdown select 内 → 慢速头连接可无限持有 permit，256 个之后 **SIGTERM 挂死在 accept 循环，drain 逻辑到不了，只能 SIGKILL** | `src/server/icap.rs:189` vs `:210-229`、`:122` |  |
| B5 | 🟡 | HTTP 明文监听无 header 读取超时（slowloris）：`request_deadline` 中间件只覆盖头解析完成之后的阶段；慢头连接不占 ConcurrencyLimit 许可。全 API 无限流 | `src/main.rs:457-463`、`http.rs:66-86` |  |
| B6 | 🟡 | 解压预算在分配**之后**才收取；条目以 `Vec<ExtractedEntry>` 全量驻留再逐条 clone 递归 → 最坏单请求在途内存 ≈ 128MB 请求上限 + 64MB/归档输出，乘并发放大 | `src/pipeline/mod.rs:563-611`、`unpack.rs:43-52` |  |
| B7 | 🟡 | 解码视图的 AI 推理用无预算版 `analyzer::analyze`（主路径有 2000ms 超时），大视图可跑满 2048 窗口无时限 | `src/pipeline/decode.rs:116-124` vs `mod.rs:372-385` |  |
| B8 | 🟡 | VBA 压缩容器扫描逐字节尝试式（每个 `0x01` 字节尝试最多 16MB MS-OVBA 解压、4096 粗步进可能重复解压同一容器）无时间预算；OOXML `read_to_end` 无条目大小上限 | `src/pipeline/vba.rs:104-138`、`:278-307` |  |
| B9 | 🟡 | sandbox `PENDING_TASKS` 无容量上限（每任务还克隆完整 ScanReport+ScanConfig），poller 串行轮询 | `src/pipeline/sandbox.rs:43,49-66,980-1000` |  |
| B10 | 🟡 | ICAP 端口无认证且 `acl.enabled` 默认 false：能路由到 1344 的任何客户端可无限提交扫描（CPU 消耗）；ICAP 流量恒归 default 租户，不受租户策略约束 | `src/server/icap.rs:109-117`、`config/mod.rs` 默认值 |  |
| B11 | 🟡 | CPU 密集管线（YARA 全量 + ONNX + 解压）直接跑在 tokio worker 上（CDR 路径反而正确用了 `spawn_blocking`，注释还写明了原则）→ 高并发下阻塞 reactor，连健康检查都受影响 | `http.rs:580,892,1253`、`tasks.rs:381`、`icap.rs:570`；对照 `http.rs:915-920` | ✅ |

### 1.3 检测能力盲区

| # | 严重度 | 缺陷 | 位置 | 验证 |
|---|---|---|---|---|
| C1 | 🔴 | **PDF 深度检查可绕过**：流边界仅靠 `stream`/`endstream` 关键字（无视 `/Length`），压缩数据内嵌 `endstream` 即切出截断流 → 解码失败 `continue` → 藏在流内的 `/JS` `/Launch` `/EmbeddedFile` 逃过检查。只解 `/FlateDecode`（无 ASCIIHex/ASCII85/LZW/链式）；`/J#53` 十六进制转义名完全绕过字面匹配。CDR 的 PDF 清洗与 re-scan 门共享同一盲区 | `src/pipeline/pdf.rs:314-352`、`:95-125,245-258`；`cdr.rs:728-799` |  |
| C2 | 🔴 | **格式识别覆盖缺口**：ZIP 仅认 offset 0 的 `PK` → SFX 自解压归档判为 PE，**条目永不解包扫描**（藏毒/炸弹盲区）；RTF（`{\rtf`）落入 JSON 分支 parse 失败；邮件 MIME/EML、quoted-printable 附件、CAB、LNK、fat-Mach-O（0xCAFEBABE）无任何专门处理。Unknown 格式连熵启发式和 LLM 都跳过 | `src/pipeline/binary.rs:106-226`、`mod.rs:320-322,422-427,616-618,733-737` |  |
| C3 | 🟡 | 解码层每层只解**最长**的 base64/hex run（旁放一段更长良性 base64 即可让恶意 run 永不进视图）；仅 3 种编码，无 quoted-printable（邮件网关关键）/base32/base85/uuencode/`\uXXXX`/HTML 实体 | `src/pipeline/decode.rs:185-239` |  |
| C4 | 🟡 | 启发式"声明编码"豁免基于**攻击者可控的字段名**（含 `data/photo/attachment/content` 且值像 base64 即免检熵/超长/encoded-content 三项）；`is_pure_base64` 对 hex 也返回 true | `src/pipeline/heuristic.rs:88-126` |  |
| C5 | 🟡 | gzip 只解第一个成员（`GzDecoder` 而非 `MultiGzDecoder`）→ concatenated gzip 第二成员起可藏 payload | `src/pipeline/unpack.rs:381` |  |
| C6 | 🟡 | YARA 引擎未初始化/锁中毒时**静默**回退到 8 条内置规则 —— 检测能力坍缩而运维不可见（对照 `ai.model_missing` 有 finding 的做法） | `src/pipeline/rules.rs:557-566,633-682` |  |
| C7 | 🟡 | RAR/7z 加密检测是伪检查：全文任意位置搜两字节即报（高误报易规避）；对压缩后原始字节搜扩展名基本检不出 | `src/pipeline/archive_heuristic.rs:126-180` |  |
| C8 | 🟡 | precheck 的 DTD/实体检查只扫前 64KB（DOCTYPE 放 64KB 后即绕过守卫，仅剩 parser 的 Warn 兜底）；precheck 超时守卫只 warn 不 return（空操作）；`precheck_on_error` 策略是死代码 | `src/pipeline/precheck.rs:114-142,187-194`、`config/mod.rs:264,493` |  |
| C9 | 🟡 | L3（LLM/sandbox）与二进制路径完全脱节：`run_deep` 重新 parse，二进制 → `Parsed::empty` → LLM 直接返回；归档条目扫描走同步 `run_at_depth` 无 L3 | `src/pipeline/mod.rs:733-737` |  |
| C10 | ⚪ | 格式嗅探逻辑散落四处（binary/precheck/parser/cdr 各一套，规则互相不一致）；无统一 MIME 规范化与 metadata 提取（DOCINFO/XMP/OLE 属性） | `binary.rs`、`precheck.rs::detect_format`、`parser.rs::detect_format`、`cdr.rs::choose_strategy` |  |

### 1.4 基础设施正确性

| # | 严重度 | 缺陷 | 位置 | 验证 |
|---|---|---|---|---|
| D1 | 🔴 | **L2 关系型缓存硬编码表名 `scan_cache`**：`ensure_schema(&cfg.table)` 按配置建表，但 get/set SQL 全部硬编码 → 自定义 `table` 配置（cache.toml.example 明确宣传）下缓存永远失败（读 miss + 写报错刷日志）。Mongo 后端用了 cfg.table，行为不一致 | `src/cache/relational.rs:41,49` vs `:203,230,250` | ✅ |
| D2 | 🔴 | **L2 持久层永不过期**：`PersistenceConfig.ttl_secs` 全仓库无读取方（死配置）；DDL 有 `expires_at` 列但 INSERT 不写、SELECT 不查；`purge_older_than` 定义了零调用 → 表无限增长 + 构成低成本数据库填充攻击面 | `src/cache/relational.rs:68,77,146,230-255`；`config/mod.rs:697` |  |
| D3 | 🔴 | **日志轮换 Daily/Hourly 是死配置**：`write()` 只在 `policy == Size` 时触发 rotate，而默认配置恰是 `Daily` → **默认部署日志（含审计记录）无限增长**，`max_files`/`max_age_days`/`compress` 全部不生效 | `src/util/logger.rs:236-241`；默认值 `config/mod.rs:738-739,776` | ✅ |
| D4 | 🔴 | **docker-compose 的 Redis 环境变量名写错**：`ZEPHYR_CACHE__URL` 映射到不存在的 `cache.url`（真实字段是 `cache.redis.url`，应为 `ZEPHYR_CACHE__REDIS__URL`），serde 忽略未知键 → compose 部署 L1 缓存静默失效 | `docker-compose.yml:16`；`conf/cache.toml.example:38` | ✅ |
| D5 | 🟡 | `report.retention_days` 死配置：`ReportStore::cleanup` 零调用方，无定时任务 → scan_records 无限增长 | `src/report/store.rs:385-402`；`config/mod.rs:830` |  |
| D6 | 🟡 | 无缓存击穿防护（singleflight）与穿透防护：热 key 过期瞬间 N 并发全量穿透到引擎；唯一 payload 洪水可旁路缓存。Redis 单连接无池化、TTL 无抖动放大击穿窗口 | `http.rs:534-597`、`tasks.rs:354-386`、`icap.rs:549-570`；`redis.rs:13-14,45,65` |  |
| D7 | 🟡 | MySQL 上索引静默创建失败：`CREATE INDEX IF NOT EXISTS` 是 MariaDB 语法，`.ok()` 吞错 → MySQL 部署全表扫描 | `src/report/store.rs:76,80,105` |  |
| D8 | 🟡 | timestamp 以 VARCHAR 存储 + 字符串字典序比较做范围查询（`Z` 后缀 vs `+00:00` 后缀静默偏移）；top_rules/engine_counts/latency_stats 把全表拉进应用内存计算 | `src/report/store.rs:46,165,213-314` |  |
| D9 | 🟡 | report/feedback 端点每请求新建 sqlx 连接池并重跑 DDL，忽略启动时已连接的 `AppState.report_store`；`report_recent` 的 limit 无上限（对照 feedback 的 ≤500）；Mongo 持久化用户配 `report.enabled` 必然静默降级 | `http.rs:1379-1390`（及 :755,802,1399,1430,1458 调用点）、`:1428`、`main.rs:277-295` |  |
| D10 | 🟡 | 配置校验缺口：阈值无 (0,1] 范围检查；`cache.redis.ttl_secs=0` 通过校验但 `SET EX 0` 非法；`rules_reload_interval_secs=0` 会让 `tokio::time::interval` panic（spawn 任务里）；`http_addr==icap_addr` 端口冲突未查 | `src/config/mod.rs:910-1084`；`main.rs:531` |  |
| D11 | 🟡 | TaskStore 读操作取写锁 + O(n) 全表清理（每次状态轮询都写锁遍历 1 万条），轮询风暴下后台 complete/fail 被卡在同一把锁 | `src/server/tasks.rs:174-182,226-235` |  |
| D12 | 🟡 | ICAP 路径重复 SHA-256（key_for + hash_payload 各一次）+ `Bytes::copy_from_slice` 全量拷贝（HTTP 路径是零拷贝 move，不一致）；scan_cdr 的 body/req clone 使 10MB payload 3 份副本 | `icap.rs:549-550,388,462,515,543-547`；`http.rs:891,914` |  |
| D13 | ⚪ | reload 的 restart-required 清单与实际冻结字段不同步（`max_body_bytes`/`request_deadline_ms` 被中间件冻结却不在清单 → status 报新值执行旧值）；`apply_defaults_for_missing` 手工清单漏 sandbox/model_dist/async_tasks 三个 section | `reload.rs:62-80,427-447`；`config/mod.rs:1088-1134` |  |
| D14 | ⚪ | SIEM 导出队列关停时不排空（最多丢 1024 条）；后台任务（rules 热加载/SIEM/config reload/sandbox poller/dist）全部裸 spawn 无关停信号，与 HTTP/ICAP 的精细 drain 不对称；Syslog HOSTNAME 恒为 "-" | `siem.rs:476-538`；`main.rs:158,228,241,260,305,322`；`siem.rs:396-400` |  |
| D15 | ⚪ | YARA 热加载检测不到「删除规则文件」（只跟踪最大 mtime）；IOC 目录变化不在监视范围 | `main.rs:529-583` |  |

### 1.5 工程化与测试

| # | 严重度 | 缺陷 | 位置 | 验证 |
|---|---|---|---|---|
| E1 | 🔴 | **binary.rs 测试与实现互相矛盾**：`is_archive()` 实现包含 `SevenZ`（带注释说明为何加入），测试却断言 `!SevenZ.is_archive()` —— 该测试当前**必然失败**，说明加入 SevenZ 的修复未同步测试且未运行测试（AGENTS.md「写而不跑」纪律的风险实例） | `src/pipeline/binary.rs:57-61` vs `:435` | ✅ |
| E2 | 🟡 | 三个缓存后端（redis/relational/mongo）**零单元测试**，CI 无任何真实后端集成测试（唯一真库测试 `#[ignore]` 且 CI 从不设置 `ZEPHYRSCAN_TEST_DB_URL`）→ D1/D4/D7 全部处于 CI 盲区 | `src/cache/*.rs`（无 `#[cfg(test)]`）；`report/store.rs:518-546` |  |
| E3 | 🟡 | fuzz 仅 2 个 target（scan_payload/unpack_archives）：手写 ICAP 协议解析器（1397 行直接消费网络字节）、pdf 流解压、vba MS-OVBA、decode 递归、cdr 均无 target；语料不持久（成功 run 的演化语料被丢弃，每周冷启动） | `fuzz/fuzz_targets/`、`fuzz.yml:43-53` | ✅（target 数已核对） |
| E4 | 🟡 | 指标缺口：无 `build_info`/uptime；`scans_total` 无 `source="http|icap"` 标签；缓存只有单一 hits 计数（无 L1/L2 分层、无后端错误计数）；policy_generation 只在 status JSON | `src/util/metrics.rs:179-289` |  |
| E5 | 🟡 | 审计流不完整：`POST /rules/reload|rollback|redo`（替换全引擎规则集的管理动作）、RBAC/ACL 拒绝事件、config reload applied/rejected 均不落 audit target；审计与普通日志共用文件，无独立 sink/防篡改 | `http.rs:49-51,159-224`；grep `target: "audit"` 覆盖范围 |  |
| E6 | 🟡 | 无 MSRV job（声明 1.80、Docker 用 1.83、CI 只测 stable，三者漂移不可见）；docker job 只 build 不扫描（无 trivy/grype）；构建未加 `--locked`、基础镜像未按 digest 固定；无 dependabot | `.github/workflows/ci.yml:300-317`、`Cargo.toml:5`、`Dockerfile:2` |  |
| E7 | 🟡 | Python 侧（模型/数据管线 10 个脚本）无依赖锁定、无 lint —— 与 Rust 侧的严格锁定形成反差，「可复现」的自我定位在 AI 管线一侧不成立 | `scripts/`、`ci.yml:193` |  |
| E8 | ⚪ | 测试盲区：无「reload 后经 HTTP 路由验证 ACL/RBAC 生效」用例（恰好放过 A3）；无故障注入（停 Redis/PG 后的降级路径）；main.rs CLI 零测试；无 soak/长时测试 | `tests/test_config_reload.rs:154` 一带 |  |
| E9 | ⚪ | 杂项：`status_for` 是死代码；错误响应无统一 envelope（部分端点透出内部错误串）；ICAP `Max-Connections: 256` 硬编码与实际配置脱节；preview hit 后仅 drain 64KB 即复用连接（残留字节破坏下一轮解析）；`X-Scan-Verdict` Debug 大写与 JSON 小写不一致；回调 reqwest Client 每次新建；`escape_header_value` 不滤 CRLF；verdict 例外前缀 `starts_with` 过宽无审计；条目递归 `Source::Http` 硬编码丢 content_type；`unpack_7z` 把 `/dev/null` 当解压目标（Windows 非法）；`ai_threshold=0.5` 示例值与模型 metrics 0.05 冲突（conf/scan.toml.example:390，装默认模型后行为与公布检出率不符）；http.rs 3071 行单文件 | 各处 | ✅（部分） |

---

## 2. 优化计划

原则：**每个 P0/P1 项动手前先写一条能失败的测试**（红→绿），修完跑 `cargo fmt` + `cargo clippy`，并遵守 AGENTS.md 的测试纪律（是否跑 `cargo test` 由用户决定）。涉及 verdict/fusion 的改动必须重跑 `scripts/evaluate_corpus.py --gate` 与 `scripts/benchmark.py --gate`（见 §4）。

### P0 — 安全正确性（预计 1–2 周，9 项）

> 这一组的共同点：**都不需要新能力，只是让既有承诺成立**。修复应尽量小而准。

| 序 | 项 | 修复方案 | 验收标准 |
|---|---|---|---|
| P0-1 | A1 sandbox 写回 | `merge_findings`/`merge_failure` 改用 `verdict::decide`（重算 action/shadowed）+ 调 `escalate_stage_errors`；`write_back` 前断言 `verdict↔action` 一致 | 正/负/边界测试：首扫 Clean + sandbox 恶意 → 缓存命中必须 Block；submit_error 在 `fail_closed_on_stage_error=true` 下升级 |
| P0-2 | A2 XFF 绕过 | `axum::serve` 改 `into_make_service_with_connect_info::<SocketAddr>()`，中间件以对端 IP 为准；仅当配置受信代理时才解析 XFF 第一跳；无 XFF 回退对端 IP 而非跳过 | 测试：无 XFF 的拒绝 IP 仍被拒；伪造 XFF 无法进入白名单 |
| P0-3 | A3 认证快照 | `from_fn_with_state(settings,…)` 改传 `AppState`，中间件内每请求 `state.settings()`；`max_body_bytes`/`request_deadline_ms`/body limit 要么同修要么加入 `RESTART_REQUIRED` 并在 reload status 明示 | 测试：reload 撤销 API key 后下一请求 401（ICAP 路径已有同类行为可参照）；reload 后 status 报告与实际执行一致 |
| P0-4 | A4+A5 不可判定升级 | `binary.unpack_failed`/`entry_read_failed`/加密 7z 提为 Critical（与加密 ZIP 对齐）；`STAGE_ERROR_RULES` 补 `sandbox.submit_error`、`parser.failed`（后者如维持 Warn 需在文档写明理由） | 四类测试各一；corpus gate 的 FP 损坏样本不回归 |
| P0-5 | A6+B1+B2 ICAP 解析 | `body_offset` 先与 `MAX_HEADER_BYTES` 比较再分配；两处 `read_line` 加上限（超限 400 + 断连）；chunk-size 解析失败返回 400 关闭连接而非空流；`null-body`/缺失 `Encapsulated` 的 REQMOD/RESPMOD 按 RFC 回 400 | 手写 ICAP 客户端测试：恶意偏移/超长行/坏 chunk-size 均得到 400 且连接关闭，进程内存无尖峰 |
| P0-6 | B3 ieof | `read_one_chunk` 保留 chunk 扩展解析 `ieof`；preview 收到 `ieof` 即对已到数据全量扫描并回最终响应（不再 100 Continue） | 测试：body < preview 的 clean 请求得到 204（不再 30s 408）；正常分块不受影响 |
| P0-7 | D1+D4 死配置 | `RelationalStore` 保存 table 名用于 SQL（或 `ensure_schema` 强制使用固定名并在配置校验中拒绝自定义 table，二选一，倾向前者）；compose env 改 `ZEPHYR_CACHE__REDIS__URL` | 集成测试（PG service 容器）：自定义表名 round-trip；compose 起后 `/metrics` 缓存命中非零 |
| P0-8 | D3 日志轮换 | `FileWriter` 内记录 `created_at`，write 路径按 Daily/Hourly 检查跨期即 rotate（复用现有 `rotated_filename`）；补 `max_files` 清理 | 测试：注入时间跨天后新文件生成、旧文件按 max_files 淘汰 |
| P0-9 | E1 矛盾测试 | 修正 `binary.rs::is_archive_works` 断言为包含 SevenZ；**并全量跑一次 `cargo test`**（这是特例：该文件存在已知红测试，必须确认无其他同类矛盾） | `cargo test` 全绿；顺带在 CI 保持的绿基线上确认 |

### P1 — 资源边界与多租户完整性（预计 2–3 周，8 项）

| 序 | 项 | 修复方案要点 |
|---|---|---|
| P1-1 | B4+B5 慢速攻击 | 每连接读超时（含 keep-alive 空闲）；permit 获取放进与 shutdown 的 `select!`；HTTP 侧配 `http1_header_read_timeout`（自定义 serve 循环或 hyper_util）；基础限流（IP/租户级） |
| P1-2 | B11 管线执行模型 | `pipeline::run` 统一包 `spawn_blocking`（封装一个 `run_blocking` helper，5 个调用点替换）；ICAP hash 只算一次透传、`Bytes::from(vec)` 零拷贝 |
| P1-3 | B6+B7+B8+B9 预算与上限 | 解压前按 declared size 预扣预算、条目流式处理（不整体驻留）；decode 视图接入 `analyze_or_degraded_budgeted`；vba 压缩容器扫描加时间预算与去重；`PENDING_TASKS` 加容量上限 + 丢弃策略（超限记 finding） |
| P1-4 | A7+A8 租户完整性 | `scan_one`/`scan_cdr` 入口用 effective cfg 校验大小；`ScanRecord` 增加 tenant 列（迁移），report/feedback 查询按 resolved tenant 过滤 |
| P1-5 | D2+D5 数据保留 | L2 读取路径检查 `expires_at` + 后台清理任务（复用现成的 `purge_older_than`）；`report.retention_days` 定时清理；或至少把这两个配置标为未实现并在文档移除承诺 |
| P1-6 | D6 缓存防护 | per-key singleflight（`tokio::sync::Mutex` map 或 dashmap）；TTL 加 ±10% 抖动；负缓存（短 TTL 缓存 clean verdict 已有，补 miss 计数上限） |
| P1-7 | E2 缓存/报表集成测试 | CI 加 redis + postgres service 容器，跑缓存 round-trip 与 report store 测试（启用现有 `#[ignore]` 用例）；覆盖自定义表名、MySQL 索引创建（D7 顺带修：MySQL 语法分支） |
| P1-8 | D9+D11 报表路径 | 复用 `state.report_store`（删除每请求建池）；limit clamp ≤500；TaskStore 读走 `read()`、驱逐交给定时任务 |

### P2 — 检测能力增强（预计 3–4 周，可与 P1 并行推进）

| 序 | 项 | 修复方案要点 |
|---|---|---|
| P2-1 | C1 PDF | 优先尊重 `/Length` 定界（回退关键字扫描）；PDF 名字十六进制转义归一化（`/J#53`→`/JS`）后再匹配；补 ASCIIHex/ASCII85 filter；CDR 关键字表同步归一化。配合 corpus 增加压缩流内 `/JS` 的 before/after 样本 |
| P2-2 | C2 格式覆盖 | ① SFX：PE 路径内嵌 `PK\x03\x04` 偏移扫描（沿用现有 offset 扫描思路），命中即按归档解包（受预算约束）；② RTF 最小解析器（嗅探 + `\objdata`/embedded OLE 检测）；③ MIME/EML：multipart 边界解析 + quoted-printable/base64 附件递归进管线；④ CAB/LNK/fat-Mach-O 至少加 precheck 拒绝类型 |
| P2-3 | C3+C4+C5 解码与豁免 | decode 支持全 run 枚举（受总量预算约束）+ quoted-printable/base32；`is_declared_encoding` 豁免改为「字段名白名单 ∧ 声明 Content-Transfer-Encoding」双条件；gzip 换 `MultiGzDecoder` |
| P2-4 | C6+C7+C8 可见性与守卫 | YARA 回退内置规则时打 Warn 日志 + `zephyrscan_rules_fallback` 指标 + 一次性 finding；RAR 加密检测改读实际 header 标志位；precheck DTD 扫描全量（或至少覆盖 max_body_bytes 与 64KB 的较大者）、超时守卫真正 return |
| P2-5 | E4+E5 可观测性 | `build_info`/uptime；`scans_total{source=…}` 标签；缓存 L1/L2 分层 hit/miss/error 计数；rules reload/rollback、ACL/RBAC 拒绝进 audit target；reload 后 policy_generation gauge |
| P2-6 | E3 fuzz 扩展 | 新增 target：`icap_parse`（协议字节流）、`pdf_streams`、`vba_decompress`、`decode_views`；fuzz CI 成功 run 也上传语料 artifact（`actions/upload-artifact`），下轮下载播种 |

### P3 — 架构与工程化（长线，按需排期）

| 序 | 项 | 要点 |
|---|---|---|
| P3-1 | http.rs 拆分 | 3071 行（实现约 1480 + 测试 1590）拆为 `server/http/{mod,access,body_stream,scan,tasks_api,feedback,report_api,rules_admin,openapi}.rs`，每文件 ≤600 行；行为零变化，纯移动 |
| P3-2 | C10 统一格式嗅探 | 抽出单一 `FormatSniffer`，binary/precheck/parser/cdr 四处共用一套规则 + MIME 规范化；补 metadata 提取（DOCINFO/OLE 属性）作为 finding 上下文 |
| P3-3 | C9 L3 覆盖二进制 | 归档条目与二进制的 LLM 分析通道（提取可打印字符串/PE metadata 作为 LLM 输入而非 `Parsed::empty`）；须先过「不出网默认关闭」的配置门 |
| P3-4 | E6+E7 供应链 | CI 加 MSRV job（1.80）；docker build 后接 trivy 扫描；`--locked` + 基础镜像 digest 固定；dependabot；`scripts/requirements.txt` + ruff 接入 CI |
| P3-5 | D13+D14+D15 生命周期 | reload 清单与冻结字段对齐（配置结构加 `frozen_at_startup` 元数据，校验自动生成清单）；后台任务统一纳入 shutdown 编排（SIEM 队列 drain）；规则目录改事件比对（含删除） |
| P3-6 | E9 杂项清理 | 统一 `ApiError` envelope（不透出内部错误串）；`status_for` 接入或删除；ICAP Max-Connections 读配置；preview hit 后关闭连接；verdict 大小写统一；回调 Client 复用；`/dev/null` 换内存 sink；`ai_threshold` 示例改 0.05 并注明来源 |

### 不做 / 暂不做（与既定取舍一致）

- **不推翻 Accepted Limitations**（`docs/architecture.md:938-959`）：ICAPS/出站 mTLS、CDR 动作阶梯、ICAP 租户身份维持原判——B10（ICAP 认证）按「文档化 + 部署建议 ACL 默认开」处理，不引入协议层认证。
- **不引入 OpenTelemetry / 不重写传输层**：与 deny.toml 依赖面和「小而可展示」的定位冲突（post-release-tasks.md §4 同判）。
- **检测能力扩展（P2）不得先于 P0**：传输层可绕过时，检测率数字没有意义。

---

## 3. 验证与回归纪律

任何 P0/P1 项合入前：

1. `cargo fmt --all -- --check` + `cargo clippy --all-targets --all-features`（0 warning）。
2. 四类测试齐备（正/负/开关/边界，见 `docs/testing.md`）。
3. 涉及 verdict/fusion/解码的改动（P0-1/P0-4/P2-3）必须重跑：
   - `python3 scripts/evaluate_corpus.py --gate`（检出率/FP 不回归，Wilson CI 口径）
   - `python3 scripts/benchmark.py --gate`（10MiB p50 基线 ~187ms，p99 ≤2000ms）
4. 涉及 ICAP 协议的改动（P0-5/P0-6）建议在 `tests/` 加真实 socket 级集成测试（参照 `test_tls.rs` 的自签名/本地监听模式），并用 chunked 分块上传复测（防 O(n²) 类回归重演，见 `docs/engineering/streaming-early-verdict-quadratic.md`）。

## 4. 执行状态追踪

本文是**一次性审查快照**，不是滚动路线图（遵守 post-release-tasks.md §4-5 的纪律：任务用 issue/commit 承载）。建议的落地方式：

- 每个 P0 项开一个 issue，标题带 `[P0-n]`，正文引用本文对应行；
- 修复提交按 Conventional Commits：`fix(icap): …`、`fix(cache): …`；
- 全部 P0 完成后，在本文顶部加一行执行注记（日期 + commit range），然后把剩余项转入 issue 列表。
