# ZephyrScan 开发阶段问题清单（2026-12-26）

> **执行状态（2026-12-27 更新）**：**H1–H4、M1–M10、L1–L3 全部跟进完毕**（提交 `c2de374`）。**以下正文是 `7665295` 时点的原始只读审查快照**——其「基线」「未运行测试」声明、§0 的问题计数与 M8 段的旧数字（835）均以该时点为准，不随注记更新；每项的修复状态以上一段与提交历史为准。后续审查见 `docs/development-stage-findings-2026-12-27.md`（其对 `c2de374` 的核对修正了本轮的三处打折：M1 的 async_tasks arm 在后续清理中被误删、H1 正向测试曾依赖外网、H2 覆盖仅 1/5 早退——均已在该轮跟进中修复）。 验证：`cargo test` 12 套件 845 通过 / 0 失败，clippy 0 warning，corpus gate 复跑 89.0%(267/300) / FP 0/900 / PASS。要点：H1 的空文本判定修复（`map_or(true, |p| p.text.is_empty())`）；H2 收敛为 `finalize_deep` 单一出口（全部早退过升级，含 sandbox-only 提交失败 = Error/Block 的四类测试）；H3 的落点是新的 `FIELD_RELOADABLE` 机制 + `diff_excluding`（部分冻结段）+ `report.api_enabled`/`siem.enabled`/`siem.queue_capacity`/`rules_dist.*`/`model_dist.*` 入 RESTART_REQUIRED、`readiness_require_rules` 移出；M2 的强度断言（ignored 恰好 == [name]、changed 为空、merge 冻结）累计逼出 6 个段级冻结排除（scan/siem/report/cache/sandbox/slo），全部收口；H4 大小写 + 共享嗅探（trim、FHS/BHS）；M4/M6 阈值范围/端口冲突/规则间隔校验；M5 显式 ttl=0 时清扫跳过 + cutoff 溢出安全；M3 drain 每操作 500ms 死限；M7 collector 复用共享表（hl7+xml 优先级对齐）+ `binary::detect` content-first；M9 示例值改 0.05；M10 B6 落 architecture#accepted-limitations 第 4 条与 README Known Limitations；L1–L3 清理。M8 的重测（覆盖率/延迟/吞吐）未做——需要 CI 全量跑，开发期以本注记的 845/89.0%/FP0 为当前口径。

> **阶段**：开发阶段，暂不开源（用户明确）。仓库私有（匿名访问 404）是有意的阶段状态，**不是缺陷、不列入本清单**。开源 + 个人知名度是后续阶段的目标函数，不用于本清单的排序。
> **基线**：`main` @ `7665295`（`fe3068f` P0–P2、`7665295` P3 六项均已落地），工作区干净。
> **方法**：只读源码核对 + 与提交前后逐行比对；**未运行 `cargo test` / `clippy` / `fmt`，未修改任何代码**。全部行号基于上述快照。
> **定位**：一次性审查快照，不是滚动路线图。与 `docs/optimization-plan.md`（P0–P3 已执行完毕）、`docs/post-release-tasks.md`（N1–N8，发布期）互补，不重复其条目。
> **排序标尺**：fail-closed 正确性与新功能承诺 > 配置承诺与运行态一致性 > 工程债与可回归基线 > 内部口径 hygiene。

## 0. 结论先行

工程基本盘已经很扎实：49 个 `.rs` 共 36,472 行，12 个测试套件（自报 732 lib + 103 integration 全绿），clippy 0 warning，corpus gate 89.0%(267/300) / FP 0，CI 含 MSRV、Trivy、coverage、真实后端集成测试。四轮修复（R1–R8、O1–O6、P0–P3）把早期违反 fail-closed 契约的通道级缺陷基本收口，`http.rs` 3389 行也已拆为 `server/http/` 9 文件。

但本轮仍核对出 **4 个高优先级问题**，其中 2 个直接击穿「已修好」的承诺：`llm.analyze_binary` 对真正的二进制载荷是死路径；`run_deep` 的多条早退路径跳过阶段错误升级，使 P0-4 补入的 `sandbox.submit_error` 在 sandbox-only 部署下仍会放行。其余缺口集中在同一个模式上——**声明（注释/提交信息/文档）与运行态不一致**，这与前几轮「声明 vs 实际打折」是同一类系统性风险，只是从对外文案转到了配置与热更语义。

开发期最该处理的不是补检测能力，而是让已经写下的承诺成立。

---

## 1. 高优先级问题

### H1 — `llm.analyze_binary` 对二进制/未知格式是死路径

| | |
|---|---|
| 位置 | `src/pipeline/mod.rs:918-934`、`src/pipeline/parser.rs:120-127`、`src/pipeline/llm.rs:275-279` |
| 性质 | P3-3 的核心能力与实现不符 |

`run_deep` 用 `parser::parse(req).ok()`，仅在返回 `Err` 时进入 `None if llm_cfg.analyze_binary` 分支。但 `parse` 对未知格式返回 `Ok(Parsed::empty(Format::Unknown))`（`parser.rs:126`），因此 `parsed = Some(p)`、`text` 为空，`LlmAnalyzer::analyze` 在 `llm.rs:277` 直接 `return Vec::new()`。

结果：真正需要覆盖的二进制/未知格式走不到新分支；能进入分支的只是「声明为 XML/JSON/HL7 但解析失败」的文本载荷。`mod.rs:920-923` 与 `docs/optimization-plan.md:3` 宣称的「L3 覆盖二进制」不成立。`analyze_binary` 默认关闭确实真关（未发现默认出网路径），但该开关打开后也不产生预期效果。

**验收方向**：构造 `Format::Unknown` 的二进制载荷，开启 `llm.analyze_binary`，应出现字符串视图送 LLM 的路径；同时保留默认关闭的正/负/开关/边界四类测试。

### H2 — `run_deep` 早退路径跳过阶段错误升级

| | |
|---|---|
| 位置 | `src/pipeline/mod.rs:896-903`（追加 finding）、`:906-914`、`:924-934`、`:936-953`（五处 `return report`）、`:965`（唯一升级点）、`:979-1005`（含 `sandbox.submit_error`） |
| 性质 | fail-closed 契约在深路径上仍有缺口 |

`sandbox.submit_error`（Warn）是在 `run()` 内部升级完成之后才追加到 `report.findings` 的（`mod.rs:896-903`），而 `escalate_stage_errors` 只在 `run_deep` 最后一条路径调用（`:965`），注释也明确写了「L3 findings were appended after the inner run() returned」。

以下路径全部在升级前返回：

- `llm.enabled=false` 早退（`:906-914`）—— `src/server/http/scan.rs:52` 的 `sandbox.enabled=true` 条件正是 sandbox-only 部署，必然命中；
- P3-3 新增的 `text.is_empty()` 与 `None => return report`（`:924-934`）；
- `llm.init_error` 早退（`:936-953`），而 `llm.init_error` 同样在 `STAGE_ERROR_RULES` 18 项清单内。

`verdict::decide` 把 Warn 融为 0.4 分 → `Suspicious` → `Action::Monitor`（`verdict.rs:112-150`），载荷在零 L3 覆盖下放行。这不是复述「A5 清单缺项」（该项已修，规则已入清单），而是**该修复在深路径上从未被执行**。

**验收方向**：sandbox-only + `fail_closed_on_stage_error=true` + 提交失败，最终 verdict 必须是 `Error`/block；每条早退路径各一例。

### H3 — reload 清单 / `merge` 与实际冻结字段不一致

| | |
|---|---|
| 位置 | `src/config/reload.rs:67-91`、`:203-231`、`:440-464`；`src/config/mod.rs:69-73`；`src/server/ratelimit.rs:10-11`；`src/server/http/mod.rs:76`；`src/server/http/misc_api.rs:59`；`src/util/siem.rs:484-490` |
| 性质 | 配置编辑被静默丢弃，或报成功却不生效 |

四个可验证的具体不一致：

1. **限流热更完全无效**：`server.rate_limit_per_min` 在 `ratelimit.rs:10-11` 明确写「read from the LIVE settings on every request, so it hot-reloads」，但 `merge` 的 `candidate.server = current.server.clone()`（`reload.rs:440`）整体回滚，且 `server` 不在 `RELOADABLE_SECTIONS`、`rate_limit_per_min` 不在 `RESTART_REQUIRED` → `plan` 返回 `Unchanged`，`attempt` 交回 `current.clone()`，编辑被静默丢弃且日志不提示。
2. **反向过度冻结**：`server.readiness_require_rules` 列在 `RESTART_REQUIRED:73`（理由「listener 启动时解析」），但 `ready()` 每次请求读 `state.settings().server.readiness_require_rules`（`misc_api.rs:59`），本可热更。
3. **启动时冻结却报 Applied**：`report.api_enabled` 决定路由是否注册（`http/mod.rs:76`），却属于 `RELOADABLE_SECTIONS` 的 `report`；热更后日志报 `Applied {changed:["report"]}`，三个 `/api/v1/report/*` 仍是 404。
4. **导出通道开启无效**：`siem.enabled` / `siem.queue_capacity` 决定 `mpsc::channel(capacity)` 与 `SENDER` 安装（`siem.rs:484-490`），`merge` 只回填 `siem.addr/transport/format`（`reload.rs:458-460`）。启动时 `siem.enabled=false` 再热更开启，`record_scan` 读活配置为 true 并调 `export()`，但 `SENDER.get()` 为 None（`siem.rs:438-440`）静默返回，日志仍报 `Applied`。

**验收方向**：`status`/reload 日志报出的每个 `Applied` 字段，都要有一条「reload 后经 HTTP 路由验证行为变化」的用例（正是 `docs/testing.md` 登记的 E8 测试盲区）。

### H4 — precheck 类型守卫大小写敏感，内容嗅探仍是两套规则

| | |
|---|---|
| 位置 | `src/pipeline/precheck.rs:86-101`、`:148-176`；对照 `src/pipeline/parser.rs:134-179` |
| 性质 | 策略守卫可被头部写法绕过；「统一格式嗅探」只统一了三分之一 |

P3-2 只统一了「声明 Content-Type → 结构化格式」这一张表（`structured_kind_from_content_type`，`parser.rs:134-145`），内容嗅探仍是两套：parser 取 1024 字节、trim 前导空白、HL7 认 `MSH|`/`FHS|`/`BHS|`；precheck 取 512 字节、不 trim、只认 `MSH`。

两个具体绕过：

1. `declared_is_text` 用未小写化的 `declared.starts_with("text/") || declared.contains("xml")...`（`precheck.rs:89-92`），而共享表会 `to_ascii_lowercase()`。把 `Content-Type` 写成 `APPLICATION/XML` + ZIP magic：共享表判为 `xml` 使 allowlist 放行，type-sniff 守卫因 `contains("xml")` 为假被跳过；写成 `application/xml` 反而会被 `infer::get` 拒绝。HTTP media type 本应大小写不敏感。
2. `precheck_allowed_types=["json"]` 时，前导空白的 `"  <a/>"` 在 precheck 侧返回 `None` → 跳过 allowlist，parser 侧 trim 后判为 `Xml` 并正常解析。

**验收方向**：大小写变体、前导空白变体各一组正/负用例；守卫与解析共用同一嗅探结果。

---

## 2. 中优先级问题

### M1 — 三个 section 不在任何一张表里，热更结果非确定
`src/config/reload.rs:229-231`、`:67-91`、`:203-226`、`:440-464`；`src/main.rs:221-245`；`src/server/http/tasks_api.rs:30`。`section_changed` 的 match 没有 `rules_dist`/`model_dist`/`async_tasks` 三个 arm，`RESTART_REQUIRED` 也无对应项。仅编辑 `async_tasks.callback_enabled` 时 `plan` 返回 `Unchanged` → 完全不应用；若同一次 reload 顺带改了 `scan`，`merge` 又不回填这三段，字段反而被应用（且 `scan_async` 确实读活配置）。同一字段的热更结果取决于「是否顺带改了别的 section」。`rules_dist`/`model_dist` 由 `start(clone)` 启动时构造，热更值进入 Settings 却无人消费。

### M2 — reload 自称有测试保证，断言强度不足
`src/config/reload.rs:1163-1207`、`:1220-1228`、`:1148-1160`、`:1119-1140`。`plan_reports_exactly_the_declared_settings` 只断言 `ignored.iter().any(|i| i == name)`，不断言 `ignored` 恰好只有该项、不断言 `changed` 为空、不调用 `merge` 验证冻结；`every_reloadable_section_is_compared` 只比较「自身与自身 clone 不变」，`section_changed` 的 `_ => false` 分支同样能通过（空断言）；`merge_restores_the_startup_fixed_fields` 只覆盖 siem/sandbox/slo 共 4 个字段。测试注释宣称能阻止「being silently ignored with nothing said」，但 H3-1 正是该情形。唯一成立的是 `every_restart_required_setting_has_a_reason`（双向逐项比对，20 项齐全）。

### M3 — SIEM 关停排空仍会丢事件
`src/util/siem.rs:525-543`、`:581-599`；`src/main.rs:592-601`；`src/server/tasks.rs:313-349`、`:464`；`src/server/mod.rs:140-145`。`biased` select 一收到 shutdown 即 break，drain 用 `try_recv()`，首次 `Err(Empty)` 就结束；但异步任务由 `tokio::spawn` 启动、无 shutdown 信号，其完成路径（`tasks.rs:464`）可在 step 5 之后继续向仍存活的 `SENDER` 投递，此时已无人接收。另外 drain 内 `send_udp` / `TcpStream::connect` / `write_all` 都是无超时 await，`while Instant::now() < deadline` 只在循环顶部判断，不可达 TCP collector 可让 3 秒形同虚设，最终由 `main.rs:597` 的 5 秒 timeout 放弃 JoinHandle。P3-5「不再丢事件」只对关停瞬间已入队的部分成立。

### M4 — 全局阈值没有 `[0,1]` 范围校验，静默 fail-open 配置可通过
`src/config/mod.rs:935-952`（只校验 `suspect_threshold > block_threshold`）；`src/pipeline/verdict.rs:121-127`；对照 `src/tenant.rs:111-122`。`block_threshold = 5.0`（或 `suspect_threshold = -1`、`ai_threshold = 99`）均 `validate().is_ok()`，而 `fuse` 的 score 上界为 1.0 → 任何载荷都不会判 Malicious/Block，且 `/api/v1/status` 不显示阈值。租户策略却明确校验 `!(0.0..=1.0).contains(&v)`，全局与租户标准漂移。

### M5 — `cache.persistence.ttl_secs = 0` 的文档语义被清扫覆盖
`src/config/mod.rs:722-731`（注释「0 means never expire」，默认即 0）；`src/main.rs:361-363`；`src/cache/relational.rs:196-198`、`:257-260`；`src/cache/mongo.rs:124-137`。后端写 `expires_at = NULL` 且读过滤 `expires_at IS NULL OR ...`，确为永不过期；但 `main.rs:361` 用 7 天兜底 cutoff，`purge_older_than` 按 `created_at < cutoff` 无条件删除、不看 `expires_at IS NULL`，默认值下 L2 实际是 7 天保留。另 `retention_secs as i64`（`main.rs:362`）对超大 u64 溢出为负，cutoff 落在未来，首次清扫即清空整表。

### M6 — 两类边界配置无校验
`src/config/mod.rs:935-1108`（`validate` 全文无 `http_addr`/`icap_addr` 比较，也无 `rules_reload_interval_secs`）；`src/main.rs:411-422`、`:616`；`src/config/mod.rs:177-186`。两个地址相同则 HTTP 先绑定成功，ICAP 绑定失败仅在后台任务打一条 `"ICAP server exited"`（`main.rs:417`），进程继续以「无 ICAP」状态服务。另 `rules_hot_reload` 默认 true（`config/mod.rs:515`），`rules_reload_interval_secs=0` 时 `tokio::time::interval(Duration::from_secs(0))`（`main.rs:616`）在 spawn 任务里 panic，热重载静默消失；`ReloadConfig::validate` 只管 `reload.watch && reload.interval_secs==0`，且 `reload.rs:572` 还有 `.max(1)` 兜底——校验落错了对象。

### M7 — 格式判定仍有三套以上独立规则
`src/report/collector.rs:91-107`；`src/pipeline/binary.rs:232-257`、`:261-286`；`src/pipeline/cdr.rs:403-425`；`src/pipeline/parser.rs:134-145`。`format_from_content_type` 是第三张 Content-Type 表且优先级为 xml 先于 hl7，与共享表相反 → `application/hl7+xml` 时引擎判 `Hl7`，而报表 `format` 列、SIEM 事件 `format` 字段（`server/mod.rs:123`、`util/siem.rs:166`）报 `xml`。另 `binary::detect` 第 5 步在内容嗅探之前采信 Content-Type（`binary.rs:232-250`），与 `cdr.rs:403-405`「content-first, a caller cannot talk CDR into the wrong sanitiser」的注释相反：`Content-Type: application/zip` + `{"a":1}` 会被路由到 `Strategy::Zip` 后只能 Decline（fail-closed，但设计口径失真）。`parser.rs:136` 的 `ct.contains("hl7") || ct.contains("x-hl7")` 第二项被第一项完全包含，提交说明所称「补 x-hl7 别名」实为优先级修正。

### M8 — 内部数字口径整体锚定旧 commit
`README.md:231,239,241-244` 与 `docs/testing.md:73-74,87,95,99`、`docs/supply-chain.md:51,172`、`models/README.md:38`、`docs/benchmark.md:20`、`.github/workflows/ci.yml:324-325` 全部锚定 `886be7d`（88.0% / 264/300、677 测试、77.07% 覆盖率、186.9 ms、2,274 req/s、178.5 ms、2,460 req/s）；当前 main 自报 89.0% / 267/300、835 测试，覆盖率与延迟/吞吐未重测。开发期收敛这一项的目的是**避免自己被过期数字误导**，不是应对公开审计。`docs/benchmark.md` 的 178.5 ms 是「AI 层禁用（仅 L1）」，README 的 186.9 ms 是 full stack，配置不同却未互相说明。

### M9 — `ai_threshold` 0.5 vs 0.05 仍是真实行为冲突
`conf/scan.toml.example:390`（值 `0.5`）与 `models/zephyrscan-v1-metrics.json:7`（`0.05`）。P3-6 只加了注释说明「shipped model 用 0.05 校准，0.5 是 operator-supplied model 的 placeholder」，未改变默认值；注释还出现了两条内容重复的 NOTE（`conf/scan.toml.example:385-390`）。按示例配置装默认模型，行为与公布的 99.7%/0.33% 不同。这一项在 `docs/optimization-plan.md` 的 P3-6 里被列为「注明 0.05」而宣告完成，属于「声明已修、冲突仍在」。

### M10 — 文档自洽性与 B6 登记缺失
`docs/optimization-plan.md:3` 宣称 P0–P3 全部完成，同文件 `:11` 仍写「P2–P3 未动」；`:3` 与提交 `7665295` 都宣称 B6（解压 declared-size 预扣）「记入 Accepted Limitations 语义」，但 `docs/architecture.md:938` 的 Accepted Limitations 段与 `README.md:258` 的 Known Limitations 在本轮提交中均未改动（提交 stat 无这两个文件），B6 并未落到任何限制清单。`docs/architecture.md:923` 的 Roadmap 仍是 Phase 1–4.5。README / AGENTS.md 也尚未反映 `src/server/http/` 目录拆分。

---

## 3. 低优先级问题

- **L1**：P3-6 只在 report 端点移除内部错误串，`src/server/http/feedback.rs:53-63`（`"detail": format!("{e}")`）、`src/server/http/rules_admin.rs:30,55,75`（`err.to_string()`）仍回显；对照已修的 `src/server/http/report_api.rs:63-66,108-111,150-153`。
- **L2**：`binary_text_view` 的 8192 上限对单段可打印串无效（`src/pipeline/mod.rs:834-855`）：`out.len() >= 8192` 只在每字节末尾检查，一次 `push_str(&run)` 可追加整段；全可打印 10 MiB 载荷会构造约 10 MiB 的 `run` 与 `out`。出网内容仍受 `max_input_chars=8000` 限制，故只是「capped」注释与内存边界不符。
- **L3**：`src/server/http/mod.rs:3-11` 的路由表只列 7 条（实际注册 20+ 条）；`src/server/http/openapi.rs:118` 引用不存在的 `server.api_enabled`；`src/server/http/tests.rs:4-5` 重复 `use super::*;`。

---

## 4. 明确不纳入本清单

1. **仓库私有 / 匿名 404**：有意的阶段状态，不是待修阻断。开发期不得以「转 public」作为优先级判断依据。
2. **发布期动作**：转 public、push tag、实跑 release evidence、CI/Codecov/fuzz 徽章、repo Topics、`good first issue`、三篇工程文章的分发——全部暂缓；已产出的文章保留不删。
3. **B6（解压 declared-size 预扣）**：已登记为不做，理由是 declared 头可伪造会把误判放大为误 block，现有 per-archive / 请求级预算 / 压缩比三层防线覆盖。但应补进 `docs/architecture.md#accepted-limitations`（见 M10），不是重新开工。
4. **不推翻 Accepted Limitations**：ICAPS / 出站 mTLS / OpenTelemetry / CDR 动作阶梯，维持原判。

---

## 5. 建议处理顺序（开发期标尺）

```
H1 + H2  →  H3 + H4  →  M4/M5/M6/M9  →  M1/M2/M3/M7  →  M8/M10  →  L1-L3
 正确性      配置一致性      边界校验         工程债          口径       整洁性
```

前两组是让已写下的承诺成立；中间两组决定后续改动能否被安全验证；口径与整洁性不阻塞开发，但应在进入发布期之前清掉。每项涉及代码变更的，按 `AGENTS.md` 补齐正向/负向/开关关闭/边界四类测试并同步 `docs/testing.md`；**未经用户明确指示不运行 `cargo test`**；不擅自 `git add` / `commit` / `push`。

建议给「开发完成」定一条可验证门槛，避免开发阶段无限延长：例如 P0–P3 之后的 H1–H4 收口 + 全量重测 + corpus/benchmark gate 通过 + 全库单一指标值 + 一次 release workflow 演练。是否采纳由用户决定。

---

## 6. 已核对并确认无问题的区域

避免后续重复审查，也界定本清单的边界：

- **拆分等价性**：`fe3068f:src/server/http.rs` 的 1763 行测试体与 `src/server/http/tests.rs` 逐行比对，仅多文件头、1 行重复 `use super::*` 与空行；非注释代码除 `status_for`（死代码）与 3 处 `err.to_string()` → 固定串外无行为差异。
- **路由与中间件顺序**：`server/http/mod.rs:53-117` 与旧 `router()` 一致（`track_in_flight` → `ConcurrencyLimitLayer` → `request_deadline` → `DefaultBodyLimit` → `access_middleware` 最外层），未新增绕过认证/ACL/限流的端点。
- **RBAC / ConnectInfo**：`rbac.rs:232-278` 覆盖全部注册端点、未知路径 fail-closed；明文 `main.rs:529` 与 TLS `tls.rs:567` 均用 `into_make_service_with_connect_info::<SocketAddr>()`，XFF 仅在 `acl.trusted_proxies` 内解析。
- **默认出网开关**：`llm.analyze_binary=false`（`config/mod.rs:656`）、`llm.enabled` / `sandbox.enabled` / `siem.enabled` 默认关；`SiemEvent` 与 CEF/LEEF/Syslog 渲染只含元数据，未见原始载荷字节外发。
- **其他**：`apply_defaults_for_missing` 覆盖 `Settings` 全部 18 个 section；规则目录 `(count, bytes, mtime)` 指纹能看到删除；`RESTART_REASONS` 与 `RESTART_REQUIRED` 双向逐项对应（20 项）；`report_api.rs` 三处错误响应确已改为固定串。

---

## 7. 证据锚点索引

| 主题 | 位置 |
|---|---|
| 已执行优化计划（P0–P3） | `docs/optimization-plan.md` |
| 发布期任务（暂缓） | `docs/post-release-tasks.md` |
| 已接受限制 / Roadmap | `docs/architecture.md:923`、`:938`；`README.md:258` |
| 权威实测表（待重测） | `README.md:228-250`、`models/README.md:34-59` |
| 测试纪律与计数 | `AGENTS.md`、`docs/testing.md` |
| CI / 供应链 | `.github/workflows/ci.yml`（MSRV 14、Trivy 378、coverage 324）、`.github/dependabot.yml`、`deny.toml`、`scripts/requirements.txt` |
| 复现脚本 | `scripts/evaluate_corpus.py`、`scripts/benchmark.py`、`scripts/build_dataset.py`、`scripts/generate_sbom.py` |
