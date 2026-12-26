# ZephyrScan 开发阶段第二轮审查问题清单（2026-12-27）

> **执行状态（2026-12-27 更新）**：**R1–R13 全部跟进完毕**，验证 `cargo test` 12 套件 848 通过 / 0 失败（两连跑）、clippy 0、corpus gate 复跑 89.0%(267/300) / FP 0/900 / PASS。要点：R1 补回被清理脚本误删的 `async_tasks` arm，并把 `every_reloadable_section_is_compared` 改为「每个列出 section 必须对已知 live 字段编辑报 changed」（空断言消除，12 个 section 各绑定一个已知编辑）；R2 测试端点指向本地拒绝端口 `127.0.0.1:1`（零出网、立即失败），断言升级来源必须是 `llm.request_error`/`llm.http_error`，注释同步改真话；R3 触发条件加 `format == Format::Unknown`（结构化但无文本事件的文档不再被字符串视图覆盖）；R5 两处清单按句修复并重排编号；R6 内容嗅探抽为 `parser::sniff_structured_kind` 单一实现（precheck 与 binary 的两套私有副本删除，MSH| 口径统一）；R7 清扫日志改为如实报告「注册但未激活」；R8 补 3 条早退路径测试 + init_error 不可达性注记（构造器在当前 LlmConfig 下无法失败）；R9 run 收集期 4096 上限 + 总量精确 8192；R10/R11/R12/R13 如文。README/testing/supply-chain 的数字口径统一到 2026-12-27 main（848 / 89.0% / FP0），延迟/吞吐/覆盖率标注 `886be7d` 基线待重测。

> **阶段**：开发阶段，暂不开源（用户明确）。私有仓库（匿名 404）仍是有意的阶段状态，**不是缺陷、不列入本清单**。开源 + 个人知名度是后续阶段的目标函数，不用于本清单排序。
> **基线**：`main` @ `c2de374`（2026-12-27 00:23，`fix(pipeline): close the development-stage findings`），工作区干净。上一基线 `7665295`。
> **方法**：只读源码核对 + 提交前后逐行比对；**未运行 `cargo test` / `clippy` / `fmt`，未修改任何代码**。全部行号基于 `c2de374`。
> **定位**：接续 `docs/development-stage-findings.md`（2026-12-26，其顶部已加执行注记）的**第二轮一次性审查快照**，不是滚动路线图。本轮编号为 `R1`–`R13`，与上一份的 H/M/L 编号不对应，也不复述其已修复条目。
> **排序标尺**：fail-closed 正确性与测试有效性 > 配置承诺与运行态一致性 > 文档/口径自洽 > 整洁性。

## 0. 结论先行

`c2de374` 声称关闭 H1–H4、M1–M10、L1–L3，自报 12 套件 845 测试全绿、clippy 0、corpus gate 89.0%(267/300) / FP 0。独立核对后：**核心修复大部分确实成立**——`finalize_deep` 单一出口覆盖全部 5 条早退并统一升级，`FIELD_RELOADABLE` + `diff_excluding` 与 `RESTART_REQUIRED`/`merge`/`RESTART_REASONS` 三项一一对应，阈值/端口/规则间隔校验、M3 每操作 500ms 死限、M7 collector 委托共享表、M9 `ai_threshold=0.05`、L1/L3 清理均落地（详见 §4）。

但仍有 **2 个高优先级问题**：

1. **M1 的 `async_tasks` 修复不成立**：`RELOADABLE_SECTIONS` 加了名字，`section_changed` 却没有对应 arm，等于把「不在任何表」换成了「在表里但恒判不变」，原问题原样保留，且被空断言掩盖。
2. **H1 的正向测试发起真实外网请求**：断言靠 `https://api.openai.com/v1/chat/completions` 的请求失败才绿，注释却写成「LLM init 失败」。这既是测试有效性问题，也违反「默认不出网」纪律。

其余 11 条集中在同一个模式上——**声明（注释/提交信息/文档）与运行态不一致**，且其中 4 条是本轮新引入的：README 与 `docs/testing.md` 的测试数直接打架、B6 登记把两处限制清单的条目插坏、清扫日志仍宣称在做已移除的 7 天兜底、`binary_text_view` 注释声称 cap 了 run 但实际没有。前几轮是「对外文案打折」，这两轮是「内部注释与文档打折」，风险性质相同：审查者（或未来的自己）据以判断的信息不可信。

---

## 1. 高优先级问题

### R1 — `async_tasks` 仍不在 `section_changed` 的 match 里（M1 未修成）

| | |
|---|---|
| 位置 | `src/config/reload.rs:307`（`RELOADABLE_SECTIONS` 末尾）、`:258-287`（`section_changed`）、`:399`（`plan` 过滤）、`:542`（`Unchanged` 分支）、`:558-595`（`merge`）、`:1403-1411`（空断言测试） |
| 严重度 | 高 |

`RELOADABLE_SECTIONS` 加入了 `"async_tasks"`，并附注释解释「the section used to be in NO table, so an edit alone reported Unchanged …」。但 `section_changed` 的 match 逐条为 `scan`/`llm`/`sandbox`/`cdr`/`acl`/`rbac`/`tenancy`/`siem`/`slo`/`report`/`cache`，其后只有一行 `// M1: read live per request by the async/batch endpoints.` 加 `_ => false`（`:285-286`），**没有 `"async_tasks" => diff(&a.async_tasks, &b.async_tasks)`**。

后果与 `docs/development-stage-findings.md` 的 M1 描述完全一致：`plan` 的 `filter(|s| section_changed(..., s))` 对它恒为 false → 仅编辑 `async_tasks.callback_enabled` 时返回 `Unchanged`，`attempt` 交回 `current.clone()`，编辑不生效；若同一次 reload 顺带改了 `scan`，`merge` 又不冻结该段，字段反而被悄悄应用，而 `scan_async` 确实读活配置。`every_reloadable_section_is_compared` 只断言「自身与自身 clone 不报 changed」，`_ => false` 天然通过，所以新增 section 完全测不出来。

**验收方向**：加 `"async_tasks"` arm，并补一条「单独编辑该 section 应报 `Applied {changed:["async_tasks"]}` 且运行态变化」的用例；把 `every_reloadable_section_is_compared` 改为「构造该 section 的已知差异，断言能报出」，消除空断言。

### R2 — H1 正向测试依赖真实外网请求，且注释与机制不符

| | |
|---|---|
| 位置 | `src/pipeline/mod.rs:1299-1321`（`analyze_binary_reaches_string_view_for_unknown_formats`）、`:1231-1238`（`deep_cfg`）、`src/pipeline/llm.rs:251-267`、`:275-279`、`:320-341`；`src/config/mod.rs:647,650` |
| 严重度 | 高 |

测试注释写「a failing LLM init then escalates, proving the branch executed past the old dead point」，但 `LlmAnalyzer::new` 只在 `reqwest::Client::builder().build()` 失败时返回 `Err`（`llm.rs:251-267`），正常配置必然 `Ok`。`deep_cfg()` 返回 `LlmConfig::default()`，测试只把 `enabled`/`analyze_binary` 置 true，`endpoint` 保持 `https://api.openai.com/v1/chat/completions`、`timeout_secs = 30`（`config/mod.rs:647,650`）。

因此断言 `report.verdict == Verdict::Error` 实际来自 `analyzer.analyze` 发出真实 HTTPS 请求后产生的 `llm.request_error` / `llm.http_error`（`llm.rs:320-341`）再经 `escalate_stage_errors` 升级，而非注释所称的 init 失败。测试确实能区分新旧代码（旧代码 text 为空 → `analyze` 在 `llm.rs:277` 直接返回 → Clean），但：

- 每个 lib 测试进程发起一次出站请求，最坏占用 30s，与「默认不出网」纪律相悖；
- 结果依赖网络策略：能连通且端点返回非预期内容、或被代理拦截成其他错误码时，断言可能不成立；离线 CI 里则靠「连不上」这一副作用变绿；
- 测试名/注释描述的是「到达字符串视图」，断言却由网络错误间接证明，属于 `docs/testing.md` 自己强调的「注入的故障不是你以为的故障」。

**验收方向**：用本地 mock HTTP server（或注入可失败的 transport）让分支被直接观测，断言 `Parsed::from_text` 的内容/format 或 analyzer 被调用，而不是依赖外部端点不可达。

---

## 2. 中优先级问题

### R3 — H1 触发条件过宽，破坏「合法但无可见文本」的结构化文档
`src/pipeline/mod.rs:949` 的 `parsed_opt.as_ref().map_or(true, |p| p.text.is_empty())` 不只命中 `Parsed::empty(Format::Unknown)`，也命中解析成功但 `text` 为空的文档。例如 `<root><child/></root>`：`parse_xml` 因 `trim_text(true)` 无 Text 事件而 `text` 为空，此时整个 `Parsed {format, fields, node_count, max_depth, values}` 被丢弃，替换为 `Parsed::from_text(binary_text_view(&req.body))`（`:954`，`format` 变 `Unknown`、结构字段全空），XML 标签串本身被当作内容送 LLM；标签/属性含 `ignore previous instructions` 之类文本还会触发 `llm.prompt_injection_suspected` tripwire（`llm.rs:283-291`）。开启 `analyze_binary` 时正常 XML/JSON 路径的语义被静默改变。**建议**：触发条件同时要求 `p.format == Format::Unknown`（或 `node_count == 0`）。

### R4 — 测试数口径出现新的直接矛盾（M8 只做了一半）
`docs/testing.md:73` 已更新为 **845**，且 `:74` 明确写「This is the number the README's Measured Results table carries」；但 `README.md:243` 仍是 **677 passing**，`:231` 仍把整表锚定 `886be7d`（88.0% / 77.07% / 186.9 ms / 2,274 req/s）。`docs/development-stage-findings.md:3` 的执行注记又规定「开发期以本注记的 845/89.0%/FP0 为当前口径」。三处互相指向、三个不同值，且 README 自称「Single source of truth for the public numbers — other docs reference this table」。这是本轮修改 `docs/testing.md` 计数但没同步 README 造成的**新矛盾**，比修之前的口径漂移更糟：文档现在会主动告诉读者去核对一个对不上的表。

### R5 — B6 登记把两处限制清单的条目插坏（M10 打折）
`README.md:264-275`：第 2 条 "…(lossy string views plus" 被新第 3 条切断，收尾 "targeted decompression), not a full object-graph parse." 成为孤立行，且出现两个 `3.`。`docs/architecture.md:955-970`：第 3 条 "ICAP connections attribute to" 与收尾 "the default tenant;…" 被新第 4 条隔开。B6 内容本身写对了，但插入位置在既有条目句子中间，渲染后两处清单都读不通。M10 声称的「登记于 accepted-limitations 第 4 条与 README Known Limitations」形式上成立、语义上破损。

### R6 — H4「共享 parser 嗅探规则」仍是复制的第二套
`src/pipeline/precheck.rs:162-192` 手写了一份 trim + 1024 字节截断 + 格式判定，并未调用 parser 函数；HL7 判定用 `MSH`/`FHS`/`BHS`（`:190`），而 `parser.rs:171-173` 用 `MSH|`/`FHS|`/`BHS|`。于是 `MSHfoo` 在 allowlist 侧判 `hl7`、parser 侧判 `Unknown`，守卫与解析仍可分歧。`binary.rs:272-297` 的 `looks_like_structured` 是第三套（512 字节、不 trim、只认 `MSH`）。大小写不敏感（`precheck.rs:93`）与 trim/FHS/BHS 补齐确实成立，「统一嗅探」只统一了声明表和近似行为。

### R7 — M5 移除兜底后，启动日志仍宣称 7 天兜底清扫在运行
`src/main.rs:358-378` 的 spawn 任务现在只在 `ttl_secs > 0` 时调 `cache.purge_expired`；`ttl_secs == 0` 时该任务每小时空转一次 tick。但 `:385-387` 的 else 分支仍打印 `"cache retention sweep started (hourly, 7-day default: ttl_secs is not configured)"`；`:359-365` 的注释还写着「The fallback only applies when persistence is configured without a TTL... which is the same value — so distinguish by presence of the persistence section itself」，是自我否定的旧口径残留，代码中并无此区分逻辑。运维日志与运行态相反。

### R8 — H2 测试只覆盖 5 条早退路径中的 1 条
`src/pipeline/mod.rs:1246,1266,1282` 三个 H2 测试全部走 `!llm_cfg.enabled` 早退（`:936`）；`:952`（`text.is_empty()`）、`:959`（`Some(parsed)` else）、`:973`（`llm.init_error`）、`:979`（正常尾部）四条路径没有对应的 sandbox 失败用例。`docs/development-stage-findings.md` 的 H2 验收方向明确要求「每条早退路径各一例」，其执行注记又宣称「sandbox-only 提交失败 = Error/Block 的四类测试」。`finalize_deep` 实现本身是对的（见 §4），打折的是覆盖声明。

### R9 — L2 声称「逐 run 上限」，实际只 cap 了输出
`src/pipeline/mod.rs:834-858` 注释写 "cap the run itself"，但 `run.push(b as char)`（`:839`）无上限，循环也不会因 `run` 过长而早退（`out.len() >= 8192` 检查在 `:851`，全可打印输入下 `out` 直到循环结束才变化）→ 10 MiB 全可打印载荷仍构造约 10 MiB 的 `run`。`take = run.len().min(4096)` 只限制写入 `out` 的量，且 `out` 实际上限约 12288（8191 + 4096 + 空格），不是 `mod.rs:831-833` 所称的 8 KiB。L2 只修了输出膨胀的一半，内存边界声明仍不成立。

### R10 — `docs/development-stage-findings.md` 顶部注记与正文自相矛盾
`:3` 宣称「H1–H4、M1–M10、L1–L3 全部跟进完毕」，但 `:6` 基线仍写 `7665295`、`:7` 仍写「未运行 `cargo test`、未修改任何代码」、`:15` §0 仍写「本轮仍核对出 **4 个高优先级问题**」、`:113` M8 段仍写「当前 main 自报 … 835 测试」。该文件把执行状态注记叠加在历史快照正文之上，读者无法从正文判断哪些已修。这与 `docs/optimization-plan.md` 曾出现的同类问题一致（`:3` 与 `:11` 冲突已在本轮修掉）。

### R11 — reload 的文档/注释/测试与 `diff_excluding` 新语义脱节
`src/config/reload.rs:369-372` 的 `restart_setting_changed` 有 `"report"` 死 arm（`RESTART_REQUIRED` 22 项里没有 `"report"`），却比较 `report.enabled`/`retention_days` 两个 live 字段，注释说「a change to it must report ONLY as restart-required」——真正实现该语义的是 `:281` 的 `diff_excluding(&a.report, &b.report, &["api_enabled"])`。`:26` 模块文档仍把 `siem.format`/`siem.transport` 列进 live 表（它们已在 `RESTART_REQUIRED`），`:31` 宣称 `cache.ttl_secs` 可热更（`CacheConfig` 无此字段，`cache.redis.ttl_secs`/`cache.persistence.ttl_secs` 均被 `merge` 冻结于 `:575-576`），`:420-423` 的 plan 注释仍说「Reporting the section as changed while also reporting the restart-required keys inside it is correct」——恰是 `diff_excluding` 要消除的旧行为；`:212-214` 的 `changed` 字段文档说「Section-level rather than key-level」，现在混入 `FIELD_RELOADABLE` 的 key 级名称。另 `:1357-1381` 的 `still_current` 只对 10 个精确名做 merge 断言，其余（含新增 `rules_dist.*`、`model_dist.*`）落到 `_ => true`，注释「wildcard sections: checked elsewhere」不成立：`:1280-1292` 只覆盖 4 个旧字段。M2 加上的 `ignored == [name]` 与 `changed.is_empty()` 两项强度断言是真的，但「merge 冻结」这一半不完整。

---

## 3. 低优先级问题

- **R12**：SIEM UDP drain 超时事件静默丢失。`src/util/siem.rs:546-551`，被 `tokio::time::timeout(per_send, send_udp(...))` 取消的 future 在 `send_udp` 的 `.await`（`:504`）处被 drop，内部 match 未执行，既不 `sent++` 也不 `failed++` 就 break；TCP 分支失败时至少有 `stats().failed.fetch_add(1)`（`:608,:619`）。与 `siem.rs:450` 的「the drop is counted so it is never silent」口径不符。
- **R13**：`binary::detect` 的 content-first 未彻底。`src/pipeline/binary.rs:232-239` 的「结构化声明」仍在 `looks_like_structured`（`:246`）之前短路，只是把字面匹配换成共享表；对 `Content-Type: application/json` + 随机二进制 body，声明捷径返回 `DetectionResult::Structured`，与 `cdr.rs:403` 的「a caller cannot talk CDR into the wrong sanitiser」及本轮注释「the sniff would say Structured too, this only short-circuits it earlier」矛盾。另 `:232/:241/:250` 的编号 5/6/7 与 `:212`、`:227` 重复。M7 针对 `application/zip` + JSON body 的部分确实成立。

---

## 4. 已核对确认修复成立的区域

明确界定本轮清单的边界，也避免后续重复审查：

- **H2 主修复**：`finalize_deep`（`mod.rs:869-882`）顺序为 `verdict::decide` → `escalate_stage_errors` → `elapsed_ms`；`run_deep` 的 5 个返回点（`:936,:952,:959,:973,:979`）全部改走它。`decide`/`apply_exceptions`/`escalate_stage_errors` 均幂等，二次 decide 无副作用。
- **H2 测试非假绿**：`DEEP_TEST_LOCK`（`mod.rs:1136`）是 `tokio::sync::Mutex`，守卫跨 await 持有且可跨 runtime 共享；`shared_sandbox()` 装入 `&'static FlippableSandbox` 转发 impl，`submit` 真读 `fail`（`:1144-1151`），`sandbox::global()`/`submit_and_track` 确实受其控制，进程内 `init_global` 仅此一处调用者，无 OnceLock 抢占。
- **H1 触发条件对目标场景成立**：`map_or(true, |p| p.text.is_empty())`（`:949`）对 `Ok(Parsed::empty(Format::Unknown))`（`parser.rs:126`）为 true，`binary_text_view` 非空时进入 `analyzer.analyze`；`analyze_binary` 默认仍关（`config/mod.rs:655`）。问题只在过宽（R3）。
- **H3 三项一一对应**：`FIELD_RELOADABLE` 两项（`:316-320`）与 `field_reloadable_changed`（`:323-331`）、`merge` 回填（`:560-564`）对应；`RESTART_REQUIRED` 22 项 ↔ `RESTART_REASONS` 22 项 ↔ `merge` 回填逐项核对齐全（含 6 个新增项与移出的 `readiness_require_rules`），`every_restart_required_setting_has_a_reason`（`:1252-1272`）双向比对覆盖全部新项；`diff_excluding` 6 个段的排除键与冻结字段一致，序列化失败保守返回 true。
- **M2 强度断言前两项**：`ignored == &[name.to_string()]`、`changed.is_empty()`（`reload.rs:1343-1351`）确已加入。
- **H4 大小写修复**：`declared.to_ascii_lowercase()`（`precheck.rs:93`），`uppercase_declared_text_type_is_checked`（`:227-241`）用 `PK\x03\x04` magic 经 `infer::get` 得非 `text/` MIME，能真实捕获回归。
- **M3**：drain 内 UDP `send_udp`（`siem.rs:546`）、TCP `connect`（`:602`）、TCP `write_all`（`:613`）各有 500ms `timeout`，3s 总窗口保留。
- **M4/M6**：三项新校验（`config/mod.rs:936-966`）存在且默认值不冲突；`NaN` 也被拒。
- **M5 溢出安全**：`i64::try_from(ttl_secs).unwrap_or(i64::MAX/2).min(i64::MAX/2)`（`main.rs:369-375`）；`ttl_secs == 0` 不再清扫，符合 "0 means never expire"。
- **M7 / M9 / L1 / L3**：`collector.rs:91-99` 委托共享表（`application/hl7+xml` 现报 `hl7`）；`binary::detect` 把 zip/gzip/tar/octet-stream claims 后移；`conf/scan.toml.example:391` 改 0.05 且重复 NOTE 合并；`feedback.rs`、`rules_admin.rs`、`openapi.rs`、`tests.rs`、`http/mod.rs` 与 `docs/optimization-plan.md:11` 的清理均落地。

---

## 5. 建议处理顺序与纪律

```
R1 + R2  →  R3 + R4 + R5  →  R6 + R7 + R8 + R9  →  R10 + R11  →  R12 + R13
 正确性/      语义与口径        注释/覆盖/边界         文档自洽       整洁性
 测试有效性
```

R1 是唯一「上一轮声称修了、实际没修」的功能性缺口；R2 关系到回归基线是否可信，二者应优先。R4/R5 是会被下一轮审查（或自己）立刻撞上的自洽性破损，成本低，建议同批清掉。

每项涉及代码变更的，按 `AGENTS.md` 补齐正向/负向/开关关闭/边界四类测试并同步 `docs/testing.md`；**未经用户明确指示不运行 `cargo test`**；不擅自 `git add` / `commit` / `push`。数字改动遵守「一个指标一个值，标注 commit / 配置 / 语料规模 / 复现命令」——R4 的处理尤其应同时更新 README、`docs/testing.md`、`docs/supply-chain.md`、`ci.yml` 的锚点，或统一改为引用单一权威表。

---

## 6. 明确不纳入本清单

1. **仓库私有 / 匿名 404**：有意的阶段状态，不是待修阻断。开发期不得以「转 public」作为优先级判断依据。
2. **发布期动作**：转 public、push tag、实跑 release evidence、徽章、Topics、`good first issue`、三篇工程文章的分发——全部暂缓。
3. **B6（解压 declared-size 预扣）**：维持不做，理由已写入 `docs/architecture.md:959` 与 `README.md:269`；本轮只修条目插入位置（R5），不重新开工。
4. **不推翻 Accepted Limitations**：ICAPS / 出站 mTLS / OpenTelemetry / CDR 动作阶梯，维持原判。

---

## 7. 证据锚点索引

| 主题 | 位置 |
|---|---|
| 上一轮问题清单（含执行注记） | `docs/development-stage-findings.md` |
| 已执行优化计划（P0–P3） | `docs/optimization-plan.md` |
| 发布期任务（暂缓） | `docs/post-release-tasks.md` |
| 已接受限制 | `docs/architecture.md:938`、`:955-970`；`README.md:258`、`:264-275` |
| 权威实测表（待重测） | `README.md:228-250`；`docs/testing.md:73-74`；`docs/supply-chain.md:51,172` |
| 测试纪律与计数 | `AGENTS.md`、`docs/testing.md` |
| 本轮改动主体 | `src/config/reload.rs`、`src/pipeline/mod.rs`、`src/pipeline/precheck.rs`、`src/main.rs`、`src/util/siem.rs` |
