> **ARCHIVED 2026-12-26 — executed (S0, S2–S7 in commits c48a17f…ae47099;
> S1 deferred to the maintainer: the repo stays private until the user
> flips visibility). Successor: `docs/post-release-tasks.md`.**

# ZephyrScan 开源发布计划

> **目标函数**：开源 + 提升个人知名度（用户明确，2026-12-26）。不是产品采用率、不是商业化、不是替代 ClamAV/OPSWAT。
> **分析基线**：`main` @ `1060dc6`；行号均基于该快照。分析为只读代码与文档审查，**未运行 `cargo test` / `clippy` / `fmt`，未修改代码**。
> **与前序计划的关系**：`docs/archive/next-phase-plan-2026-12.md`（阶段 0 → R1–R8 → O1–O6 → U1–U6）已由后续提交执行，是**已完成的历史计划**；本文是其接续，覆盖"代码做完之后怎么发布"。旧文档的正文中，待处理项见 S6。

## 0. 结论先行

11 次新提交把技术债基本清完：CI 5 job、cargo-deny 门禁、75% coverage floor、cargo-fuzz、776+ 测试函数、无 TODO/FIXME、非测试 panic 已清理、verified model distribution、请求级预算、一等解码视图。**瓶颈已整体转移到发布侧**：仓库私有、治理文件为零、CI 首日必红、README 数字与宣传口径自相矛盾。

最要紧的一条不是缺功能，而是**口径冲突**：README 宣称 "Never fails open / anything not explicitly clean is blocked"，但 `fail_closed_on_stage_error` 只在 `run_deep` 生效且默认关闭，同步 HTTP/ICAP/批量/CDR 路径上的阶段错误仍是 Warn→Monitor→放行。安全工具的宣传与默认行为不符，是公开审计的第一问，对知名度的伤害远大于少几个功能。

**发布就绪度约 46/100：先修发布面，再公开。** 每花一小时在"统一口径 + 让 CI 首日全绿 + 把证据变成固定链接"上，对目标函数的回报都远高于再写一个检测功能。

## 1. 成功标准（按目标函数排序）

不以 star 数或部署量为 KPI——题材天花板低（GitHub topic `icap` 仅 29 个仓库）。改用：

| 指标 | 说明 |
|---|---|
| 可复述性 | 别人看完 README 能一句话转述这是什么 |
| 可验证性 | 每个对外数字都有 commit、配置、语料规模与复现命令 |
| 经得起审计 | 公开首周不被指出"宣传与实现不符"或"默认不安全" |
| 证据可达 | CI 报告有固定链接，不是 90 天过期的临时 artifact |
| 治理完整 | 有漏洞披露渠道与贡献路径，单人项目看起来可维护 |

## 2. 当前状态快照

### 2.1 代码侧已完成（不再列入计划）

| 批次 | 提交 | 内容 |
|---|---|---|
| S0 | `eaddfd5`、`12c9106` | L3 注入防护、cargo-deny 门禁 + advisory 整治 + coverage floor |
| R1–R8 | `720f492` | 策略一致性与 fail-closed 缺口（自称 756 测试通过，语料 88.0%/0.00% PASS） |
| O1–O6 | `e66d34e` | 请求级 `ScanBudget`、一等解码视图、热更一致性、文档清理（705 测试） |
| U1–U6 | `74290a2` | 归档覆盖、IOC reload、AI coverage honesty、policy_version（有界切片） |
| 额外 | `4649f41`、`e773299`、`d084215`、`1060dc6` | 流式早判 O(n²) 修复（10 MiB p50 1905→187 ms）、清 panic、cargo-fuzz 两 target |
| 额外 | `59ecda8` | verified model distribution、zip 9 / sevenz-rust2 0.30 安全移植 |
| 额外 | `6756bda` | `docs/next-phase-plan.md` 顶部执行状态标注 |

**修正一处历史判断**：远程 `git@github.com:zhanfengzeng/zephyr-scan.git` 存在，`origin/main` 已同步到 `1060dc6`；匿名访问返回 404 说明它是**私有仓库**，不是不存在。转 public 即可。

### 2.2 声称完成但打折的项（发布前须定性）

| 编号 | 事实 | 处置 |
|---|---|---|
| A1 | `fail_closed_on_stage_error` 唯一执行点 `src/pipeline/mod.rs:751` 在 `run_deep` 内，默认 `false`（`src/config/mod.rs:510`）；`STAGE_ERROR_RULES` 仅 6 个 id，漏 `rules.scan_error`、`ai.inference_error`、`llm.http_error`、`sandbox.timeout` 等；示例配置与 docs 均无记载 | **S0 必须解决**：要么提到 `run()`，要么改 README 措辞 |
| A2 | `src/config/reload.rs:424-433` 的 `merge` 未恢复新增的 5 个 restart-required 字段，热更后状态谎报 | S6 修，或明确登记为已知限制 |
| A3 | `src/server/tasks.rs:479` 用 `reqwest::Client::new()` 跟随重定向，白名单只做后缀匹配 + 字面量 IP 拒绝，302 / DNS rebinding 可绕过 | S3  Security 策略中登记，或禁用重定向 |
| A4 | `ScanBudget` 只统一 decode 与 unpack；CDR 再扫描另起账本且不进 `record_scan`；`src/pipeline/model_dist.rs` 换模型不 bump 缓存代际；`src/pipeline/ioc.rs:62-69` 热更缺文件会清空块表 | 记为"已接受限制"或纳入 S6 小修，不扩范围 |
| A5 | U1 未引入 `lopdf`/OLE 库，PDF 仍是 lossy 字符串主路径；U3 `policy_version` 是纯展示字段；U5/U6 为纯文档取舍，且 `Accepted Limitations` 漏收证书热更与吊销检查 | 已在 `docs/architecture.md:935-957` 记录，**不扩范围**，但 README 须链接 |
| A6 | `docs/testing.md` 计数漂移、`docs/api.md` 缺 `model_dist` / `max_request_bytes` / `policy_version` 说明、fuzz 不含 7z、SBOM 回退静默降级 | S4 / S6 一次性收口 |

### 2.3 发布就绪度评分

| 维度 | 分 | 依据 |
|---|---|---|
| 仓库可公开访问 | 0/10 | 主仓库与签名仓库匿名均 404（私有） |
| README 首屏 | 7/10 | 已有一句话定位、mermaid 架构图、Quick Start、2 枚徽章；缺 demo、Known limitations、数字有误 |
| 社区治理 | 1/10 | 只有 `LICENSE`，其余全缺 |
| CI 工程化 | 7/10 | 5 job 齐备，但 docker job 必挂、SBOM artifact 同名冲突 |
| 文档一致性 | 4/10 | 计划、testing、api、README、supply-chain 相互矛盾 |
| 许可合规 | 8/10 | Apache-2.0 全文，allow 全 permissive，无 GPL 风险 |
| 传播素材 | 4/10 | 脚本/报告齐但数字冲突，无 demo/图/release/tag |
| 工程卫生 | 7/10 | 无 TODO/凭据/panic，但默认明文全网卡监听、内部笔记入库 |

## 3. 发布计划（按收益排序；一次只做一个编号）

### S0 — 修口径（最高优先，阻断一切宣传）
- **问题**：`README.md:27` "Never fails open … including at the TLS layer"、`README.md:33` "anything not explicitly clean is blocked"，与 A1 的默认行为不符；`README.md:20` 对"2000 年代的 signature-only 引擎"的贬低式泛化无引用、无对照数据；`README.md:59` 的 0.22% FP 与权威 0.33% 冲突。
- **动作**：二选一并写清理由——(a) 把 `fail_closed_on_stage_error` 提升到 `run()` 并默认开启（须同步四类测试与 `docs/testing.md`，并评估误报对影子模式的影响）；(b) 保留现状但把 README 改为"阶段错误产生可见 `Warn` finding，是否升级为阻断由 `scan.fail_closed_on_stage_error` 决定"。删掉贬低式表述，改成中性的生态位缺口陈述。
- **验收**：README 每条"永不/必然/全部"式断言都能在默认配置下复现；`conf/scan.toml.example` 与 `docs/api.md` 登记该开关；语料与性能门槛不回归。

### S1 — 开仓库与链接验证
- **问题**：私有仓库使 `README.md:10` CI 徽章必为坏图；`README.md:211` 的 "760+ YARA rules, 3,000+ hashes" 因签名仓库不可访问而不可验证；`docs/deployment.md:358` 的 clone 命令失败。
- **动作**：转 public（主仓库 + `zephyr-scan-signatures`），push 后逐一验证徽章、签名仓库链接、clone 命令、release 链接。
- **验收**：匿名访问主页、Actions、两个仓库均 200；README 首屏徽章正常渲染。

### S2 — 让 CI 首日全绿
- **问题**：`Dockerfile:29` `COPY rules`，仓库无 `rules/` → docker job 必挂；`.github/workflows/ci.yml:50-58` 的 `name: sbom` 在 ubuntu/windows 双 matrix 实例同名 → `upload-artifact@v4` 409；`README.md:135-145` Quick Start 用不存在的 `sample.xml`，且 `conf/zephyrscan.toml.example:56-68` 的 `include` 默认空列表使复制出的 19 个配置一个都不加载；默认 `0.0.0.0:8080`/`:1344` + TLS false + ACL off + compose 映射宿主。
- **动作**：删/改 `COPY rules`；artifact 名带 `matrix.os`（或移出 matrix）；demo 改用 `tests/test_samples/malicious/xslt_exfil.xml` 并写明 `include` 需手工启用、内置规则可兜底；示例默认改 `127.0.0.1`，compose 端口绑定本机，README 首屏声明"默认无认证、ICAP 明文、生产须配 ACL/TLS/sidecar"。
- **验收**：push 到 public 仓库后首个 workflow run 全绿；全新 clone 照抄 Quick Start 能得到 README 示例的判定输出。

### S3 — 治理文件与内部笔记
- **问题**：无 `SECURITY.md`、`CONTRIBUTING.md`、issue/PR 模板、CHANGELOG；`deny.toml:17-22` 已有一条 advisory ignore，更需要披露政策；`Cargo.toml:8`、`README.md`、`docs/deployment.md` 之外，`.workbuddy/memory/2026-12-22.md` 等内部决策笔记已入库，含"AI 降级为可选、不写进核心承诺"和自认缺陷清单，与对外宣传对照会被质疑诚实度。
- **动作**：补 `SECURITY.md`（披露渠道、响应 SLA、支持版本）+ `CONTRIBUTING.md`（构建、四类测试要求、不自动提交）；把 `.workbuddy/memory/` 加入 `.gitignore` 并移出索引（**须用户确认后执行**，不擅自 `git rm`）；A3 的回调重定向风险在 SECURITY.md 中登记处置策略。
- **验收**：GitHub 仓库页出现 Security policy 与 Contributing 入口；`git ls-files .workbuddy/memory` 为空。

### S4 — 统一数字与证据入口
- **问题**：检出率/FP 至少 4 组值（87.7/0.00、88.0/0.11、99.7/0.33、100/0），测试数 708/729/756/705，覆盖率 77.07%/78.27%，10 MB 延迟 `README.md:37` <100 ms vs `docs/benchmark.md:20` 186.9 ms p50 vs `docs/supply-chain.md:197` 94 ms；`docs/benchmark.md:3` 与 `docs/next-phase-plan.md:1` 带未来日期 2026-12-27。
- **动作**：README 建 "Measured results" 表，逐项标注 commit、配置（L1 only / with L2）、语料规模、复现命令；`docs/supply-chain.md`、`docs/testing.md`、`docs/benchmark.md` 引用该表而非各自报数；正文只保留最新一次完整执行的数字 + 日期 + commit + 命令，历史批次移入附录；把 `deny.toml:11-13` 声称的"到期自动变红"改为"人工季度复核"或补 CI 日期检查。
- **验收**：全库同一指标只有一个当前值；`python3 scripts/benchmark.py --gate`、`python3 scripts/evaluate_corpus.py --gate` 可复现表内数字。

### S5 — README 首屏、定位一致性与传播素材
- **问题**：无静态架构图文件、无 30 秒 demo；`Cargo.toml:6` 与 `src/lib.rs:1` 仍是 "AI-powered content security scanning engine"（README 已改成网关定位，crates.io/docs.rs 首行没跟上）；`Cargo.toml:10` keywords 不含 gateway/CDR；`Cargo.toml:104-108` 有失效的"推迟到后续阶段"注释；README 无 Known limitations 段。
- **动作**：产出一张静态 SVG 架构图（mermaid 渲染即可）+ 一段 30 秒终端 demo（clean→malicious，用现有样本）；`Cargo.toml` description 与 `src/lib.rs:1` 同步为网关/ICAP 编排层措辞、keywords 补 `gateway`、删死注释；README 加 `## Known limitations`（3–5 条 + 链接 `docs/architecture.md#accepted-limitations`），把 `docs/architecture.md:824-829`、`docs/api.md:675-687` 收敛为引用同一段。
- **验收**：README 首屏 30 秒内能看懂并跑通；Cargo 元数据与 README 定位一致；已知限制有单一入口。

### S6 — 文档收敛与旧计划归档
- **问题**：`docs/next-phase-plan.md` 顶部状态标注（未来日期、宣称全部完成）与正文（基线 `5f8d290`、"当前主要矛盾是策略一致性"、D1–D4 待决策、CI 四 job、"全库无 cargo deny"）全面冲突，对外会被当成当前路线图；`docs/api.md:68-87` 的 status 示例 JSON 缺 `policy_version` / `policy_generation` / `cdr_enabled`；`conf/async_tasks.toml.example`、`conf/model_dist.toml.example` 未登记进 README 配置树；`AGENTS.md:16` sqlx 版本与 `Cargo.toml:84` 不一致，且含 Windows 机器路径痕迹。
- **动作**：给 `docs/next-phase-plan.md` 加 ARCHIVED 头并移入 `docs/archive/`（参照 `docs/archive/engine-modernization-plan-2026-12.md` 做法）；补 `docs/api.md` 的 model_dist / request budget / policy version 小节与 status 示例；三处配置文档补登记；同步 `AGENTS.md` 版本与定位词；按 A2/A4/A6 的结论修或登记为已接受限制。
- **验收**：对外文档中不再出现"待决策""当前主要矛盾"式的过期表述；新增配置项都能在 API/配置文档查到。

### S7 — 发布节奏与技术文章
- **问题**：`git tag` = 0、无 release workflow、无 CHANGELOG；CI 报告仅在 `upload-artifact@v4`（默认 90 天过期）中，无 `retention-days` 显式化，`if-no-files-found: warn` 对 benchmark/corpus 会静默缺失；无面向外部读者的叙事型文章。
- **动作**：加 `release.yml`（tag 触发）把 `benchmark-ci.md`、`corpus-eval-ci.md`、`sbom.cdx.json` 挂到 Release assets；README 用固定链接引用 "Latest CI evidence"；打第一个 tag + CHANGELOG；再以"判定编排比检出率重要"或"开源 ICAP 闸门的空白"为核心论点写技术文章，素材可用 `docs/benchmark.md:46-50` 的 O(n²) 早判修复、`docs/architecture.md:935-957` 的取舍、`deny.toml:17-22` 的供应链管理。
- **验收**：外部读者可从 README 稳定拿到一份带日期的证据报告；存在第一个 release 与 tag。

## 4. 阻断发布 checklist

- [ ] 仓库 public，徽章与签名仓库链接可访问（S1）
- [ ] README 每条绝对化断言在默认配置下可复现（S0）
- [ ] CI 首个公开 run 全绿（S2）
- [ ] `SECURITY.md` + `CONTRIBUTING.md` 存在（S3）
- [ ] 内部决策笔记不在版本库（S3）
- [ ] 数字唯一且有复现命令（S4）
- [ ] README 有 Known limitations 与 30 秒 demo（S5）
- [ ] `docs/next-phase-plan.md` 已归档或标注（S6）
- [ ] `Cargo.toml` / `src/lib.rs` 定位与 README 一致（S5）

## 5. 不变量与口径纪律

沿用 `AGENTS.md` 六条不变量：fail-closed、日志不含载荷字节、parser 非校验型、资源上限、TLS 失败即拒绝启动、reload 绝不半应用。本轮额外三条：

1. **宣传即契约**：README/Cargo 元数据里的"永不/必然/全部"必须有默认配置下的测试或代码路径支撑，否则改成条件式表述。
2. **数字须可复现**：任何对外指标同时标注 commit、配置、语料规模、复现命令；历史数字只留在附录。
3. **限制主动披露**：已知限制集中在 README 一处，主动写比被挖出来更有利；不为了传播效果删掉 `Accepted Limitations`。

## 6. 待决策项

| 编号 | 决策 | 影响 |
|---|---|---|
| D1 | `fail_closed_on_stage_error` 是提到 `run()` 并默认开启，还是保留默认关闭、只改 README 措辞？ | 决定 S0 的实现与误报风险敞口，也是公开审计第一问 |
| D2 | `.workbuddy/memory/` 是移出版本库，还是以 `docs/internal/` + 免责声明保留？ | 决定 S3 的 git 操作范围 |
| D3 | `docs/next-phase-plan.md` 归档进 `docs/archive/`，还是原地保留并重写为"已关闭/已接受/仍开放"表？ | 决定 S6 形态 |
| D4 | A2/A3/A4 三处残留是发布前修，还是统一登记为"已接受限制"？ | 决定发布窗口；倾向登记，避免再度扩张范围 |

## 7. 执行纪律与完成定义

- 一次只做一个编号，完成后停下来报告：编号、改动文件清单、新增/修改的测试、命令结果、未解决风险；**不执行 `git add` / `commit` / `push`**，由用户决定。
- 涉及代码变更的编号（S0 方案 a、S3 的回调重定向、A2/A6 的修复）必须伴随正向/负向/开关关闭/边界四类测试，并同步 `docs/testing.md` 计数与覆盖说明。
- **未经用户明确指示不运行 `cargo test`**；`cargo fmt`/`clippy` 不受此限。CI 全绿的验证以 push 后的 workflow run 为准。
- 提交（若用户要求）使用 Conventional Commits、英文、无 AI 指纹。
- 每个编号的验收以第 4 节 checklist 对应项可勾选为准；不因"写了文档"就标记为完成。

## 8. 证据锚点索引

| 主题 | 位置 |
|---|---|
| 计划状态与历史基线 | `docs/next-phase-plan.md:1-20` |
| 已接受限制 | `docs/architecture.md:935-957`、`docs/api.md:675-687` |
| 权威实测（引擎级） | `models/README.md:34-59` |
| 性能与语料门槛 | `docs/benchmark.md`、`docs/supply-chain.md:163-212` |
| CI 与供应链门禁 | `.github/workflows/ci.yml`、`.github/workflows/fuzz.yml`、`deny.toml` |
| 复现脚本 | `scripts/benchmark.py`、`scripts/evaluate_corpus.py`、`scripts/generate_sbom.py` |
