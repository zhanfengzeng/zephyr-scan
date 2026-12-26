# ZephyrScan 发布后工作任务清单

> **目标函数**：开源 + 提升个人知名度。成功标准是可复述性、可验证性、经得起审计、证据可达、治理完整；不以 star 数或部署量为 KPI（题材天花板低，GitHub topic `icap` 仅 29 个仓库）。
> **分析基线**：`main` @ `ae47099`，tag `v0.1.0`；行号基于该快照。本轮为只读代码与文档审查，**未运行 `cargo test` / `clippy` / `fmt`，未修改代码**。
> **与前序文档的关系**：`docs/release-plan.md` 的 S0、S2–S7 已由 7 次提交执行，本文是其接续，覆盖"发布之后做什么"。S1 未执行，见 N1。`docs/archive/` 已存放两份历史计划，本文不再重复其路线图结构。

## 0. 结论先行

发布计划把"发布前的工程与治理"做完了：治理文件、CI 门禁、`Cargo.toml` 定位、Known limitations、真实 demo、数字表、release workflow、CHANGELOG、v0.1.0 tag 均已落地，工作区干净，`.workbuddy/memory/` 已移出版本库。

但 **S1（转 public）从未执行**：匿名访问 `github.com/zhanfengzeng/zephyr-scan` 仍返回 404（私有仓库），徽章、签名仓库链接、release 链接、`docs/deployment.md:358` 的 clone 命令全部失效。**这 7 个提交对外可见度为零。** 同时 `.github/workflows/release.yml:55` 用了脚本不支持的参数，release workflow 必然失败。

瓶颈已从"能不能开源"转移到"开源后有没有人看见"：**先让已有工作可见，再产出以观点开头的叙事内容，最后才谈功能演进。**

## 1. 执行状态核对（声明 vs 实际）

| 编号 | 提交 | 判定 | 事实 |
|---|---|---|---|
| S0 | `c48a17f` | 打折 | fail-closed 默认 `true`（`src/config/mod.rs:514`），升级在 `run_budgeted`（`src/pipeline/mod.rs:258-286`）与 `run_deep` 尾部，各调用路径确实覆盖；但 `STAGE_ERROR_RULES` 补到 16 项仍漏 `sandbox.submit_error`、`parser.failed`，四类测试只测谓词不测端到端 verdict，`exception_rule_prefixes` 无法豁免升级 |
| S1 | — | **未做** | 主仓库、`/releases`、`/actions`、CI 徽章、签名仓库匿名访问全部 404 |
| S2 | `9250018` | 打折 | `Dockerfile:29-32` 已修、`ci.yml:57` 已用 `sbom-${{ matrix.os }}`、真实样本与 loopback 绑定已改；但容器内绑 127.0.0.1 使 compose 端口映射不可达，Quick Start 示例输出与真实响应不符 |
| S3 | `886be7d` | 完成（轻微打折） | 4 个治理文件齐备，`git ls-files .workbuddy` 为空；披露渠道不具体，PR 模板只列 4/6 不变量，`zephyr-scan-project-brief.md` 仍入库 |
| S4 | `f96e919` | 打折（最明显） | README 已建 Measured Results 表、`deny.toml` 文案已改；但数字仍多处冲突（见 N4） |
| S5 | `cc60357` | 打折 | `Cargo.toml:6,10`、`src/lib.rs:1-6` 与 README 定位一致，Known limitations 5 条已加；无静态 SVG/PNG 图，demo 输出与 README 冲突，Accepted Limitations 只 3 条 |
| S6 | `69addaf` | 打折 | 旧计划已归档、A2 与 A4 的 IOC/model_dist 已修；提交信息宣称的 README 配置树、`AGENTS.md:16` sqlx 0.9、`cdr_enabled` 三处未落地，CDR budget 未修也未登记 |
| S7 | `ae47099` | 打折 | `release.yml` tag 触发、5 个资产、`retention-days: 90`、CHANGELOG、annotated tag、README evidence 段齐备；但 `:55` 参数错误导致 workflow 必挂，链接 404，技术文章未做 |

### 1.1 新发现的硬阻断

1. `.github/workflows/release.yml:55` 写 `--json corpus-eval-release.json`，而 `scripts/evaluate_corpus.py:300` 只定义 `--json-out`；argparse 非零退出，Release 永不创建。
2. `docker-compose.yml:10-11` 把宿主端口映射到容器，但 S2 后容器内监听 `127.0.0.1`；`Dockerfile:40` 的 HEALTHCHECK 走 loopback 反而报 healthy，问题被掩盖。
3. `README.md:154-162` 的 Quick Start 输出是 `verdict: malicious`，真实样本被 `src/pipeline/precheck.rs:193` 的 DTD 检查拒绝后返回 `verdict: error` + `action: block`（与 `docs/demo.md:33-44` 一致）。
4. `README.md:138-139` 让新人复制 19 个 `.toml.example`，但 `conf/zephyrscan.toml.example:79` 的 `include = []` 使它们一个都不加载。

### 1.2 发布首周会被挑出的口径问题

- 测试数 675（`README.md:219`）/ 678（`docs/testing.md:73`）/ 729（同文件 `:86-87`）；覆盖率 77.07% vs `ci.yml:179` 的 78.27%。
- 10 MB 延迟 186.9 ms（README）/ 178.5 ms（`docs/benchmark.md:20`，且该文件 `:11` 明写 AI 层禁用）/ ~189 ms（`docs/supply-chain.md:197`）；吞吐 2,274 / 2,460 / 2,411；`scripts/benchmark.py:69,73` 注释仍是 94 ms / 2820。
- 默认栈检出/FP：88.0%(264/300) / ≤0.1% vs `models/README.md:38` 的 87.7%(263/300) / 0.00% vs `docs/supply-chain.md:172` 的 0.11%(1/900)。
- `README.md:230-232` 称 O(n²) 早判修复"written up in docs/benchmark.md"，但 S4 重写后该文件已无此内容（悬空引用）。
- `docs/architecture.md:383-384` 称影子模式"never blocks"，与 `src/pipeline/mod.rs:278-286` 的阶段错误仍阻断矛盾；`:140` 称 `ai.inference_timeout` "degrades rather than blocks"，同样被 S0 后的默认行为推翻。
- `conf/scan.toml.example:386` 的 `ai_threshold = 0.5` 与 `models/zephyrscan-v1-metrics.json:7` 的 0.05 冲突——按默认配置装模型，行为与公布的 99.7% 不同。
- `docs/release-plan.md` 自身仍是含"目标函数"、未勾选 checklist 与 D1–D4 待决策的执行前文档；`zephyr-scan-project-brief.md:3,26,29` 仍是 AI-agent 简报且写"no PE/ELF binary malware detection"（与现状相反）。

## 2. 新工作任务（按收益排序；一次只做一个编号）

### P0 — 发布前必做，不做则后续全部无效

#### N1 — 转 public 并验证全链路链接
- **问题**：S1 未执行；`README.md:10,256,317`、`docs/deployment.md:358` 的指向全部 404。
- **动作**：主仓库与 `zephyr-scan-signatures` 转 public，`git push origin v0.1.0`；逐条 curl 验证主页、`/actions`、`/releases`、CI 徽章、签名仓库、clone 命令、README evidence 段。
- **验收**：匿名访问全部 200，徽章正常渲染，签名仓库的 5,988 规则 / 758 文件 / 3,076 hash 可验证。
- **优先级**：P0，零代码量、收益上限最高。

#### N2 — 修 release workflow 并实跑一次带证据的 Release
- **问题**：`release.yml:55` 参数错误；`CHANGELOG.md:9` 写 "First public release" 但仓库私有；`README.md:317` 用相对弱链接。
- **动作**：`--json` → `--json-out`；改绝对 release 链接；用 `workflow_dispatch` 或新 tag 实跑一次，确认 5 个资产（`benchmark-release.md`、`corpus-eval-release.*`、`sbom.cdx.json` 等）挂上 Release。
- **验收**：README 的 "Latest CI evidence" 指向一份带日期、可下载、可复现的报告。
- **产物**：知名度目标下"证据可达"的唯一载体，也是技术文章最有力的引用源。

#### N3 — 打通"首屏 30 秒可复现"
- **问题**：Docker 组合不可达、Quick Start 输出错误、`include` 语义未说明（见 1.1）。
- **动作**：compose 用 `ZEPHYR_SERVER__HTTP_ADDR=0.0.0.0:8080` / `ZEPHYR_SERVER__ICAP_ADDR=0.0.0.0:1344` 覆盖容器内监听（宿主侧仍绑 127.0.0.1）；README 与 `docs/api.md:132-146` 的示例统一为 `docs/demo.md` 的真实响应；明写 `include` 需手工启用、内置规则可兜底。
- **验收**：全新 clone 照抄命令得到 README 展示的结果；`docker compose up -d` 后 `/health` 可达。

#### N4 — 发布首周口径与内部痕迹收敛
- **动作**：以 README Measured Results 表为唯一当前值，其余文档改为引用，历史值移入附录；`ci.yml:179`、`scripts/benchmark.py:69,73`、`docs/testing.md`、`docs/supply-chain.md` 一并纳入扫描；补 `docs/benchmark.md` 的 O(n²) 写up；修 `docs/architecture.md:140,383-384` 为条件式表述；把 README 5 条限制、`SECURITY.md` 4 条与 A4 剩余并入 `docs/architecture.md#accepted-limitations`；补 README 配置树 2 项、`AGENTS.md:16` sqlx 0.9、status 示例 `cdr_enabled`；**归档 `docs/release-plan.md` 并加 ARCHIVED 头**，`zephyr-scan-project-brief.md` 迁出或改写为历史定位；解释 `ai_threshold` 0.5/0.05。
- **验收**：全库同一指标一个值，每个值有 commit/配置/语料规模/复现命令；对外文档无"待决策""当前主要矛盾"式过期表述，无内部笔记与 AI-agent 简报。
- **纪律**：这是防守性最强的一项。「宣传即契约」是 `docs/release-plan.md` 自己定的纪律，首周被挑出数字打架会抵消所有传播。

### P1 — 知名度真正启动（新阶段主战场）

#### N5 — 三篇技术文章 + 静态图
| # | 反直觉论点 | 可用数字与锚点 |
|---|---|---|
| ① | 流式早判的 O(n²) 回归：为"更早判定"而每窗口重扫增长缓冲区，单块基准测不出来，只有 chunked 上传才付税 | 10 MiB p50 **1905 → 187 ms**（约 10.2×）；`src/server/http.rs:1217-1218`、`README.md:228-232`、回归测试 `http.rs:1884-1899`；`early_attempted` 单次尝试、cap 1 MiB / window 64 KiB（`src/config/mod.rs:518,530`） |
| ② | 判定编排比检出率重要：网关位置的误报是合法临床消息被拦截，所以 FP floor 是 0 | `docs/supply-chain.md:124-130` 原文；7/7 恶意、0/4 clean 钉死规模；权重 0.1/0.4/1.0、block 0.8（`docs/architecture.md:344-384`）；精确门槛 vs 量级门槛（10 MB p99 ≤2000 ms、吞吐 ≥200）；88.0%→99.7% 的代价；Wilson 95% 区间 |
| ③ | 规则/模型签名分发的三条性质：SHA-256 只证明文件与旁边 manifest 一致，攻击者改得了规则就改得了 manifest | 三性质表与 7 步验证顺序（`docs/architecture.md:209-229`）；`zephyrscan-model-v1` 域分隔、8 深回滚；5,988 规则 / 758 文件 / 3,076 hash 的计数命令；"Rule distribution has no API endpoint"（`README.md:187-190`） |

- **动作**：新建 `docs/engineering/*.md`，每篇含一个反直觉论点、可引用行号、可复现命令与一张图；产出静态 SVG 架构图/时序图；补上 README 悬空的 Performance History 写up。
- **验收/产物**：可独立转发的博客 + 5 分钟讲稿片段 + 静态图；三篇分别覆盖工程细节、系统设计观点、威胁模型。

#### N6 — 可见性与社区入口
- **动作**：补 release / Codecov / fuzz 徽章（只加真实存在的）；落地 repo description 与 Topics（文案取 `Cargo.toml:6,10` 与 README tagline）；新增 1–2 个 `examples/*.rs`（可从 `fuzz/fuzz_targets/scan_payload.rs:30-49` 提炼）；`Cargo.toml` 加 `exclude`/`include` 与 `[package.metadata.docs.rs]`，避免 `.skills/` 38 个第三方文件被打进 crate；`CONTRIBUTING.md` 加 "Where to start" 与 4 类可认领任务，新增 `.github/ISSUE_TEMPLATE/config.yml` 与 `good first issue` / `help wanted` 标签；签名仓库贡献文档的路径与实际目录对齐。
- **验收**：别人 30 秒内看懂并跑通；存在一批可一人一小时完成的真实 issue。
- **注意**：先净化打包内容，再谈 crates.io；不要为凑徽章加空链接。

#### N7 — 证据加固（三个小而可展示的技术任务）
| 子项 | 缺口 | 产物 |
|---|---|---|
| L2 评估门禁 | `scripts/evaluate_corpus.py` docstring 承诺"AI 启用时 ≥85%"但 `GATE` 无此项；99.7% 只是本地数字 | CI/release 增加装模型的评估路径，产出 `corpus-eval-model.md`；no-model 88.0% vs model 99.7% 的 CI 对照矩阵（含 Wilson CI） |
| 7z fuzz | `fuzz/fuzz_targets/unpack_archives.rs:4` 声称覆盖 7z，`:17-37` 只调 zip/tar/gzip | 第四分支或独立 target，crash 落 `tests/test_robustness.rs` |
| feedback 闭环 | `src/pipeline/feedback.rs` 仍只有 1000 条环形缓冲/DB 表；`docs/api.md:10-12` 称其为 "input side of the loop" | FP 标签 → `exception_rule_prefixes` 候选或 hard-negative 语料输入的导出脚本；可录屏的闭环 demo，且不把载荷字节写进产物 |

### P2 — 可选（须先更新限制清单）

- **N8a CDR 动作阶梯**：`src/pipeline/cdr.rs` 仍只有 `Sanitized`/`Declined`；新增一档中间态（convert-to-text 或 quarantine 摘要），强制再扫描门禁不得弱化，补四类测试，同步 `docs/architecture.md:946-953`。
- **N8b PDF 对象图 PoC**：在 `pdf_max_decompressed_bytes = 16 MiB` 预算内做受限 xref/对象流 PoC，构造藏在压缩对象流中的 JS 样本，用现有 corpus gate 口径给 before/after 检出率与误报对照；若结论是否定，把数据与理由写进 Accepted Limitations。

## 3. 执行顺序与依赖

```
N1 ──→ N2 ──→ N3 ──→ N4 ──→ N5 ──→ N6 ──→ N7 ──→ N8(可选)
 │      │      │      │
 └ 可见度 └ 证据可达 └ 首屏可复现 └ 口径/痕迹（N5 之前必须完成）
```

N1、N2 是零代码量、收益上限最高的两步；N4 必须在 N5（对外叙事）之前完成，否则文章里的数字会被自己仓库的其他文档推翻。N5 之后每篇带行号、带数字、带复现命令的文章，对目标函数的回报都高于再补一个检测功能。

## 4. 明确不建议做

1. **不要重写 git 历史**：`v0.1.0` 与 `origin/main` 已指向 `ae47099`，README 与 release 资产的证据锚点都挂在这条历史上；用 N4 的"当前树清理 + 坦诚说明"替代。
2. **不要立刻做 ICAPS / 出站 mTLS / OpenTelemetry**：ICAPS 已作为 Accepted Limitation 记录，OTel 会冲击 `deny.toml` allow 清单与 5 个 CI job；与"小而可展示"不合。
3. **不要把合成语料包装成实战检出率，也不要做无对照的竞品对比**：`README.md:222-226`、`models/README.md:49-55` 已明确 "synthetic… not field performance"。
4. **不要用 star 数/部署量做 KPI**，不买 star、刷 issue、发求 star 帖；可信度是唯一资产。
5. **不要再写新的"二期路线图/发布计划"文档**：`docs/archive/` 已有两份历史计划，`docs/architecture.md:920-928` 的 Roadmap 仍是 Phase 1–4.5；新任务用 issue 承载。
6. **不要删掉 Accepted Limitations / `SECURITY.md` 的已知风险来"显得更强"**；N8 若改变取舍，必须同步更新限制而不是静默删。
7. **不要粗暴删除 `.skills/`**：`AGENTS.md`、`.skills/README.md` 与 `.agents/.claude/.cursor/skills` 指针互相引用，需归档/迁出 + 引用收敛 + 打包排除一起做。

## 5. 完成定义与执行纪律

- 一次只做一个编号，完成后停下来报告：编号、改动文件清单、新增/修改的测试、命令结果、未解决风险；**不执行 `git add` / `commit` / `push`**，由用户决定。
- 涉及代码变更的编号（N2 参数、N3 的 compose/示例、N7 三个子项、N8）必须伴随正向/负向/开关关闭/边界四类测试，并同步 `docs/testing.md` 计数与覆盖说明。
- **未经用户明确指示不运行 `cargo test`**；`cargo fmt`/`clippy` 不受此限。CI 全绿以 push 后的 workflow run 为准。
- 提交（若用户要求）使用 Conventional Commits、英文、无 AI 指纹。
- 沿用 `AGENTS.md` 六条不变量；数字改动遵守"一个指标一个值，标注 commit/配置/语料/复现命令"。

## 6. 证据锚点索引

| 主题 | 位置 |
|---|---|
| 已执行发布计划（待归档） | `docs/release-plan.md` |
| 历史计划 | `docs/archive/next-phase-plan-2026-12.md`、`docs/archive/engine-modernization-plan-2026-12.md` |
| 已接受限制 | `docs/architecture.md:935-958`、`README.md:234-252`、`SECURITY.md:44-60` |
| 权威实测 | `README.md:204-226`、`models/README.md:34-59`、`docs/supply-chain.md:114-130,163-212` |
| 真实演示 | `docs/demo.md` |
| CI / release / fuzz | `.github/workflows/ci.yml`、`.github/workflows/release.yml`、`.github/workflows/fuzz.yml` |
| 复现脚本 | `scripts/benchmark.py`、`scripts/evaluate_corpus.py`、`scripts/build_dataset.py`、`scripts/generate_sbom.py` |
