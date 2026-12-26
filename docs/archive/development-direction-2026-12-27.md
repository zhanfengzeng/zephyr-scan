# ZephyrScan 开发方向建议（2026-12-27）

> **阶段**：开发阶段，暂不开源。私有仓库（匿名 404）是有意的阶段状态，不作为优先级依据。
> **基线**：`main` @ `9f76ac7`（`c2de374` 第二轮修复 + `9f76ac7` R1–R13 修复已落地），工作区干净。
> **性质**：方向性建议，不是问题清单，也不是路线图。问题清单见 `docs/audit-log.md`（合并索引；完整分析在 `docs/archive/`）。
> **方法**：只读核对 + 四轮审计提交的量化对比；**未运行 `cargo test` / `clippy` / `fmt`，未修改任何代码**。

## 0. 结论先行

四轮审计–修复已经跑完：P0–P3、H/M/L、R1–R13 全部落地，测试从 732 涨到 848，clippy 干净，corpus gate 稳定在 89.0% / FP 0。**工程正确性问题不再是主要矛盾。**

真正的问题是**产出结构**：四轮修复共 +9,507 行代码、−4,127 行，而同期新增了 3 份审查文档、4,014 行 docs、99 处行号锚点、31 处提交哈希锚点。每一轮都在修"注释/文档与实现不一致"，每一轮修完又制造新的不一致源。这不是偶发缺陷，是一个**自我再生的结构**：

```
人工审查 → 发现不一致 → 修实现 → 写进文档（含行号/数字）
   ↑                                              ↓
   └────────── 下一轮审查从文档开始核对 ─────────┘
```

审查轮次越多，文档锚点越密，下一轮越容易发现新的"文档与实现不符"。**这个循环的边际收益是负的**——第四轮 R1–R13 里，只有 R1（`async_tasks` arm 缺失）是真正的功能性缺陷，其余 12 条中一半是措辞、注释、行号、排版问题。

所以下面三个方向不是"再修一批问题"，而是**改变这个循环的结构**：

| 方向 | 核心 | 解决什么 |
|---|---|---|
| **A. 口径与锚点自动化** | 让数字与行号引用由工具生成并校验，而不是人写 | 消灭"文档数字打架"这一整类 |
| **B. 不变量属性化** | 把 6 条非谈判不变量变成可执行属性 | 消灭"实现漂移"这一整类，且不依赖审查 |
| **C. 判定可解释性产品化** | 把 verdict 的依据变成可查询的一等公民 | 兑现定位承诺，也是开源后的传播抓手 |

---

## 方向 A — 口径与锚点自动化

### 问题

现在的事实散布在 6 个地方，全靠人手同步：

| 事实 | 重复位置 | 上次打架时间 |
|---|---|---|
| 测试数 | `README.md:243`、`docs/testing.md:73`、提交信息、审查文档 | 第二轮 R4 |
| 检出率/FP | `README.md:237-240`、`docs/supply-chain.md:172`、`models/README.md:38`、`docs/testing.md:95`、提交信息 | 第一轮 M8 |
| 覆盖率 | `README.md:244`、`docs/testing.md:87`、`docs/supply-chain.md:51`、`.github/workflows/ci.yml:324` | 第一轮 M8 |
| 延迟/吞吐 | `README.md:241-242`、`docs/benchmark.md:20`、`scripts/benchmark.py` 注释 | 第一轮 N4 |
| 行号锚点 | `docs/*.md` 共 **99 处** `src/xxx.rs:行号` | 第二轮 R10 |
| 提交哈希锚点 | `docs/*.md` + `README.md` 共 **31 处** | 一直会过期 |

行号锚点是最脆的：任何一次重构就让 99 处引用同时失效，而它们**不会报错**——只是变成误导。`docs/archive/optimization-plan.md` 里 6 处 `src/server/icap.rs:NNN` 引用，在 `7665295` 拆分 `http.rs` 后就已经全部漂移。

### 建议

**A1 — 引入"事实来源"生成器。** 新增 `scripts/facts.py`，从**可执行的产物**中读取事实，生成所有对外文档中的数字段：

- 测试数 ← `cargo test -- --list | count`（或 CI 的 JSON 输出）
- 覆盖率 ← `lcov.info`（CI 已生成）
- 检出率/FP ← `corpus-eval-ci.json`（CI 已生成，字段已在 `evaluate_corpus.py` 的 `result` 中）
- 延迟/吞吐 ← `benchmark-ci.json`（CI 已生成）
- 提交锚点 ← CI 注入的 `$GITHUB_SHA`

生成物是一段 YAML/JSON（如 `docs/facts.json`），文档用占位标记引用，CI 在每次 push 时**重生成并 diff**，不一致即失败。这把"数字打架"从一个需要人发现的问题，变成一个必然失败的 CI 步骤。

**A2 — 废止行号锚点，改用符号锚点。** 99 处 `src/xxx.rs:NNN` 换成两种形式之一：

- 引用**函数/类型名**而非行号（`src/pipeline/mod.rs::run_deep`）——用 `rg` 可精确跳转，重构后仍有效；
- 或引用**测试名**（`tests/test_parser.rs::every_malicious_corpus_sample_blocks`）——测试名是稳定契约。

新增一个轻量 CI 检查（`scripts/check_anchors.py`）：正则扫出所有 `src/*.rs:NNN` 形式的引用并直接判失败。这只需 20 行 Python，但永久杜绝这一类。

**A3 — 合并重复的审查文档。** 现在有 3 份（`optimization-plan.md`、`development-stage-findings.md`、`development-stage-findings-2026-12-27.md`），共 514 行，其中大部分是已修复条目的历史记录。建议：保留一份 `docs/audit-log.md`，用「轮次 / 编号 / 一句话 / 状态」的表格替代每条的完整描述（当前每条 10–20 行），完整分析归档到 `docs/archive/`。这直接把 docs 里"已修复问题"的占比从 ~60% 降到 ~10%。

**收益**：第四轮 R4（数字打架）、R5（条目插坏）、R10（文档自相矛盾）三条问题全部消失，且是**结构性消失**——不需要人记得同步。

---

## 方向 B — 不变量属性化

### 问题

`AGENTS.md` 定义了 6 条 Non-Negotiable Invariants，但它们目前只由**离散示例测试**守护。这意味着：

- 每次实现变更都可能悄悄改变某条不变量的边界语义，示例测试不覆盖新边界；
- 审查只能靠人读代码推演（第二轮 R1 那类"match arm 缺失"就是这样漏掉的）；
- 当前 **0 个属性测试**（`proptest`/`quickcheck` 不在依赖树，`cargo-mutants` 未安装）。

配置层尤其危险：`Settings` 有 **19 个顶层 section、171 个字段**（`ScanConfig` 独占 65 个），而 reload 语义由 4 张手工维护的表描述（`RESTART_REQUIRED` 23 项、`RESTART_REASONS`、`RELOADABLE_SECTIONS` 12 项、`FIELD_RELOADABLE` 3 项）。每加一个配置字段，都要手工判断它属于哪张表——**第二轮 R1（`async_tasks` 加进了表但漏了 match arm）正是这个设计的必然产物**。

### 建议

**B1 — 为 6 条不变量各写一组属性测试**（引入 `proptest` 作为 dev-dependency）：

| 不变量 | 属性表述（示例） |
|---|---|
| Fail-closed | 任意 findings 集合 × 任意阈值 ⟹ 若含 stage-error 则 verdict == Error |
| 无载荷字节入日志 | 任意 payload ⟹ 日志输出不含 payload 子串（属性化后可用任意二进制，比固定样本强得多） |
| 解析器非验证 | 任意含外部实体/远程 schema 的文档 ⟹ 无网络访问、无实体解析 |
| 资源上限 | 任意嵌套/超大输入 ⟹ 节点数 ≤ MAX_NODES、深度 ≤ MAX_DEPTH |
| 传输安全 fail-closed | 任意证书配置 ⟹ 加载失败 ⟹ 进程不启动（无明文回退） |
| 配置热更不半应用 | 任意 current/candidate 对 ⟹ merge 后要么完全生效、要么完全不变，**永不部分** |

最后一条最有价值：`merge()` 的部分应用 bug 是三轮审计里反复出现的类别（第一轮 D13、第二轮 H3 第三轮 R11）。属性化后，它不再依赖人记得检查。

**B2 — 用反射替代手工同步表。** `reload.rs` 的 4 张表应改为**从 `Settings` 结构自动派生**：

- `serde_json::to_value(&settings)` 已经能把 171 个字段展开成路径（现有 `diff_excluding` 就是这么做的）；
- 因此"哪些字段可热更 / 需重启"可以由**一张按 section 的元数据表 + 自动路径展开**生成，而不是手写字段名；
- 更彻底的做法：在每个配置字段上用属性标注（`#[cfg(reload(live))]` / `#[cfg(reload(frozen, reason = "..."))]`），由宏生成 `RESTART_REQUIRED`、`RELOADABLE_SECTIONS` 与 `merge` 的冻结逻辑——**新增字段忘记登记就编译不过**。

这直接消灭 R1 这类缺陷的**发生机制**，而不只是修掉这一次。

**B3 — 引入 `cargo-mutants`（可选，视 CI 时长）。** 对 `verdict.rs`、`reload.rs`、`pipeline/mod.rs` 这三个"逻辑密集但分支有限"的模块做变异测试，直接回答"这套测试到底测到了没有"。第二轮 R2（测试靠真实外网请求失败才绿）与 R1（空断言）都是变异测试会立刻抓到的模式。

**收益**：第二轮 R1、R6、R11，第一轮 E1/D13 类缺陷的**整类**消失。

---

## 方向 C — 判定可解释性产品化

### 问题

项目自己的定位结论是：**核心差异化指标是漏扫透明化率 / 策略可解释性，不是检出率**（`MEMORY.md`）。但代码现状是：

- `grep -rn 'transparen|explain|miss_rate|coverage_of' src/` —— **零命中**（除一个无关的 `Error::transparent`）；
- `/api/v1/status` 只暴露开关与计数（`rules_enabled`、`ai_model_loaded`、`config_reloads_applied` 等 25 个字段），**不暴露"这台引擎能看什么、看不了什么"**；
- CDR 的 decline 原因（`unsupported_type`/`too_large`/`malformed`/`limit_exceeded`）在 `openapi.rs:163` 有枚举，但那是**单次扫描的结果**，不是**引擎能力的声明**；
- 语料评估脚本已经算出"漏掉了哪些 family、哪些样本"（`evaluate_corpus.py:251` 的 `missed` 列表），但这个信息**只存在于评估报告里，不在运行时**。

也就是说：项目一直承诺"可审计的判定编排"，但**审计所需的三个数据面都没建**。

### 建议

**C1 — 能力声明端点。** 新增 `GET /api/v1/capabilities`，返回机器可读的能力清单：

```json
{
  "formats": { "xml": "structured", "hl7": "structured", "json": "structured",
               "pe": "heuristic", "pdf": "heuristic", "zip": "unpack",
               "rar": "reject", "cab": "reject", "lnk": "reject" },
  "stages": { "cdr": "available", "llm": "disabled_by_default", "sandbox": "disabled_by_default" },
  "limits": { "max_body_bytes": 134217728, "max_nodes": 200000, "max_depth": 128 },
  "egress": { "llm": "opt_in", "sandbox": "opt_in", "siem": "configured_endpoints_only" }
}
```

这份声明可以直接由 `binary.rs` 的格式识别表与各模块的 `enabled` 开关生成，**不是手写的第二套真相**。它把"我扫不了 RAR"从 README 的一段话变成运维可查询的事实。

**C2 — 判定依据字段。** `ScanReport` 增加 `explain` 段：每个 verdict 附带**触发它的 finding 链**（engine、rule_id、severity、weight、去重前后的计数）、**未触发的层**（哪些层扫了但没命中，哪些层没跑及原因）、**最终动作的判定路径**（异常前缀豁免了什么 → 融合得分如何 → 映射到哪个 action）。`verdict.rs` 已有 `seen: HashSet<(Engine, String)>` 去重与权重表，改造是局部的。

**C3 — 漏扫透明化指标。** 在语料门禁里把"漏扫率"作为一等公民而非副产品：`evaluate_corpus.py` 已经知道每个 family 的 missed 列表，把它变成显式的 **miss transparency rate**（声明可检测但漏检的 family 数 / 总 family 数），并与检出率并列进 CI 门禁。这样"漏扫透明化"从口号变成 CI 里的一个数字。

**收益**：这一条同时解决三件事——兑现已有定位结论、给第四轮 R7/R9 那种"看不清引擎行为"的问题提供运行时答案、以及在开源后成为**唯一能讲的差异化故事**（"别的工具告诉你扫了什么，我告诉你你没扫到什么"）。

---

## 落地顺序建议

```
C1（能力声明）──► A1+A2（事实生成 + 锚点禁行）──► B1（不变量属性）──► B2（配置元数据化）
   低成本、立刻可做              中等、纯收益              中等、需引依赖            大、需改配置层
   兑现定位                     消灭口径类缺陷             消灭实现漂移类             消灭登记遗漏类
```

理由：C1 最小且直接兑现定位，可以独立完成并立刻产生可展示的产物；A 系列是纯收益无风险；B1 引入 `proptest` 需要评估 CI 时长；B2 是对配置层的结构性改造，应放在前四项的回归基线稳定之后。

## 明确不建议

1. **不要继续按"审查轮次"推进。** 四轮已把工程正确性推到边际收益递减点；第五轮大概率产出 10+ 条措辞级问题。继续这个循环是把时间投在负收益上。
2. **不要再写新的计划/审查文档。** 现有 3 份审查文档已足够，A3 的做法是合并归档，不是新增。
3. **不要在开发期做发布期动作**（转 public、徽章、Topics、文章分发、release evidence）——仍属暂缓项。
4. **不要为"覆盖率数字"本身努力。** 75% floor 已足够；覆盖率提升不应成为目标属性（当前 848 个示例测试已足够暴露真实缺陷，属性测试比多写示例测试便宜得多）。
5. **不要引入 OpenTelemetry / 重写传输层 / ICAPS**——与既定取舍和 deny.toml 依赖面冲突，维持 Accepted Limitations 原判。

## 一句话

工程正确性已经到位；接下来该做的不是继续修 bug，而是**把"人写的东西"（数字、锚点、不变量、配置登记、能力声明）交给工具生成和校验**，同时把项目已经承诺却还没建的"可解释判定"补上——前者让缺陷不再复发，后者才是这个项目对外唯一值得讲的东西。
