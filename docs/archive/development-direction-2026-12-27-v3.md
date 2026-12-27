# ZephyrScan 开发方向建议 · 第三轮（D1–D5 之后）

> **阶段**：开发阶段，暂不开源。私有仓库（匿名 404）是有意的阶段状态，不作为优先级依据。
> **基线**：`main` @ `5192a0c`（D1–D5 五个方向已落地为 `ff2d701` / `abfa915` / `33db685` / `1ecd173` / `9660231`）。工作区干净。
> **性质**：方向性建议，不是问题清单，也不是路线图。问题清单见 `docs/audit-log.md`（合并索引；完整分析在 `docs/archive/`）。
> **方法**：只读核对五个提交的 diff + 源码阅读 + 签名库目录清点 + 门禁阈值重算；**未运行 `cargo test` / `clippy` / `fmt`，未修改任何代码**。
> **前两轮**：第一轮（方向 A/B/C）已全部落地（`9c06a99`、`604a44c`、`a2b494f`）；第二轮（方向 一–四）已落地 D1–D5（`ff2d701`…`9660231`）。本轮不重复这两轮的内容。

## 0. 结论先行

**先给 D1–D5 的实现一个公正评价：质量高于预期，不是"照着建议抄一遍"。** 逐条核对过：

- **D2** 的 NFKC 视图不是只喂 YARA——`src/pipeline/decode.rs::scan_views` 对每个解码视图重跑 rules / IOC / **parser + heuristic** / **L2 推理**（`decode.rs` 的 O2 段），所以归一化后的视图能被结构层判定，不只是签名层。纯 ASCII 走 fast bail，不产生视图，绝大多数载荷零成本。
- **D3** 的变异器是确定性的五类变异（unicode / case / whitespace / comment / padding），真进了 CI（`.github/workflows/ci.yml` 的 "Adversarial mutation gate (D3)" 步骤），且 `GATE_MUTATED` 保留 C3 的盲族规则不变——盲族在变异语料上照样失败。
- **D5** 的家族表带**层启用检查**（`src/pipeline/coverage.rs::coverage_signals` 的 `layer_enabled`），关掉某一层会让覆盖向量可见地收缩——这正是"负信息"的正确形态。
- **D4** 的归因在同一个锁下取快照，避免了并发竞态。

**但五个方向各自成立，它们之间的数据流没有接通。** 本轮的核心判断是：

> **D1–D5 造出了五块能力，但没有一条链把它们串起来。** 来源没有贯穿到归因与信誉、覆盖度没有沉淀成趋势、observe 没有真正的晋级路径、覆盖度不进 SIEM 与报告库。这不是"再补几个功能"，而是**把已有能力接成一条链**。

同时有**一处落在信任边界上的高危缺陷**（不是风格问题）：

> **D1 的 provenance 靠文本解析规则源码来提取标识符（`src/pipeline/rules.rs::collect_rule_identifiers`），解析失败或未覆盖的形态会落入"未标注 → 默认 Curated"。** 而未标注 = 最高信任档 = 绕过 observe 模式 = 社区规则的 `severity = "critical"` 可以直接阻断流量。这条链在 `src/pipeline/rules.rs::RuleEngine::scan` 里是闭合的：**攻击者只要让规则标识符不被文本解析器识别，就获得策展规则的信任。**

**四个新方向**：

| 方向 | 解决什么 | 类型 |
|---|---|---|
| **一 · 来源成为一等公民** | provenance 提取的信任漏洞、晋级机制缺失、归因无法按 tier 拆分、observe 语义靠间接实现 | **地基**，必须先做 |
| **二 · 覆盖度可查询** | D5 承诺的"跨时间趋势"没有数据源；家族表硬编码且丢弃格式参数 | 兑现定位 |
| **三 · 变异探测内建** | 从"被动扫描"到"主动探测攻击面" | 差异化，无对标 |
| **四 · 规则信誉档案** | 规则数量贬值时代占住"可信检测" | 战略占位 |

另有**两个已提出但尚未落地的大方向**（第二轮方向三、四），本轮给出了更具体的设计入口，放在文末"延续项"。

---

## 方向一 — 来源成为一等公民：把信任边界从注释移到代码

### 问题 1.1（高危）provenance 提取是文本解析，而信任默认值是最高档

`src/pipeline/rules.rs::collect_rule_identifiers` 通过逐行文本解析提取 YARA 规则标识符：

```rust
let rest = line
    .strip_prefix("private rule ")
    .or_else(|| line.strip_prefix("rule "))
    .map(str::trim_start);
```

它只认两种形态：`rule NAME {` 与 `private rule NAME {`。但 YARA 的声明语法更宽：

- `private global rule NAME : TAG {` —— **修饰符顺序可变**，真实语料里已存在：`zephyr-scan-signatures/yara/imported/apt_hatman.yar:13` 有 `private global rule hatman_filesize : hatman {`；
- 缩进声明 —— `src/pipeline/rules.rs` 的解析器先 `trim()`，所以缩进没问题，但**修饰符顺序**它处理不了；
- 规则名可含 `-`（解析器允许），这不构成问题。

**漏标的后果是链式的**：

```
规则源码形态未被文本解析覆盖
  → collect_rule_identifiers 未收集该 id
  → provenance map 中无此 id
  → src/pipeline/rules.rs::RuleEngine::scan 的
    `self.provenance.get(id) == Some(&RuleProvenance::Imported)` 为 false
  → observe 模式不生效，severity 保持 Critical
  → src/pipeline/verdict.rs::fuse 的「任一 Critical → Verdict::Malicious, score 1.0」
  → 社区规则作者的 meta.severity = "critical" 直接阻断流量
```

而 `src/pipeline/rules.rs` 的字段文档明确写着这个默认值是**故意**的：

> A rule not present here defaults to `Curated` (the strict whole-set compile path never labels, and curated is the highest-trust default for unlabelled sets installed by operators we cannot distinguish here).

**问题在于这个"无法区分"的处境现在可以区分了**——D1 已经引入了 tier 概念，却把它建在一个不可靠的提取器上。**默认值应该是最低信任档，不是最高信任档。** 在一个安全组件里，"认不出来"应当意味着"不信任"，这是 fail-closed 原则在信任分级上的直接推论。

**当前语料的实际影响面小**（`grep` 全量 `imported/` 只有 1 个文件含 `global rule` 形态），但这不构成"可以不修"的理由——**这是攻击面，不是 bug 报告**。攻击者能主动构造 `private global rule` 形态的规则文件来获取策展级信任。签名库的 `imported/` 目录是公开的社区规则集，写一条这样的规则不需要任何特殊权限。

**更根本的问题：文本解析器本来就不该是信任判定的依据。** `yara_x::Compiler` 已经知道每条编译后的规则的标识符——`RuleEngine::from_curated_plus_imported` 里 `let rules = compiler.build(); let rule_count = rules.iter().count();` 已经在遍历编译结果。**编译器知道真实标识符，代码却去猜源码文本。**

### 问题 1.2 晋级机制不存在，且引用了一个不存在的配置项

D1 的注释两处承诺晋级路径：

- `src/pipeline/rules.rs` 的 `RuleProvenance::Imported` 文档："Findings from this tier do not BLOCK by default (see `imported_rules_observe`) — they are recorded as monitor-only **until the operator promotes them**"；
- `src/pipeline/rules.rs::RuleEngine::scan` 内的注释："capped at Warn) **until the operator promotes the tier**"。

全仓搜索的结果：

- `imported_rules_observe` —— **只出现在这一行注释里**，`src/config/mod.rs` 中**没有这个配置项**，`conf/scan.toml.example` 里也没有；
- `promote` —— 全仓**零实现**，没有任何 API、命令或配置能让社区规则脱离 observe 状态。

**当前的实际语义是：社区规则永远处于 observe 模式，无法晋级。** 这可能是刻意的保守设计（但注释说 "until"，语义相反），也可能是未完成的实现。无论哪种，**注释与行为不符本身就是缺陷**——而这个项目刚做完 A2（锚点自动化）来消灭"注释与实现不一致"这一整类问题。

### 问题 1.3 四档设计只有两档真正工作

`RuleProvenance` 定义了四个档位：

| 档位 | 语义 | 赋值情况 |
|---|---|---|
| `Curated` | 策展集 | ✅ `from_curated_plus_imported` 赋值 |
| `Imported` | 社区库 | ✅ `from_curated_plus_imported` 赋值 |
| `Distributed` | 签名分发 bundle | ❌ **从未赋值**（全仓仅 `as_str` 匹配臂引用） |
| `Local` | 运营方自建 | ❌ **从未赋值**（全仓仅 `as_str` 匹配臂引用） |

`RuleEngine::from_file_list`（**签名分发路径**，`src/pipeline/rule_dist.rs::sync_from_dir` 用的就是它）**完全不设 provenance**，构造时 `by_tier: HashMap::new()`、`provenance` 为空。

**后果**：签名分发的规则——恰恰是**唯一经过 HMAC 签名 + 序列水位 + 原子换三重验证**的规则——被标成了 `Curated`。于是：

- `/api/v1/status` 的 `rules_tiers` 永远看不到 `distributed` 档；
- 一份来自**未签名** `imported/` 目录的规则，与一份来自**已签名** bundle 的规则，在审计链上是同一档；
- **"签名分发"这个项目做得最好的信任机制，在 provenance 视图里完全不可见。**

这不是一个小疏漏——它让 D1 最核心的叙事（按信任档分级）在一个关键档位上失效。

### 问题 1.4 observe 模式靠 severity 降级间接实现，与承诺的语义不一致

`src/pipeline/rules.rs::RuleEngine::scan` 的 observe 实现是把 imported 规则的 `Critical` 降为 `Warn`。这在 `src/pipeline/verdict.rs::fuse` 的概率 OR 融合下有一个可计算的后果：

```
score = 1 − Π(1 − wᵢ)，w(info)=0.1，w(warn)=0.4，w(critical)=1.0
block_threshold = 0.8
```

| 证据组合 | 融合得分 | 结果 |
|---|---|---|
| 1 条 imported（原 Critical，降为 Warn） | 0.400 | Suspicious |
| 1 条 imported + 1 条 Warn | 0.640 | Suspicious |
| 1 条 imported + 2 条 Warn | 0.784 | Suspicious |
| **1 条 imported + 3 条 Warn** | **0.870** | **Malicious（阻断）** |

所以 observe 模式下的社区规则**仍然能参与阻断**，只要同一次扫描里有另外 3 条 Warn 级证据。两种表述都出现在代码里：

- D1 的 commit message："cannot block traffic **on its own word**" —— 准确；
- `src/pipeline/rules.rs` 的代码注释："community rules **RECORD, they do not BLOCK**" —— 不准确。

**这个差别是运营安全的关键**：如果运营方看到"社区规则只记录不阻断"的注释，就不会意识到社区规则命中会推高整体分数、与其他证据叠加后导致阻断。**observe 的语义应该是一个显式的融合契约**（例如 imported 证据不计入 block 阈值的合成，或对含 imported 证据的融合结果设独立上限），而不是通过 severity 降级间接实现。

### 问题 1.5 归因无法按信任档拆分

`src/pipeline/feedback.rs::attribution` 按 `Engine` 聚合 FP/FN 计数。但 `src/pipeline/mod.rs::Engine` 只有 `Rule` 一个规则相关变体，**不区分来源**。

更根本的是，`src/pipeline/feedback.rs::FeedbackRecord` 的字段是 `engine: Option<Engine>`——**不记录 `rule_id`**。所以即使想按 tier 或按具体规则归因，**原始数据里也没有**。

D4 的注释写着"which rule — **and which trust tier** — is generating the false positives. Feeds D1's provenance story"，但实现只做到 engine 级。**D1 想建立的信誉分拿不到输入。**

### 建议

**一1 — provenance 提取改用编译器输出，删除文本解析器。**

`yara_x::Compiler::build()` 返回的规则集合可迭代出真实标识符。应改为：**分别编译 curated 与 imported 两批**（或用两个 compiler），各自从编译结果取标识符集合，然后合并。彻底删除 `collect_rule_identifiers`。

如果 yara-x 的 API 不足以在合并后区分来源，退一步的方案是：**用两个独立的 `Compiler` 实例分别编译 curated 与 imported，再合并编译产物**——但这需要确认 yara-x 是否支持合并已编译的规则集。若不支持，替代方案是**逐文件编译 + 逐文件记录标识符**（每个文件单独 `Compiler::build()` 一次再取 id），代价是编译次数增加，但只在加载期发生，不影响扫描性能。

**一2 — 未标注规则的默认档改为最低信任。**

把 `provenance` 的默认值从 `Curated` 改为 `Imported`（即"认不出来 = 不信任 = 观察模式"）。这是 fail-closed 在信任分级上的直接推论，且与 `src/pipeline/rules.rs` 字段文档里"the highest-trust default"的当前写法相反——**该默认值应当改为最低信任，并把这个决定写进字段文档**。

更好的形态是引入**第三态 `Unknown`**：未标注规则进 observe 模式，但**在 explain 与 status 里显式可见**（"有 N 条规则来源不明"），而不是静默降级为某个已知档。这样运营方能发现"有规则没被正确标注"，而不是看到一个虚假的整齐分布。

**一3 — `from_file_list` 必须标注 `Distributed` 档。**

签名分发是唯一经过三重验证的规则来源，把它标成 `Curated` 是信任信息的净损失。`src/pipeline/rule_dist.rs::sync_from_dir` 调用 `RuleEngine::from_file_list` 时应传入来源参数。

**一4 — 晋级机制落地，并消除悬空注释。**

新增 `scan.imported_rules_observe: bool`（默认 `true`）——这个配置项在注释里被引用了两次，必须存在。配套晋级路径：

- **晋级**：要么由运营方在配置里显式声明"哪些 imported 规则可信"（如 `scan.imported_trusted_ids`），要么通过 API 晋级单条规则（RBAC 需要 `ManageRules` 权限——`src/rbac.rs` 里 `ManageRules` 已是 Admin-only，语义上正合适）；
- **退场**：信誉分低的规则自动降级（见方向四）；
- 无论哪种，**晋级与退场都必须留下审计记录**（走 SIEM / 报告库），因为"谁在什么时候让一条社区规则获得了阻断权"是必须可追溯的问题。

**一5 — observe 模式改为显式融合契约。**

不再通过 severity 降级间接实现，而是给融合层一个明确规则：**含 imported 证据的扫描，其 block 判定需要更高的证据门槛**（例如 imported 证据不贡献 block 阈值的合成，或对含 imported 证据的 score 设独立上限）。具体形式由实现决定，但**必须在 `src/pipeline/verdict.rs` 里可见**，而不是藏在 `scan` 阶段。同时把代码注释改成与行为一致的表述。

**一6 — `FeedbackRecord` 增加 `rule_id` 与 `provenance`，归因按 tier 展开。**

`src/pipeline/feedback.rs::FeedbackRecord` 增加 `rule_id: Option<String>` 与 `provenance: Option<RuleProvenance>`；`src/pipeline/feedback.rs::attribution` 从按 engine 聚合扩展为按 **(tier, rule_id)** 聚合，同时保留 engine 维度作为上层汇总。这样方向四的信誉分才有输入。

**收益**：这一条把 D1 从"一个可选的标签机制"变成"**贯穿全链路的信任模型**"。做完后，任意一次阻断都能回答四个问题：**哪条规则命中 → 它来自哪个信任档 → 该档当时是否受信（observe 还是已晋级）→ 这条规则的历史信誉如何**。这四个问题的答案链，是"可审计的判定编排层"这句话在规则侧的唯一完整形态。

---

## 方向二 — 让覆盖度可查询：兑现 D5 的承诺

### 问题 2.1 D5 承诺的"跨时间趋势"没有数据源

`src/pipeline/coverage.rs` 的模块文档写得很清楚：

> The coverage vector is computed per scan [...] It attaches to the ScanReport (and thus rides explain/SIEM/report channels **for free**) as `coverage: Vec<FamilyCoverage>`.

**"rides explain/SIEM/report channels for free" 这半句不成立。** 逐条核对：

- **`SiemDigest` 没有 coverage 字段**——`src/pipeline/explain.rs::SiemDigest` 只有 `layers` / `evidence` / `critical_short_circuit` / `suppressed` 四项；
- **`scan_records` 表没有 coverage 列**——`src/report/store.rs` 的建表语句里没有；`src/report/collector.rs` 里 coverage 是 `Vec::new()` 占位；
- `src/report/collector.rs` 的 `from_report_with_hash` 只把 `explain` 转成 JSON 落库，coverage 没有对应的处理。

也就是说，**覆盖向量目前只活在单次 HTTP 响应里**。而 D5 的核心卖点恰恰是跨时间的："the report DB accumulates the vector per scan, so 'are our blind spots shrinking' becomes a query rather than a guess"——**报告库没有累积，趋势无从查询。**

`src/server/http/report_api.rs::report_trend` 与 `src/report/store.rs::hourly_trend` 提供的是按小时的判定/延迟趋势，**不含覆盖维度**。

### 问题 2.2 家族表硬编码 15 个，且格式参数被丢弃

`src/pipeline/coverage.rs::coverage_signals` 的家族表是一个硬编码的 `&[(&str, &[&str], &[(&str, bool)])]`，15 个家族（`xxe` / `entity_bomb` / `sqli` / `xss` / `cmdi` / `traversal` / `ssrf` / `proto_pollution` / `deser_gadget` / `xxe_billion` / `ioc_hash` / `ioc_string` / `vba_macro` / `pdf_active` / `binary_anomaly`）。

三个具体问题：

1. **`let _ = format;` —— 格式参数被显式丢弃。** 函数签名收了 `format: &str`，模块内注释写着 "per-format family sets arrive with format-aware tables"（"将来会有"的意思），但那是**从未实现的后续项**。后果：扫描一个 PDF 载荷，向量里也会出现 `sqli: rules:no_hit`——而 PDF 根本不走 SQL 注入检测面。**这污染了"覆盖率"的语义**：分母里混进了不适用的家族。
2. **家族表与语料家族是两套独立的真相。** `scripts/evaluate_corpus.py` 的 `CORE_FAMILIES`（7 个）+ `VARIANT_FAMILIES`（6 个）= 13 个门禁家族，`coverage.rs` 的 15 个是运行时家族集。两者**部分交叉但互不覆盖**：

   | 集合 | 成员 |
   |---|---|
   | 两边都有（8） | `entity_bomb` `sqli` `xss` `cmdi` `traversal` `ssrf` `proto_pollution` `deser_gadget` |
   | 仅 coverage 有（7） | `xxe` `xxe_billion` `ioc_hash` `ioc_string` `vba_macro` `pdf_active` `binary_anomaly` |
   | 仅语料有（5） | `xxe_file` `xxe_http` `xslt_exfil` `script` `soap_injection` |

   命名也不统一（`xxe` vs `xxe_file`/`xxe_http`）。**没有单一真相源**，也没有校验保证两者一致——意味着"门禁里测过的家族"与"运行时声明覆盖的家族"无法互相印证。
3. **`xxe` 与 `xxe_billion` 的前缀重叠**：`xxe_billion` 的前缀是 `["entity_bomb", "billion_laughs"]`，与 `entity_bomb` 的 `["xml.entity_bomb", "precheck.dtd"]` 部分重叠。一个 `precheck.dtd` 命中会**同时**点亮 `entity_bomb` 和（经 `billion_laughs` 之外的路径）影响 `xxe_billion` 的判定逻辑——同一份证据被计两次。

### 建议

**二1 — coverage 进报告库与 SIEM。**

- `src/report/store.rs` 的 `scan_records` 表加 `coverage` 列（紧凑 JSON，与已有的 `explain` 列同构），`src/report/collector.rs` 写入；
- `src/pipeline/explain.rs::SiemDigest` 加 `coverage` 字段，用已有的 `src/pipeline/coverage.rs::coverage_str` 紧凑格式（`family:layer:hit|layer:no_hit`），保证 SIEM 行长度可控。

**二2 — 新增覆盖度查询端点。**

`GET /api/v1/coverage/trend?from=&to=&tenant=` 返回按家族的：

- 检视率（该家族被检视的扫描占比）；
- 命中率；
- **未检视率**（负信息，核心指标）；
- 趋势（与前一周期对比）。

这是"漏扫透明化率"这个差异化指标从 CI 门禁数字变成生产环境可观测量的形态。**这是四个方向里最接近"定位兑现"的一条**——因为差异化指标必须能在真实流量上被持续观测，才叫指标；CI 里的一个数字只是回归保护。

**二3 — 家族表与语料家族共用单一真相源。**

建立一份机器可读的家族定义（如 `families.toml` 或 `docs/families.json`），声明每个家族的：标识符、前缀集合、适用格式、核心/变体分档。`scripts/evaluate_corpus.py` 与 `src/pipeline/coverage.rs` 都从它派生。**这直接复用了方向 A1 的思路**（`scripts/facts.py` 从产物生成数字）——同一个项目里已经有"单一真相源 + 派生"的先例。

**二4 — 引入「不适用」第三态。**

覆盖向量的每个条目应是三态之一：**hit / no_hit / not_applicable**。PDF 载荷的 `sqli` 应该是 `not_applicable` 而不是 `no_hit`。这样"未检视率"的分母才是对的——**"不适用"与"适用但没检视"是两种完全不同的信号，混为一谈会让覆盖度指标失真**。

**收益**：D5 从"每次扫描返回一个向量"变成"**引擎覆盖能力可被持续观测、可被历史追溯、可被趋势比较**"。这是"漏扫透明化"从工程概念变成运维事实。

---

## 方向三 — 变异探测内建：从被动扫描到主动探测

### 问题

D3 的变异语料门禁做了一件聪明的事：把"混淆抵抗"从不可测属性变成 CI 里的连续数字（当前 88.7% vs 原始 89.0%，FP 0/900，13/13 家族可见，0 盲族）。

但它有一个结构性限制：**变异发生在语料侧（CI 脚本），检测在引擎侧，两者永远在赛跑。** CI 门禁能发现"这次回归了"，但发现不了"攻击者下周会用什么"。

更根本的是，**这个引擎目前只能被动回答"这个载荷是不是坏的"**。而网关闸门真正想回答的是另一个问题：**"如果攻击者想绕过我，他能做到吗？"**

### 建议

**三1 — 扫描 API 增加 `mutation_probe` 模式。**

`POST /api/v1/scan` 接受 `mutation_probe: { variants: N }`。引擎在扫描前对载荷自动生成 N 个语义等价变体（Rust 实现，复用 D3 的五类变异器：零宽字符拼接、全角分隔符、大小写折叠、空白注入、注释拼接），全部扫描后返回**原始 + 变体的判定矩阵**：

```json
{
  "verdict": "clean",
  "mutation_probe": {
    "variants": 8,
    "blocked": 3,
    "escaped": 5,
    "escaping_families": ["sqli", "xss"],
    "escaped_mutations": ["case", "unicode", "whitespace"],
    "recommendation": "rule sqli.b64_oracle is defeated by case folding"
  }
}
```

**这产生一个全新的判定语义**："这个载荷在原始形态下干净，但在 5 个语义等价变体下逃逸检测"。在网关场景里，这几乎等价于"**攻击者已经找到了绕过方法**"——因为攻击者一定会尝试这些变换，而且 LLM 让尝试这些变换的成本趋近于零。

**它把 ZephyrScan 从"被动扫描器"变成"主动对抗探测器"，而且不需要攻击者真实出现。**

### 三2 — 变体逃逸率成为一等 CI 门禁维度。

现有的门禁维度是"检出率 ≥ X"。更有意义的维度是"**变体逃逸率 ≤ Y**"——因为攻击者不会用原始形态。`scripts/evaluate_corpus.py` 已经有 `--mutated` 模式与 `GATE_MUTATED` 阈值，可以把两者的差值（原始检出率 − 变体检出率 = **混淆脆弱度**）作为一个独立指标上报。

### 三3 — 变体推荐归因到规则。

逃逸报告最有价值的部分不是"逃逸了"，而是"**哪条规则在哪种变异下失效**"。`src/pipeline/decode.rs` 已经把命中归因到解码路径（`decoder.<encoding>.<original_rule_id>`），同样的归因结构可以复用到变异探针上。这把"引擎对某种混淆方式不鲁棒"变成一条**可执行的修复建议**（"你的 sqli 规则不做大小写不敏感，请修这条"）。

### 三4 — 探针模式要有预算护栏。

变体扫描是 N 倍开销。必须：默认关闭（opt-in）、有独立预算上限、变体生成有界（防畸形输入导致变异器爆炸）、且**变体绝不出网**（不触发 L3 的外部调用）。

### 收益

市面上没有对标：VirusTotal 做多引擎比对但不做主动变体探测；EDR 有沙箱但观测的是运行时行为而非"同一攻击的等价形态"；规则引擎没有一个"**主动试着自己怎么被绕过**"的模式。**这是 ZephyrScan 能拿出的一个原创能力**，而且直接对应"AI 让攻击者变体成本趋零"这个时代特征。

---

## 方向四 — 规则信誉档案：规则数量贬值时代占位

### 问题

D1 建立了四级来源，"信誉分"这一环没有实现。但它比看起来更有价值——因为**规则数量正在快速贬值**。

V1 一次性激活了 5,345 条社区规则。而 AI 正在让规则供给持续膨胀：每天都有新的规则集被自动生成、翻译、提交。**在这种趋势下，"5,345 条规则"这个数字一年内就会失去意义**——真正有意义的度量是"**其中多少条是可信的、有效的、最近仍在命中的**"。

这个度量今天不存在。而它恰好是 D1 已经建立的分级体系 + D4 的归因（修好之后）能组合出来的。

### 建议

**四1 — 规则信誉档案。**

每条规则一份档案，字段建议：

| 字段 | 来源 |
|---|---|
| 标识符与来源档位 | D1 |
| 首次加载时间、最后命中时间 | 需新增轻量统计 |
| 命中次数、命中载荷数 | 需新增轻量统计 |
| FP 标签数（运营方标注） | D4（修好后按 rule_id） |
| FN 标签数 | D4 |
| 观测误报率 | 计算值 |
| 有效状态 | 计算值（active / suspect / retired） |

**四2 — 自动退场与自动晋级。**

- **退场**：连续 N 次被标 FP 的 imported 规则自动降级为 observe-only 或直接停用（带冷却期与申诉路径）；
- **晋级**：信誉达标 + 人工批准 → 脱离 observe（与方向一的晋级机制共用）。

**四3 — 对外可见：有效可信规则数。**

`/api/v1/status` 在 `rules_loaded`（5,345）之外，增加**有效可信规则数**——按来源档位加权后的有效覆盖度量。`/api/v1/rules/reputation` 返回信誉榜。

**这是真实的检测能力度量**，比"5,345 条规则"有意义得多，也比"89.0% 检出率"更接近运营方真正要问的问题（"我这套引擎到底能挡住什么"）。

### 收益与风险

**收益**：**谁先把"规则信誉"做成可运营的产品对象，谁就在规则供给膨胀时代占住"可信检测"这个位置。** 这与 ClamAV（无来源概念、无信誉）、YARA-X（只做引擎不做编排）形成明确差异，也与本项目"可审计的判定编排层"定位一致。

**风险与边界**（必须写进设计）：
- 信誉分本身可被攻击——攻击者可以让自己的规则"看起来可信"（先产生大量正确命中）。所以信誉分**只用于降级，不用于自动晋级**（晋级必须人工批准）；
- 误报标注可能来自运营方的偏见或恶意；
- 冷启动规则（新加载、零观测）不应被判为不可信——需要"数据不足"与"确认不可信"两种区分。

---

## 延续项：第二轮方向三、四的更具体入口

这两个方向在第二轮已提出，D1–D5 未涉及，此处给出比上一轮更具体的设计入口。

### 延续 A — CDR 处置阶梯与风险预算（第二轮方向三）

**现状核对**：`src/pipeline/verdict.rs::Action` 已有四档（`Allow` / `Monitor` / `Quarantine` / `Block`），`src/pipeline/cdr.rs::CdrOutcome` 仍是二元（`Sanitized` / `Declined`）。**没有时间窗机制**（grep `expiry|expire|ttl|grace` 在 cdr.rs 中零命中）。

**具体入口**：

1. **处置阶梯与 CDR 结果解耦**：`CdrOutcome` 表达"载荷能否安全投递"，`Action` 表达"应该怎么处置"——两者当前耦合在 verdict→action 的映射里。CDR 文本降级层（V5）已经引入了"降级"这一中间态，可以顺着它把阶梯展开：**放行 / 记录 / 降级为文本 / 剥离附件 / 隔离 / 阻断**。
2. **allow-with-expiry 需要跨载荷关联状态**——按发件人 / URL / IOC 在窗口内的重复出现来升级判定。这落在已有的 `src/report/store.rs` 之上（报告库已经记录了每条扫描的 IOC 命中），需要一个按时间窗聚合的查询。
3. **决策可解释**：每次处置（不只是判定）产生解释，走 V2 已建立的 explain 通道（`src/pipeline/explain.rs::SiemDigest`）进 SIEM 与报告库。

**为什么现在做**：AI 让低风险变体（钓鱼、话术、社工）大量涌现，这类载荷初判误报的成本远高于延迟阻断的成本。一个"先放行、观察、再定性"的机制，比"要么全断要么全放"更贴近真实运营。

### 延续 B — L3 可验证语义判定（第二轮方向四）

**现状核对**：`src/pipeline/llm.rs` 的四重注入防护完整（分层隔离 + 分隔符中和 + 严格枚举 + 独立 tripwire），且 L3 的 clean 不降级其他层判定。**但 L3 仍默认关闭**（`src/config/mod.rs` 的 `LlmConfig::default`：`enabled: false`），且**语料里没有任何社工/钓鱼家族**——`scripts/evaluate_corpus.py` 的 13 个家族全是结构性攻击，L3 的能力**完全没有回归基线**。

**具体入口**：

1. **注入探针独立于 L3 开关、默认常开**。`src/pipeline/llm.rs::INJECTION_MARKERS` 当前是 10 条英文字面量，只能防教科书注入。升级为多语言词族 + 语义探针。**关键性质：探针只依赖被扫描文本，不依赖外部 LLM 服务**，所以可以在 `llm.enabled = false` 时仍然运行——它从"L3 的一部分"变成"引擎的基础防线之一"。
2. **L3 专项语料**：社工话术、提示注入变体、多语言钓鱼、AI 生成话术。这是让 L3 从"看起来有用"变成"知道有多有用"的唯一途径。
3. **L3 verdict 带证据引用**（命中原文哪一段），使 explain 链一路贯通到 L3。**这在合规场景是硬需求**——"模型说是"不是可接受的审计答案。

---

## 落地顺序建议

```
一1（编译器取 id，删文本解析器）──► 一2（默认档降为不信任）
   │                                        │
   │                                        └──► 一4（晋级机制 + 配置项落地）
   │                                                 │
   │                                    一3（Distributed 标注）
   │                                                 │
一6（FeedbackRecord 加 rule_id + provenance）       │
   │                                                 │
   └──► 方向四（信誉档案：晋级/退场/有效可信规则数）  │
   │                                                 │
   └──► 二3（家族单一真相源）──► 二1（coverage 入库入 SIEM）
                                        │
                                   二2（覆盖度查询端点）
                                   二4（not_applicable 第三态）

三1（mutation_probe 模式）──► 三2（逃逸率门禁）──► 三3（归因到规则）
   （独立线，与主线并行）

延续 A（CDR 阶梯）──► 延续 B（L3 可验证化）  （独立线）
```

**理由**：

- **一1 是全部工作的前提**。信任模型建立在不可靠的提取器上，其余一切都是空中楼阁。它本身改动小、风险低、收益立即可见（`rules_tiers` 会第一次出现正确的分布）。
- **一6 必须紧跟一1**，否则信誉分仍然拿不到按档位的归因数据。
- **二3 先于二1/二2**：家族真相源不统一，coverage 落库会固化错误的家族集。
- **方向三可以完全独立推进**，它不依赖任何前置，且是差异化最强的一条——如果只做一件事，做它。
- **延续 A/B 保持独立**，它们复用的是已稳定的 explain 通道与 LLM 层，不受主线影响。

---

## 明确不建议

1. **不要用文本解析提取规则标识符**（当前 `src/pipeline/rules.rs::collect_rule_identifiers` 的做法）。编译器知道真实标识符，用猜的会在信任边界上留下可构造的漏洞。
2. **不要把"未标注"当作高信任**。安全组件里"认不出来"必须意味着"不信任"。
3. **不要再加检测家族或规则来提升检出率**。D1–D5 已经把能力面铺开，接下来该做的是让已有能力的信任与覆盖**可审计、可查询、可运营**。检出率不是差异化指标。
4. **不要为覆盖率数字本身努力**。75% floor 已足够；覆盖率提升不应成为目标属性。
5. **不要现在做发布期动作**（转 public、徽章、Topics、文章分发、release evidence）。方向二的覆盖度查询端点与方向三的变异语料是很好的开源素材，但它们是**发布期的内容物**，不是发布期动作本身。
6. **不要引入 OpenTelemetry / 重写传输层 / ICAPS**——与既定取舍和 `deny.toml` 依赖面冲突，维持 Accepted Limitations 原判。
7. **不要重写 CDR 的强制重扫门**。`src/pipeline/cdr.rs` 的重扫门（含 L3-free 的确定性立场）是这个项目最好的设计之一，任何降级式改动都不做。
8. **不要让 observe 模式继续依赖 severity 降级间接实现**。它必须在融合层是显式契约，否则运营方按注释理解会误判风险。

---

## 一句话

D1–D5 把五块能力各自造了出来，**质量不低，但它们之间的数据流没有接通**——来源没有贯穿到归因与信誉、覆盖度没有沉淀成趋势、observe 没有真正的晋级路径、覆盖度不进 SIEM 与报告库；而更紧要的，是**信任模型本身建立在"用文本解析猜规则标识符"这个可构造的漏洞上**。第三轮的方向不是再造能力，而是**把已有能力接成一条链，并把信任判定的依据从注释换成编译器输出**——顺带把引擎从"被动扫描"推进到"主动探测自己怎么被绕过"。
