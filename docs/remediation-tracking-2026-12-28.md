# ZephyrScan 修复状态追踪（2026-12-28）

> **阶段**：开发阶段，暂不开源。
> **基线**：`main` @ `a110778`。
> **性质**：**滚动追踪文档**。与前几轮的一次性审查快照不同，本文件记录「问题 → 修复轮次 → 落地状态」的对应关系，**每轮修复后更新**。问题清单的原始分析见 `docs/capability-claims-audit-2026-12-27.md`（能力宣称）与 `docs/open-source-readiness-2026-12-27.md`（开源就绪度）。
> **方法**：只读核对（逐 commit diff + 源码阅读 + 调用方追踪 + 测试数统计）；**未运行 `cargo test` / `clippy` / `fmt`，未修改任何代码**。
> **第 4 轮（2026-12-28，`d114fcc` → `1669761`）**：P0-A/B/C、P1-D/E、P1-CI 全部闭合，详见 §7。本轮修复**未运行 `cargo test`**（按 AGENTS.md 约定，测试已写、执行待用户指示）；`cargo check --lib --bins --tests`、`cargo fmt`、`cargo clippy` 已通过。

## 0. 结论先行

**修复在收敛，但收敛的方式值得警惕。** 三轮修复的源文件改动量是 **0 行 → 39 行 → 18 行**——问题定位精确，不是靠大范围重写蒙对。但复核发现：

> **每一轮都改 README 措辞多于改实现，且「commit 声称」与「实际落地」存在系统性偏差。**

具体到本轮（`a110778`）：

| 项 | commit 声称 | 实际落地 |
|---|---|---|
| 审计链接入 | rules.reload / rollback / redo **三处** | ❌ **零处**（只接线了 `auth.api_key_rejected`） |
| 审计链密钥 | "key from deployment config" | ❌ **仍硬编码** `zephyrscan-audit-chain-v1`，配置层无字段 |
| 空链语义 | `verified: null` + `state: "empty"` | ✅ **真落地**（且三态设计比建议更完整） |
| `empty_chain_verifies` 契约 | 改为正确语义测试 | ✅ **真落地** |
| quarantine 配置化 | `Settings` 加 section，两处读 live settings | ✅ **真落地** |
| README quarantine 措辞 | "encrypted" → "obfuscated (XOR)" | ✅ **真落地** |
| README fuzzy 宣称 | 从高亮区移除 | ✅ **真落地** |

**并且发现一处新失真**：README 现在写 "key from deployment config"，而实现仍是硬编码常量——**修正旧失真时产生了新失真**，且新失真更隐蔽（听起来像是解决了）。

**当前状态判断**（第 3 轮结束时）：审计链是**唯一**还有"README 承诺了但实现没有"的地方，其余六项已闭合。P0 剩余工作量约 **1 小时**。
**第 4 轮后**：P0 三项 + P1 三项已闭合（证据见 §7）；剩余 P2（ops 其余端点契约测试、检出率口径拆分）。

---

## 1. 修复轮次时间线

| 提交 | 时间 | 主题 | 源文件改动 |
|---|---|---|---|
| `f22fd95` | 12-27 22:35 | 开源就绪度修复（README 步骤、CI 签名库 checkout、MSRV、brief 归档、标记数校正） | **0 行**（纯文档 + CI） |
| `60de345` | 12-27 23:44 | 接线"断开的特性"（quarantine / metrics / audit chain，Z1–Z3） | 39 行 |
| `5f3e5b5` | 12-27 23:53 | 补齐 ops 指标（Z3 完成） | 6 行 |
| `e8156c6` | 12-27 23:44 | 审查文档清理 | 0 行 |
| `1e1db81` | 12-28 00:07 | facts 检出率 300/300（策展强化后） | 0 行 |
| `a110778` | 12-28 00:24 | 能力宣称修复（语义完整性 P0 + quarantine 配置 P1） | 18 行 |

**观察**：改动量小 = 定位精确 ✅。但三轮里 README 的改动次数明显多于实现 ❌。

---

## 2. 逐项状态表

### 2.1 开源就绪度三项（`docs/open-source-readiness-2026-12-27.md`）

| # | 项 | 状态 | 证据 |
|---|---|---|---|
| 1 | README Quick Start 补签名库 clone 步骤 | ✅ 已闭合 | README 的 "⚠️ Before you build" 警示块，位置正是建议处 |
| 2 | README 第 298 行签名库规模数字 | ✅ 已闭合 | 改为 1,694 文件 / 28,175 规则 / 144,050 IOC(时点记录;签名库 `9786585` 扩容后现为 3,261 / 35,792 / 173,431,以 README 为准)|
| 3 | CI 拉签名库 | ✅ 已闭合（`1669761`） | 新增 `observe-gate` job：checkout + `rules_imported_enabled=true` 起服务 + 同一语料门禁 `--max-fp-rate 0`，另有"imported 层非空"断言防空转通过 |
| 4 | CONTRIBUTING MSRV 1.80 → 1.89 | ✅ 已闭合 | 与 `Cargo.toml` / CI / `docs/deployment.md` 一致 |
| 5 | `metrics.rs` 未使用字段 | ✅ 已闭合 | `stage_*_us` 已接入导出 |
| 6 | `quarantine_list_handler` 硬编码 `default()` | ✅ 已闭合 | 改为 `state.settings().quarantine.clone()` |
| 7 | 提交 quarantine 模块 | ✅ 已闭合 | `5c08703` 已入库 |
| 8 | 签名库规模纳入 facts 体系 | ✅ 已闭合 | README 改为引用签名库仓库的权威数字 |
| 9 | 启动 fallback 提示升级为可操作指引 | ✅ 已闭合 | — |
| 10 | project-brief 移入 `docs/archive/` | ✅ 已闭合 | `f22fd95` 已归档 |
| 11 | quarantine XOR 局限写入 SECURITY.md | ✅ 已闭合 | — |
| 12 | 注入标记数 30 → 25 | ✅ 已闭合 | README 已改 |

**剩余：仅第 3 项**（observe 模式门禁缺 CI 证据）。

### 2.2 能力宣称六项（`docs/capability-claims-audit-2026-12-27.md`）

| # | 项 | 状态 | 证据 |
|---|---|---|---|
| 1 | `audit/verify` 空链返回 `verified: null` | ✅ 已闭合 | `ops.rs`：`verified` 三态 + `state` = empty / intact / tampered |
| 2 | `empty_chain_verifies` 契约修正 | ✅ 已闭合 | 改为显式的正确语义测试 |
| 3 | **审计链接线到真实事件** | ✅ 已闭合（`d114fcc`） | `rules_admin.rs` 六个分支（reload/rollback/redo × 成功/失败）均调用 `audit_chain::audit(...)`；失败事件 `rules.*_failed` 一并记录 |
| 4 | **审计链密钥可配置** | ✅ 已闭合（`d114fcc`） | `Settings.audit.chain_key`（env `ZEPHYR_AUDIT__CHAIN_KEY`）→ `init_global_chain()` 启动绑定一次；reload 语义为 FrozenSection（重载不换钥）；README 措辞与实现一致，SECURITY.md 补充空钥风险 |
| 5 | fuzzy hashing 接线或撤下宣称 | ✅ 已闭合（撤下） | README 高亮区已移除；实现仍是死代码（**可选项，非缺陷**） |
| 6 | quarantine 配置化 | ✅ 已闭合 | `Settings` 加 `quarantine` section；扫描路径与列表路径都读 live settings |
| 7 | README "encrypted" → "obfuscated (XOR)" | ✅ 已闭合 | — |
| 8 | policy DSL 接线或撤下宣称 | ✅ 已闭合（撤下） | README 未宣称；实现仍不可达（**可选项**） |
| 9 | 六个模块补四类测试 | ✅ 已闭合（`29566dc` + 后续 P2 提交） | `ops.rs` 4 条（audit_verify 响应形状）+ 10 条端点契约（`http/tests.rs`）；`policy` 12 条、`mutation` 7 条、`alerts` 6 条（含真实回环 webhook 端到端）、`diff` 4 条、`deep_health` 4 条 |

### 2.3 检出率口径（同一审查的第 6 节）

| 项 | 状态 | 说明 |
|---|---|---|
| 默认栈 89.0% → 100.0% 的口径说明 | ⚠️ **待处理** | 数字来自签名库 `e6500de`（漏检驱动强化），**引擎代码零改动**。规则本身合理（通用攻击技术特征，非语料字面量复制），但**同一份程序化生成的语料闭环内必然收敛到 100%**，无法自证泛化性 |
| `facts.json` 拆 `corpus_detection_pct` / `holdout_detection_pct` | ❌ 未做 | 当前只有单一 `detection_pct` |
| README Known Limitations 第 4 条 | ✅ **保留** | "合成语料、生成变体的泛化而非实测"——**这一条不能删**，100% 配"合成语料"可信，配"实测检出率"即误导 |
| observe 模式（imported-on 300/300）的 CI 证据 | ✅ 已闭合（`1669761`） | `observe-gate` job：同语料、`--max-fp-rate 0`、imported 层加载断言；等 observe 破坏即变红（详见 docs/supply-chain.md） |

### 2.4 本轮新发现（`a110778` 之后）

| # | 项 | 严重度 | 说明 |
|---|---|---|---|
| A | **审计链密钥硬编码 vs README "key from deployment config"** | **P0** | ✅ 已闭合（`d114fcc`，见 §7.1） |
| B | **rules reload/rollback/redo 未接审计链** | **P0** | ✅ 已闭合（`d114fcc`，见 §7.2） |
| C | **刚修好的语义无回归保护** | **P0** | ✅ 已闭合（`d114fcc`，见 §7.3） |
| D | **quarantine 缺 conf 示例文件** | P1 | ✅ 已闭合（`4c6782e`）：`conf/quarantine.toml.example` + `conf/audit.toml.example`，另加"每个 Settings section 必须有示例文件"守卫测试（`every_settings_section_has_an_example_file`），该缺口类不再复发 |
| E | `conf/zephyrscan.toml.example` 的 include 清单注释里 `reload.toml.example` 重复两行 | P3 | ✅ 已闭合（`4c6782e`）：去重，并补全树中缺失的 sandbox/model_dist/async_tasks/quarantine/audit 五项 |

---

## 3. P0 三项的修复方案

### A. 审计链密钥配置化

**现状**：`src/util/audit_chain.rs::global_chain` 用 `OnceLock` 一次性初始化，硬编码 `b"zephyrscan-audit-chain-v1"`。

**方案（二选一，30 分钟）**：

- **A1 真配置化**：`Settings` 加 `audit_chain_key: String`（建议从环境变量读，与 `callback_hmac_key` 同模式）；启动时用该密钥构造 `AuditChain`。注意 `OnceLock` 的一次性初始化需要改成在启动路径显式初始化，或给 `global_chain` 加一个 `init(key)` 供 `main` 调用。
- **A2 改回诚实措辞**：README 第 53 行去掉 "key from deployment config"，改为 "key is a built-in constant — **does not protect against an attacker who has read the source**"。

**建议 A1**：一个连密钥都是公开常量的 HMAC 链，对审计场景的价值有限。但若时间紧，A2 也能立刻消除失真。

**附带**：`src/util/audit_chain.rs` 的注释已经写明 "for now a derived constant (a full deployment story would use a proper key file or KMS)"——**这个注释是诚实的，问题只在 README 说了另一套**。

### B. 补接 rules reload / rollback / redo

三处调用点已就位（`src/server/http/rules_admin.rs` 的 reload / rollback / redo 处理器各一处）在**成功后**调用 `crate::util::audit_chain::audit("rules.reload")` 等。

注意 `60de345` 的措辞是 "on success"——**失败也应记录**（"rules.reload_failed"），否则审计链只能证明成功路径，运维无法从链里看出"有人尝试过但失败了"。建议同时记录失败事件。

事件命名建议与现有约定一致：现有唯一一条是 `auth.api_key_rejected`（`src/server/http/mod.rs`），即 `<域>.<动作>`。规则操作用 `rules.reload` / `rules.rollback` / `rules.redo` / `rules.reload_failed` 等同族命名。

**为什么这三条值得优先接线**：规则操作受 `Permission::ManageRules` 保护（`src/rbac.rs`，Admin-only），且**规则变更直接决定之后所有扫描的判定**。审计链若只记录认证失败而不记录规则变更，就无法回答"这条误报判定是用了哪版规则做的"——而这恰恰是网关运营里最常见的复盘问题（规则在 3 小时前被更新过，判定是更新前的还是更新后的？）。审计链的其它事件类型都是"发生了某次请求"，只有规则变更是"改变了判定语义的事件"。

### C. 补测试守住已修的语义

`src/server/ops.rs` 至少三条（正交）：

1. **空链** → `verified: null` + `state: "empty"`（守住这轮的核心修复）；
2. **有链且完整** → `verified: true` + `state: "intact"`；
3. **链被篡改** → `verified: false` + `state: "tampered"` + `break_at` 指向断链序号。

第 3 条需要能构造篡改——`src/util/audit_chain.rs` 的单元测试已有 `tampered_chain_fails_verification` 可参考手法，但端点层目前无法注入（全局链是 `OnceLock`），所以第 3 条可能需要先让 `global_chain` 可测试化（例如抽出 `verify_chain(&AuditChain)` 纯函数，端点与测试共用）。

---

## 4. 本轮的方法论观察

### 4.1 「commit 声称」与「实际落地」的偏差需要独立核对

三轮修复里，`60de345` 与 `a110778` 的 commit message 都描述了**未落地的接线**：

- `60de345`：Z2 声称 "rules reload/rollback/redo append to the chain" → **未落地**；
- `a110778`：声称 "key from deployment config" → **未落地**。

**这不是作者不诚实——是 commit message 写的是"打算做什么"而不是"做了什么"**（或两者混在一起）。从审查角度，**commit message 不能作为落地证据**，必须回到代码查调用方。

建议在项目的提交规范里明确：**commit message 描述已落地的行为**；未完成的部分写进 issue 或 TODO，不写进描述。

### 4.2 文档比实现乐观，是缺陷的再生源

v3 方向文档写过一句：「"人写的数字与行号锚点"是自我再生的缺陷源」。本轮验证了同一机制在**宣称**上同样成立：

```
修正旧失真（README 说 encrypted，实际 XOR）
  → 写新措辞（key from deployment config）
    → 实际仍是硬编码
      → 下一轮审查基于错误的 README 判断
```

**根因相同：人写的文档没有事实源。** 解法也相同——**让宣称由工具生成或校验**。具体说，README 里"某个能力如何工作"的段落，应该从代码派生（像 `capabilities.rs` 从检测表生成那样），或者至少有一道 CI 检查断言"文档提到的每个配置项/端点/字段确实存在"。

**已经有一个可复用的先例**：`tests/test_example_config.rs` 遍历 `conf/*.toml.example` 验证其内容有效。但它**只验证已有文件，不验证"每个 section 都有示例文件"**——所以 D 项（quarantine 缺示例）能悄悄通过。

### 4.3 「修复」与「修复的回归保护」是两件事

`empty_chain_verifies` 曾把**错误**语义固化成测试。这轮把语义改对了、测试也改对了——**但只保护了链内部的算法，没有保护 HTTP 端点的响应形状**（`ops.rs` 仍零测试）。

一个只被内部测试守住、没有被端点测试守住的行为，下一轮改动仍然可能改回去。**修复的完成标准应当包含"外部可观察行为的测试"**，而不只是"内部算法的测试"。

---

## 5. 建议的执行顺序

```
P0 · 审计链闭合 —— ✅ 完成（d114fcc）
  ├─ A：密钥配置化，或改回诚实措辞 → 选 A1 真配置化（[audit] section）
  ├─ B：rules reload/rollback/redo（含失败事件）接入审计链
  └─ C：audit_verify 端点测试三条（空链 / intact / tampered）
     └─ 已抽出 audit_verify_json(&chain) 纯函数，端点与测试共用

P1 · 配置可达性 —— ✅ 完成（4c6782e）
  └─ D：新增 conf/quarantine.toml.example（+ conf/audit.toml.example）
     └─ E：include 清单去重 + 补全；新增 per-section 示例文件守卫测试

P1 · observe 模式的 CI 证据 —— ✅ 完成（1669761）
  └─ observe-gate job：rules_imported_enabled=true 独立 profile + 同语料
     门禁 --max-fp-rate 0 + imported 层加载断言（防空转）

P2 · 验证补齐 —— ✅ 完成
  └─ ops.rs 其余端点契约测试 10 条（http/tests.rs，`29566dc`）
  └─ alerts 6 / diff 4 / deep_health 4 / mutation 7 / policy 12 条四类测试

P2 · 检出率口径 —— ⏳ 未开始
  └─ facts.json 拆 corpus_detection_pct 与 holdout_detection_pct
  └─ 建立真正 held-out 的语料（不参与规则开发的一方生成）
  └─ README Known Limitations 第 4 条保留不动
```

---

## 6. 明确不建议

1. **不要再写"接线完成"的 commit 而不核对调用方。** 本轮已有两例（Z2、审计链密钥）。接线完成的判据是**全仓 grep 到调用点**，不是调用点被写出来了。
2. **不要用改措辞代替改实现。** 若某能力本期不接线，正确做法是**撤下宣称**（README 已对 fuzzy 这么做，做得对），而不是写一个"打算接入"的描述。
3. **不要在 P0 未闭合前继续加功能。** 审计链是当前唯一"承诺了但没有"的点，它是开源后第一个会被点击验证的地方。
4. **不要删除 README Known Limitations 第 4 条**（合成语料口径）。100% 的检出率配上"这是合成语料"是可信的；配上"实测检出率"就是误导——**这条现在比任何时候都重要**。
5. **不要为"测试数"努力。** 补测试的目的是守住已修的行为（尤其 C 项），不是为了数字好看。

---

## 一句话

**修复轮次在收敛（改动量 0→39→18 行，定位精确），但收敛的方式是「先改措辞、后补实现」；本轮的核心发现是审计链密钥仍硬编码而 README 已宣称可配置——**修正旧失真时产生了新失真**，这类问题比原来的死代码更难发现，因为它出现在"看起来已经修好了"的地方。**

---

## 7. 第 4 轮修复记录（2026-12-28，`d114fcc` → `1669761`）

> 证据格式沿用本文件的方法论：**代码位置 + 可 grep 的调用点**，commit message 不是证据。

### 7.1 P0-A 审计链密钥配置化（`d114fcc`）

- `Settings` 新增 `[audit]` section（`AuditConfig { chain_key }`，`#[serde(default)]`，env `ZEPHYR_AUDIT__CHAIN_KEY`）——不是顶层标量，与其他 section 结构一致，`every_section_has_a_policy` 不变量得以保持。
- `src/util/audit_chain.rs` 新增 `init_global_chain(key)`：空钥回落内置常量；`OnceLock::set` 若已有链则保留（换钥会使既有链条全部失效，链必须 append-only）。
- `src/main.rs` 启动时调用 `init_global_chain(settings.audit.chain_key.as_bytes())`。
- reload 语义：`SECTION_POLICIES` 注册 `audit` 为 FrozenSection（理由：链在启动时绑钥，进程中途换钥会作废全部历史条目）；`merge()` 回滚 `candidate.audit = current.audit`；`plan_reports_exactly_the_declared_settings` 有 `"audit.*"` 臂。
- README 第 53 行措辞改为与实现一致（含空默认值的诚实说明）；SECURITY.md 新增"审计链密钥默认为内置常量"风险条目。

### 7.2 P0-B rules 事件接线（`d114fcc`）

`src/server/http/rules_admin.rs` 六个分支全部调用 `crate::util::audit_chain::audit(...)`：

| 处理器 | 成功事件 | 失败事件 |
|---|---|---|
| `rules_reload` | `rules.reload` | `rules.reload_failed` |
| `rules_rollback` | `rules.rollback` | `rules.rollback_failed` |
| `rules_redo` | `rules.redo` | `rules.redo_failed` |

失败分支同时把 tracing 日志升为 `target: "audit"`。核对方式：`grep -n "audit_chain::audit" src/server/http/rules_admin.rs` 应命中 6 处。

### 7.3 P0-C audit_verify 端点测试（`d114fcc`）

- 抽出 `audit_verify_json(&AuditChain) -> serde_json::Value`（`src/server/ops.rs`），端点与测试共用同一渲染函数——**被测形状即被服务形状**，这是 §4.3 结论（"修复的完成标准应包含外部可观察行为的测试"）的落实。
- `src/util/audit_chain.rs` 新增 `#[cfg(test)] tamper_for_test(seq)`：改写已记录事件但不重算哈希，即真实篡改在 `verify` 眼中的样子。
- 4 条测试（`ops.rs::audit_verify_tests`）：intact → `verified: true`/`state: intact`；空链 → `verified: null`/`state: empty`（P0-1 语义的回归守卫）；篡改 → `verified: false`/`state: tampered`/`break_at` 指向被改序号；`recent` 窗口截断为 10。
- 中毒锁分支渲染为空链形状（`verified: null`），永远不会渲染成 `intact`——验证端点自身的 fail-closed 方向。

### 7.4 P1-D/E 配置可达性（`4c6782e`）

- `conf/quarantine.toml.example`、`conf/audit.toml.example` 入库；主配置文件树注释去重并补全 5 个缺失条目。
- 新守卫测试 `every_settings_section_has_an_example_file`（`tests/test_example_config.rs`）：除 `server`（住在主文件）外每个 Settings section 必须有 `conf/<section>.toml.example`。**这是 §4.2"让宣称由工具校验"的第一个落地**：D 类缺口从"审查时发现"变为"CI 必红"。

### 7.5 P1-CI observe 门禁（`1669761`）

- `scripts/evaluate_corpus.py` 新增 `--max-fp-rate`（仅覆盖 FP 上限，族系下限不动）。
- `ci.yml` 新增 `observe-gate` job（needs: test）：签名库 checkout → release 构建 → `ci-observe.toml`（`rules_imported_enabled = true`，`rules_scan_timeout_ms = 2000`，observe 本身不写——默认即开，门禁证明的正是这个默认）→ `/api/v1/status` 断言 `rules_tiers[imported].rules > 0` 且 `observe_only >= imported`（防空转通过）→ 同语料 `--gate --max-fp-rate 0`。
- 语义：默认 profile 门禁已证策展栈在该语料 FP=0，故此 profile 下**任何**良性阻断都可归因于 imported 证据越过阻断边界。observe 破坏 → 本门禁红、默认门禁绿 → 两 job 合起来还能定位是哪一层回归。

### 7.6 本轮自检

- `cargo check --lib --bins` / `cargo check --tests` 0 error；`cargo fmt` 已跑；`cargo clippy --all-targets --all-features` 无告警。
- 按 AGENTS.md 约定**未运行 `cargo test`**（新增测试已写：ops 4 条 + 守卫 1 条 + 既有 reload 两条测试的 audit 覆盖扩展）。
- 本轮一个实现中途的教训（已在最终代码修正）：向 `Settings` 加顶层标量会打破 `every_section_has_a_policy` 的"sections 与策略行完全一致"不变量——新配置一律走 section + 策略行 + merge 分支 + plan 测试臂四件套。

### 7.7 第 5 轮：P2 收尾（检出率口径 + 零测试模块）

- **facts 拆分**（`ec53caa`）：`docs/facts.json` 拆 `corpus_detection_pct`（实测，闭环语料）与 `holdout_detection_pct`（**null**——独立 held-out 语料尚不存在）；`facts.py --check` 在 holdout 为 null 时**强制** README 用明文承认这一点，holdout 数字只允许在 facts 携带它之后出现；README "Honest scope" 与 supply-chain 措辞同步。`tests` 计数保持 889（最后一次实测值）——新测试已写未跑，不更新"通过数"。
- **ops 端点契约测试**（`29566dc`）：rules sandbox（命中/边界 0 与 11/无效规则 422）、quarantine list 关闭态形状、key 生成（唯一性 + zeph_ 前缀 + role/tenant 回显）、lint 降级形状、alerts status 关闭默认、config drift（零漂移 + 指名变更字段）、replay 无存储 503。
- **五个零测试模块**：policy 12 条（四类齐）、mutation 7 条（预算上限 + 二进制边界）、alerts 6 条（门控纯函数化 + 真实回环 webhook 端到端：HMAC 签名可验证、仅元数据无载荷字节）、diff 4 条（EICAR 对照 + 组合体积 413）、deep_health 4 条（builtin 回退 = 诚实的 503，关闭规则层不再是降级）。
- 全轮 `cargo check --lib --bins --tests` 0 error、fmt/clippy 干净；按约定未运行 `cargo test`。
