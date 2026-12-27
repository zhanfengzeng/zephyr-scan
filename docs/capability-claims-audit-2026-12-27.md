# ZephyrScan 能力宣称与实现脱节审查（2026-12-27）

> **阶段**：开发阶段，暂不开源。
> **基线**：`main` @ `c25616a`（X/Y 两轮共 19 个提交、+3,423 行，另有 3 个文件已修改未提交）。
> **性质**：一次性审查快照。本文件是**问题清单**，不是方向建议，也不是路线图。修复完成后转入 `docs/audit-log.md` 记录。
> **方法**：只读核对（逐模块可达性追踪 + 单元测试统计 + README 宣称比对 + `cargo check --all-targets`）；**未运行 `cargo test` / `clippy` / `fmt`，未修改任何代码**。
> **前序**：`docs/open-source-readiness-2026-12-27.md` 提出的三项收尾已由 `f22fd95` 完整落实（README 的 "Before you build" 警示块、CI 签名库 checkout、MSRV 四处统一、brief 归档、注入标记数校正为 25）。本文件是那次评估之后的**新增**发现。
>
> **修订**：审查期间 `60de345`（"wire the disconnected features — quarantine, metrics, audit chain (Z1-Z3)"）落地。经复核：**Z3 的五项指标全部真接线**；**Z1 与 Z2 的 commit 措辞与实现不符**——quarantine 仍用 `QuarantineConfig::default()`（`enabled: false`）且配置层无对应 section，audit chain 的 `append` 仍无调用方。本文件下文的结论据此保持不变，并在第 1、4 节标注了复核结果。

## 0. 结论先行

前三轮审查发现的都是**能力缺失**（做不出来的功能）。本轮发现的是一类**新问题**：

> **README 宣称的能力，有三条要么不可达、要么语义失真。**

具体而言，X/Y 两轮新增的 9 个模块、1,762 行代码中：

| 状态 | 模块 | 行数 | 问题 |
|---|---|---|---|
| ❌ **不可达** | `src/pipeline/policy.rs`（policy DSL） | 189 | `policy::load` 无任何调用方；配置项不存在；`evaluate` 永远对空集合运行 |
| ❌ **不可达** | `src/pipeline/fuzzy.rs`（模糊哈希） | 142 | 全模块仅一处 `pub mod fuzzy;` 声明；零调用方、零路由。**但 README 第 53 行为高亮宣传** |
| ❌ **不可达** | `src/util/audit_chain.rs`（审计链） | 152 | `append` 与便捷函数 `audit()` 均无调用方 → 链长度恒为 0 → `verified` 恒为 `true`。密钥是硬编码常量。**但 README 第 54 行宣称"检测任何篡改"** |
| ⚠️ **配置脱节** | `src/server/quarantine.rs` | 232 | 三处调用点全用 `default()`（`enabled: false`）→ 隔离存储永不生效且无法配置。**README 第 56 行宣称 "encrypted-at-rest"**，而 XOR 键默认为空即明文 |
| ⚠️ **零测试** | `ops` / `alerts` / `deep_health` / `diff` / `mutation` / `policy` | 1,047 | 违反 `AGENTS.md` 的"每次变更四类测试"硬性要求 |
| ⚠️ **CI 未覆盖** | observe 模式（`rules_imported_enabled`） | — | `f22fd95` 已 checkout 签名库但**未开启该门禁**；签名库自己的 CI 只做格式校验，不跑引擎 |
| ✅ **真实可用** | `mutation_probe` / `coverage` / `reputation` / 注入探针 / IOC 关联 / LLM 证据引用 / `rules_test` / `scan_replay` / `audit_chain` 算法本体 | — | 有真实接线，语义正确 |

**最需要注意的一条**：`GET /api/v1/audit/verify` 在任何时刻都返回 `{"verified": true}`——**包括它从未记录过任何事件的时候**。这不是死代码的美观问题，是一个**永远报告"没问题"的可信度接口**。

**附带发现（第 6 节）**：审查期间工作区把默认栈检出率从 89.0% 改为 **100.0% (300/300)**。追查后确认来自签名库的 `e6500de`（漏检清单驱动的策展强化），**引擎代码零改动**。新规则是通用攻击技术特征（非语料字面量复制），但**该数字无法自证泛化性**——规则是照着同一份程序化生成的语料的漏检清单写的，再用同一份语料复测，必然收敛到 100%。

**判断**：工程骨架与治理水平已经很好（三轮方向文档的建议被高质量落实即是证据）。但**当前状态不适合直接开源**——不是缺功能，而是 README 有三条宣称经不起第一次点击。

**处理原则**：每条能力二选一——**要么接上线，要么从 README 撤下**。撤下成本各约 10 分钟，接线成本 1–2 小时。**未完成的能力不宣传，比宣传一个空壳好。**

---

## 1. 审计链：一个永远说"没问题"的接口

### 1.1 问题

`src/util/audit_chain.rs` 的算法实现是**正确的**：

- `src/util/audit_chain.rs::append` 计算 `SHA-256(prev_hash ‖ seq ‖ event ‖ timestamp)`；
- `src/util/audit_chain.rs::verify` 从 `"genesis"` 起逐链校验，返回断链处的序号；
- `GET /api/v1/audit/verify`（`src/server/ops.rs::audit_verify`）返回 `chain_length` / `verified` / `break_at` / `recent`。

**但 `append` 没有任何调用方。**

```
$ grep -rn "audit_chain::" src/ --include="*.rs" | grep -v "^src/util/audit_chain.rs"
src/server/ops.rs::audit_verify:    let (len, result, recent) = match crate::util::audit_chain::global_chain().lock() {
```

唯一引用是**读取**（`audit_verify` 端点本身）。全仓没有一处向链里写入事件。

### 1.2 后果

```
$ curl /api/v1/audit/verify
{"chain_length": 0, "verified": true, "break_at": null, "recent": []}
```

**在任何时候、任何攻击下，这个端点都报告"审计链完整"。** 它的语义是"我检查了 0 个事件，没发现问题"——但接口呈现的是"verified: true"，与"我记录并验证了所有安全事件"无法区分。

而 README 第 54 行宣称：

> **🔐 Tamper-evident audit chain** — every security-relevant event is HMAC-SHA-256 chained to the previous entry; `GET /api/v1/audit/verify` detects any tampering

三处失真：
1. "every security-relevant event" —— **没有任何事件被记录**；
2. "detects any tampering" —— 链为空时无从检测；
3. 密钥是**硬编码常量**（见下）。

**（修订：原先此处写"实现用的是裸 SHA-256 而非 HMAC"是错的——`src/util/audit_chain.rs::compute_hash` 确实调用了 `crate::pipeline::rule_dist::hmac_sha256_hex(&self.hmac_key, &digest)`，HMAC 用法正确。）**

但密钥来源有实质问题：`src/util/audit_chain.rs::global_chain` 用的是**硬编码常量** `b"zephyrscan-audit-chain-v1"`。这意味着：

- 任何读到源码的人都能**重算整条链的哈希并伪造任意事件**——"tamper-evident" 对知道源码的攻击者不成立；
- 注释自己承认："for now a derived constant (a full deployment story would use a proper key file or KMS)"；
- 同理，链只存在于进程内存（见 1.3），重启即丢。

所以 README 的 "HMAC-SHA-256" 措辞准确，但**这个 HMAC 保护不了任何人**——密钥是公开的常量。

### 1.3 另一处：链是纯内存的

`src/util/audit_chain.rs` 中没有任何 `fs::write` / 持久化调用——链只存在于进程内存，**重启即丢**。

即使接线了，"tamper-evident" 也只在进程生命周期内成立。真正的篡改检测需要链落到不可回写的存储（append-only 日志、对象存储的 WORM 策略、或至少是文件 + 定期锚定）。

### 1.4 复核：`60de345` 的 Z2 声称已接线，实际未接线

`60de345` 的 commit message 写：

> Z2 — audit chain events: rules reload/rollback/redo append to the HMAC-SHA-256 tamper-evident chain.

**复核结果：`append` 仍然没有调用方。**

```
$ grep -rn "\.append(" src/ --include="*.rs" | grep -v "^src/util/audit_chain.rs"
src/util/logger.rs::file_sink_config:            .append(true)
src/util/logger.rs::file_sink_config:            .append(true)
```

这两处是**日志文件的 append 标志**（`tracing` 的 file sink 配置），与审计链无关。

因此 Z2 是**未完成**的：commit 描述了意图，实现没有落地。`/api/v1/audit/verify` 依然在任何时候返回 `verified: true` 且 `chain_length: 0`。

### 1.5 一处被固化成契约的语义问题

`src/util/audit_chain.rs` 有三个单元测试，其中一个是：

```rust
#[test]
fn empty_chain_verifies() {
    let chain = AuditChain::new(b"k".to_vec());
    assert!(chain.verify().is_ok());
    assert!(chain.is_empty());
}
```

**"空链验证通过"被写成了断言。** 这意味着"把空链的 `verified` 从 `true` 改成 `null`"这个修复会与现有测试冲突——不是逻辑上冲突，而是**这条测试把当前的（不安全的）语义固化成了契约**。

这本身是本轮的一条方法论观察：**测试可以固定正确的行为，也可以固定错误的行为**。空链时"验证通过"在密码学意义上不算错（没有可篡改的东西），但在**接口语义**上错——它让"从未记录"与"记录并验证通过"无法区分。

修复时应当**同时改测试**：空链的语义应当是"未启用"（`verified: null` 或 `state: "empty"`），而不是"通过"。这条测试的存在说明当时的作者把"空链"当成了合法状态，而不是"未初始化状态"。

### 1.6 建议

**方案 A（推荐，2 小时）：接线。** 在真实的安全事件处调用 `append`——至少包括：配置热更被接受/被拒绝、规则集安装/回滚、认证失败、ACL 变更、限流触发、隔离写入。若接线，README 需要注明两点：**密钥来自部署配置而非硬编码常量**、**链只存在于进程内存（重启清空）**。

**方案 B（10 分钟）：从 README 撤下这条宣称**，端点保留但明确返回 `chain_length: 0` 与 `verified: null`（而不是 `true`），并在响应里写明"审计链未启用"。**同时修改 `empty_chain_verifies` 测试** —— 它现在断言的正是要改掉的语义。

**无论选哪个，`verified` 不应在链为空时返回 `true`。** 这是一个"未初始化 ≠ 通过"的语义漏洞——与项目自己的 fail-closed 原则同源。

**若选方案 A，密钥必须可配置。** 硬编码的 `b"zephyrscan-audit-chain-v1"` 让 HMAC 对任何读过源码的人无效——那不是签名，是装饰。

---

## 2. 模糊哈希：142 行完整实现 + 5 个通过的测试 + 零调用方

### 2.1 问题

`src/pipeline/fuzzy.rs` 的实现质量不低：

- `src/pipeline/fuzzy.rs::fingerprint` —— 7 字节窗口的 djb2 n-gram 指纹，超过 4096 个时按步长抽样封顶；
- `src/pipeline/fuzzy.rs::similarity` —— 标准的 Jaccard（交/并）；
- `src/pipeline/fuzzy.rs::StoredFingerprint` —— 序列化结构，带 `sha256` 精确身份与 `threshold`；
- 5 个单元测试。

**但它完全不可达：**

```
$ grep -rn "fuzzy" src/ --include="*.rs" | grep -v "^src/pipeline/fuzzy.rs"
src/pipeline/mod.rs::fuzzy_declaration:pub mod fuzzy;
```

只有一行 `pub mod` 声明。`StoredFingerprint` 与 `payload_similarity` 在模块外零引用，HTTP 路由表里也没有对应端点（26 条路由逐条核对过）。

而 **README 第 53 行**把它列为高亮能力：

> **🧬 Fuzzy hashing** — variant detection beyond exact SHA-256: n-gram similarity identifies payload VARIANTS (the same malware with a changed timestamp), not just identical bytes

### 2.2 一处技术隐患（供将来接线时注意）

n-gram **集合**的 Jaccard 对长度差异敏感：变体通常比原样本长，其指纹集合的并集被拉大，**相似度会系统性偏低**。这意味着"改了几个字节的同族变体"可能因长度差而被判为不相似。

这不是实现错误（Jaccard 用在集合上是对的），但它与 "ssdeep-style" 的直觉预期不同——真正的 ssdeep 用**块哈希 + 编辑距离**，对插入/删除的鲁棒性远高于集合 Jaccard。

接线时应：a) 明确这是 n-gram Jaccard 而非 ssdeep；b) 阈值按载荷长度分档，或改用 ssdeep 的编辑距离语义。

### 2.3 建议

**方案 A（2 小时）：接线。** 最小形态——扫描时同时算 SHA-256 精确匹配与模糊指纹，在报告里给出"与近期某载荷相似度 0.87"；或提供 `GET /api/v1/similar/{sha256}` 查询已存指纹的近邻。需要指纹存储（报告库加一列，或独立的指纹索引）。

**方案 B（10 分钟）：从 README 撤下**这条高亮。

---

## 3. Policy DSL：不可达 + 文档示例与实现语义不符

### 3.1 问题一：不可达

`src/pipeline/policy.rs`（189 行）实现了 JSON 形式的自定义检测规则 DSL：`PolicyRule` / `PolicyCondition`，支持字段名匹配（精确或后缀）、`value_contains` / `value_regex` / `length_above` / `node_count_above` 条件。

**但 `policy::load` 没有调用方：**

```
$ grep -rn "policy::load" src/ --include="*.rs"
src/server/deep_health.rs::deep_health:    let policy_count = crate::pipeline::policy::loaded_count();
```

唯一引用是**读计数**（deep health 端点）。`src/config/mod.rs` 里也没有 `policy_file` / `policy_dir` 之类的配置字段，`conf/*.toml.example` 里同样没有。

所以 `src/pipeline/mod.rs` 里 `findings.extend(policy::evaluate(...))` 这一行**永远对空集合求值**——这条扩展点实际不存在。

**README 未宣称这个能力**（grep `policy dsl` / `policies.json` 均零命中），所以对外没有失真，但 `docs/` 里若有描述则是错的。

### 3.2 问题二：文档示例与实现语义不符

`src/pipeline/policy.rs` 的模块文档给出的示例是：

```json
{
  "name": "suspicious_url_in_message",
  "severity": "critical",
  "when": {
    "field_regex": "body|content",
    "value_contains": "http://bit.ly/"
  }
}
```

而实现是**子串匹配**，不是正则：

```rust
(_, Some(regex)) => {
    // Lightweight: treat as substring match if not a valid regex.
    value.name.contains(regex.as_str())
}
```

```rust
// value_regex: lightweight substring semantics (full regex needs
// a regex crate; substring covers the common cases).
if let Some(pat) = &c.value_regex {
    if !value.value.contains(pat.as_str()) {
```

**字段名叫 `field_regex` / `value_regex`，文档示例给的是真正的正则语法 `"body|content"`，而实现找的是字面量字符串 `"body|content"`——该规则永不命中，且没有任何警告。**

操作员按文档抄一份策略，会得到一条静默失效的规则。

### 3.3 一处好消息

这两个"正则"是**子串匹配**，因此**没有 ReDoS 风险**（这是我最初审查时的怀疑点，核实后确认安全）。如果将来改成真正的正则引擎，必须同步加上编译期复杂度检查或超时保护——`AGENTS.md` 的资源上限不变量同样适用于运营方提供的策略。

### 3.4 建议

**接线（2 小时）** 或 **撤下（10 分钟，但需同步删代码或标注未启用）**。若接线：
- 加配置项 `scan.policy_file`（或 `policy_dir`），在启动与热更时调用 `policy::load`；
- **把字段名改掉**（`field_pattern` / `value_pattern`）或把实现改成真正则 —— 二选一，不能留着"名字叫 regex、行为是 contains"；
- 加载时对"看起来像正则但不是有效正则"的模式发警告；
- 补四类测试（这是 `AGENTS.md` 的硬性要求）。

---

## 4. Quarantine：宣称 encrypted-at-rest，实际明文且永不生效

### 4.1 问题

`src/server/quarantine.rs` 的存储路径：

```rust
// Obfuscate at rest: XOR with the key (repeating).
let key = cfg.obfuscation_key.as_bytes();
let stored: Vec<u8> = if key.is_empty() {
    body.to_vec()                       // ← 键为空即明文
} else {
    body.iter().enumerate().map(|(i, b)| b ^ key[i % key.len()]).collect()
};
```

而 `QuarantineConfig::default()` 的 `obfuscation_key` 是 **空字符串** —— **默认明文落盘**。

更关键的是**配置完全无效**：`store` 的第一句是

```rust
if !cfg.enabled {
    return Err("quarantine disabled".to_string());
}
```

而三处调用点全部硬编码 `default()`：

- `src/server/http/scan.rs` 的扫描路径（`QuarantineConfig::default()`）；
- `src/server/ops.rs::quarantine_list_handler`（`QuarantineConfig::default()`）；
- 单元测试里的 `cfg(dir)` 辅助函数。

`default()` 的 `enabled` 是 `false` → **每次 Quarantine 判定都会记一条 `quarantine store failed` 的 warn，实际什么都没存**。并且**没有任何配置项能启用它**（`src/config/mod.rs` 里没有 quarantine 相关的 section）。

同时 `dir` 硬编码为 `/var/lib/zephyrscan/quarantine`——非容器环境下这个路径通常不存在也不该由进程创建。

### 4.2 与 README 的直接矛盾

README 第 56 行：

> **📋 Quarantine storage** — encrypted-at-rest payload storage with TTL expiry and size caps; `GET /api/v1/quarantine/list` for inspection

三个词与实现不符：

| 宣称 | 实际 |
|---|---|
| **encrypted**-at-rest | XOR，且键默认为空 → **明文** |
| TTL expiry | `ttl_secs` 默认 7 天，但 `src/server/quarantine.rs::purge_expired` **无任何调用方**（`src/main.rs` 的后台清扫只覆盖 cache 与 report store）→ **TTL 完全不生效** |
| size caps | `max_bytes` 默认 0 = 不限 |

### 4.3 复核：`60de345` 的 Z1 声称"从配置取 TTL 与 size cap"，实际仍用 `default()`

`60de345` 的 commit message 写：

> Z1 — quarantine storage now fires: Action::Quarantine actually stores the payload (XOR-obfuscated) in the scan handler where the body bytes are available, **with TTL + size cap from the config**.

**"from the config" 这半句不成立。** 复核后：

- `src/server/http/scan.rs` 的扫描路径仍是 `QuarantineConfig::default()`；
- `src/config/mod.rs` 里**没有任何 quarantine section**（只有 `action_malicious` 的取值枚举里提到 "quarantine sink"）；
- `default()` 的 `enabled` 仍是 `false` → `store` 的第一句 `if !cfg.enabled { return Err(...) }` 依然命中 → **每次 Quarantine 判定仍记一条 warn，实际什么都没存**。

**"actually stores the payload" 这半句也不成立**——扫描路径确实调用了 `store`，但 `store` 立即返回 `Err("quarantine disabled")`。

真正变化的是：调用点从"完全没有"变成了"调用了但被自己的默认配置挡住"。这是从**死代码**变成了**永不成功的活代码**——后者在日志里留下的 warn 更具误导性（运维会以为隔离存储只是偶发失败）。

### 4.4 建议

**接线（1 小时）**：`src/config/mod.rs` 加 `quarantine` section（`enabled` / `dir` / `ttl_secs` / `max_bytes` / `obfuscation_key`），三处调用点改为从 `Settings` 取；`enabled` 默认 **true** 或至少跟随 `Action::Quarantine` 的启用状态；`dir` 默认改为相对路径或由配置显式指定。

**措辞**：若保留 XOR，README 必须写 **"obfuscated at rest (XOR) — not encryption"**。这是安全产品，"encrypted" 这个词会被审计方按字面理解。`SECURITY.md` 已有的 quarantine XOR 风险条目要与实际启用状态一致（当前它写"已知风险"，但实际上该功能根本没启用）。

---

## 5. 六个模块零单元测试

### 5.1 事实

| 模块 | 行数 | `#[test]` 数 |
|---|---|---|
| `src/server/ops.rs` | 435 | **0** |
| `src/server/alerts.rs` | 132 | **0** |
| `src/server/deep_health.rs` | 116 | **0** |
| `src/server/diff.rs` | 141 | **0** |
| `src/pipeline/mutation.rs` | 223 | **0** |
| `src/pipeline/policy.rs` | 189 | **0** |
| `src/pipeline/fuzzy.rs` | 142 | 5 |
| `src/server/quarantine.rs` | 232 | 3 |
| `src/pipeline/ioc.rs` | — | 14 |

`AGENTS.md` 的"Testing Requirements"是硬性要求：

> Every new feature needs at least: Positive ≥1 / Negative ≥1 / Switch ≥1 / Boundary ≥1

`ops.rs` 尤其值得注意——它承载 8 个 HTTP 端点（scan_replay / rules_test / quarantine_list / key_generate / rules_lint / audit_verify / alerts_status / config_drift），是 X 轮的主要产出，全部无测试。

### 5.2 一个方法论提醒

"有路由"不等于"被验证"。这些端点大多有输入校验与边界保护（如 `rules_test` 限制 1–10 个样本、`mutation` 的 `MAX_VARIANTS = 16` 与 1 MiB 载荷上限），说明作者是有意识写防护的——但**没有测试意味着这些边界没有被证明**。

### 5.3 建议

按 `AGENTS.md` 补齐四类测试。优先级：

1. `ops.rs` 的 8 个端点（每个至少一条正向 + 一条边界）——这些是**对外 API 契约**；
2. `mutation.rs`（探针是差异化能力，值得重点测）；
3. `alerts.rs`（外部调用 → 必须测"不触发时绝不发请求"）；
4. `diff.rs` / `deep_health.rs` / `policy.rs`。

---

## 6. 附带发现：默认栈检出率 89.0% → 100.0% 的性质

审查期间工作区出现了新的未提交改动：README 与 `docs/facts.json` 把默认栈检出率从 **89.0% (267/300)** 改为 **100.0% (300/300)**，`facts.json` 的 anchor 写的是 `2026-12-27 main (signatures e6500de curated hardening)`。

追查到来源：**引擎代码没有任何改动**，变化全部来自签名库仓库的 `e6500de` 提交（"miss-driven curated hardening - default detection 89% -> 100%"）。

### 6.1 这次强化本身是合理的

读 `e6500de` 的 diff 后确认，新规则是**通用的攻击技术特征**，不是语料样本的字面量复制：

- `json_path_traversal` 补 `#t5 >= 2`（覆盖 `$t1-$t4` 之外的第 5 种变体）；
- `hl7_command_injection` 补 `%SYSTEMROOT%` / `%COMSPEC%` 等环境变量展开与 URL 编码的 shell 元字符；
- SQL 注入补堆叠查询、Oracle `|| '1'='1'` 及其 URL 编码形式；
- `json_ssrf_internal_target` 补云 metadata 端点（`169.254.169.254` 等）、OpenStack 拼写变体、RFC1918 + 管理路径组合；
- 新增 `xml_soap_command_execution`（envelope 门控 + 单个执行词即触发），以及锚定在参数/段行上的编码命令体告警规则（避免同一摘要的其它位置误触发）。

这些是**真实的攻击技术**，不是为通过测试而写的补丁。FP 保持 0/900 也是有意义的约束。

### 6.2 但这个数字**无法自证泛化性**

关键在于语料的性质：`scripts/build_dataset.py` 是**程序化生成器**（固定 seed、固定的 payload 家族表、固定的三层混淆包装），语料规模是 300 恶意 + 900 良性。

这次强化的输入是 `evaluate_corpus.py` 输出的**漏检清单**（33 个 miss），然后针对这 33 个 miss 逐条补规则，再用**同一个语料**复测。结果必然是 100%。

这在方法论上是**用测试集反推实现**——规则确实更好了（同语料从 89% 到 100% 说明覆盖了此前漏掉的技术变体），但**这个 100% 不构成"检测能力的度量"**：

- 它衡量的是"规则覆盖了生成器能产出的变体"，不是"规则覆盖了现实世界的变体"；
- 同一个生成器 + 同一份漏检清单 + 同一份语料，闭环内必然收敛到 100%，无论规则写得好不好；
- 唯一能自证泛化的方式，是**独立于规则开发过程的 held-out 语料**。

### 6.3 建议

**不要把 100.0% 作为对外的检测能力宣称。** 三个可选做法：

1. **保留 100% 作为内部基线**，但 README 对外仍标注它测的是"合成语料变体"（README 现有诚实口径段已经这样写了："these numbers measure generalization to unseen *variants of the generated classes*, not field performance against real attacker tooling"——这句话是准确的，**保留它**）；
2. **建一份真正 held-out 的语料**：由**不参与规则开发**的一方（或用另一个 seed + 更宽的 payload 家族表）生成，用它做最终门禁；
3. **把 `facts.json` 的 `detection_pct` 拆成两个字段**：`corpus_detection_pct`（当前语料，可达 100%）与 `holdout_detection_pct`（独立语料，未知）。CI 门禁用后者。

**特别提醒**：README 的"Known Limitations"第 4 条已经诚实地写着"The L2 model is trained on a synthetic corpus — the measured 99.7% is generalization across generated variants, not a field-tested rate against real attacker tooling."** 这条口径是准确的，不要因为检出率变成 100% 就把它删掉或弱化。**一个 100% 的数字配上一句"这是合成语料"是可信的；一个 100% 的数字配上"实测检出率"就是误导。**

### 6.4 一个附带观察：observe 模式的门禁缺少 CI 证据

`e6500de` 的验证声明里有 "imported-on @2000ms 300/300" —— 即社区规则开启后（observe 模式）语料门禁也是 300/300，FP 仍为 0。

**这个结果是对的**（observe 模式下 imported 证据不参与阻断，因此默认栈判定不受影响），符合 D1 的设计意图。

**但它目前没有 CI 证据**：

- 签名库仓库的 `.github/workflows/validate.yml` 只做 YARA 语法校验与哈希文件格式校验，**不启动引擎、不跑语料门禁**；
- 主仓库 CI 虽已在 `f22fd95` 里 checkout 签名库（`.github/workflows/ci.yml` 的 test job），**但没有开启 `scan.rules_imported_enabled` 的门禁步骤**——checkout 了却没用它。

也就是说，**"observe 模式不破坏默认栈判定"这条性质目前靠人工验证维持，没有回归保护**。这是 `f22fd95` 声称的"社区规则路径在 CI 首次运行"的实际完成度：checkout 做了，路径还没跑起来。

**建议**：在 CI 的语料门禁前加一步——用独立 profile（不改默认栈口径）起一次 `scan.rules_imported_enabled = true` 的服务，跑同一个语料门禁，断言 300/300 且 FP 0。这条断言的价值很高：它是 **observe 模式语义的常驻证明**——一旦有人把 imported 证据改成可参与阻断，这条门禁会立刻变红。

---

## 7. 其它核对结论（无问题，记录以免重复审查）

以下模块经核对**实现正确且有真实接线**，本轮不列为问题：

| 模块 | 核对结论 |
|---|---|
| `mutation_probe` | 变体上限 16、载荷上限 1 MiB、仅 UTF-8 载荷；逃逸判定用 `report.should_block()`（真实阻断判定）而非 verdict 字符串比较；`lost_rules` 用集合差做归因 —— **正确** |
| `rules_test` | 独立编译单条规则并对样本扫描，输入限 1–10 个 —— **可用**，是运营方的规则沙箱 |
| `scan_replay` | **诚实的降级**：报告库不存载荷字节（符合"无载荷字节入日志/报告"的不变量），因此返回原判定 + 当前规则集指纹 + 明确提示"请重新提交载荷" —— **设计正确** |
| `rules_lint` | 转发 `crate::pipeline::rules::lint()` —— 有实现 |
| `audit_chain` 算法本体 | prev-hash 链 + verify 断链定位 —— **算法正确**（问题在未接线与措辞，不在算法） |
| `deep_health` | 汇总各组件状态 —— 有实现 |
| `alerts` | 由 `src/server/mod.rs::record_scan` 触发，`fire_if_matching` 按判定匹配 —— 有接线 |
| `diff` | 扫描差异对比端点 —— 有路由 |
| `policy::evaluate` 的安全性 | 所谓"regex"实为子串匹配，**无 ReDoS 风险** |
| `fetch_ti_feeds.py` | 离线脚本、有超时、"只增不减"的块列表语义（`existing \|= new`，不删除既有条目）—— **可用** |

---

## 8. 执行顺序建议

```
P0 · 语义失真（对外可信度）—— 合计约 40 分钟
  ├─ audit/verify：链为空时 verified 返回 null 而非 true
  ├─ audit chain：接线 append 到真实安全事件，或撤下 README 宣称
  │   （接线时措辞改 SHA-256 而非 HMAC，并注明进程内语义）
  ├─ fuzzy hashing：接线并暴露端点，或撤下 README 宣称
  └─ quarantine：README 的 "encrypted" 改为 "obfuscated (XOR)"，
      或在真正启用且用密钥前先撤下这条宣称

P1 · 功能可达性 —— 约 4 小时
  ├─ quarantine 配置化：src/config/mod.rs 加 section，三处调用点改读 Settings
  ├─ policy DSL：加配置项 + 接线 load，或明确标注未启用
  │   （接线时字段名与语义必须一致：regex 就用真则，否则改名 pattern）
  └─ mutation / alerts / diff / deep_health：补四类测试

P1 · observe 模式的 CI 门禁 —— 约 30 分钟
  └─ 在已 checkout 的签名库之上，用独立 profile 起 rules_imported_enabled=true
     的服务跑同一语料门禁，断言 300/300 且 FP 0
     （这是 observe 语义的常驻证明：一旦 imported 证据可参与阻断，此门禁立刻变红）

P2 · 验证补齐 —— 约 1 天
  └─ ops.rs 的 8 个端点补契约测试（正向 + 边界）

P2 · 检出率口径 —— 约 2 小时
  └─ facts.json 拆 corpus_detection_pct 与 holdout_detection_pct
  └─ 保留 README "Known Limitations" 第 4 条（合成语料口径）不动
  └─ CI 常驻断言：imported-on（observe 模式）语料门禁仍为 300/300 且 FP 0
```

**P0 的取舍原则**：每条能力二选一，接线或撤下。**撤下永远不算失败**——一个诚实的"这个能力还在开发中"比一个点开发现"verified: true"但链是空的要好。开源项目的信任来自"宣称的东西真的能用"，一次失真的宣传会抵消十项真能力。

---

## 9. 明确不建议

1. **不要在接线这些模块的同时再加新功能。** X/Y 两轮已经铺开 12 个子系统，验证面没跟上。**当前的瓶颈是"宣称与实现对齐"，不是能力数量。**
2. **不要用"文档说明这是实验性功能"来替代撤下或接线。** README 的高亮区是承诺清单，不是路线图——把未完成的东西放进高亮区，等于给出无法兑现的承诺。
3. **不要保留"空实现但返回成功"的端点。** `verified: true`（链为空）与任何"降级但返回正常"的接口都是同一类问题：**用成功的外观掩盖没有做事**。这与项目自己的 fail-closed 原则直接冲突。
4. **不要重新评估发布时机。** 本文件评估的是能力对齐，不是"要不要发"。对齐完成后，发布决策才有意义。
5. **不要动已验证正确的部分。** mutation_probe 的边界、scan_replay 的诚实降级、audit_chain 的算法本体、TI feed 的只增不减语义——这些都是对的，不要顺手"重构"。

---

## 一句话

X/Y 两轮把能力面从 5 个子系统铺到 17 个，但**验证面与宣称面没有跟上**：三个模块（含两个 README 高亮能力）完全不可达，quarantine 因默认配置而永不生效且宣称 "encrypted" 实为明文，六个模块零单元测试；**这一轮的问题不再是"做不到"，而是"说了但没做到"——而后者对开源项目的伤害更大，因为它出现在用户点击的第一个瞬间。**
