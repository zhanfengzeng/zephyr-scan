# ZephyrScan 开源就绪度评估（2026-12-27）

> **阶段**：开发阶段，暂不开源。本文件评估的是**「转 public 时还差什么」**，不是发布期动作的执行计划。
> **基线**：`main` @ `bd232eb`（X/Y 两轮共 19 个提交已落地，+3,423 行），另有 4 个文件已修改 + 1 个未跟踪文件未提交。
> **性质**：一次性评估快照 + 可执行收尾清单。不是滚动路线图；修复完成后本文件即失效，转入 `docs/audit-log.md` 记录。
> **方法**：只读核对（源码阅读 + CI 配置阅读 + 签名库目录清点 + `cargo check --all-targets` 编译检查 + 两个门禁脚本）；**未运行 `cargo test` / `clippy` / `fmt`，未修改任何代码**。

## 0. 结论先行

**工程侧已就绪。剩余缺口不是功能，是「第一次 clone 的五分钟体验」与「对外数字一致性」——两者都是小时级工作量，不是天级。**

| 维度 | 状态 |
|---|---|
| 代码与测试 | ✅ 878 测试 · 编译通过 · CI 八道门禁 · 双平台 · 属性测试 · fuzz 六目标 · SBOM |
| 开源治理 | ✅ SECURITY.md 有响应承诺 + 主动披露 4 条已知风险 · CONTRIBUTING.md 定义 PR 门槛 · 3 个 issue 模板 · release workflow 带证据资产 · dependabot |
| 供应链与许可证 | ✅ Apache-2.0 · cargo-deny 白名单每条带理由与到期日 · 签名库独立仓库（1,694 文件 / 28,175 编译规则 / 144,050 条 IOC） |
| **首次体验** | ⚠️ **唯一真阻断项** — README Quick Start 缺签名库获取步骤；CI 也不拉签名库，社区规则路径从未在 CI 被测 |
| **对外数字一致性** | ⚠️ README 自相矛盾（28,000 vs 6,000）；MSRV 三处不一致；工作区未提交 |

三个必须做的（详见下文各节）：

1. **README 补签名库获取步骤，并修正第 298 行的过期数字** —— 15 分钟，阻断性。
2. **CI 拉签名库，让 `rules_imported_enabled` 路径进入 CI** —— 30 分钟，高价值。
3. **修 MSRV 声明、清理 warning、提交 quarantine 模块** —— 20 分钟。

合计**约半天**。

本次核对共发现**四处对外数字偏差**，全部属于"没有事实源"这一类：README 内部的 28,000 vs 6,000（签名库规模）、CONTRIBUTING.md 的 MSRV 1.80、README 的注入标记 30（实际 25）、签名库规模本身过期（实际 1,694 文件 / 28,175 编译规则 / 144,050 条 IOC）。修法不是逐个改数字，而是**给这些数字建事实源并让 CI 校验**。

**一句话**：这个项目缺的不是一个功能，是一个陌生用户 clone 下来跑起来时的第一印象——而第一印象决定开源项目的生死。

---

## 1. 已经到位的部分（逐项验证）

以下每一项都经过实际核对，不是读 README 推断的。

### 1.1 代码与测试

- **`cargo check --all-targets` 通过**（本次实测，6.61 s 增量）。
- **878 个测试**（`docs/facts.json` 的 `tests` 字段，与 README 的 "878 passing / 0 failed" 一致，`scripts/facts.py --check` 通过）。
- **CI 八道门禁**（`.github/workflows/ci.yml` 的八个 job）：`msrv` / `test` / `performance` / `supply-chain` / `model-eval` / `coverage` / `docker`，加上 `release` 工作流。门禁内容：`cargo fmt --check`、`cargo clippy --all-targets --all-features`、`cargo test --all-targets`、被 `#[ignore]` 的真实后端集成测试（Redis 7 + Postgres 16 服务容器）、`cargo deny check advisories licenses sources`、`cargo llvm-cov` 覆盖率下限、语料检出率/误报率门禁、变异语料门禁、性能门禁。
- **双平台 CI**：`ubuntu-latest` + `windows-latest`。
- **属性测试已落地**（`tests/property_invariants.rs` 用 `proptest`，覆盖 stage-error 升级、reload 冻结、解析器节点/深度上限、日志不含载荷字节）。
- **fuzz 六目标**（`fuzz/fuzz_targets/`：archive_heuristics / pdf_analyze / unpack_archives / decode_mime / scan_payload / vba_analyze）。
- **SBOM**：CycloneDX 1.5，CI 每次构建生成。

### 1.2 开源治理

- **`SECURITY.md` 质量高于一般项目**：明确「不要公开报漏洞」、引导到 GitHub Private Advisories、承诺 7 天确认 / 30 天评估、90 天 embargo、无奖金但给署名、依赖公告由 CI 强制。**主动披露 4 条已知风险**（回调跟随重定向、ICAP 明文、X.509 热重载与 OCSP 未实现、深度解析为启发式优先）。
- **`CONTRIBUTING.md`** 定义了 PR 门槛与「非谈判不变量」，并把正确性标准写成一句可执行的话：「would I route production mail through this?」。
- **3 个 issue 模板**：`bug-report.md` / `detection-miss.md`（专用于「漏扫」与「误报」，这直接服务项目的差异化定位）/ `config.yml`（禁止空白 issue，指向私有漏洞通道）。
- **`release.yml`** 自动构建 release 二进制、生成 SBOM、跑基准门禁与语料门禁，**把证据文件一并挂到 release**——这是「可验证声誉证据」目标函数的自动化实现。
- **dependabot** 已配置。

### 1.3 供应链与许可证

- **Apache-2.0**（`LICENSE` 完整）。
- **`deny.toml`** 的许可白名单覆盖 MIT / Apache-2.0 / BSD / ISC / Zlib 等；advisories 忽略项**每条带理由与到期日**（如 `RUSTSEC-2026-0543` chrono，标注 2027-06-30 复审）；CI 强制执行。
- **签名库是独立仓库**（`zephyr-scan-signatures`，已 gitignore）：**1,694 个 `.yar` 文件 / 28,175 条编译规则 / 144,050 条 IOC**（SHA256 119,511 · SHA1 10,114 · MD5 9,763 · 字符串 IOC 4,662）。覆盖 5 个社区镜像（signature-base 755 / yara-rules 548 / strangereal-dailyioc 210 / mandiant-redteam 172 / yara-forge 1）+ 策展集 8 个文件（documents / binary / office / pdf）。签名库自身有 Apache-2.0、README 与 `validate.yml` 工作流。
- **无硬编码密钥**（全仓扫描 `api_key` / `secret` / `password` / `token` 的字面量赋值，零命中）。
- **个人身份信息只出现在 `Cargo.toml` 的 `repository` URL**（正常）。

### 1.4 差异化能力（值得单独说）

第三轮方向文档提出的四项已全部落地，README 高亮区如实反映了：

| 能力 | 落地形态 |
|---|---|
| 信任分级的规则 | provenance 标签（curated / distributed / imported / unknown）随每个 finding；imported 默认 observe |
| 覆盖度可查询 | 每次扫描带 coverage 向量；`GET /api/v1/coverage/trend` 回答盲区是否在收缩 |
| 主动对抗探测 | `POST /api/v1/scan?mutation_probe=N` 生成 N 个语义等价变体，报告哪些变异会逃逸检测 |
| 规则信誉 | `GET /api/v1/rules/reputation` 按有效性排序 |
| 多语言注入探针 | 25 条中英俄阿提示注入标记（英 10 / 中 7 / 俄 3 / 阿 1 / 语言无关 4），always-on，不依赖 LLM |

这五项**在市面上没有对标物**。ClamAV 无来源概念、无信誉、无覆盖声明；YARA-X 只做引擎不做编排；VirusTotal 做多引擎比对但不主动生成变体探测自己的盲区。

---

## 2. 缺口一：首次体验（阻断项）

### 2.1 问题

**README 的 Quick Start 只有三步，没有签名库获取步骤。**

```
cargo build --release
for f in conf/*.toml.example; do cp "$f" "${f%.example}"; done
./target/release/zephyr-scan --config conf/zephyrscan.toml
```

但 `scan.rules_dir` 的默认值是 `./zephyr-scan-signatures/yara`（`src/config/mod.rs` 的 `ScanConfig::default`），而该目录**不在主仓库内**——它被 `.gitignore` 排除（`/zephyr-scan-signatures/`），是独立的 `zephyr-scan-signatures` 仓库。

**后果**：陌生用户按 README 走完三步，得到的是一个**只有 24 条内置签名、0 条 IOC**的引擎，而同一份 README 的高亮区写着「~28,000 community YARA rules」。第一印象是"宣传与实物不符"。

README 的 `## 📚 Signatures` 章节（第 298 行）确实提到了签名库仓库并给了配置片段，但那是在 Quick Start **之后 140 行**的位置，且没有说明"这是必须先做的第一步"。

对照：`CONTRIBUTING.md` 的 Setup 段落**有**这一步（`git clone git@github.com:...zephyr-scan-signatures.git   # optional: full YARA set`）——但那面向贡献者，不面向使用者，且标注为 "optional"，与"无它则只有 24 条规则"的事实不符。

### 2.2 连带问题：社区规则路径在 CI 里从未被测

`.github/workflows/ci.yml` 有 8 处 `actions/checkout`，**全部是主仓库，没有第二处 checkout 签名库**。全仓 grep `imported` / `rules_imported_enabled` 在 ci.yml 中**零命中**。

这意味着：

- `scan.rules_imported_enabled = true` 这条路径——**V1 引入 5,345 条规则的核心路径，也是 provenance / observe 模式所在的那条路径**——从未在 CI 中执行过；
- 上一轮评估中发现的 observe 语义、provenance 标注等问题，其修复**没有 CI 回归保护**；
- 对开源用户而言，社区规则是可选能力，但它是项目宣称能力的核心构成。

### 2.3 修复建议

**修 1.1 — README Quick Start 补齐为五步，并把签名库标注为必需而非可选：**

```bash
git clone https://github.com/zhanfengzeng/zephyr-scan.git
git clone https://github.com/zhanfengzeng/zephyr-scan-signatures.git   # REQUIRED for the full rule set
cd zephyr-scan
cargo build --release
for f in conf/*.toml.example; do cp "$f" "${f%.example}"; done
./target/release/zephyr-scan --config conf/zephyrscan.toml
```

并在 README 顶部加一句明确说明：**不拉签名库也能跑，但只有内置签名集（24 条规则），日志会记录 fallback。**

**修 1.2 — README `## 📚 Signatures` 章节的数字改为签名库仓库的当前真值**，并链接到签名库自己的 README（那里数字是准的），避免两处各说一套。

**修 1.3 — CI 增加签名库 checkout，让社区规则路径进 CI。**

`.github/workflows/ci.yml` 的 `test` job 增加一步：

```yaml
- uses: actions/checkout@v4
  with:
    repository: zhanfengzeng/zephyr-scan-signatures
    path: zephyr-scan-signatures
```

然后在语料门禁前，用 `scan.rules_imported_enabled = true` 起一次服务，跑一次带社区规则的语料评估。**建议用独立 profile 而不是改默认值**——默认栈的数字（89.0% / FP 0）是当前的基线口径，不能因为加了社区规则而改变。社区规则在 observe 模式下不应影响判定，这正是需要 CI 证明的性质。

**修 1.4 — 启动时给出可执行的提示。**

`src/main.rs` 的规则加载失败分支已经会记录 fallback（`rules.rs` 的 `record_rules_fallback` + warn 日志）。建议把这条 warn 升级为**面向使用者的可操作提示**：明确告知"未找到签名库仓库，请 clone https://github.com/zhanfengzeng/zephyr-scan-signatures.git 到 ./zephyr-scan-signatures，或设置 `scan.rules_dir`"。现在的 warn 只说"rule engine unavailable; scanning with the built-in signatures only"，用户不知道下一步做什么。

**修 1.5 — `CONTRIBUTING.md` 的 "optional: full YARA set" 改为说明无它时的实际能力差异。**

---

## 3. 缺口二：对外数字一致性

### 3.1 问题

**同一份 README 里的两个规则数互相矛盾：**

| 位置 | 声称 |
|---|---|
| README 高亮区（第 48 行） | "~28,000 community YARA rules (5 mirrors incl. YARA Forge)" |
| README `## 📚 Signatures`（第 298 行） | "~6,000 YARA rules across 758 files, ~3,000 IOC hashes (counted from the repo)" |

签名库仓库自己的 README 写的是：**1,694 个 `.yar` 文件 / 28,175 条编译规则 / 119,511 SHA256 / 10,114 SHA1 / 9,763 MD5 / 4,662 字符串 IOC**。

主仓库 README 的第 298 行停留在签名库扩张之前（~6,000 / 758 / ~3,000），且那句 "counted from the repo" 的措辞暗示它**曾经是数过的**——现在与实际差了近 5 倍（规则数）与 48 倍（IOC 数）。

这类矛盾的开源代价是直接的：**第一个提 issue 的人就会发现**，而这恰好发生在"宣传 vs 实物"的印象窗口里。

### 3.2 修复建议

**修 2.1 — 第 298 行改为引用签名库的真值**，并把计数来源改为可复现的脚本而不是手写数字：

```
Rules and hashes live in a separate repository — zephyr-scan-signatures —
1,694 YARA files (28,175 compiled rules) and 144,050 IOC entries.
Count them yourself: python3 scripts/count_signatures.py --repo ../zephyr-scan-signatures
```

签名库仓库里已有 `scripts/update_signatures.py`，可以扩展出一个只读的计数函数；或者在主仓库加一个只读脚本，指向签名库路径。这样**数字由工具生成，与方向 A1 的 `scripts/facts.py` 同一思路**。

**修 2.2 — 把签名库规模纳入 `docs/facts.json` 的事实体系**，让 `scripts/facts.py --check` 同时校验主仓库 README 与签名库 README 的数字一致。**这比修一次数字更值钱**——它让这类漂移在 CI 里必然失败，而不是等一个人去发现。

**修 2.3 — 注入标记数量同样需要校正（本次核对发现）。**

README 高亮区写「30 prompt-injection markers in English, Chinese, Russian, Arabic」，而 `src/pipeline/llm.rs::INJECTION_MARKERS` 的实际条目是 **25 条**（英文 10 + 中文 7 + 俄文 3 + 阿拉伯文 1 + 语言无关 4）。这是**第四处**对外数字偏差（前三处：README 内部的 28,000 vs 6,000、CONTRIBUTING 的 MSRV 1.80、签名库规模）。

它与修 2.2 是同一个问题的四个实例：**对外数字没有事实源**。修 2.2 建立的 `facts.py` 校验应当一并覆盖这些条目（规则数、IOC 数、注入标记数），否则下一次扩张时还会漂。

---

## 4. 缺口三：声明不一致与工作区状态

### 4.1 MSRV 三处不一致

| 位置 | 声明 |
|---|---|
| `Cargo.toml` 的 `rust-version` | **1.89** ✅ |
| `.github/workflows/ci.yml` 的 msrv job matrix | **1.89** ✅ |
| `docs/deployment.md` | **Rust 1.89+** ✅ |
| `CONTRIBUTING.md` | **"MSRV 1.80"** ❌ |

`CONTRIBUTING.md` 是外部读者的**第一份**技术文件，也是贡献者查 MSRV 的第一处依据。改为 1.89。

### 4.2 编译警告

`cargo check --all-targets` 实测：

```
warning: fields `stage_parser_us`, `stage_heuristic_us`, and `stage_decode_us` are never read
  --> src/util/metrics.rs
```

（`stage_rules_us` 已在上次检查后被使用或删除，警告数从 2 降到 1。）

CI 的 clippy **没有加 `-D warnings`**，所以不会让 CI 红——但项目在多处文档与 commit message 中自述「clippy clean」，当前状态不满足这个自述，开源后会被读者注意到。

处理方式二选一：把四个 `stage_*_us` 字段真正接入指标导出（它们看起来是为 per-stage timings 准备的，X2 轮加了 `src/pipeline/` 的分阶段计时），或者删掉未使用的字段。**前者更符合项目的意图**——分阶段耗时对网关运营是有价值的指标。

### 4.3 工作区未提交

```
 M src/server/http/mod.rs
 M src/server/mod.rs
 M src/server/ops.rs
 M src/util/metrics.rs
?? src/server/quarantine.rs
```

Y6 的 quarantine 端点（`GET /api/v1/quarantine/list`）已接线但未提交。其中有一处**新发现的问题**：

`src/server/ops.rs::quarantine_list_handler` 里：

```rust
let cfg = crate::server::quarantine::QuarantineConfig::default();
let entries = crate::server::quarantine::list(&cfg);
```

`QuarantineConfig` 有 `dir` / `ttl_secs` / `max_bytes` / `obfuscation_key` 四个实际配置项，但这里**硬编码了 `default()`**——运营方配置的隔离目录不会被读取，列表端点会去读默认目录。这是一处**配置与行为脱节**，应当在提交前修正（从 `AppState` 的 settings 取实际配置）。

另注：`QuarantineConfig::obfuscation_key` 的注释写明「XOR key for at-rest obfuscation (a full AES story needs a managed key; XOR is the honest 'not plaintext' floor)」——**XOR 不是加密**。这是诚实的注释，但隔离库里的载荷若含敏感数据，XOR 只防"随手 cat 一下"级别的窥探，不防有心的攻击者。这个取舍需要在 `SECURITY.md` 的已知风险里补一条（目前没有覆盖 quarantine）。

### 4.4 内部文档会误导定位

`zephyr-scan-project-brief.md` **被 git 跟踪**（未被 gitignore），内容是项目最初的 brief，定位为 **"AI-powered content security scanning engine"**，并明确写着 "Not: A general-purpose antivirus engine (no PE/ELF binary malware detection)"——而引擎现在**已经**覆盖 PE/ELF。

文件顶部虽有 HISTORICAL 标注与"scope statements predate the binary analysis work"的说明，但一份被跟踪的内部文档写着与最终定位相反的定位，公开后会持续制造混淆（读者、搜索结果、AI 助手都会读到它）。

**建议二选一**：
- 移入 `docs/archive/`（与其它一次性快照一致），或
- 改写为「项目起源与定位演化史」，把最终定位明确写在开头。

---

## 5. 建议的执行顺序

```
第一步（阻断项，15 分钟）
  └─ README Quick Start 补签名库 clone 步骤 + 标注为必需
  └─ README 第 298 行数字改为签名库真值

第二步（高价值，30 分钟）
  └─ CI 增加签名库 checkout
  └─ 用独立 profile 跑一次带社区规则的语料门禁（不改变默认栈基线）

第三步（收尾，20 分钟）
  └─ CONTRIBUTING.md MSRV 1.80 → 1.89
  └─ metrics.rs 未使用字段：接入导出或删除
  └─ quarantine_list_handler 改为读取实际配置
  └─ 提交 quarantine 模块

第四步（防止复发，1 小时）
  └─ 签名库规模纳入 facts.json，facts.py --check 同时校验两个仓库
  └─ 启动 fallback 提示升级为可操作指引
  └─ project-brief 移入 docs/archive/ 或改写
  └─ quarantine 的 XOR 局限写入 SECURITY.md 已知风险
```

前 4 步做完，**技术侧的开源阻断项清零**。

---

## 6. 关于「什么时候发」

本文件不评估发布时机（那是产品决策）。但有几条与工程状态相关的事实供决策参考：

1. **差异化能力已经成型且无对标**——mutation_probe、coverage/trend、rules/reputation、多语言注入探针，任何一个单独拿出来都够写一篇有传播力的工程文章。**开源的传播价值已经具备，不需要再等更多功能。**
2. **持续开发的边际收益在下降**——X/Y 两轮 19 个提交 +3,423 行，能力面铺得很开。再加功能的边际收益，低于把现有能力讲清楚的收益。
3. **README 的定位已经是发布级的**——"Why ZephyrScan"、"Detection Layers"、"Threat Coverage" 都在讲**为什么**而不只是**是什么**。这在开源项目里是稀缺的。
4. **发布后的第一个 issue 很可能是数字类**——第 298 行那句 "counted from the repo" 是最容易被抓住的地方。

**建议的文章角度**（不是"我做了一个扫描引擎"）：

- 「**我如何让一个扫描器证明自己看不见什么**」——coverage 向量 + 漏扫透明化，对应"漏扫透明化率"这个定位；
- 「**让扫描器主动攻击自己**」——mutation_probe，对应 AI 时代攻击者变体成本趋零；
- 「**28,000 条社区规则为什么不信任**」——provenance 分级 + observe 模式 + 信誉分，对应规则供给膨胀时代"可信度才是稀缺资源"。

---

## 明确不建议

1. **不要为了发布再补功能。** 能力面已足够，且新功能会推迟发布、扩大待验证面。
2. **不要在发布前重写文档结构。** README 已经是发布级，只修数字与步骤即可。
3. **不要把签名库合并进主仓库。** 独立仓库是对的：规则更新频率与引擎发布频率不同，且 `rule_dist` 的签名分发机制以独立 bundle 为前提。
4. **不要在发布前调整定位。** 项目在 `MEMORY.md` 里的定位结论（「开源 ICAP/HTTP 文件闸门 + 可审计 verdict 编排层」，差异化指标是漏扫透明化率而非检出率）经过三轮落地已经自洽——README 高亮区的措辞正是这个定位的对外表达。`zephyr-scan-project-brief.md` 的旧定位应当改写或归档，而不是反过来改 README。

---

## 一句话

**工程完备度已到位（878 测试、八道 CI 门禁、完整治理文件、无密钥泄露、依赖面清晰），离「能开源能用」只差一次收尾：补齐签名库获取步骤、修正对外数字、清理工作区——半天工作量；真正的剩余风险不在代码，而在第一个陌生用户的前五分钟。**
