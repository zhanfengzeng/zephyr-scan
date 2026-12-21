---
name: zephyr-git
description: ZephyrScan 的 Git 提交规范。适用于编写提交信息、创建 PR、管理分支、审查变更。
version: 1.0.0
---

# ZephyrScan Git 提交规范

## 提交信息格式

使用 [Conventional Commits](https://www.conventionalcommits.org/) 规范：

```
<type>(<scope>): <subject>

<body>

<footer>
```

### Type（必填）

| Type | 说明 | 示例 |
|---|---|---|
| `feat` | 新功能 | `feat: add heuristic scanning` |
| `fix` | Bug 修复 | `fix: resolve ICAP offset calculation` |
| `docs` | 文档变更 | `docs: update API reference` |
| `style` | 格式调整（不影响逻辑） | `style: reformat with rustfmt` |
| `refactor` | 重构（不新增功能也不修复 Bug） | `refactor: extract config loader` |
| `perf` | 性能优化 | `perf: reduce parser allocations` |
| `test` | 测试相关 | `test: add precheck edge cases` |
| `build` | 构建系统或依赖 | `build: upgrade yara-x to 1.25` |
| `ci` | CI/CD 变更 | `ci: add coverage upload` |
| `chore` | 其他杂项 | `chore: update .gitignore` |

### Scope（可选）

模块名，用小写：

| Scope | 说明 |
|---|---|
| `icap` | ICAP 服务器 |
| `http` | HTTP API |
| `pipeline` | 扫描管线 |
| `precheck` | 预检 |
| `parser` | 解析器 |
| `rules` | 规则引擎 |
| `heuristic` | 启发式分析 |
| `cache` | 缓存 |
| `report` | 报表 |
| `config` | 配置 |
| `logging` | 日志 |
| `deps` | 依赖 |

### Subject（必填）

- 使用**英文**
- 首字母**小写**
- 结尾**不加句号**
- 使用**祈使语气**（"add" 而非 "added" 或 "adds"）
- 长度 **≤ 72 字符**

### Body（可选）

- 使用**英文**
- 说明**为什么**这样改，而非**改了什么**
- 每行 ≤ 72 字符

### Footer（可选）

- 关联 Issue：`Closes #123`、`Refs #456`
- 破坏性变更：`BREAKING CHANGE: <描述>`

## 示例

### 简单提交

```
feat: add streaming reception support
fix: resolve ICAP preview header parsing
docs: update testing guide
```

### 带 scope 的提交

```
feat(icap): add Preview mode for early verdicts
fix(precheck): handle empty content-type header
refactor(cache): extract multi-level cache manager
perf(parser): reduce XML parsing allocations
```

### 带 body 的提交

```
feat(report): add scan reporting with CLI and HTTP API

Reporting reuses the existing cache.persistence database connection
instead of introducing a new SQLite dependency. This keeps the
dependency footprint minimal while providing both CLI and HTTP
query interfaces.

The HTTP API is behind report.api_enabled (default false) so
production deployments don't expose statistics unintentionally.
```

### 破坏性变更

```
feat(config)!: change cache config structure

BREAKING CHANGE: cache.persistence now uses a nested table instead
of flat keys. Existing configs need to be updated.

Migration:
  [cache]
  persistence_url = "..."  →  [cache.persistence]
                              url = "..."
```

## 分支规范

| 分支 | 用途 | 命名 |
|---|---|---|
| `main` | 主分支，始终可部署 | — |
| `feat/<name>` | 新功能 | `feat/streaming` |
| `fix/<name>` | Bug 修复 | `fix/icap-offset` |
| `docs/<name>` | 文档 | `docs/testing-guide` |
| `refactor/<name>` | 重构 | `refactor/config-loader` |
| `release/<version>` | 发布准备 | `release/0.2.0` |

### 分支流程

```bash
# 1. 从 main 创建分支
git checkout main
git pull
git checkout -b feat/streaming

# 2. 开发并提交
git add -A
git commit -m "feat: add streaming reception"

# 3. 推送到远程
git push -u origin feat/streaming

# 4. 创建 PR
gh pr create --title "feat: add streaming reception" --body "..."

# 5. 合并后清理
git checkout main
git pull
git branch -d feat/streaming
```

## PR 规范

### PR 标题

与提交信息格式相同：`<type>(<scope>): <subject>`

### PR 描述

```markdown
## Summary

- 简要描述变更内容（1-3 条）

## Test Plan

- [ ] 单元测试通过
- [ ] 集成测试通过
- [ ] 手动测试（如需要）

## Checklist

- [ ] 代码符合项目规范
- [ ] 测试已更新
- [ ] 文档已更新
```

## 禁止事项

1. **不添加 AI 指纹** —— 禁止 `Co-Authored-By: Claude` 等 AI 标识
2. **不提交敏感信息** —— 密钥、密码、token 不得入库
3. **不提交生成文件** —— `target/`、`*.onnx`、`data/` 已在 `.gitignore`
4. **不直接推送到 main** —— 通过 PR 合并
5. **不跳过 CI 检查** —— `cargo fmt`、`cargo clippy`、`cargo test` 必须通过

## 提交前检查

```bash
export PATH="/c/Users/admin/.cargo/bin:$PATH"

# 1. 格式化
cargo fmt --all

# 2. 静态检查（等同 ESLint）
cargo clippy --all-targets --all-features

# 3. 测试
cargo test

# 4. 确认无 AI 指纹
git log --format="%B" -1 | grep -i "co-authored" && echo "WARNING: AI fingerprint found"
```

## 常用命令

```bash
# 查看提交历史
git log --oneline -20

# 查看某次提交的详情
git show <commit>

# 修改最近一次提交
git commit --amend

# 交互式 rebase（整理提交历史）
git rebase -i HEAD~3

# 撤销工作区修改
git checkout -- <file>

# 暂存当前修改
git stash
git stash pop
```
