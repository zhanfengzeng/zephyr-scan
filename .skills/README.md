# ZephyrScan Skills

为本项目工作的每个 AI 代理提供的共享技能定义。

## 工作原理

`.skills/` 是**唯一真实来源**。每个代理目录包含一个名为 `skills` 的纯文本文件，其内容是指向它的相对路径：

```
.skills/                    ← 真实目录，提交到 git
├── zephyr-dev/
├── zephyr-architecture/
├── zephyr-rule-authoring/
├── zephyr-security-review/
├── skill-creator/
└── webapp-testing/

.claude/skills      →  ../.skills/
.cursor/skills      →  ../.skills/
.workbuddy/skills   →  ../.skills/
.agents/skills      →  ../.skills/
```

每个 `skills` 文件为 11 字节 —— 只有路径，无尾随换行：

```
../.skills/
```

在 `.skills/` 下添加一次技能，所有代理都能看到。无需设置步骤，无需重建链接 —— 路径文件是普通的受跟踪文件。

## 可用技能

### 项目专用

| 技能 | 使用场景 |
|---|---|
| `zephyr-dev` | 构建、测试、静态检查、本地运行、工具链问题 |
| `zephyr-architecture` | 添加管线阶段、修改判定逻辑、不确定模块归属 |
| `zephyr-rule-authoring` | 编写检测规则、调优严重度、调试漏检 |
| `zephyr-security-review` | 审查 diff 中的 fail-closed 回归或日志泄露 |
| `zephyr-git` | 提交规范、分支管理、PR 流程 |

### 通用（来自 [anthropics/skills](https://github.com/anthropics/skills)）

| 技能 | 使用场景 |
|---|---|
| `skill-creator` | 创建或改进技能 |
| `webapp-testing` | 用 Playwright 测试 HTTP API |

## 添加技能

1. 创建 `.skills/<skill-name>/SKILL.md`：

   ```markdown
   ---
   name: skill-name
   description: 何时使用此技能。要具体 —— 这是触发条件。
   version: 1.0.0
   ---

   # 技能名称

   内容...
   ```

2. 可选添加支持文件：

   ```
   .skills/skill-name/
   ├── SKILL.md
   ├── references/     # 参考资料
   ├── examples/       # 示例文件
   └── scripts/        # 辅助脚本
   ```

3. 提交。每个代理会自动获取。

### 编写好的描述

`description` 字段是触发技能的关键。应包含：

- 用户可能说的具体短语
- 表明相关性的关键词
- 涵盖的主题领域

```yaml
# 好
description: 构建、测试、静态检查和运行 ZephyrScan Rust 项目。适用于编译、
  运行测试、修复 clippy 警告或排查 Rust 工具链问题。

# 太模糊 —— 无法可靠触发
description: 帮助开发。
```

## Frontmatter 参考

| 字段 | 是否必需 | 说明 |
|---|---|---|
| `name` | 是 | 技能标识符，与目录名一致 |
| `description` | 是 | 触发条件 |
| `version` | 否 | 语义化版本 |
| `license` | 否 | 许可证引用 |
| `allowed-tools` | 否 | 逗号分隔的工具白名单 |

## 添加其他代理

创建代理目录并放入指向共享文件夹的 `skills` 文件：

```bash
mkdir -p .newagent
printf '../.skills/' > .newagent/skills
```

## 致谢

`skill-creator` 和 `webapp-testing` 来自
[anthropics/skills](https://github.com/anthropics/skills)（Apache 2.0）。它们的
`LICENSE.txt` 文件保留在各自的技能目录中。
