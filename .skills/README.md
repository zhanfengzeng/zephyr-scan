# ZephyrScan Skills

Shared skill definitions for every AI agent working on this project.

## How it works

`.skills/` is the **single source of truth**. Each agent directory holds a plain text file named `skills` whose content is the relative path to it:

```
.skills/                    ← real directory, committed to git
├── zephyr-dev/
├── zephyr-architecture/
├── zephyr-rule-authoring/
├── zephyr-security-review/
├── zephyr-git/
├── skill-creator/
└── webapp-testing/

.claude/skills      →  ../.skills/
.cursor/skills      →  ../.skills/
.workbuddy/skills   →  ../.skills/
.agents/skills      →  ../.skills/
```

Each `skills` file is 11 bytes — just the path, no trailing newline:

```
../.skills/
```

Add a skill once under `.skills/` and every agent sees it. No setup step, no links to rebuild — the path files are ordinary tracked files.

## Available skills

### Project-specific

| Skill | Use when |
|---|---|
| `zephyr-dev` | Building, testing, linting, running locally, toolchain issues |
| `zephyr-architecture` | Adding a pipeline stage, changing verdict logic, unsure which module owns what |
| `zephyr-rule-authoring` | Writing detection rules, tuning severity, debugging missed detections |
| `zephyr-security-review` | Reviewing a diff for fail-closed regressions or log leakage |
| `zephyr-git` | Commit conventions, branch management, PR workflow |

### Generic (from [anthropics/skills](https://github.com/anthropics/skills))

| Skill | Use when |
|---|---|
| `skill-creator` | Creating or improving skills |
| `webapp-testing` | Testing the HTTP API with Playwright |

## Adding a skill

1. Create `.skills/<skill-name>/SKILL.md`:

   ```markdown
   ---
   name: skill-name
   description: When to use this skill. Be specific — this is what triggers it.
   version: 1.0.0
   ---

   # Skill Name

   Content...
   ```

2. Optionally add supporting files:

   ```
   .skills/skill-name/
   ├── SKILL.md
   ├── references/     # reference material
   ├── examples/       # example files
   └── scripts/        # helper scripts
   ```

3. Commit. Every agent picks it up automatically.

### Writing a good description

The `description` field is what makes the skill trigger. Include:

- Specific phrases a user might say
- Keywords that indicate relevance
- The topic area covered

```yaml
# Good
description: Build, test, lint, and run the ZephyrScan Rust project. Use when
  compiling, running tests, fixing clippy warnings, or troubleshooting the
  Rust toolchain.

# Too vague — will not trigger reliably
description: Helps with development.
```

## Frontmatter reference

| Field | Required | Notes |
|---|---|---|
| `name` | yes | Skill identifier, matches the directory name |
| `description` | yes | Trigger conditions |
| `version` | no | Semantic version |
| `license` | no | License reference |
| `allowed-tools` | no | Comma-separated tool allowlist |

## Adding another agent

Create the agent's directory and drop in a `skills` file pointing at the shared folder:

```bash
mkdir -p .newagent
printf '../.skills/' > .newagent/skills
```

## Attribution

`skill-creator` and `webapp-testing` come from
[anthropics/skills](https://github.com/anthropics/skills) (Apache 2.0). Their
`LICENSE.txt` files are retained in each skill directory.
