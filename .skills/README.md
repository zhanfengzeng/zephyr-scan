# ZephyrScan Skills

Shared skill definitions for every AI agent working on this project.

## How it works

`.skills/` is the **single source of truth**. Each agent's skills directory is a
link to it:

```
.skills/                    ← real directory, committed to git
├── zephyr-dev/
├── zephyr-architecture/
├── zephyr-rule-authoring/
├── zephyr-security-review/
├── skill-creator/
└── webapp-testing/

.claude/skills    ──┐
.cursor/skills    ──┼──→  .skills/
.workbuddy/skills ──┤
.agents/skills    ──┘
```

Add a skill once under `.skills/` and every agent sees it.

## Setup after a fresh clone

The links are **not** committed — git cannot represent Windows junctions, and
storing them as symlinks would break on checkout without Developer Mode. Run
the setup script once:

```bash
./scripts/setup-skills.sh
```

It is idempotent, so re-running is safe.

## Available skills

### Project-specific

| Skill | Use when |
|---|---|
| `zephyr-dev` | Building, testing, linting, running locally, toolchain issues |
| `zephyr-architecture` | Adding a pipeline stage, changing verdict logic, unsure which module owns what |
| `zephyr-rule-authoring` | Writing detection rules, tuning severity, debugging missed detections |
| `zephyr-security-review` | Reviewing a diff for fail-closed regressions or log leakage |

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

## Why junctions, not symlinks

On Windows, creating a real symlink requires administrator rights or Developer
Mode. This machine has neither. `ln -s` in Git Bash silently creates a **copy**
instead — which would drift out of sync.

Directory junctions (`mklink /J`) work without elevation and are transparent to
every tool that reads the filesystem. The setup script uses them on Windows and
relative symlinks elsewhere.

## Attribution

`skill-creator` and `webapp-testing` come from
[anthropics/skills](https://github.com/anthropics/skills) (Apache 2.0). Their
`LICENSE.txt` files are retained in each skill directory.
