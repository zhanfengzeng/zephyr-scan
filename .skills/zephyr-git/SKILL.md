---
name: zephyr-git
description: ZephyrScan git commit conventions. Use when writing commit messages, creating PRs, managing branches, or reviewing changes.
version: 1.0.0
---

# ZephyrScan Git Commit Convention

## Commit message format

Use [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<scope>): <subject>

<body>

<footer>
```

### Type (required)

| Type | Description | Example |
|---|---|---|
| `feat` | New feature | `feat: add heuristic scanning` |
| `fix` | Bug fix | `fix: resolve ICAP offset calculation` |
| `docs` | Documentation changes | `docs: update API reference` |
| `style` | Formatting (no logic change) | `style: reformat with rustfmt` |
| `refactor` | Refactoring (no feature/fix) | `refactor: extract config loader` |
| `perf` | Performance improvement | `perf: reduce parser allocations` |
| `test` | Test changes | `test: add precheck edge cases` |
| `build` | Build system or dependencies | `build: upgrade yara-x to 1.25` |
| `ci` | CI/CD changes | `ci: add coverage upload` |
| `chore` | Other maintenance | `chore: update .gitignore` |

### Scope (optional)

Module name, lowercase:

| Scope | Description |
|---|---|
| `icap` | ICAP server |
| `http` | HTTP API |
| `pipeline` | Scan pipeline |
| `precheck` | Pre-check |
| `parser` | Parser |
| `rules` | Rule engine |
| `heuristic` | Heuristic analysis |
| `cache` | Cache |
| `report` | Reporting |
| `config` | Configuration |
| `logging` | Logging |
| `deps` | Dependencies |

### Subject (required)

- In **English**
- **Lowercase** first letter
- **No period** at end
- **Imperative mood** ("add" not "added" or "adds")
- **≤ 72 characters**

### Body (optional)

- In **English**
- Explain **why**, not **what**
- Wrap at 72 characters

### Footer (optional)

- Reference issues: `Closes #123`, `Refs #456`
- Breaking changes: `BREAKING CHANGE: <description>`

## Examples

### Simple commits

```
feat: add streaming reception support
fix: resolve ICAP preview header parsing
docs: update testing guide
```

### With scope

```
feat(icap): add Preview mode for early verdicts
fix(precheck): handle empty content-type header
refactor(cache): extract multi-level cache manager
perf(parser): reduce XML parsing allocations
```

### With body

```
feat(report): add scan reporting with CLI and HTTP API

Reporting reuses the existing cache.persistence database connection
instead of introducing a new SQLite dependency. This keeps the
dependency footprint minimal while providing both CLI and HTTP
query interfaces.

The HTTP API is behind report.api_enabled (default false) so
production deployments don't expose statistics unintentionally.
```

### Breaking changes

```
feat(config)!: change cache config structure

BREAKING CHANGE: cache.persistence now uses a nested table instead
of flat keys. Existing configs need to be updated.

Migration:
  [cache]
  persistence_url = "..."  →  [cache.persistence]
                              url = "..."
```

## Branch convention

| Branch | Purpose | Naming |
|---|---|---|
| `main` | Main branch, always deployable | — |
| `feat/<name>` | New feature | `feat/streaming` |
| `fix/<name>` | Bug fix | `fix/icap-offset` |
| `docs/<name>` | Documentation | `docs/testing-guide` |
| `refactor/<name>` | Refactoring | `refactor/config-loader` |
| `release/<version>` | Release prep | `release/0.2.0` |

### Branch workflow

```bash
# 1. Create branch from main
git checkout main
git pull
git checkout -b feat/streaming

# 2. Develop and commit
git add -A
git commit -m "feat: add streaming reception"

# 3. Push to remote
git push -u origin feat/streaming

# 4. Create PR
gh pr create --title "feat: add streaming reception" --body "..."

# 5. Clean up after merge
git checkout main
git pull
git branch -d feat/streaming
```

## PR convention

### PR title

Same as commit format: `<type>(<scope>): <subject>`

### PR description

```markdown
## Summary

- Brief description of changes (1-3 bullets)

## Test Plan

- [ ] Unit tests pass
- [ ] Integration tests pass
- [ ] Manual testing (if needed)

## Checklist

- [ ] Code follows project conventions
- [ ] Tests updated
- [ ] Documentation updated
```

## Prohibited

1. **No AI fingerprints** — No `Co-Authored-By: Claude` or similar
2. **No secrets** — Keys, passwords, tokens must not be committed
3. **No generated files** — `target/`, `*.onnx`, `data/` are in `.gitignore`
4. **No direct push to main** — Merge via PR
5. **No skipping CI** — `cargo fmt` and `cargo clippy` must pass. `cargo test`
   is run only when the user asks for it (see `.skills/zephyr-dev/SKILL.md`,
   "Running tests requires explicit user instruction"); if it was not run, say
   so in the summary instead of claiming a green suite

## Pre-commit checklist

```bash
export PATH="/c/Users/admin/.cargo/bin:$PATH"

# 1. Format
cargo fmt --all

# 2. Lint (equivalent to ESLint)
cargo clippy --all-targets --all-features

# 3. Test — ONLY when the user asked to run the tests
#    (write the tests either way; executing them needs explicit instruction)
cargo test

# 4. Check for AI fingerprints
git log --format="%B" -1 | grep -i "co-authored" && echo "WARNING: AI fingerprint found"
```

## Common commands

```bash
# View commit history
git log --oneline -20

# View commit details
git show <commit>

# Amend last commit
git commit --amend

# Interactive rebase (clean up history)
git rebase -i HEAD~3

# Discard working tree changes
git checkout -- <file>

# Stash changes
git stash
git stash pop
```
