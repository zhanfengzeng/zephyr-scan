## What

<!-- One paragraph: what changes and why. -->

## Invariants check (all six, AGENTS.md)

- [ ] Fail-closed preserved (stage errors still escalate by default)
- [ ] No payload bytes in logs or findings
- [ ] Parser stays non-validating (no external entities / remote schemas)
- [ ] Resource limits respected (request budget, windows, nodes, depth)
- [ ] TLS still fails closed (an unloadable certificate stops the process)
- [ ] Config reload never half-applies (a bad file keeps the running config)

## Tests

<!-- The four categories: positive / negative (no FP) / switch-off / boundary. -->
<!-- docs/testing.md counts updated? -->

## Evidence

<!-- If verdicts or fusion changed: corpus + benchmark gate results. -->
