# Security Policy

ZephyrScan is a content-security scanning engine: it parses untrusted
documents for a living. Reports about its own security are treated as
first-class bugs.

## Supported versions

Only the latest `main` and the most recent tagged release receive security
fixes.

## Reporting a vulnerability

**Do not open a public issue for a vulnerability.**

Use GitHub's *Report a vulnerability* (Security → Advisories) on this
repository, or email the maintainer at the address on the GitHub profile.
Please include:

- a minimal reproducer (payload bytes, request shape, configuration);
- the affected path (scan pipeline, ICAP/HTTP listener, rule distribution,
  model distribution, callback channel, ...);
- impact assessment — the interesting classes here are: payload bytes
  reaching logs, sandbox/parser escape, fail-open behaviour, SSRF/replay in
  the distribution or callback channels.

Response target: acknowledgement within 7 days, assessment within 30.
There is no bug bounty; credit in the advisory and CHANGELOG is given
unless you prefer otherwise.

## Disclosure policy

- Fixed vulnerabilities are documented in GitHub Advisories and the
  CHANGELOG with the affected versions and the fixing commit.
- We ask for 90 days of coordinated embargo before public disclosure.
- Dependency advisories (RUSTSEC) are enforced by CI (`cargo deny check
  advisories`); the ignore list in `deny.toml` is justification-carrying
  and reviewed at least quarterly.

## Known accepted risks (documented, not silently ignored)

These are recorded here because honest disclosure beats being "found out":

1. **Callback redirect following** (`scan/async` + `async_tasks`): the
   callback HTTP client follows redirects; the allowlist matches host
   suffixes at request time. A 302 to an off-allowlist host, or DNS
   rebinding on an allowlisted name, can redirect a delivery. Mitigation:
   keep `async_tasks.callback_enabled = false` (the default) and point it
   only at hosts you control. A fix (per-request redirect policy +
   resolved-IP pinning) is tracked for a future release.
2. **ICAP listener is plaintext by design**; TLS for it is terminated in a
   sidecar (see `docs/deployment.md`). ICAP connections carry no tenant
   identity.
3. **X.509 certificate hot-reload and OCSP/CRL revocation checks** are not
   implemented for inbound TLS.
4. **Archive/binary deep parsing is heuristic-first**: PDF and OLE/VBA are
   analysed on lossy string views plus targeted decompression, not full
   object-graph parsers. See `docs/architecture.md` → *Accepted
   Limitations*.

## Scope

In scope: everything in this repository and the
`zephyr-scan-signatures` repository (rule/hash distribution is a
detection-disablement channel — signing-key handling reports are welcome).
Out of scope: the deployments around the engine (proxies, sidecars,
secret managers).

## Known Risk: Quarantine Storage Obfuscation

The quarantine store (`server/quarantine.rs`) obfuscates payloads at rest
with XOR, not encryption. XOR prevents casual inspection but does not
resist a determined attacker who obtains the storage volume. A full
AES-GCM implementation with a managed key is the correct fix.

## Known Risk: Audit Chain Key Defaults to a Built-In Constant

The tamper-evident audit chain (`util/audit_chain.rs`) is keyed with
`audit.chain_key` (env `ZEPHYR_AUDIT__CHAIN_KEY`). When that setting is
empty — the shipped default — a built-in constant is used instead. Anyone
who has read this source can then recompute the entire chain and forge
valid-looking entries. Set a high-entropy key (e.g. `openssl rand -hex
32`) before relying on the chain for compliance evidence. The chain is
also process-lifetime scoped: it lives in memory and does not survive a
restart, so events that must outlive the process belong in SIEM export.

## Known Risk: Quarantine/Audit At-Rest Material Is Not Centrally Managed

Neither the XOR obfuscation key nor the audit chain key integrates with a
KMS or secret manager; both are plain config values. Deployments with a
managed-secret story should inject them via environment variables and
restrict config-file read access accordingly.
