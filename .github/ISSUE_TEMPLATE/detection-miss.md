---
name: Detection miss / false positive
about: A malicious sample scanned clean, or a benign payload got blocked
labels: detection
---
**Verdict the engine gave**
<!-- clean / suspicious / malicious / error, and the action -->

**What it should have been, and why**

**Findings list** (from the scan response or the audit log)
```
<!-- engine, rule_id, severity, message -->
```

**Reproducer**
```
<!-- the payload (or a minimized version), the request (endpoint, headers),
     and the engine version from /api/v1/status -->
```

**Rules state**
<!-- builtin only, or the zephyrscan-signatures revision; L2 model present? -->
