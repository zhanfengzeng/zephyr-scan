# 30-Second Demo

Real transcript, captured against a fresh `cargo build --release` with the
shipped example configuration (no rules repo, no model — the out-of-the-box
engine). Wire it back to README claims: a clean clinical message passes, an
XXE document is blocked with the offending finding named.

```console
$ ./target/release/zephyr-scan --config conf/zephyrscan.toml &
$ # A clean HL7 lab result (ORU^R01):
$ curl -s -X POST http://localhost:8080/api/v1/scan \
      -H 'Content-Type: application/hl7-v2' \
      --data-binary @tests/test_samples/clean/oru_r01.hl7
{
    "id": "a02f73c9d03254affaf144e54d3dd2c7",
    "verdict": "clean",
    "score": 0.0,
    "findings": [],
    "elapsed_ms": 1,
    "cached": false,
    "action": "allow",
    "shadowed": false
}

$ # An XML document carrying an external-entity (XXE) declaration:
$ curl -s -X POST http://localhost:8080/api/v1/scan \
      -H 'Content-Type: application/xml' \
      --data-binary @tests/test_samples/malicious/xxe_passwd.xml
{
    "id": "c27e488d45ae55f85dafc731d3ec8d1b",
    "verdict": "error",
    "score": 1.0,
    "findings": [
        {
            "engine": "precheck",
            "rule_id": "pipeline.error",
            "severity": "critical",
            "message": "precheck rejected input: XML document declares DTD entities (possible entity expansion attack)"
        }
    ],
    "elapsed_ms": 0,
    "cached": false,
    "action": "block",
    "shadowed": false
}
```

Note the shape of the block: `verdict: "error"` + `action: "block"` is the
fail-closed contract — a payload the engine refuses to vouch for is not
delivered, and the reason is a named finding, never silence.

More samples live in `tests/test_samples/` (entity bombs, XSLT exfiltration,
HL7/JSON injection, EICAR). With the
[zephyrscan-signatures](https://github.com/zhanfengzeng/zephyr-scan-signatures)
repository cloned beside this one, the YARA layer adds several hundred
document/binary rules on top; with a trained model (see
[models/README.md](../models/README.md)), variant detection rises from
88.0% to 99.7% on the held-out corpus.
