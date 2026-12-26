# In a Gateway, False-Positive Math Beats Detection-Rate Math

> Engineering note 2 of 3. A design opinion, argued from this engine's
> gates and numbers — all reproducible from the repository.

## The claim

A scanner that sits inside a mail relay or an HL7 integration gateway has a
different objective function than a malware lab: **a false positive is not
a log line — it is a legitimate clinical message being blocked from
delivery.** Once that is internalised, most "make detection smarter"
decisions invert: the interesting engineering is in how you *orchestrate*
evidence into a verdict, not in squeezing the last point of detection rate.

## Where the asymmetry shows up in this engine

**The corpus gates are asymmetric on purpose** (`scripts/evaluate_corpus.py`):

- detection floor per family: core 90%, variant 40% *without* the model —
  because variant-catching is explicitly the L2 model's job, not L1's;
- false-positive floor: ≤3% on 900 benign documents, and the shipped
  fixture gate (`tests/test_corpus_regression.rs`) demands **0.00% — 0/4**,
  with the corpus size pinned as constants so deleting a fixture to
  "improve" the ratio fails the build.

A 99.7% detection rate with a 5% FP rate is a *worse gateway* than 88%
with 0.1%. The first one blocks twenty legitimate messages per thousand;
someone turns the scanner off by Thursday.

**Scores are honest about their evidence.** The fusion stage
(`src/pipeline/verdict.rs`) uses probabilistic OR over *deduplicated*
evidence — one weight per distinct `(engine, rule_id)`:

```
score = 1 − Π(1 − wᵢ),   w(info)=0.1, w(warn)=0.4, w(critical)=1.0
```

The dedup is not cosmetic: the decode layer legitimately produces the same
finding once per decoded view (raw → base64 → hex…), and without dedup,
four views of one Warn compound to 0.87 and cross the 0.8 block threshold.
Sixteen Info findings reached Malicious on their own. **Multiplicity is not
evidence** — a rule that fires four times is one rule.

**Thresholds are magnitude gates, not precision targets.** The CI
performance gate does not enforce "≤ 94 ms" — it enforces
`10 MiB p99 ≤ 2000 ms` and `throughput ≥ 200 req/s`. The stated purpose in
`scripts/benchmark.py`: catch the *order-of-magnitude* regression (a rule
with catastrophic backtracking taking 10 MB from ~190 ms to 30 s), not 15%
jitter, because CI runners jitter far more than that and a randomly-red
gate gets ignored. Precision you cannot enforce is noise you maintain.

**Rates are reported with their sample size.** Detection and FP numbers
carry Wilson 95% intervals (`scripts/evaluate_corpus.py`). "100% (3/3)" is
not evidence of a detection rate; the interval says so honestly. The
engine's own fixture gate once measured "100% detection" on three samples —
the fix was not to celebrate, it was to grow the corpus to 300 malicious +
900 benign and separate what the rules catch from what only the model does
(88.0% → 99.7% with L2, same corpus).

## The layered-detection trade, stated plainly

| Stack | Detection (held-out) | FP | Latency |
|---|---|---|---|
| L1 rules + heuristics + decode (default) | 88.0% | ≤0.1% | 10 MiB p50 ~187 ms |
| + L2 ONNX model | 99.7% | 0.33% | + inference per window |

The model is worth +11.7 points of detection for +0.2 points of FP on
synthetic corpora. That is a good trade *because the FP floor was already
at zero-ish* — the orchestration decided the ordering: **get the floor
right, then buy detection with the headroom you provably have.** Deploy the
layers in the other order and every model wobble becomes an outage.

## Reproduce

```bash
# the asymmetric gates themselves
python3 scripts/evaluate_corpus.py --gate        # family tiers + FP floor

# the fusion dedup regression tests
cargo test --lib pipeline::verdict               # repeated_views_do_not_compound

# the magnitude-gate philosophy, in the code
scripts/benchmark.py                             # GATE dict comments
```

## The takeaway

When your component sits where messages *must* flow, spend your design
budget on: asymmetric gates, evidence deduplication, magnitude thresholds,
interval-reported rates, and a policy layer (exceptions, shadow mode) that
lets operators rehearse changes. Detection rate is the number people ask
about; the FP floor is the number that decides whether your scanner stays
installed.
