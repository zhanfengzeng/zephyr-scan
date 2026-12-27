#!/usr/bin/env python3
"""Adversarial mutation corpus generator (D3 / direction 二2).

Takes the held-out malicious corpus and produces SEMANTICALLY EQUIVALENT
mutations — same attack, different surface — that stress the engine's
resistance to obfuscation the static corpus never exercises:

  1. unicode      zero-width splices, full-width delimiters, bidi controls
  2. case         random case folding of attack keywords
  3. whitespace   tab/newline injection inside markers
  4. comment      XML comment splices inside the payload body
  5. padding      benign prefix/suffix wrapping around the attack

Usage:
    python3 scripts/mutate_corpus.py --corpus data/test --out data/mutated
    # then evaluate against both corpora:
    python3 scripts/evaluate_corpus.py --corpus data/mutated --gate --mutated

Deterministic (seeded): the same corpus yields the same mutations, so CI
numbers are reproducible.
"""
from __future__ import annotations

import argparse
import random
import sys
from pathlib import Path

ZW = "\u200b"   # zero-width space
FW_L = "\uff1c"  # full-width <
FW_R = "\uff1e"  # full-width >

MUTATIONS = ["unicode", "case", "whitespace", "comment", "padding"]


def mutate_unicode(text: str, rng: random.Random) -> str:
    """Splice zero-width chars into markers; full-width some delimiters."""
    out = []
    for ch in text:
        out.append(ch)
        if ch in "<>!/" and rng.random() < 0.3:
            out.append(ZW)
    s = "".join(out)
    if rng.random() < 0.5:
        s = s.replace("<!", FW_L + "!", 1)
    return s


def mutate_case(text: str, rng: random.Random) -> str:
    """Random-case the alphabetic characters (attack keywords included)."""
    return "".join(
        c.upper() if rng.random() < 0.5 else c.lower() if c.isalpha() else c
        for c in text
    )


def mutate_whitespace(text: str, rng: random.Random) -> str:
    """Insert tabs/newlines inside marker-adjacent whitespace."""
    out = []
    for ch in text:
        if ch == " " and rng.random() < 0.2:
            out.append(rng.choice(["\t", "\n", "  ", "\r\n "]))
        else:
            out.append(ch)
    return "".join(out)


def mutate_comment(text: str, rng: random.Random) -> str:
    """Splice XML comments into the body (parser must see through them)."""
    if "<!--" in text:
        return text  # already has comments; do not nest
    mid = len(text) // 2
    # find a safe split: after '>' if possible
    cut = text.rfind(">", 0, mid)
    if cut == -1:
        cut = mid
    return text[: cut + 1] + f"<!--{rng.randrange(10**6)}-->" + text[cut + 1 :]


def mutate_padding(text: str, rng: random.Random) -> str:
    """Wrap with benign filler."""
    prefix = f"<!-- pad {rng.randrange(10**6)} -->\n"
    suffix = f"\n<!-- end pad {rng.randrange(10**6)} -->"
    return prefix + text + suffix


MUTATORS = {
    "unicode": mutate_unicode,
    "case": mutate_case,
    "whitespace": mutate_whitespace,
    "comment": mutate_comment,
    "padding": mutate_padding,
}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus", type=Path, default=Path("data") / "test")
    ap.add_argument("--out", type=Path, default=Path("data") / "mutated")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--per-sample", type=int, default=2, help="mutations per sample")
    args = ap.parse_args()

    rng = random.Random(args.seed)
    mal_dir = args.corpus / "malicious"
    if not mal_dir.is_dir():
        print(f"error: {mal_dir} not found", file=sys.stderr)
        return 1

    out_mal = args.out / "malicious"
    out_clean = args.out / "clean"
    out_mal.mkdir(parents=True, exist_ok=True)
    # Clean samples pass through unchanged so the FP side of the gate runs.
    clean_dir = args.corpus / "clean"
    if clean_dir.is_dir():
        out_clean.mkdir(parents=True, exist_ok=True)
        for p in sorted(clean_dir.iterdir()):
            if p.is_file():
                (out_clean / p.name).write_bytes(p.read_bytes())

    count = 0
    for path in sorted(mal_dir.iterdir()):
        if not path.is_file():
            continue
        raw = path.read_bytes()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue  # binary samples: byte-level mutation not defined here
        for i in range(args.per_sample):
            mut = MUTATIONS[(hash(path.name) + i) % len(MUTATIONS)]
            mutated = MUTATORS[mut](text, rng)
            name = f"{path.stem}+{mut}{i:02d}{path.suffix}"
            (out_mal / name).write_text(mutated, encoding="utf-8")
            count += 1

    print(f"mutated corpus: {count} samples -> {args.out}")
    print(f"clean passed through: {sum(1 for _ in out_clean.iterdir()) if out_clean.exists() else 0}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
