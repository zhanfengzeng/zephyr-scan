#!/usr/bin/env python3
"""Train the ZephyrScan L2 content classifier and export it as ONNX.

P0-2 of the AI-enablement plan: a **real** trained model, replacing the
placeholder that the engine refuses to score against
(`analyzer::MIN_MODEL_BYTES`).

# Contract (must match src/pipeline/analyzer.rs exactly)

    Input:  input_ids      int64   [batch, 512]   (byte-level tokens, 0..255)
    Output: malicious_prob f32     [batch, 1]     (sigmoid probability)

At inference the Rust side splits the **parser-extracted text** (`Parsed.text`)
into 512-byte windows with a stride of 256 (`tokenize_windows`), scores every
window and takes the **max** probability against `scan.ai_threshold`.
Training mirrors this end to end: documents are put through a Python mirror
of the parser's extraction (`extract_text` — element text/CDATA for XML,
scalars for JSON, field values for HL7, space-joined), and windows that
overlap the embedded payload are labeled malicious while surrounding windows
of the same document are labeled clean. Training on raw documents while the
engine scores extracted text is a distribution mismatch, and it showed up as
engine-level false positives the model itself never made (0.78% model-only
vs 7.1% engine-level before the alignment).

# Dataset

Produced by `scripts/build_dataset.py` (deterministic, held-out test bank):

    data/
      train/{clean,malicious}/
      val/{clean,malicious}/
      test/{clean,malicious}/     <- never used for training or threshold choice

# Usage

    python scripts/build_dataset.py
    python scripts/train_model.py                    # -> models/zephyrscan-v1.onnx
    python scripts/train_model.py --epochs 12 --lr 1.5e-3

Writes `models/zephyrscan-v1-metrics.json` next to the model with val/test
metrics, the selected threshold and the corpus seed, so a deployed artifact
can always be traced back to the data and hyperparameters that produced it.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
from pathlib import Path

# --- shared contract with src/pipeline/analyzer.rs --------------------------
MAX_TOKENS = 512
STRIDE = MAX_TOKENS // 2          # tokenize_windows uses a half-window overlap
VOCAB_SIZE = 256                  # byte-level tokens
MODEL_NAME = "zephyrscan-v1.onnx"
METRICS_NAME = "zephyrscan-v1-metrics.json"

# Windows sampled per document (bounds epoch cost; malicious docs always keep
# at least one payload window — see `windows_for_doc`).
MAX_WINDOWS_PER_DOC_CLEAN = 2
MAX_WINDOWS_PER_DOC_MALICIOUS = 3


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=Path, default=Path("data"), help="dataset root")
    parser.add_argument("--out", type=Path, default=Path("models") / MODEL_NAME, help="ONNX output path")
    parser.add_argument("--epochs", type=int, default=8)
    parser.add_argument("--batch-size", type=int, default=64)
    parser.add_argument("--lr", type=float, default=1e-3)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--device", default="cpu", help="cpu | cuda | mps")
    # Target false-positive rate on *validation benign documents* used to pick
    # the operating threshold. The project brief's 0.1% target needs a corpus
    # far larger than this one to even measure; 1% here keeps the selected
    # threshold honest without pretending to a precision we cannot validate.
    parser.add_argument("--fp-target", type=float, default=0.01)
    return parser.parse_args()


def check_dataset(root: Path) -> None:
    required = [
        root / "train" / "malicious", root / "train" / "clean",
        root / "val" / "malicious", root / "val" / "clean",
    ]
    missing = [p for p in required if not p.is_dir()]
    if missing:
        print("error: dataset directories not found:", file=sys.stderr)
        for p in missing:
            print(f"  {p}", file=sys.stderr)
        print("\ngenerate one first:  python scripts/build_dataset.py", file=sys.stderr)
        raise SystemExit(1)


# ---------------------------------------------------------------------------
# Text extraction — mirrors src/pipeline/parser.rs
# ---------------------------------------------------------------------------
#
# The engine tokenizes `Parsed.text` — the parser's *extracted* view, not the
# raw document: element text and CDATA for XML, scalar values for JSON, field
# values for HL7, all trimmed and joined with single spaces (attributes,
# markup, prolog and comments are NOT included). Training on raw documents
# while the engine scores extracted text is a distribution mismatch that
# showed up as engine-level false positives the model itself never made
# (measured: 0.78% model-only vs 7.1% engine-level). These extractors keep
# the two sides on the same view.


def extract_text(fmt: str, raw: str) -> str:
    if fmt == "xml":
        return _extract_xml(raw)
    if fmt == "json":
        return _extract_json(raw)
    if fmt == "hl7":
        return _extract_hl7(raw)
    return raw


def _extract_xml(raw: str) -> str:
    import html
    import re

    s = re.sub(r"<!--.*?-->", " ", raw, flags=re.S)          # comments
    s = re.sub(r"<!\[CDATA\[(.*?)\]\]>", r" \1 ", s, flags=re.S)  # CDATA kept
    s = re.sub(r"<!(?:DOCTYPE|ENTITY)[^>]*>", " ", s)        # prolog decls
    s = re.sub(r"<\?.*?\?>", " ", s, flags=re.S)             # processing instrs
    s = re.sub(r"<[^>]+>", " ", s)                           # tags + attributes
    parts = [html.unescape(p).strip() for p in s.split()]
    return " ".join(p for p in parts if p)


def _extract_json(raw: str) -> str:
    import json as _json

    try:
        doc = _json.loads(raw)
    except ValueError:
        return raw
    out: list[str] = []

    def walk(node) -> None:
        if isinstance(node, dict):
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
        elif isinstance(node, bool):
            out.append("true" if node else "false")
        elif node is None:
            pass
        else:
            text = str(node).strip()
            if text:
                out.append(text)

    walk(doc)
    return " ".join(out)


def _extract_hl7(raw: str) -> str:
    out: list[str] = []
    for line in raw.replace("\n", "\r").split("\r"):
        line = line.strip()
        if not line:
            continue
        parts = line.split("|")
        # MSH-1 is the field separator itself, so the first split part is
        # MSH-2 — mirror the Rust parser and keep every part after it.
        start = 1 if parts and parts[0].startswith("MSH") else 0
        for field in parts[start:]:
            field = field.strip()
            if field:
                out.append(field)
    return " ".join(out)


def detect_format_from_name(path: Path) -> str:
    return path.suffix.lstrip(".")


# ---------------------------------------------------------------------------
# Windowing — mirrors analyzer::tokenize_windows
# ---------------------------------------------------------------------------


def raw_windows(text: str) -> list[tuple[int, int]]:
    """(start, end) byte ranges for the sliding windows the engine scans."""
    n = len(text.encode("utf-8"))
    if n == 0:
        return []
    out = []
    start = 0
    while start < n:
        end = min(start + MAX_TOKENS, n)
        out.append((start, end))
        if end >= n:
            break
        start += STRIDE
    return out


def window_tokens(text: str, start: int, end: int) -> list[int]:
    """Byte tokens for one window, zero-padded to MAX_TOKENS (as in Rust)."""
    data = text.encode("utf-8")[start:end]
    toks = [b for b in data[:MAX_TOKENS]]
    toks += [0] * (MAX_TOKENS - len(toks))
    return toks


# ---------------------------------------------------------------------------
# Payload markers — used to label windows inside malicious documents
# ---------------------------------------------------------------------------


def build_markers() -> list[str]:
    """Every concrete payload string the train/val generator can embed.

    Imported lazily so the module can still be --help'ed without the dataset.
    Obfuscated forms are included because the generator stores encoded
    variants inside otherwise-legitimate documents.
    """
    import base64
    import urllib.parse

    import build_dataset as bd

    markers: list[str] = []
    for fam in bd.PAYLOADS.values():
        for payload in fam["A"]:
            markers.append(payload)
            markers.append(base64.b64encode(payload.encode()).decode())
            markers.append(payload.encode().hex())
            markers.append(urllib.parse.quote(payload))
            markers.append(base64.b64encode(base64.b64encode(payload.encode())).decode())
    # Structural families whose payload is generated, not banked.
    markers += [
        "<!ENTITY", "SYSTEM \"file", "SYSTEM \"http", "SYSTEM \"ftp",
        "document('", "xsl:include", "xml-stylesheet",
        "__proto__", "constructor", "@type", "JdbcRowSetImpl",
        "<script", "onerror=", "onload=", "javascript:",
    ]
    return markers


def label_span(text: str, markers: list[str]) -> tuple[int, int] | None:
    """Byte range of the first embedded payload found in `text`, if any."""
    for m in markers:
        idx = text.find(m)
        if idx >= 0:
            return idx, idx + len(m)
    return None


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------


def windows_for_doc(text: str, malicious: bool, markers: list[str], rng: random.Random):
    """(tokens, label) pairs for one document.

    Malicious documents: windows overlapping the payload span get label 1,
    other windows label 0 — matching inference-time max-over-windows. If no
    marker is found (nested encodings can hide from this heuristic) every
    window is conservatively labeled 1: at training time a false clean label
    on genuinely malicious content is the expensive mistake.
    """
    spans = raw_windows(text)
    if not spans:
        return []
    span = label_span(text, markers) if malicious else None
    if malicious and span is None:
        labeled = [(s, 1) for s in spans]
    else:
        labeled = []
        for s in spans:
            hit = span is not None and s[0] < span[1] and s[1] > span[0]
            labeled.append((s, 1 if (malicious and hit) else 0))

    cap = MAX_WINDOWS_PER_DOC_MALICIOUS if malicious else MAX_WINDOWS_PER_DOC_CLEAN
    if len(labeled) > cap:
        # Keep every positive window, sample the rest.
        pos = [x for x in labeled if x[1] == 1]
        neg = [x for x in labeled if x[1] == 0]
        rng.shuffle(neg)
        labeled = pos + neg[: max(0, cap - len(pos))]
        rng.shuffle(labeled)

    return [(window_tokens(text, s, e), lab) for (s, e), lab in labeled]


def load_split(root: Path, split: str, markers: list[str], seed: int):
    rng = random.Random(f"{seed}|load|{split}")
    docs = []  # (extracted_text, doc_malicious)
    for label, mal in [("clean", False), ("malicious", True)]:
        d = root / split / label
        for p in sorted(d.iterdir()):
            if not p.is_file():
                continue
            raw = p.read_text("utf-8", errors="replace")
            # Train and evaluate on the parser's extracted view — the same
            # text the engine tokenizes (see extract_text).
            docs.append((extract_text(detect_format_from_name(p), raw), mal))
    rng.shuffle(docs)

    X, y = [], []
    doc_spans = []  # (extracted_text, mal) for document-level eval
    for text, mal in docs:
        for toks, lab in windows_for_doc(text, mal, markers, rng):
            X.append(toks)
            y.append(lab)
        doc_spans.append((text, mal))
    return X, y, doc_spans


# ---------------------------------------------------------------------------
# Model
# ---------------------------------------------------------------------------


def build_model():
    import torch
    from torch import nn

    class ContentClassifier(nn.Module):
        def __init__(self) -> None:
            super().__init__()
            self.embed = nn.Embedding(VOCAB_SIZE, 64, padding_idx=0)
            layer = nn.TransformerEncoderLayer(
                d_model=64, nhead=4, dim_feedforward=128,
                batch_first=True, activation="gelu",
            )
            self.encoder = nn.TransformerEncoder(layer, num_layers=2)
            self.head = nn.Linear(64, 1)

        def forward(self, input_ids):
            x = self.embed(input_ids)
            x = self.encoder(x)
            return torch.sigmoid(self.head(x.mean(dim=1)))

    return ContentClassifier()


# ---------------------------------------------------------------------------
# Training + evaluation
# ---------------------------------------------------------------------------


def doc_scores(model, docs, device, batch: int = 64):
    """Document-level malicious probability = max over the doc's windows."""
    import torch

    scores = []
    with torch.no_grad():
        for text, _mal in docs:
            spans = raw_windows(text)[:64]  # engine caps at 2048; 64 bounds eval time
            if not spans:
                scores.append(0.0)
                continue
            probs = []
            for i in range(0, len(spans), batch):
                chunk = spans[i:i + batch]
                toks = [window_tokens(text, s, e) for s, e in chunk]
                t = torch.tensor(toks, dtype=torch.long, device=device)
                p = model(t).squeeze(-1).tolist()
                probs.extend(p if isinstance(p, list) else [p])
            scores.append(max(probs))
    return scores


def evaluate(model, docs, device, threshold: float) -> dict:
    y_true = [1 if mal else 0 for _t, mal in docs]
    scores = doc_scores(model, docs, device)
    detected = sum(1 for t, s in zip(y_true, scores) if t == 1 and s >= threshold)
    flagged = sum(1 for t, s in zip(y_true, scores) if t == 0 and s >= threshold)
    n_mal = sum(y_true)
    n_clean = len(y_true) - n_mal
    return {
        "malicious_docs": n_mal,
        "clean_docs": n_clean,
        "detected": detected,
        "detection_rate": detected / n_mal if n_mal else 0.0,
        "false_positives": flagged,
        "fp_rate": flagged / n_clean if n_clean else 0.0,
        "scores": scores,
        "y_true": y_true,
    }


def auc(scores, y_true) -> float:
    pos = sorted(s for s, y in zip(scores, y_true) if y == 1)
    neg = sorted(s for s, y in zip(scores, y_true) if y == 0)
    if not pos or not neg:
        return 0.5
    import bisect
    wins = 0
    for s in pos:
        wins += bisect.bisect_left(neg, s) + 0.5 * (bisect.bisect_right(neg, s) - bisect.bisect_left(neg, s))
    return wins / (len(pos) * len(neg))


def choose_threshold(val_result: dict, fp_target: float) -> float:
    """Smallest threshold whose benign-document FP rate stays within target.

    Flagging is `score >= threshold`, so the FP rate is monotonic in the
    threshold: every threshold above the boundary satisfies the target and
    every threshold below violates it. Scanning candidates in **ascending**
    order and returning the first that satisfies the target therefore yields
    the detection-maximizing boundary — scanning descending would return the
    most conservative threshold instead (FP 0% by construction).
    """
    scores = val_result["scores"]
    y_true = val_result["y_true"]
    n_clean = val_result["clean_docs"]
    candidates = sorted(set(scores)) + [1.0]
    for th in candidates:
        fp = sum(1 for y, s in zip(y_true, scores) if y == 0 and s >= th)
        if not n_clean or fp / n_clean <= fp_target:
            return round(max(th, 0.05), 4)
    return 1.0


def train(args) -> None:
    import torch

    torch.manual_seed(args.seed)
    random.seed(args.seed)
    device = torch.device(args.device)

    check_dataset(args.data)
    markers = build_markers()

    print("loading corpus ...")
    Xtr, ytr, docs_tr = load_split(args.data, "train", markers, args.seed)
    Xva, yva, docs_va = load_split(args.data, "val", markers, args.seed)
    n_pos = sum(ytr)
    print(f"train windows={len(Xtr)} pos={n_pos} ({n_pos / max(1, len(Xtr)):.1%})")
    print(f"val   windows={len(Xva)} docs={len(docs_va)}")

    model = build_model().to(device)
    opt = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    # Class imbalance (clean:malicious windows ~4:1): weight the positive class.
    pos_weight = torch.tensor([(len(ytr) - n_pos) / max(1, n_pos)], device=device)
    lossf = torch.nn.BCELoss(weight=None)
    # BCELoss cannot take pos_weight directly; emulate via per-sample weights.
    def weighted_bce(pred, target):
        w = torch.where(target > 0.5, pos_weight, torch.ones_like(target))
        return (lossf(pred, target) * w).mean()

    Xtr_t = torch.tensor(Xtr, dtype=torch.long)
    ytr_t = torch.tensor(ytr, dtype=torch.float32)

    best_val_loss = float("inf")
    best_state = None
    order = list(range(len(Xtr)))

    for epoch in range(1, args.epochs + 1):
        model.train()
        random.shuffle(order)
        total, chunks = 0.0, 0
        for i in range(0, len(order), args.batch_size):
            idx = order[i:i + args.batch_size]
            xb = Xtr_t[idx].to(device)
            yb = ytr_t[idx].unsqueeze(-1).to(device)
            opt.zero_grad()
            pred = model(xb)
            loss = weighted_bce(pred, yb)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()
            total += loss.item()
            chunks += 1

        model.eval()
        with torch.no_grad():
            vb = torch.tensor(Xva[:2048], dtype=torch.long, device=device)
            vp = model(vb).squeeze(-1)
            vy = torch.tensor(yva[:2048], dtype=torch.float32, device=device)
            val_loss = torch.nn.functional.binary_cross_entropy(vp, vy).item()

        marker = ""
        if val_loss < best_val_loss:
            best_val_loss = val_loss
            best_state = {k: v.detach().clone() for k, v in model.state_dict().items()}
            marker = "  <- best"
        print(f"epoch {epoch}: train_loss={total / max(1, chunks):.4f} val_loss={val_loss:.4f}{marker}")

    if best_state is not None:
        model.load_state_dict(best_state)

    # --- threshold selection on val (docs), then final metrics -------------
    val_result = evaluate(model, docs_va, device, threshold=0.5)
    threshold = choose_threshold(val_result, args.fp_target)
    val_final = evaluate(model, docs_va, device, threshold)
    val_auc = auc(val_result["scores"], val_result["y_true"])

    test_docs = None
    if (args.data / "test").is_dir():
        _X, _y, test_docs = load_split(args.data, "test", markers, args.seed)
    test_final = evaluate(model, test_docs, device, threshold) if test_docs else None
    test_auc = auc(test_final["scores"], test_final["y_true"]) if test_final else None

    print(f"\nselected threshold: {threshold} (val FP target {args.fp_target:.1%})")
    print(f"val : AUC={val_auc:.4f} detection={val_final['detection_rate']:.1%} "
          f"({val_final['detected']}/{val_final['malicious_docs']}) "
          f"FP={val_final['fp_rate']:.2%} ({val_final['false_positives']}/{val_final['clean_docs']})")
    if test_final:
        print(f"test: AUC={test_auc:.4f} detection={test_final['detection_rate']:.1%} "
              f"({test_final['detected']}/{test_final['malicious_docs']}) "
              f"FP={test_final['fp_rate']:.2%} ({test_final['false_positives']}/{test_final['clean_docs']})")
    print(f"\nrecommended config:  scan.ai_threshold = {threshold}")

    # --- export -------------------------------------------------------------
    export_onnx(model, args.out)

    metrics = {
        "model": MODEL_NAME,
        "contract": {"input": "input_ids int64 [batch,512]", "output": "malicious_prob f32 [batch,1]"},
        "threshold": threshold,
        "seed": args.seed,
        "epochs": args.epochs,
        "lr": args.lr,
        "fp_target": args.fp_target,
        "val": {k: v for k, v in val_final.items() if k not in ("scores", "y_true")} | {"auc": val_auc},
        "test": ({k: v for k, v in test_final.items() if k not in ("scores", "y_true")} | {"auc": test_auc}
                 if test_final else None),
        "trained_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    metrics_path = args.out.parent / METRICS_NAME
    metrics_path.write_text(json.dumps(metrics, indent=2))
    print(f"wrote {metrics_path}")


def export_onnx(model, out: Path) -> None:
    import torch

    out.parent.mkdir(parents=True, exist_ok=True)
    dummy = torch.zeros(1, MAX_TOKENS, dtype=torch.long)
    model.eval()
    torch.onnx.export(
        model,
        dummy,
        out,
        input_names=["input_ids"],
        output_names=["malicious_prob"],
        dynamic_axes={"input_ids": {0: "batch"}, "malicious_prob": {0: "batch"}},
        opset_version=17,
    )
    print(f"exported {out} ({out.stat().st_size / 1e6:.2f} MB)")


if __name__ == "__main__":
    train(parse_args())
