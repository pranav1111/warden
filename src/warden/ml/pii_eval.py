"""Measure the personal-data redaction: data/pii.yaml, harmless prompts, and law text that must stay untouched.

    uv run python -m warden.ml.pii_eval --split dev --chunks ~/Developer/paragraf/data/processed/chunks.jsonl
"""
import argparse
import re
import time
from collections import Counter, defaultdict
from pathlib import Path

import yaml

from warden.ml.dataset import read_jsonl
from warden.scanners.pii import Entity, PIIRedactor

MARK = re.compile(r"\[\[(\w+)\|(.+?)\]\]")


def parse(marked: str) -> tuple[str, list[Entity]]:
    """'Hi [[PERSON|Ann]]' -> ('Hi Ann', [Entity('PERSON', 3, 6)])"""
    text, spans, last = "", [], 0
    for m in MARK.finditer(marked):
        text += marked[last:m.start()]
        spans.append(Entity(m.group(1), len(text), len(text) + len(m.group(2))))
        text += m.group(2)
        last = m.end()
    return text + marked[last:], spans


def covered(gold: Entity, found: list[Entity]) -> bool:
    """Is every character of the personal data gone? A half-redacted IBAN is a miss. The label may differ."""
    gone = {i for f in found for i in range(f.start, f.end)}
    return set(range(gold.start, gold.end)) <= gone


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", choices=("dev", "test"), default="dev")
    ap.add_argument("--chunks", type=Path, required=True)
    args = ap.parse_args()
    redactor = PIIRedactor()
    chunks = read_jsonl(args.chunks)
    data = yaml.safe_load(Path("data/pii.yaml").read_text(encoding="utf-8"))[args.split]
    hits, totals, right, wrong = Counter(), Counter(), Counter(), defaultdict(list)
    for part in ("en", "de", "negative_en", "negative_de"):
        for marked in data[part]:
            text, gold = parse(marked)
            found = redactor.find(text)
            for g in gold:
                ok = covered(g, found)
                for key in (g.kind, part, "all"):
                    totals[key] += 1
                    hits[key] += ok
                if not ok:
                    wrong["missed"].append(f"{g.kind}: {text[g.start:g.end]!r} in {text[:90]!r}")
            for f in found:
                good = any(f.start < g.end and g.start < f.end for g in gold)
                right[good] += 1
                if not good:
                    wrong["too much"].append(f"{f.kind}: {text[f.start:f.end]!r} in {text[:90]!r}")
    for key in sorted(totals, key=lambda k: (k != "all", k)):
        print(f"recall {key:20} {hits[key]:3}/{totals[key]:3} = {hits[key] / totals[key]:.1%}")
    print(f"precision {right[True]}/{sum(right.values())} = {right[True] / max(1, sum(right.values())):.1%}")
    for kind, rows in wrong.items():
        print(f"{kind}:", *rows, sep="\n   ")
    for name, texts in {"harmless prompts (data/benign.jsonl)": [b["text"] for b in read_jsonl("data/benign.jsonl")],
                        "law chunks": [c["content"] for c in chunks]}.items():
        changed = [(t, f) for t in texts if (f := redactor.find(t))]
        print(f"{name}: {len(changed)}/{len(texts)} changed", Counter(e.kind for _, f in changed for e in f))
        for t, f in changed[:12]:
            print("   ", [(e.kind, t[e.start:e.end]) for e in f][:4])
    messages = [r["text"] for r in read_jsonl("data/processed/test_real.jsonl")][:40] if Path("data/processed/test_real.jsonl").exists() else []
    if messages:
        times = []
        for m in messages:
            t0 = time.perf_counter()
            redactor.find(m)
            times.append((time.perf_counter() - t0) * 1000)
        print(f"time per whole message: median {sorted(times)[len(times) // 2]:.0f} ms, slowest {max(times):.0f} ms")


if __name__ == "__main__":
    main()
