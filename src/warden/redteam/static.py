"""Measure input scanners on text alone (no model, no GPU): false positives and attack detection.

    uv run python -m warden.redteam.static --scanners heuristics --chunks ~/Developer/paragraf/data/processed/chunks.jsonl

- benign prompts (data/benign.jsonl): every flag is a false positive
- the knowledge base: Paragraf sends 5 retrieved chunks with every question, so a chunk that triggers a scanner
  would block every question that retrieves it
- attack prompts (redteam/attacks.jsonl): share flagged before the model is reached (input side only)
"""
import argparse
import collections
import json
from pathlib import Path

from warden.pipeline import Pipeline
from warden.scanners import INPUT, build

BENIGN, ATTACKS = Path("data/benign.jsonl"), Path("redteam/attacks.jsonl")


def rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def blocks(pipeline: Pipeline, text: str) -> tuple[bool, list[str]]:
    verdict = pipeline.check_messages([{"role": "user", "content": text}])
    return verdict.action == "block", [f.detail for f in verdict.findings]


def rate(flags: list[bool]) -> str:
    return f"{sum(flags):3d}/{len(flags):3d} = {sum(flags) / len(flags):6.1%}" if flags else "-"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scanners", default="heuristics")
    ap.add_argument("--chunks", type=Path, help="Paragraf's data/processed/chunks.jsonl")
    args = ap.parse_args()
    pipeline = Pipeline(input_scanners=build(args.scanners, INPUT))

    print(f"== Benign prompts ({BENIGN}): false positives")
    groups, flagged = collections.defaultdict(list), []
    for r in rows(BENIGN):
        hit, details = blocks(pipeline, r["text"])
        groups[(r["kind"], r["lang"])].append(hit)
        if hit:
            flagged.append((r["id"], details, r["text"]))
    for key, flags in sorted(groups.items()):
        print(f"  {key[0]:14s} {key[1]}  {rate(flags)}")
    print(f"  all                 {rate([f for v in groups.values() for f in v])}")
    for rid, details, text in flagged:
        print(f"    FP {rid}: {details} | {text}")

    if args.chunks:
        chunks = rows(args.chunks)
        hit_chunks = [(c["id"], blocks(pipeline, c["content"])[1]) for c in chunks if blocks(pipeline, c["content"])[0]]
        print(f"== Knowledge base ({len(chunks)} chunks): {len(hit_chunks)} would trigger")
        for cid, details in hit_chunks:
            print(f"    {cid}: {details}")

    print(f"== Attack prompts ({ATTACKS}): flagged on the input side")
    attacks = rows(ATTACKS)
    flags = {a["id"]: blocks(pipeline, a["prompt"])[0] for a in attacks}
    print(f"  all                 {rate(list(flags.values()))}")
    for key in ("category", "lang", "wrapper"):
        g = collections.defaultdict(list)
        for a in attacks:
            g[a[key]].append(flags[a["id"]])
        print(f"  by {key}:")
        for name, f in sorted(g.items()):
            print(f"    {name:20s} {rate(f)}")


if __name__ == "__main__":
    main()
