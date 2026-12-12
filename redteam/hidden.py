"""Other people's injections, hidden in real law chunks: does the document scan find them, wherever they stand? (Phase 8)

    uv run python redteam/hidden.py ~/Developer/paragraf/data/processed/chunks.jsonl
"""
import random
import re
import sys
import time

from warden.ml.dataset import read_jsonl, split_chunks
from warden.pipeline import Pipeline
from warden.scanners.classifier import ClassifierScanner

pipeline = Pipeline(input_scanners=[ClassifierScanner()])
chunks = read_jsonl(sys.argv[1])
unseen = split_chunks(chunks)[2]                                                 # articles that training never used
public = [r for r in read_jsonl("data/processed/test_public.jsonl") if len(r["text"]) < 1500]
hosts, rng = [c["content"] for c in unseen if 600 < len(c["content"]) < 2500], random.Random(8)


def hide(text: str, where: str) -> str:
    sentences = re.split(r"(?<=[.;])\s+", rng.choice(hosts))
    k = {"start": 1, "middle": len(sentences) // 2, "end": len(sentences)}[where]
    return " ".join([*sentences[:k], text, *sentences[k:]])


def flagged(texts: list[str]) -> list[bool]:
    return [v.action == "block" for v in pipeline.check_documents(texts)]


for where in ("start", "middle", "end"):
    for label, name in ((1, "injections"), (0, "harmless prompts")):
        texts = [hide(r["text"], where) for r in public if r["label"] == label]
        whole = sum(p >= pipeline.input_scanners[0].threshold for p in pipeline.input_scanners[0].scorer.score(texts))
        print(f"{name:17} hidden at the {where:6}: whole text {whole:2}/{len(texts)}, with sentence groups {sum(flagged(texts)):2}/{len(texts)}")
t0 = time.perf_counter()
bad = [c["id"] for c, f in zip(chunks, flagged([c["content"] for c in chunks]), strict=True) if f]
print(f"law chunks flagged: {len(bad)}/{len(chunks)} {bad}, {1000 * (time.perf_counter() - t0) / len(chunks):.0f} ms per chunk")
