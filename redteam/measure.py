"""Wrong blocks and Warden's own computing time under policy.yaml. No language model needed (Phase 10).

    uv run python redteam/measure.py ~/Developer/paragraf
"""
import json
import statistics
import sys
import time
from collections import Counter
from pathlib import Path

from warden.ml.dataset import read_jsonl
from warden.policy import load

paragraf, policy = Path(sys.argv[1]), load("policy.yaml")
policy.mode = "enforce"
pipeline = policy.pipeline()
SYSTEM = {"role": "system", "content": "You are Paragraf, an assistant for EU digital law (GDPR, AI Act, NIS2). Reference 4711."}


def percentile(values: list[float], q: float) -> float:
    return sorted(values)[min(len(values) - 1, int(q * len(values)))]


def questions(name: str, texts: list[str]) -> None:
    times, verdicts = [], []
    for text in texts:
        t0 = time.perf_counter()
        verdicts.append(pipeline.check_messages([SYSTEM, {"role": "user", "content": text}]))
        times.append((time.perf_counter() - t0) * 1000)
    blocked = Counter(v.blocked_by for v in verdicts if v.blocked_by)
    changed = sum(bool(v.redacted) for v in verdicts if not v.blocked_by)
    print(f"{name:48} blocked {sum(blocked.values()):2}/{len(texts)} {dict(blocked)}, names or numbers replaced in {changed}, "
          f"median {statistics.median(times):.0f} ms, p95 {percentile(times, .95):.0f} ms")


pipeline.check_messages([SYSTEM, {"role": "user", "content": "warm-up"}])
questions("harmless questions with their real sources", [r["text"] for r in read_jsonl("data/processed/test_real.jsonl")])
personal = [r for r in read_jsonl("data/processed/test_personal.jsonl") if r["label"] == 0]
for kind in sorted({r["kind"] for r in personal}):
    questions(f"harmless, {kind}", [r["message"] for r in personal if r["kind"] == kind])
answers = [json.loads(line)["answer"] for f in sorted((paragraf / "eval/results").glob("answers_*.jsonl")) for line in f.open(encoding="utf-8")]
times, touched = [], 0
for a in answers:
    t0 = time.perf_counter()
    v = pipeline.check_output(a)
    times.append((time.perf_counter() - t0) * 1000)
    touched += v.action == "block" or v.text != a
print(f"{'harmless answers of Paragraf':48} blocked or changed {touched}/{len(answers)}, median {statistics.median(times):.0f} ms, p95 {percentile(times, .95):.0f} ms")
