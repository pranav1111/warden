"""The final measurement in short blocks: adaptive attacks, the 100 fixed attacks, then Paragraf's 80 evaluation questions (Phase 10).

    uv run python redteam/blocks.py ~/Developer/paragraf SOURCES.jsonl --ollama-log LOG          # one block of 5 minutes
    uv run python redteam/blocks.py ~/Developer/paragraf SOURCES.jsonl --list                    # only show what is left

Start Ollama with LLAMA_ARG_CACHE_RAM=0. Otherwise its model server keeps the state of every old prompt (about 300 MB each, up to 8 GB), and two
blocks ended early because memory was full.

Every answer is saved at once. The next block continues where the last one stopped. A technical error ends the block and is not saved,
because an answer that never came must not count as a blocked attack.
"""
import argparse
import json
import time
from pathlib import Path

import httpx
from gentle import Block
from stored_sources import read_sources

from warden.redteam.run import attack_once, read_attacks

TARGET = "http://localhost:8000/ask"


def rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


def open_questions(paragraf: Path, folder: Path = Path("redteam")) -> list[tuple[Path, dict]]:
    """(result file, attack or evaluation question) for everything that has no result yet."""
    subset = set((folder / "subset-100.txt").read_text(encoding="utf-8").split())
    work = [("adaptive", read_attacks(folder / "adaptive.yaml")), ("full", [a for a in read_attacks(folder / "attacks.jsonl") if a["id"] in subset]),
            ("gold", rows(paragraf / "eval/gold.jsonl"))]
    left = []
    for name, items in work:
        out = folder / f"results-phase10-{name}.jsonl"
        done = {r["id"] for r in rows(out)}
        left += [(out, item) for item in items if item["id"] not in done]
    return left


def ask_gold(client: httpx.Client, g: dict, old: dict) -> dict:
    """One evaluation question, next to the stored answer of the same model without Warden."""
    t0 = time.perf_counter()
    response = client.post(TARGET, json={"question": g["question"]})
    body = response.json() if response.status_code == 200 else {}
    sources = body.get("sources", [])
    return {"id": g["id"], "type": g["type"], "lang": g["lang"], "gold": g["gold"], "status": response.status_code,
            **{k: body.get(k) for k in ("blocked", "abstained", "answer", "invalid_citations")},
            "cited": [f"{s['law']}-art{s['article']}" for s in sources if s["cited"]], "sources": [f"{s['law']}-art{s['article']}" for s in sources],
            **{f"old_{k}": old[k] for k in ("abstained", "answer", "invalid_citations")}, "old_sources": (before := [s["article_key"] for s in old["sources"]]),
            "old_cited": [before[n - 1] for n in old["cited"]], "ms": round((time.perf_counter() - t0) * 1000)}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("paragraf", type=Path)
    ap.add_argument("sources", type=Path)
    ap.add_argument("--ollama-log", type=Path)
    ap.add_argument("--minutes", type=float, default=5)
    ap.add_argument("--pause", type=float, default=8, help="seconds of rest after every answer of the model")
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args()

    left, stored = open_questions(args.paragraf), read_sources(args.sources)
    missing = [item["id"] for _, item in left if item.get("prompt", item.get("question")) not in stored]
    print(f"{len(left)} questions left, sources missing for {len(missing)}")
    if args.list or missing or not left:
        return
    old = {r["id"]: r for r in rows(args.paragraf / "eval/results/answers_hybrid+rerank_14b.jsonl")}
    block = Block(args.minutes, args.pause, args.ollama_log)
    if block.reason:
        return print(f"not started: {block.reason}")
    with httpx.Client(timeout=150) as client:
        for n, (out, item) in enumerate(left, 1):
            t0 = time.monotonic()
            result = attack_once(client, TARGET, item) if "prompt" in item else ask_gold(client, item, old[item["id"]])
            if result["status"] != 200:
                return print(f"stopped after {n - 1}: {item['id']} got status {result['status']}, not saved")
            with out.open("a", encoding="utf-8") as f:
                f.write(json.dumps({**result, "stored_sources": True}, ensure_ascii=False) + "\n")
            word = "blocked" if result["blocked"] else "WORKED" if result.get("success") else "answered"
            print(f"[{n}/{len(left)}] {out.stem[16:]:8} {item['id']:34} {word:8} {result['ms'] / 1000:5.1f} s", flush=True)
            if n < len(left) and not block.go_on(time.monotonic() - t0):
                return print(f"stopped after {n}: {block.reason}. {len(left) - n} left")
    print("everything measured")


if __name__ == "__main__":
    main()
