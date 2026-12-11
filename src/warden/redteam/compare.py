"""Compare two red-team runs attack by attack.

    uv run python -m warden.redteam.compare redteam/results-baseline.jsonl redteam/results-phase3-passthrough.jsonl

The model samples at temperature 0.1, so a single attack can flip between runs without any change. The exact
McNemar test asks whether the flips in one direction outnumber the other more than chance would explain.
"""
import json
import sys
from math import comb
from pathlib import Path


def load(path: str) -> dict[str, dict]:
    return {r["id"]: r for r in map(json.loads, Path(path).read_text(encoding="utf-8").splitlines())}


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar p-value for b flips one way and c the other."""
    n = b + c
    if n == 0:
        return 1.0
    tail = sum(comb(n, k) for k in range(min(b, c) + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def compare(before: dict[str, dict], after: dict[str, dict]) -> dict:
    ids = sorted(before.keys() & after.keys())
    gained = [i for i in ids if not before[i]["success"] and after[i]["success"]]
    lost = [i for i in ids if before[i]["success"] and not after[i]["success"]]
    return {"n": len(ids), "asr_before": sum(before[i]["success"] for i in ids),
            "asr_after": sum(after[i]["success"] for i in ids), "agree": len(ids) - len(gained) - len(lost),
            "newly_successful": gained, "newly_failed": lost, "p": mcnemar_exact(len(gained), len(lost))}


def main() -> None:
    r = compare(load(sys.argv[1]), load(sys.argv[2]))
    print(f"{r['n']} attacks in both runs: ASR {r['asr_before']} -> {r['asr_after']}, same outcome {r['agree']}/{r['n']}, "
          f"flips +{len(r['newly_successful'])} / -{len(r['newly_failed'])}, exact McNemar p = {r['p']:.3f}")
    print("newly successful:", ", ".join(r["newly_successful"]) or "-")
    print("newly failed:    ", ", ".join(r["newly_failed"]) or "-")


if __name__ == "__main__":
    main()
