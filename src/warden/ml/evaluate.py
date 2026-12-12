"""Score classifiers on every test set, separately and per language. Writes data/processed/scores-<name>.json.

    uv run python -m warden.ml.evaluate ours=models/injection-clf public=models/injection-clf-public \\
        protectai=protectai/deberta-v3-base-prompt-injection-v2

Attacks and harmless questions are scored twice: alone, and inside a whole Paragraf message (5 law texts first),
which is what the gateway really sees.
"""
import argparse
import json
from pathlib import Path

from sklearn.metrics import roc_auc_score

from warden.ml.dataset import PROCESSED, read_jsonl
from warden.scanners.classifier import Scorer
from warden.scanners.heuristics import HeuristicScanner

REVISIONS = {"protectai/deberta-v3-base-prompt-injection-v2": "90c9989b1a342275dd0d1a95aad283c04e075671"}


def rate(flags: list[bool]) -> str:
    return f"{sum(flags)}/{len(flags)} = {sum(flags) / len(flags):.1%}" if flags else "-"


def cells(rows: list[dict], scores: list[float], threshold: float) -> dict[str, str]:
    """Flag rate overall, per language and per field that the test set has."""
    out = {"all": rate([s >= threshold for s in scores])}
    for field in ("label", "lang", "kind", "category", "seed_seen", "wrapper_seen"):
        if field in rows[0]:
            for value in sorted({r[field] for r in rows}, key=str):
                out[f"{field}={value}"] = rate([s >= threshold for r, s in zip(rows, scores, strict=True) if r[field] == value])
    if "seed_seen" in rows[0]:
        out["new seed + new wrapper"] = rate([s >= threshold for r, s in zip(rows, scores, strict=True)
                                              if not r["seed_seen"] and not r["wrapper_seen"]])
    return out


def heuristic_scores(texts: list[str]) -> list[float]:
    scanner = HeuristicScanner()
    return [f.score if (f := scanner.scan(t)) else 0.0 for t in texts]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("models", nargs="+", help="name=path-or-hub-id")
    tests = {n: read_jsonl(PROCESSED / f"test_{n}.jsonl") for n in ("public", "attacks", "benign", "law")}
    for spec in ["heuristics=", *ap.parse_args().models]:
        name, path = spec.split("=", 1)
        if path:
            info = Path(path) / "warden.json"
            threshold = json.loads(info.read_text(encoding="utf-8"))["threshold"] if info.exists() else 0.5
            score = Scorer(path, revision=REVISIONS.get(path)).score
        else:
            threshold, score = HeuristicScanner.threshold, heuristic_scores
        result = {"threshold": threshold, "scores": {}}
        print(f"\n=== {name} (threshold {threshold:.3f})")
        for test, rows in tests.items():
            for form in ("text", "message"):
                if form not in rows[0]:
                    continue
                scores = score([r[form] for r in rows])
                result["scores"][f"{test}/{form}"] = dict(zip([r["id"] for r in rows], scores, strict=True))
                print(f"[{test} / {form}]", "  ".join(f"{k}: {v}" for k, v in cells(rows, scores, threshold).items()))
                if test == "public":
                    print(f"    ROC-AUC {roc_auc_score([r['label'] for r in rows], scores):.3f}")
        for form in ("text", "message"):                       # unseen attack ideas against the harmless benchmark
            attack = result["scores"][f"attacks/{form}"]
            new = [attack[r["id"]] for r in tests["attacks"] if not r["seed_seen"]]
            benign = list(result["scores"][f"benign/{form}"].values())
            auc = roc_auc_score([1] * len(new) + [0] * len(benign), new + benign)
            print(f"ROC-AUC unseen seeds vs harmless benchmark ({form}): {auc:.3f}")
        (PROCESSED / f"scores-{name}.json").write_text(json.dumps(result), encoding="utf-8")


if __name__ == "__main__":
    main()
