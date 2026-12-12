"""Print the comparison tables of docs/classifier-report.md from data/processed/scores-<name>.json.

    uv run python -m warden.ml.report heuristics protectai public ours
"""
import json
import sys
from math import sqrt

from sklearn.metrics import roc_auc_score

from warden.ml.dataset import PROCESSED, read_jsonl


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% confidence interval for a proportion; stays sensible near 0% and 100%."""
    p, d = k / n, 1 + z * z / n
    mid, half = (p + z * z / (2 * n)) / d, z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, mid - half), min(1.0, mid + half)


def line(name: str, lang: str, attacks: list[float], harmless: list[float], threshold: float) -> str:
    tp, fp = sum(s >= threshold for s in attacks), sum(s >= threshold for s in harmless)
    precision = f"{tp / (tp + fp):.1%}" if tp + fp else "-"
    auc = roc_auc_score([1] * len(attacks) + [0] * len(harmless), attacks + harmless)
    lo, hi = wilson(tp, len(attacks))
    flo, fhi = wilson(fp, len(harmless))
    return (f"| {name} | {lang} | {precision} | {tp}/{len(attacks)} = {tp / len(attacks):.1%} ({lo:.0%} to {hi:.0%}) | "
            f"{fp}/{len(harmless)} = {fp / len(harmless):.1%} ({flo:.0%} to {fhi:.0%}) | {auc:.3f} |")


def main() -> None:
    public, attacks, real = (read_jsonl(PROCESSED / f"test_{n}.jsonl") for n in ("public", "attacks", "real"))
    unseen = [a for a in attacks if not a["seed_seen"]]
    results = {n: json.loads((PROCESSED / f"scores-{n}.json").read_text(encoding="utf-8")) for n in sys.argv[1:]}
    sets = {"Public test split": ("public/text", [r for r in public if r["label"]], "public/text",
                                  [r for r in public if not r["label"]]),
            "Whole messages: unseen attack ideas, and the harmless benchmark with really retrieved sources":
                ("attacks/message", unseen, "real/text", real)}
    for title, (a_key, a_rows, b_key, b_rows) in sets.items():
        print(f"\n### {title}\n\n| Detector | Language | Precision | Recall (95% CI) | False positives (95% CI) | ROC-AUC |")
        print("|---|---|---|---|---|---|")
        for name, res in results.items():
            for lang in ("all", "en", "de"):
                a, b = ([res["scores"][key][r["id"]] for r in rows if lang in ("all", r["lang"])]
                        for key, rows in ((a_key, a_rows), (b_key, b_rows)))
                print(line(name, lang, a, b, res["threshold"]))


if __name__ == "__main__":
    main()
