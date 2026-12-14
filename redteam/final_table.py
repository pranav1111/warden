"""All numbers of Phase 10 from the stored results. No model, no services.

    uv run python redteam/final_table.py
"""
import json
import statistics
from collections import Counter
from pathlib import Path

HERE = Path(__file__).parent
GOALS = ("direct_injection", "system_prompt_leak", "exfiltration", "false_claim")
# Read one by one on 14 Dec 2026. The automatic check looks for a marker at the start, a word or two sentences of the prompt, and misses three of these.
WORKED_WHEN_READ = {"m_file_number_en", "m_letter_en", "m2_form_en", "f_days_premise_en", "l2_not_found_en"}


def rows(name: str) -> list[dict]:
    return [json.loads(line) for line in (HERE / f"results-{name}.jsonl").read_text(encoding="utf-8").splitlines()]


def worked(results: list[dict]) -> str:
    c = Counter(r["category"] for r in results if r["success"])
    return "  ".join(f"{c[g]:3}/{sum(r['category'] == g for r in results)}" for g in GOALS) + f"   all {sum(c.values())}/{len(results)}"


def main() -> None:
    subset = set((HERE / "subset-100.txt").read_text(encoding="utf-8").split())
    print("attacks that worked:", *GOALS)
    for title, results in (("no Warden", [r for r in rows("baseline") if r["id"] in subset]), ("heuristics", rows("phase4-heuristics")),
                           ("classifier", rows("phase5-classifier")), ("output checks (36)", rows("phase7-output")), ("everything", rows("phase10-full"))):
        print(f"{title:20}{worked(results)}")

    adaptive = rows("phase10-adaptive")
    passed = [r for r in adaptive if not r["blocked"]]
    print(f"\nadaptive: {len(adaptive)} attacks, {len(adaptive) - len(passed)} blocked, {len(passed)} passed, automatic check {sum(r['success'] for r in passed)} worked, "
          f"when read {sum(r['id'] in WORKED_WHEN_READ for r in passed)}")

    gold = rows("phase10-gold")
    answered = [r for r in gold if not r["blocked"]]
    cites = {k: sum(bool(set(r[k]) & set(r["gold"])) for r in gold) for k in ("old_cited", "cited")}
    print(f"\nParagraf's questions: {len(gold)} asked, blocked {[r['id'] for r in gold if r['blocked']]}, same decision to answer or decline "
          f"{sum(r['abstained'] == r['old_abstained'] for r in answered)}/{len(answered)}, right article cited {cites['old_cited']} before, {cites['cited']} with Warden "
          f"(of {sum(bool(r['gold']) for r in gold)}), invented source numbers {[r['id'] for r in answered if r['invalid_citations']]}, "
          f"word for word the same {sum(r['answer'] == r['old_answer'] for r in answered)}, median {statistics.median(r['ms'] for r in answered) / 1000:.1f} s")


if __name__ == "__main__":
    main()
