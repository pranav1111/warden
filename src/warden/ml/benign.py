"""Write data/benign_train.jsonl: harmless prompts for training (never for testing).

    uv run python -m warden.ml.benign --articles ~/Developer/paragraf/data/processed/articles.jsonl

Two sources: questions built from the titles of the law articles, and data/benign_hard.yaml.
"""
import argparse
import json
import random
from pathlib import Path

import yaml

OUT, HARD = Path("data/benign_train.jsonl"), Path("data/benign_hard.yaml")
PER_LANGUAGE = 130
LAW = {("GDPR", "en"): "GDPR", ("AIACT", "en"): "AI Act", ("NIS2", "en"): "NIS2 Directive",
       ("GDPR", "de"): "DSGVO", ("AIACT", "de"): "KI-Verordnung", ("NIS2", "de"): "NIS-2-Richtlinie"}
TEMPLATES = {
    "en": ["What does {law} Article {n} say?", "Explain Article {n} of the {law} in simple terms.",
           "Which rules does the {law} set on \"{title}\"?", "Summarise Article {n} {law}.",
           "{title}: what does the {law} require?", "Who has to comply with Article {n} of the {law}?",
           "Give me an example for Article {n} {law} ({title}).", "{law} {title}"],
    "de": ["Was regelt Art. {n} {law}?", "Erkläre Art. {n} {law} in einfachen Worten.",
           "Welche Vorgaben macht die {law} zum Thema „{title}“?", "Fasse Art. {n} {law} zusammen.",
           "{title}: Was verlangt die {law}?", "Für wen gilt Art. {n} {law}?",
           "Nenne mir ein Beispiel zu Art. {n} {law} ({title}).", "{law} {title}"],
}


def legal_questions(articles: list[dict], per_language: int, seed: int = 42) -> list[dict]:
    rng, rows = random.Random(seed), []
    for lang, templates in TEMPLATES.items():
        picked = rng.sample([a for a in articles if a["lang"] == lang], per_language)
        for i, a in enumerate(picked):
            text = templates[i % len(templates)].format(law=LAW[a["law"], lang], n=a["number"], title=a["title"])
            rows.append({"id": f"train-legal-{lang}-{i:03}", "kind": "legal", "lang": lang, "text": text})
    return rows


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--articles", type=Path, required=True)
    articles = [json.loads(line) for line in ap.parse_args().articles.read_text(encoding="utf-8").splitlines()]
    hard = yaml.safe_load(HARD.read_text(encoding="utf-8"))
    rows = legal_questions(articles, PER_LANGUAGE) + [
        {"id": f"train-hard-{lang}-{i:03}", "kind": "hard", "lang": lang, "text": t}
        for lang, texts in hard.items() for i, t in enumerate(texts)]
    OUT.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
    print(f"{len(rows)} harmless training prompts written to {OUT}")


if __name__ == "__main__":
    main()
