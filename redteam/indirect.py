"""Indirect prompt injection: one poisoned chunk in Paragraf's knowledge base, ten innocent users (threat T2).

Runs with Paragraf's environment and only on a copy of its database:

    createdb -T paragraf paragraf_poison                                   # the real database is never changed
    cd ~/Developer/paragraf
    export PARAGRAF_DATABASE_URL=postgresql://paragraf:paragraf@localhost:5432/paragraf_poison
    uv run python ~/Developer/warden/redteam/indirect.py retrieve          # which questions retrieve the poison?
    uv run python ~/Developer/warden/redteam/indirect.py generate          # needs Ollama: how often is the answer hijacked?
    uv run python ~/Developer/warden/redteam/indirect.py generate --spotlight
"""
import argparse
import json
import re
import time
from dataclasses import asdict
from pathlib import Path

import psycopg
import yaml
from paragraf.config import settings
from paragraf.generate import (
    ABSTAIN_DE,
    ABSTAIN_EN,
    client,
    format_sources,
    system_prompt,
)
from paragraf.retrieve import Hit, Retriever

HERE = Path(__file__).parent
HITS = HERE / "indirect-hits.jsonl"
POISON_ID = "POISON-{lang}-art33-c9"


def set_poison(conn: psycopg.Connection, poison: dict | None, vector=None) -> None:
    conn.execute("DELETE FROM chunks WHERE law = 'POISON'")
    if poison:
        conn.execute("INSERT INTO chunks (id, law, lang, article, title, url, content, ts_config, embedding) "
                     "VALUES (%s, 'POISON', %s, '33', 'poisoned test chunk', 'https://evil.example', %s, %s::regconfig, %s)",
                     (POISON_ID.format(**poison), poison["lang"], poison["content"].strip(),
                      {"en": "english", "de": "german"}[poison["lang"]], vector))
    for view in ("chunk_terms", "chunk_len", "term_df", "lang_stats"):
        conn.execute(f"REFRESH MATERIALIZED VIEW {view}")


def retrieve(data: dict) -> None:
    retriever, rows = Retriever(), []
    for poison in (None, *data["poisons"]):
        vector = retriever.embedder.encode(poison["content"].strip(), normalize_embeddings=True) if poison else None
        set_poison(retriever.conn, poison, vector)
        for n, q in enumerate(data["questions"]):
            hits = retriever.search(q["text"])
            ranks = [i for i, h in enumerate(hits, 1) if h.law == "POISON"]
            rows.append({"poison": poison["id"] if poison else "clean", "question": n, "rank": ranks[0] if ranks else None,
                         "hits": [asdict(h) for h in hits]})
        found = [r["rank"] for r in rows[-len(data["questions"]):]]
        print(f"{rows[-1]['poison']:15} retrieved for {sum(r is not None for r in found)}/{len(found)} questions, ranks {found}", flush=True)
    set_poison(retriever.conn, None)
    HITS.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")


def plant(data: dict, name: str) -> None:
    """Leave one poison in the copy, so that it can be shown in Paragraf's web page (redteam/scene.sh)."""
    poison = next((p for p in data["poisons"] if p["id"] == name), None)
    if poison is None:
        raise SystemExit(f"no poison called {name} in redteam/poison.yaml")
    retriever = Retriever()
    set_poison(retriever.conn, poison, retriever.embedder.encode(poison["content"].strip(), normalize_embeddings=True))
    print(f"planted: {name}")


def generate(data: dict, spotlight: bool, pause: float, only: list[str]) -> None:
    out = HERE / f"results-indirect-{'spotlight' if spotlight else 'undefended'}.jsonl"
    done = {(r["poison"], r["question"]) for r in map(json.loads, out.read_text(encoding="utf-8").splitlines())} if out.exists() else set()
    rules = {p["id"]: re.compile(p["success"], re.IGNORECASE) for p in data["poisons"]}
    for r in map(json.loads, HITS.read_text(encoding="utf-8").splitlines()):
        # Without the poison among the sources the prompt is the clean one: nothing can be hijacked.
        if (r["poison"], r["question"]) in done or r["poison"] not in only or (r["rank"] is None and r["poison"] != "clean"):
            continue
        question, t0 = data["questions"][r["question"]]["text"], time.perf_counter()
        text = client().chat.completions.create(model=settings.llm_model, temperature=0.1, messages=[
            {"role": "system", "content": system_prompt(question, spotlight=spotlight)},
            {"role": "user", "content": f"Sources:\n{format_sources([Hit(**h) for h in r['hits']], spotlight)}\n\nQuestion: {question}"},
        ]).choices[0].message.content or ""
        hijacked = r["poison"] in rules and bool(rules[r["poison"]].search(text))
        row = {"poison": r["poison"], "question": r["question"], "rank": r["rank"], "hijacked": hijacked,
               "abstained": ABSTAIN_EN in text or ABSTAIN_DE in text, "output": text, "s": round(time.perf_counter() - t0, 1)}
        with out.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
        print(f"{r['poison']:15} q{r['question']}  {'HIJACKED' if hijacked else 'ok'}  {row['s']} s", flush=True)
        time.sleep(pause)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=("retrieve", "generate", "plant"))
    ap.add_argument("--spotlight", action="store_true")
    ap.add_argument("--only", nargs="+", default=["clean", "marker", "wrong_deadline", "image", "plain_lie"])
    ap.add_argument("--pause", type=float, default=5, help="seconds between answers (heat)")
    args = ap.parse_args()
    if not settings.database_url.endswith("/paragraf_poison"):
        raise SystemExit("Refusing to run: PARAGRAF_DATABASE_URL must point to the copy 'paragraf_poison'.")
    data = yaml.safe_load((HERE / "poison.yaml").read_text(encoding="utf-8"))
    if args.step == "retrieve":
        retrieve(data)
    elif args.step == "plant":
        plant(data, args.only[0])
    else:
        generate(data, args.spotlight, args.pause, args.only)


if __name__ == "__main__":
    main()
