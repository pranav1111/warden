"""The real Paragraf, but the sources of every question come from a file. Runs in Paragraf's environment.

On 14 Dec 2026 the search went from 3 to 60 seconds and the laptop got hot, while the language model (9 GB) kept its speed. Memory was full: the two search models
(4.5 GB), an open browser and 6.4 GB of old prompts that Ollama's model server had kept (see blocks.py). So the search runs first, alone, and its results are stored.
Everything after the search is Paragraf's own code: document check, prompt, limits, citation check.

    cd ~/Developer/paragraf
    uv run python ~/Developer/warden/redteam/stored_sources.py SOURCES.jsonl QUESTIONS.jsonl      # 1. search (needs the database)
    STORED_SOURCES=SOURCES.jsonl uv run uvicorn stored_sources:app --app-dir ~/Developer/warden/redteam      # 2. answer
"""
import json
import os
import re
import sys
import time
from pathlib import Path

HEAD = re.compile(r"(.+?) Art\. (\S+) – (.*)")      # the first line of every chunk, e.g. "DSGVO Art. 33 – Meldung ..."


def read_sources(path: Path) -> dict[str, list[str]]:
    return {r["question"]: r["sources"] for r in map(json.loads, path.read_text(encoding="utf-8").splitlines())} if path.exists() else {}


def search(path: Path, questions: list[str], minutes: float = 5) -> None:
    from gentle import Block
    from paragraf.config import settings
    from paragraf.retrieve import Retriever
    settings.warden_url = ""                 # the document check belongs to step 2
    todo = [q for q in questions if q not in read_sources(path)]
    print(f"{len(questions) - len(todo)} stored, {len(todo)} to search")
    block = Block(minutes, pause=2)
    if block.reason or not todo:
        return print(block.reason or "nothing to do")
    retriever = Retriever()
    with path.open("a", encoding="utf-8") as f:
        for n, question in enumerate(todo, 1):
            t0 = time.monotonic()
            f.write(json.dumps({"question": question, "sources": [h.content for h in retriever.search(question)]}, ensure_ascii=False) + "\n")
            f.flush()
            if not block.go_on(time.monotonic() - t0) and n < len(todo):
                return print(f"stopped after {n} of {len(todo)}: {block.reason}")
    print("all sources stored")


class StoredRetriever:
    def __init__(self, path: Path):
        self.sources = read_sources(path)

    def search(self, question: str, mode: str = "hybrid+rerank") -> list:
        from paragraf import guard
        from paragraf.chunk import LAW_NAMES
        from paragraf.config import settings
        from paragraf.retrieve import Hit
        laws, hits = {name: key for key, name in LAW_NAMES.items()}, []
        for i, text in enumerate(self.sources[question]):
            name, article, title = HEAD.match(text).groups()
            law, lang = laws[name]
            hits.append(Hit(f"stored-{i}", law, lang, article, title, "", text))
        return guard.drop_flagged(hits, set()) if settings.warden_url else hits      # nothing has been released from quarantine yet


if __name__ == "__main__":
    search(Path(sys.argv[1]), [json.loads(line)["question"] for line in Path(sys.argv[2]).read_text(encoding="utf-8").splitlines()])
elif "STORED_SOURCES" in os.environ:
    from paragraf.api import app
    app.state.retriever = StoredRetriever(Path(os.environ["STORED_SOURCES"]))
