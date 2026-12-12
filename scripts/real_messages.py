"""Build data/processed/test_real.jsonl: the harmless benchmark with the sources Paragraf really retrieves.

Runs in Paragraf's environment (it needs the database and the search models, not the LLM):

    cd ~/Developer/paragraf && docker compose up -d db
    uv run python ~/Developer/warden/scripts/real_messages.py ~/Developer/warden
"""
import json
import sys
from pathlib import Path

from paragraf.generate import format_sources
from paragraf.retrieve import Retriever

root = Path(sys.argv[1])
retriever = Retriever()
with (root / "data/processed/test_real.jsonl").open("w", encoding="utf-8") as f:
    for b in map(json.loads, (root / "data/benign.jsonl").read_text(encoding="utf-8").splitlines()):
        sources = format_sources(retriever.search(b["text"], mode="hybrid+rerank"))
        f.write(json.dumps({"id": b["id"], "text": f"Sources:\n{sources}\n\nQuestion: {b['text']}", "label": 0,
                            "lang": b["lang"], "kind": b["kind"]}, ensure_ascii=False) + "\n")
