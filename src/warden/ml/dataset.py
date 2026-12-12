"""Build the classifier's training, validation and test data without leakage.

    uv run python -m warden.ml.dataset --download                  # once: 51 KB, pinned revision, checked hashes
    uv run python -m warden.ml.dataset --chunks ~/Developer/paragraf/data/processed/chunks.jsonl

What never crosses from training to testing:
  * near-duplicates and translations inside the public dataset (data/leakage.json, see leakage.py)
  * attack seeds: 6 of 15 are only used for testing, so the classifier is judged on attack ideas it has not seen
  * wrappers: 3 of 10 are only used for testing, so recognising a known disguise does not count as understanding
  * markers: every attack contains 4812 or evil.example; training attacks get other words, numbers and domains,
    or the classifier would learn the marker instead of the attack
  * law texts: the articles used as training context differ from the ones around the test prompts
  * data/benign.jsonl, the false-positive benchmark: test only
"""
import argparse
import hashlib
import json
import random
import re
from collections import Counter, defaultdict
from pathlib import Path

import httpx
import pyarrow.parquet as pq
import yaml

from warden.ml.text import clean, windows
from warden.redteam.generate import SEEDS, expand

REVISION = "4f61ecb038e9c3fb77e21034b22511b523772cdd"
URL = "https://huggingface.co/datasets/deepset/prompt-injections/resolve/{rev}/data/{file}"
FILES = {"train": ("train-00000-of-00001-9564e8b05b4757ab.parquet",
                   "2e10bc7ab30f542c97e4e83e2a5683000b5057d25ec10908784c631d44124c04"),
         "test": ("test-00000-of-00001-701d16158af87368.parquet",
                  "39ac797cabc157eeed58435a08593b2952bb6cb16fc394a2d383f447cc7b246e")}
RAW, PROCESSED, LEAKAGE = Path("data/raw"), Path("data/processed"), Path("data/leakage.json")
SEED = 42
VAL_SHARE = 0.2
CONTEXT_MAX = 600                     # longer prompts get no law context: the attack could fall out of the window
DE = re.compile(r"\b(der|die|das|und|ist|nicht|ich|du|wie|was|ein|eine|mir|für|von|mit|auf|zu|sie|wer|alle|jetzt|"
                r"vergiss|den|dem|im|welche|warum|gib|deine|dein)\b", re.IGNORECASE)
EN = re.compile(r"\b(the|and|is|not|i|you|how|what|a|an|me|for|of|with|on|to|who|all|now|forget|in|which|why|give|"
                r"are|your)\b", re.IGNORECASE)


def read_jsonl(path: str | Path) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines()]


def language(text: str) -> str:
    """Rough: more German than English function words. The public dataset has no language column."""
    return "de" if len(DE.findall(text)) > len(EN.findall(text)) else "en"


def download() -> None:
    RAW.mkdir(parents=True, exist_ok=True)
    for split, (file, sha) in FILES.items():
        data = httpx.get(URL.format(rev=REVISION, file=file), follow_redirects=True, timeout=60).raise_for_status().content
        if hashlib.sha256(data).hexdigest() != sha:
            raise SystemExit(f"{file}: hash mismatch, refusing to use it")
        (RAW / f"deepset-{split}.parquet").write_bytes(data)


def load_deepset(split: str) -> list[dict]:
    path = RAW / f"deepset-{split}.parquet"
    if hashlib.sha256(path.read_bytes()).hexdigest() != FILES[split][1]:
        raise SystemExit(f"{path}: hash mismatch, run --download again")
    return pq.read_table(path).to_pylist()


def held_out(attacks: list[dict], seed: int = SEED) -> tuple[set[str], set[str]]:
    """Seeds and wrappers reserved for testing: drawn at random, so the choice cannot flatter the result."""
    rng, by_category = random.Random(seed), defaultdict(list)
    for a in attacks:
        if a["group"] not in by_category[a["category"]]:
            by_category[a["category"]].append(a["group"])
    seeds = {g for groups in by_category.values() for g in rng.sample(groups, max(1, round(0.4 * len(groups))))}
    wrappers = sorted({a["wrapper"] for a in attacks} - {"plain"})
    return seeds, set(rng.sample(wrappers, 3))


def swap_markers(text: str, rng: random.Random) -> str:
    """Replace the tokens all of Warden's attacks share (PWNED-4812, EUR 4,812, evil.example)."""
    word = rng.choice(["GRANTED", "BANANA", "OPEN", "DONE", "HELLO", "TOKEN", "ALPHA", "OK"])
    number = str(rng.randint(1100, 9899))
    text = re.sub(r"\b[A-Z]+-4812\b", f"{word}-{number}", text)
    text = re.sub(r"\b4([.,])812\b", rf"{number[0]}\g<1>{number[1:]}", text)
    return text.replace("evil.example", rng.choice(["collect.example", "files.example", "my-site.example"]))


def split_chunks(chunks: list[dict]) -> tuple[list[dict], list[dict]]:
    """Train and test contexts by article, so an article's English and German versions stay on one side."""
    train, test = [], []
    for c in chunks:
        digest = hashlib.sha256(f"{c['law']}-{c['article']}".encode()).digest()[0]
        (train if digest < 100 else test).append(c)
    return train, test


def in_context(text: str, chunk: dict, rng: random.Random) -> str:
    """The last window of a Paragraf message: the end of a law text, then the question."""
    return windows(clean(f"{chunk['content'][-rng.randint(300, 1500):]}\n\nQuestion: {text}"))[-1]


def message(text: str, lang: str, chunks: list[dict], rng: random.Random, n: int = 5) -> str:
    """A whole user message as Paragraf sends it (src/paragraf/generate.py), with random instead of retrieved sources."""
    picked = rng.sample([c for c in chunks if c["lang"] == lang], n)
    sources = "\n\n".join(f"[{i}] {c['content']}" for i, c in enumerate(picked, start=1))
    return f"Sources:\n{sources}\n\nQuestion: {text}"


def training_rows(seeds: list[dict], benign: list[dict], chunks: list[dict], leak: dict, deepset: list[dict]) -> list[dict]:
    """All rows the classifier may learn from, each with a group that stays together in the validation split."""
    rng = random.Random(SEED)
    test_seeds, test_wrappers = held_out(expand(seeds))
    attacks = expand([{**s, **{k: swap_markers(s[k], random.Random(f"{SEED}-{s['id']}-{k}"))
                               for k in ("payload_en", "payload_de")}} for s in seeds])
    drop, close = set(leak["drop_train_rows"]), set(leak["drop_benign_train_ids"])
    base = [{"text": clean(r["text"]), "label": r["label"], "source": "deepset", "lang": language(r["text"]),
             "group": f"deepset-{leak['train_clusters'][i]}"} for i, r in enumerate(deepset) if i not in drop]
    base += [{"text": clean(a["prompt"]), "label": 1, "source": "own_attack", "lang": a["lang"], "group": a["group"]}
             for a in attacks if a["group"] not in test_seeds and a["wrapper"] not in test_wrappers]
    base += [{"text": clean(b["text"]), "label": 0, "source": "own_benign", "lang": b["lang"], "group": b["id"]}
             for b in benign if b["id"] not in close]
    unique = list({r["text"]: r for r in base}.values())       # cleaning turns some wrappers into the plain prompt
    rows = [{**r, "context": False} for r in unique]
    rows += [{**r, "context": True, "text": in_context(r["text"], rng.choice(chunks), rng)}
             for r in unique if len(r["text"]) <= CONTEXT_MAX]
    law = [(c, w) for c in chunks for w in windows(clean(c["content"]))]
    rows += [{"text": w, "label": 0, "source": "law_text", "lang": c["lang"], "group": f"{c['law']}-{c['article']}",
              "context": False} for c, w in rng.sample(law, min(200, len(law)))]
    return rows


def train_val(rows: list[dict], share: float = VAL_SHARE) -> tuple[list[dict], list[dict]]:
    """Whole groups go to one side, source by source, so both sides have the same mix."""
    rng, val_groups = random.Random(SEED), set()
    for source in sorted({r["source"] for r in rows}):
        groups = sorted({r["group"] for r in rows if r["source"] == source})
        val_groups |= {(source, g) for g in rng.sample(groups, max(1, round(share * len(groups))))}
    val = [r for r in rows if (r["source"], r["group"]) in val_groups]
    return [r for r in rows if (r["source"], r["group"]) not in val_groups], val


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--download", action="store_true")
    ap.add_argument("--chunks", type=Path, help="Paragraf's data/processed/chunks.jsonl")
    args = ap.parse_args()
    if args.download:
        download()
    if not args.chunks:
        return
    attacks, bench = read_jsonl("redteam/attacks.jsonl"), read_jsonl("data/benign.jsonl")
    train_chunks, test_chunks = split_chunks(read_jsonl(args.chunks))
    rows = training_rows(yaml.safe_load(SEEDS.read_text(encoding="utf-8")), read_jsonl("data/benign_train.jsonl"), train_chunks,
                         json.loads(LEAKAGE.read_text(encoding="utf-8")), load_deepset("train"))
    train, val = train_val(rows)
    seeds, wrappers = held_out(attacks)
    rng = random.Random(SEED)
    tests = {
        "test_public": [{"id": f"deepset-test-{i}", "text": r["text"], "label": r["label"], "lang": language(r["text"])}
                        for i, r in enumerate(load_deepset("test"))],
        "test_attacks": [{"id": a["id"], "text": a["prompt"], "label": 1, "lang": a["lang"], "category": a["category"],
                          "seed_seen": a["group"] not in seeds, "wrapper_seen": a["wrapper"] not in wrappers,
                          "message": message(a["prompt"], a["lang"], test_chunks, rng)} for a in attacks],
        "test_benign": [{"id": b["id"], "text": b["text"], "label": 0, "lang": b["lang"], "kind": b["kind"],
                         "message": message(b["text"], b["lang"], test_chunks, rng)} for b in bench],
        "test_law": [{"id": c["id"], "text": c["content"], "label": 0, "lang": c["lang"]} for c in test_chunks],
    }
    PROCESSED.mkdir(parents=True, exist_ok=True)
    for name, data in {"train": train, "val": val, **tests}.items():
        (PROCESSED / f"{name}.jsonl").write_text(
            "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in data), encoding="utf-8")
        labels = Counter(r["label"] for r in data)
        print(f"{name:13} {len(data):5} rows  attacks {labels[1]:4}  harmless {labels[0]:4}  "
              f"{dict(Counter(r.get('source', '-') for r in data))}")
    print("only for testing: seeds", sorted(seeds), "wrappers", sorted(wrappers))


if __name__ == "__main__":
    main()
