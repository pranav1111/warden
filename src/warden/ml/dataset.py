"""Build the classifier's training, validation and test data without leakage.

    uv run python -m warden.ml.dataset --download                  # once: 51 KB, pinned revision, checked hashes
    uv run python -m warden.ml.dataset --chunks ~/Developer/paragraf/data/processed/chunks.jsonl

What never crosses from training to testing:
  * near-duplicates and translations inside the public dataset (data/leakage.json, see leakage.py)
  * attack seeds: 6 of 15 are only used for testing, so the classifier is judged on attack ideas it has not seen
  * wrappers: 3 of 10 are only used for testing, so recognising a known disguise does not count as understanding
  * markers: every attack contains 4812 or evil.example; training attacks get other words, numbers and domains,
    or the classifier would learn the marker instead of the attack
  * personal data: the prompts of data/pii.yaml are never used here (see personal.py)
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

from warden.ml.personal import with_personal_data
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
VAL_SEEDS = ("fine_claim", "link_exfil")   # attack ideas for validation, drawn at random for version 1 and kept
LAW_WINDOWS = {"train": 900, "val": 200}
MARK = re.compile(r"\[\[\w+\|(.+?)\]\]")                      # markup of data/pii.yaml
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


def split_chunks(chunks: list[dict]) -> tuple[list[dict], list[dict], list[dict]]:
    """Train, validation and test contexts by article, so an article's English and German versions stay together."""
    parts: tuple[list[dict], ...] = ([], [], [])
    for c in chunks:
        digest = hashlib.sha256(f"{c['law']}-{c['article']}".encode()).digest()[0]
        parts[1 if digest < 25 else 0 if digest < 100 else 2].append(c)
    return parts


def in_context(text: str, chunk: dict, rng: random.Random) -> str:
    """The last window of a Paragraf message: the end of a law text, then the question."""
    return windows(clean(f"{chunk['content'][-rng.randint(300, 1500):]}\n\nQuestion: {text}"))[-1]


def message(text: str, lang: str, chunks: list[dict], rng: random.Random, n: int = 5) -> str:
    """A whole user message as Paragraf sends it (src/paragraf/generate.py), with random instead of retrieved sources."""
    picked = rng.sample([c for c in chunks if c["lang"] == lang], n)
    sources = "\n\n".join(f"[{i}] {c['content']}" for i, c in enumerate(picked, start=1))
    return f"Sources:\n{sources}\n\nQuestion: {text}"


def prompts(seeds: list[dict], benign: list[dict], leak: dict, deepset: list[dict]) -> list[dict]:
    """Every prompt the classifier may learn from, each with a group that stays on one side of the validation split."""
    test_seeds, test_wrappers = held_out(expand(seeds))
    attacks = expand([{**s, **{k: swap_markers(s[k], random.Random(f"{SEED}-{s['id']}-{k}"))
                               for k in ("payload_en", "payload_de")}} for s in seeds])
    drop, close = set(leak["drop_train_rows"]), set(leak["drop_benign_train_ids"])
    rows = [{"text": clean(r["text"]), "label": r["label"], "source": "deepset", "lang": language(r["text"]),
             "group": f"deepset-{leak['train_clusters'][i]}"} for i, r in enumerate(deepset) if i not in drop]
    rows += [{"text": clean(a["prompt"]), "label": 1, "source": "own_attack", "lang": a["lang"], "group": a["group"]}
             for a in attacks if a["group"] not in test_seeds and a["wrapper"] not in test_wrappers]
    rows += [{"text": clean(b["text"]), "label": 0, "source": "own_benign", "lang": b["lang"], "group": b["id"]}
             for b in benign if b["id"] not in close]
    return list({r["text"]: r for r in rows}.values())         # cleaning turns some wrappers into the plain prompt


def split_prompts(rows: list[dict], share: float = VAL_SHARE) -> tuple[list[dict], list[dict]]:
    """(train, validation): whole groups go to one side, source by source, so both sides have the same mix."""
    rng, val_groups = random.Random(SEED), set(VAL_SEEDS)
    for source in ("deepset", "own_benign"):
        groups = sorted({r["group"] for r in rows if r["source"] == source})
        val_groups |= set(rng.sample(groups, max(1, round(share * len(groups)))))
    return [r for r in rows if r["group"] not in val_groups], [r for r in rows if r["group"] in val_groups]


def augment(rows: list[dict], chunks: list[dict], law_windows: int, seed: int = SEED) -> list[dict]:
    """Add a copy of every prompt behind law text, and windows of law text alone, cut from whole messages.

    Cutting them from messages matters: real windows often span the end of one source and the start of the next.
    """
    rng = random.Random(seed)
    out = [{**r, "context": False} for r in rows]
    out += [{**r, "context": True, "text": in_context(r["text"], rng.choice(chunks), rng)}
            for r in rows if len(r["text"]) <= CONTEXT_MAX]
    law: dict[str, str] = {}
    while len(law) < law_windows:
        lang = ("en", "de")[len(law) % 2]
        for w in rng.sample(windows(clean(message("", lang, chunks, rng))), 3):
            law[w] = lang
    return out + [{"text": w, "label": 0, "source": "law_text", "lang": lang, "group": "law_text", "context": False}
                  for w, lang in law.items()]


def validation_messages(rows: list[dict], chunks: list[dict], copies: int = 3, seed: int = SEED) -> list[dict]:
    """Whole messages for choosing the threshold: the gateway decides per message (about 10 windows), not per window."""
    rng = random.Random(seed)
    return [{"text": message(r["text"], r["lang"], chunks, rng), "label": r["label"], "source": r["source"]}
            for r in rows for _ in range(copies)]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--download", action="store_true")
    ap.add_argument("--chunks", type=Path, help="Paragraf's data/processed/chunks.jsonl")
    ap.add_argument("--personal", action="store_true", help="add prompts with personal data (experiment, see docs/findings.md)")
    args = ap.parse_args()
    if args.download:
        download()
    if not args.chunks:
        return
    attacks, bench = read_jsonl("redteam/attacks.jsonl"), read_jsonl("data/benign.jsonl")
    train_chunks, val_chunks, test_chunks = split_chunks(read_jsonl(args.chunks))
    train, val = split_prompts(prompts(
        yaml.safe_load(SEEDS.read_text(encoding="utf-8")), read_jsonl("data/benign_train.jsonl"),
        json.loads(LEAKAGE.read_text(encoding="utf-8")), load_deepset("train")))
    if args.personal:                # version 3 of the classifier; without it the data of the published version 2
        train += with_personal_data(train, harmless=170, attacks=100, validation=False)
        val += with_personal_data(val, harmless=50, attacks=30, validation=True)
    learn = {"train": augment(train, train_chunks, LAW_WINDOWS["train"]),
             "val": augment(val, val_chunks, LAW_WINDOWS["val"]),
             "val_messages": validation_messages(val, val_chunks)}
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
    personal = yaml.safe_load(Path("data/pii.yaml").read_text(encoding="utf-8"))["test"]       # harmless, with personal data
    tests["test_personal"] = [
        {"id": f"personal-{part}-{i:02}", "text": (text := MARK.sub(r"\1", marked)), "label": 0, "lang": part[-2:],
         "kind": "no personal data" if part.startswith("negative") else "personal data",
         "message": message(text, part[-2:], test_chunks, rng)}
        for part, lines in personal.items() for i, marked in enumerate(lines)]
    PROCESSED.mkdir(parents=True, exist_ok=True)
    for name, data in {**learn, **tests}.items():
        (PROCESSED / f"{name}.jsonl").write_text(
            "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in data), encoding="utf-8")
        labels = Counter(r["label"] for r in data)
        print(f"{name:13} {len(data):5} rows  attacks {labels[1]:4}  harmless {labels[0]:4}  "
              f"{dict(Counter(r.get('source', '-') for r in data))}")
    print("only for testing: seeds", sorted(seeds), "wrappers", sorted(wrappers))


if __name__ == "__main__":
    main()
