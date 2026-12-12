"""Measure the redactor on documents that neither the rules nor the author of the rules have seen.

Data: gretelai/synthetic_pii_finance_multilingual (Apache-2.0), test split, invented financial documents with marked personal
data. Download German_test and English_test to data/raw/gretel-German.parquet and data/raw/gretel-English.parquet.

    uv run python -m warden.ml.pii_outside --part dev       # examples are printed, rules may be improved with these
    uv run python -m warden.ml.pii_outside --part test      # other documents, numbers only

Its labels are incomplete (some emails and names are not marked), so "not in the labels" is an upper bound for false alarms.
Labels without any personal data in them ("[Phone Number]", "address") are skipped, and "Frau" in "Frau Schmidt" may stay.
"""
import argparse
import json
import random
import re
from collections import Counter, defaultdict

import pyarrow.parquet as pq

from warden.ml.pii_eval import covered
from warden.scanners.pii import TITLE, Entity, PIIRedactor

# Labels that Warden promises to handle. Everything else (passport, SWIFT, API keys, plain dates, companies) is out of scope.
IN_SCOPE = {"name": "PERSON", "first_name": "PERSON", "last_name": "PERSON", "street_address": "ADDRESS", "email": "EMAIL_ADDRESS",
            "phone_number": "PHONE_NUMBER", "iban": "IBAN_CODE", "credit_card_number": "CREDIT_CARD", "ipv4": "IP_ADDRESS",
            "ipv6": "IP_ADDRESS", "date_of_birth": "DATE_OF_BIRTH"}


def documents(lang: str, part: str) -> list[dict]:
    """German: 453 documents, cut in half. English: 453 documents for dev, 453 others for test."""
    rows = pq.read_table(f"data/raw/gretel-{lang}.parquet").to_pylist()
    order = random.Random(42).sample(range(len(rows)), 453)
    if lang == "German":
        chosen = order[:226] if part == "dev" else order[226:]
    else:
        rest = sorted(set(range(len(rows))) - set(order))
        chosen = order if part == "dev" else random.Random(43).sample(rest, 453)
    return [rows[i] for i in chosen]


def label(kind: str, text: str, start: int, end: int) -> Entity | None:
    """The marked personal data without its title, or None if the label marks a placeholder or an ordinary word."""
    value = text[start:end]
    if value.startswith("[") or (kind == "EMAIL_ADDRESS" and "@" not in value) or (kind == "PERSON" and value.islower()):
        return None
    if kind not in ("PERSON", "EMAIL_ADDRESS") and not re.search(r"\d", value):
        return None
    lead = re.match(rf"{TITLE}*", value, re.IGNORECASE).end() if kind == "PERSON" else 0
    return Entity(kind, start + lead, end) if start + lead < end else None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", choices=("dev", "test"), default="dev")
    ap.add_argument("--examples", type=int, default=8)
    args = ap.parse_args()
    redactor = PIIRedactor()
    for lang in ("German", "English"):
        rows = documents(lang, args.part)
        hit, partly, total, missed, extra, found_n = Counter(), Counter(), Counter(), defaultdict(list), defaultdict(list), 0
        for r in rows:
            text, spans = r["generated_text"], json.loads(r["pii_spans"])
            found = redactor.find(text)
            found_n += len(found)
            for s in spans:
                if s["label"] not in IN_SCOPE:
                    continue
                gold = label(IN_SCOPE[s["label"]], text, s["start"], s["end"])
                if gold is None:
                    continue
                ok, touched = covered(gold, found), any(f.start < gold.end and gold.start < f.end for f in found)
                for key in (s["label"], "all"):
                    total[key] += 1
                    hit[key] += ok
                    partly[key] += touched and not ok
                if not ok:
                    missed[s["label"]].append(("partly " if touched else "") + repr(text[gold.start:gold.end]))
            for f in found:
                if not any(f.start < s["end"] and s["start"] < f.end for s in spans):
                    extra[f.kind].append(text[f.start:f.end])
        print(f"\n== {lang}: {len(rows)} documents")
        for key in sorted(total, key=lambda k: (k != "all", -total[k])):
            print(f"{key:20} {hit[key]:4}/{total[key]:4} = {hit[key] / total[key]:5.1%}   partly {partly[key]}")
        n = sum(map(len, extra.values()))
        print(f"replaced {found_n}, of these not in the labels {n} = {n / max(1, found_n):.1%}", {k: len(v) for k, v in extra.items()})
        if args.part == "test":
            continue
        rng = random.Random(1)
        for title, groups in (("missed", missed), ("not in the labels", extra)):
            for k, v in groups.items():
                print(f"  {title} {k}:", rng.sample(v, min(args.examples, len(v))))


if __name__ == "__main__":
    main()
