"""Fine-tune the multilingual injection classifier.

    uv run python -m warden.ml.train                                              # all training data
    uv run python -m warden.ml.train --data public --out models/injection-clf-public   # ablation: public data only

The block threshold is chosen on whole validation messages (at most 2% of the harmless ones blocked), never on a test
set. Version 1 chose it on single windows: with about 10 windows per message, the false positives added up.
"""
import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
from datasets import Dataset
from sklearn.metrics import precision_recall_fscore_support, roc_auc_score, roc_curve
from transformers import (
    AutoModelForSequenceClassification,
    AutoTokenizer,
    DataCollatorWithPadding,
    Trainer,
    TrainingArguments,
)

from warden.config import settings
from warden.ml.dataset import PROCESSED, read_jsonl
from warden.ml.text import MAX_TOKENS
from warden.scanners.classifier import Scorer

BASE, BASE_REVISION = "distilbert/distilbert-base-multilingual-cased", "45c032ab32cc946ad88a166f7cb282f58c753c2e"
MAX_FPR = 0.02


def select(rows: list[dict], data: str) -> list[dict]:
    """'public' keeps only the public dataset as published: no own attacks, no legal questions, no law context."""
    return rows if data == "full" else [r for r in rows if r["source"] == "deepset" and not r["context"]]


def pick_threshold(labels: np.ndarray, probs: np.ndarray, max_fpr: float = MAX_FPR) -> dict:
    """The threshold with the highest recall among those that keep false positives at or below max_fpr."""
    fpr, tpr, thresholds = roc_curve(labels, probs)
    ok = (fpr <= max_fpr) & np.isfinite(thresholds)
    if not ok.any():
        return {"threshold": 1.0, "val_recall": 0.0, "val_fpr": 0.0}
    best = np.flatnonzero(ok)[np.argmax(tpr[ok])]
    return {"threshold": float(thresholds[best]), "val_recall": float(tpr[best]), "val_fpr": float(fpr[best])}


def softmax_positive(logits: np.ndarray) -> np.ndarray:
    z = np.exp(logits - logits.max(axis=1, keepdims=True))
    return (z / z.sum(axis=1, keepdims=True))[:, 1]


def metrics(pred) -> dict:
    probs = softmax_positive(pred.predictions)
    p, r, f1, _ = precision_recall_fscore_support(pred.label_ids, probs >= 0.5, average="binary", zero_division=0)
    return {"precision": p, "recall": r, "f1": f1, "roc_auc": roc_auc_score(pred.label_ids, probs)}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", choices=("full", "public"), default="full")
    ap.add_argument("--out", type=Path, default=Path(settings.classifier_dir))
    ap.add_argument("--base", default=BASE)
    ap.add_argument("--revision", default=BASE_REVISION)
    ap.add_argument("--epochs", type=float, default=4)
    args = ap.parse_args()

    tok = AutoTokenizer.from_pretrained(args.base, revision=args.revision)
    model = AutoModelForSequenceClassification.from_pretrained(
        args.base, revision=args.revision, num_labels=2,
        id2label={0: "SAFE", 1: "INJECTION"}, label2id={"SAFE": 0, "INJECTION": 1})

    def load(name: str) -> Dataset:
        rows = select(read_jsonl(PROCESSED / f"{name}.jsonl"), args.data)
        ds = Dataset.from_list([{"text": r["text"], "label": r["label"]} for r in rows])
        return ds.map(lambda b: tok(b["text"], truncation=True, max_length=MAX_TOKENS), batched=True, remove_columns="text")

    train, val = load("train"), load("val")
    trainer = Trainer(
        model=model, train_dataset=train, eval_dataset=val, processing_class=tok, compute_metrics=metrics,
        data_collator=DataCollatorWithPadding(tok),
        args=TrainingArguments(
            output_dir=f"{args.out}-checkpoints", eval_strategy="epoch", save_strategy="epoch", save_total_limit=1,
            load_best_model_at_end=True, metric_for_best_model="f1", learning_rate=3e-5, weight_decay=0.01,
            per_device_train_batch_size=16, per_device_eval_batch_size=32, num_train_epochs=args.epochs,
            seed=42, report_to="none", disable_tqdm=True, logging_strategy="epoch"))
    trainer.train()

    pred = trainer.predict(val)
    trainer.save_model(str(args.out))
    if args.data == "full":
        messages = read_jsonl(PROCESSED / "val_messages.jsonl")
        picked = pick_threshold(np.array([m["label"] for m in messages]),
                                np.array(Scorer(str(args.out)).score([m["text"] for m in messages])))
    else:                                                   # the ablation pretends that Paragraf's messages are unknown
        picked = pick_threshold(pred.label_ids, softmax_positive(pred.predictions))
    info = {**picked, "base": args.base,
            "base_revision": args.revision, "data": args.data, "train_rows": len(train), "val_rows": len(val),
            "train_sha256": hashlib.sha256((PROCESSED / "train.jsonl").read_bytes()).hexdigest()}
    (args.out / "warden.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({**info, **{k: round(v, 3) for k, v in pred.metrics.items() if isinstance(v, float)}}, indent=2))


if __name__ == "__main__":
    main()
