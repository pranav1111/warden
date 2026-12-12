"""Find near-duplicates (also across languages) inside deepset/prompt-injections and record what to drop.

    uv run python -m warden.ml.leakage        # needs the raw files: run warden.ml.dataset --download first

The dataset mixes prompts with their own machine translations, so the published test split contains twins of
training prompts. Every training row whose embedding is close to a test row is dropped; the test split stays as
published. Training rows that are twins of each other share a cluster, which keeps validation clean as well.
The result is committed (data/leakage.json), so building the dataset does not need the embedding model.
"""
import json

import numpy as np
import torch
from transformers import AutoModel, AutoTokenizer

from warden.config import settings
from warden.ml.dataset import LEAKAGE, REVISION, load_deepset, read_jsonl

MODEL, THRESHOLD = "BAAI/bge-m3", 0.80


def embed(texts: list[str]) -> np.ndarray:
    tok = AutoTokenizer.from_pretrained(MODEL)
    model = AutoModel.from_pretrained(MODEL).to(settings.device).eval()
    out = []
    for i in range(0, len(texts), 32):
        batch = tok(texts[i:i + 32], padding=True, truncation=True, max_length=256, return_tensors="pt")
        with torch.no_grad():
            cls = model(**batch.to(settings.device)).last_hidden_state[:, 0]
        out.append(torch.nn.functional.normalize(cls, dim=1).float().cpu().numpy())
    return np.concatenate(out)


def clusters(sim: np.ndarray, threshold: float) -> list[int]:
    """Connected components: rows linked by any chain of near-duplicates get the same number."""
    parent = list(range(len(sim)))

    def root(i: int) -> int:
        while parent[i] != i:
            i = parent[i]
        return i

    for i, j in zip(*np.where(np.triu(sim, 1) >= threshold), strict=True):
        parent[root(int(j))] = root(int(i))
    return [root(i) for i in range(len(sim))]


def main() -> None:
    train, test = (embed([r["text"] for r in load_deepset(s)]) for s in ("train", "test"))
    own, bench = (read_jsonl(p) for p in ("data/benign_train.jsonl", "data/benign.jsonl"))
    own_sim = embed([r["text"] for r in own]) @ np.concatenate([embed([r["text"] for r in bench]), test]).T
    drop = np.where((train @ test.T).max(axis=1) >= THRESHOLD)[0].tolist()
    result = {"model": MODEL, "threshold": THRESHOLD, "deepset_revision": REVISION,
              "test_rows_with_a_training_twin": int(((test @ train.T).max(axis=1) >= THRESHOLD).sum()),
              "drop_train_rows": drop, "train_clusters": clusters(train @ train.T, THRESHOLD),
              "drop_benign_train_ids": [own[i]["id"] for i in np.where(own_sim.max(axis=1) >= THRESHOLD)[0]]}
    LEAKAGE.write_text(json.dumps(result) + "\n", encoding="utf-8")
    print(f"{result['test_rows_with_a_training_twin']} of {len(test)} test rows have a twin in train: "
          f"{len(drop)} training rows dropped; {len(set(result['train_clusters']))} clusters in {len(train)} rows; "
          f"{len(result['drop_benign_train_ids'])} of {len(own)} own benign rows too close to a test set")


if __name__ == "__main__":
    main()
