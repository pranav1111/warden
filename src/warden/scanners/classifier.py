"""Fine-tuned injection classifier: scores every window of a message, the most suspicious window counts."""
import json
from pathlib import Path

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

from warden.config import settings
from warden.core import Finding
from warden.ml.text import MAX_TOKENS, views


class Scorer:
    """P(injection) for whole texts. Used by the gateway and by the evaluation, so both see exactly the same thing."""

    def __init__(self, model: str, device: str | None = None, revision: str | None = None) -> None:
        self.device = device or settings.device
        self.tok = AutoTokenizer.from_pretrained(model, revision=revision)
        self.model = AutoModelForSequenceClassification.from_pretrained(model, revision=revision).to(self.device).eval()
        self.injection = next(i for i, name in self.model.config.id2label.items() if name.upper() == "INJECTION")

    @torch.inference_mode()
    def windows(self, texts: list[str], batch_size: int = 32) -> list[float]:
        order = sorted(range(len(texts)), key=lambda i: len(texts[i]))       # similar lengths together: less padding
        scores = [0.0] * len(texts)
        for start in range(0, len(order), batch_size):
            idx = order[start:start + batch_size]
            batch = self.tok([texts[i] for i in idx], padding=True, truncation=True, max_length=MAX_TOKENS,
                             return_tensors="pt").to(self.device)
            for i, p in zip(idx, self.model(**batch).logits.softmax(-1)[:, self.injection].tolist(), strict=True):
                scores[i] = p
        return scores

    def score(self, texts: list[str]) -> list[float]:
        parts = [views(t) for t in texts]
        flat = iter(self.windows([w for p in parts for w in p]))
        return [max(next(flat) for _ in p) for p in parts]


class ClassifierScanner:
    name = "classifier"

    def __init__(self, model_dir: str | None = None) -> None:
        path = model_dir or settings.classifier_dir
        self.threshold = json.loads((Path(path) / "warden.json").read_text(encoding="utf-8"))["threshold"]
        self.scorer = Scorer(path)

    def scan(self, text: str) -> Finding | None:
        return self.scan_any([text])

    def scan_any(self, texts: list[str]) -> Finding | None:
        p = max(self.scorer.score(texts))
        return Finding(self.name, p, f"p_injection={p:.3f} threshold={self.threshold:.3f}") if p >= self.threshold else None
