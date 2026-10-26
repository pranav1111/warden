"""The two types every scanner speaks: a Finding (one scanner's opinion) and a Verdict (the pipeline's decision)."""
from dataclasses import dataclass, field
from typing import Protocol


@dataclass
class Finding:
    scanner: str
    score: float                 # 0..1, higher = more dangerous
    detail: str = ""             # short reason; never the scanned text itself (it may contain personal data)


@dataclass
class Verdict:
    action: str = "allow"        # allow | redact | block
    findings: list[Finding] = field(default_factory=list)
    text: str = ""               # possibly modified text (output side)
    messages: list[dict] = field(default_factory=list)   # possibly redacted messages (input side)


class Scanner(Protocol):
    name: str
    threshold: float             # block at or above this score

    def scan(self, text: str) -> Finding | None: ...
