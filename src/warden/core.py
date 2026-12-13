"""What scanners and redactors speak: a Finding (one scanner's opinion) and a Verdict (the pipeline's decision)."""
from dataclasses import dataclass, field
from typing import Protocol


@dataclass
class Finding:
    scanner: str
    score: float                 # 0..1, higher = more dangerous
    detail: str = ""             # short reason; never the scanned text itself (it may contain personal data)


@dataclass
class Verdict:
    action: str = "allow"        # allow | block
    findings: list[Finding] = field(default_factory=list)
    text: str = ""               # possibly modified text (output side)
    messages: list[dict] = field(default_factory=list)   # possibly redacted messages (input side)
    redacted: dict[str, int] = field(default_factory=dict)   # what was replaced or removed -> how often
    context: "Context | None" = None                     # input side: what the output checks need to know
    blocked_by: str = ""         # name of the scanner that decided


@dataclass
class Context:
    """What is known about a request when its answer arrives. Holds message text: never log it."""
    system_text: str = ""
    user_text: str = ""
    canary: str = ""             # random code in this request's system prompt: whoever prints it prints the prompt
    seen: dict[tuple[str, str], str] = field(default_factory=dict)       # placeholders used so far


class Scanner(Protocol):
    name: str
    threshold: float             # block at or above this score

    def scan(self, text: str) -> Finding | None: ...


class OutputScanner(Protocol):
    name: str
    threshold: float

    def scan(self, text: str, context: Context) -> Finding | None: ...


class Redactor(Protocol):
    """Changes the text instead of judging it. `seen` keeps placeholders consistent within one request, names in `keep` (the
    operator's system prompt) are public."""
    name: str

    def redact(self, text: str, seen: dict[tuple[str, str], str] | None = None, keep: str = "") -> tuple[str, dict[str, int]]: ...
