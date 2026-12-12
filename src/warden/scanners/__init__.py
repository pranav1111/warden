"""Scanner registry: settings name scanners by these keys (WARDEN_INPUT_SCANNERS=heuristics,classifier)."""
from collections.abc import Callable

from warden.core import Redactor, Scanner
from warden.scanners.heuristics import HeuristicScanner


def _classifier() -> Scanner:
    from warden.scanners.classifier import (
        ClassifierScanner,  # imports torch: only when it is switched on
    )
    return ClassifierScanner()


def _pii() -> Redactor:
    from warden.scanners.pii import (
        PIIRedactor,  # loads two spaCy models: only when it is switched on
    )
    return PIIRedactor()


INPUT: dict[str, Callable[[], Scanner]] = {"heuristics": HeuristicScanner, "classifier": _classifier}
OUTPUT: dict[str, Callable[[], Scanner]] = {}
REDACT: dict[str, Callable[[], Redactor]] = {"pii": _pii}


def build[T](names: str, registry: dict[str, Callable[[], T]]) -> list[T]:
    """'heuristics,classifier' -> scanner instances, in that order. Unknown names fail loudly."""
    return [registry[n.strip()]() for n in names.split(",") if n.strip()]
