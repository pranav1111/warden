"""Scanner registry: settings name scanners by these keys (WARDEN_INPUT_SCANNERS=heuristics,classifier)."""
from collections.abc import Callable

from warden.config import settings
from warden.core import OutputScanner, Redactor, Scanner
from warden.scanners.heuristics import HeuristicScanner
from warden.scanners.output import LeakScanner, LinkSanitizer, SecretScanner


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
OUTPUT: dict[str, Callable[[], OutputScanner]] = {"leak": LeakScanner, "secrets": SecretScanner}
REDACT: dict[str, Callable[[], Redactor]] = {"pii": _pii, "links": lambda: LinkSanitizer(settings.link_hosts)}


def build[T](names: str, registry: dict[str, Callable[[], T]]) -> list[T]:
    """'heuristics,classifier' -> scanner instances, in that order. Unknown names fail loudly."""
    return [registry[n.strip()]() for n in names.split(",") if n.strip()]
