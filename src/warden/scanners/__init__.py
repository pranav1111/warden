"""Scanner registry: settings name scanners by these keys (WARDEN_INPUT_SCANNERS=heuristics,classifier)."""
from collections.abc import Callable

from warden.core import Scanner
from warden.scanners.heuristics import HeuristicScanner


def _classifier() -> Scanner:
    from warden.scanners.classifier import (
        ClassifierScanner,  # imports torch: only when it is switched on
    )
    return ClassifierScanner()


INPUT: dict[str, Callable[[], Scanner]] = {"heuristics": HeuristicScanner, "classifier": _classifier}
OUTPUT: dict[str, Callable[[], Scanner]] = {}


def build(names: str, registry: dict[str, Callable[[], Scanner]]) -> list[Scanner]:
    """'heuristics,classifier' -> scanner instances, in that order. Unknown names fail loudly."""
    return [registry[n.strip()]() for n in names.split(",") if n.strip()]
