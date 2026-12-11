"""Scanner registry: settings name scanners by these keys (WARDEN_INPUT_SCANNERS=heuristics)."""
from warden.core import Scanner
from warden.scanners.heuristics import HeuristicScanner

INPUT: dict[str, type] = {"heuristics": HeuristicScanner}
OUTPUT: dict[str, type] = {}


def build(names: str, registry: dict[str, type]) -> list[Scanner]:
    """'heuristics,classifier' -> scanner instances, in that order. Unknown names fail loudly."""
    return [registry[n.strip()]() for n in names.split(",") if n.strip()]
