"""The policy file (policy.yaml): which checks run, what they do, and the limits. One file, readable without knowing the code."""
import hashlib
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from warden.pipeline import Pipeline
from warden.scanners import INPUT, OUTPUT, REDACT
from warden.scanners.output import TRUSTED_LINK_HOSTS


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")        # "treshold: 0.9" must be an error, not a silently ignored line


class Check(Strict):
    action: Literal["block", "log"]
    threshold: float | None = Field(None, gt=0, le=1)        # None = the scanner's own


class Redact(Strict):
    action: Literal["redact"]


class Links(Redact):
    hosts: list[str] = list(TRUSTED_LINK_HOSTS)


class InputPolicy(Strict):
    heuristics: Check | None = None
    classifier: Check | None = None
    pii: Redact | None = None


class OutputPolicy(Strict):
    leak: Check | None = None
    secrets: Check | None = None
    links: Links | None = None
    pii: Redact | None = None


class Limits(Strict):
    """Safe values when a line is missing. None switches a limit off."""
    requests_per_minute: int | None = Field(30, ge=1)
    user_requests_per_minute: int | None = Field(10, ge=1)
    concurrent: int | None = Field(4, ge=1)
    max_chars: int | None = Field(20_000, ge=1)
    max_tokens: int | None = Field(512, ge=1)
    timeout_s: float = Field(120, gt=0)


class AuditPolicy(Strict):
    folder: str = "logs"
    retention_days: int = Field(30, ge=1)


class Policy(Strict):
    mode: Literal["enforce", "shadow"] = "enforce"
    input: InputPolicy = InputPolicy()
    output: OutputPolicy = OutputPolicy()
    limits: Limits = Limits()
    audit: AuditPolicy | None = AuditPolicy()
    version: str = Field("", exclude=True)           # fingerprint of the file: every audit line names the policy that decided

    def pipeline(self) -> Pipeline:
        def scanners(part: Strict, registry: dict) -> list:
            built = []
            for name, make in registry.items():
                if rule := getattr(part, name):
                    scanner = make()
                    scanner.threshold = rule.threshold or scanner.threshold
                    built.append(scanner)
            return built

        rules = {name: rule for part in (self.input, self.output) for name, rule in part if isinstance(rule, Check)}
        pii = [REDACT["pii"]()] if self.input.pii or self.output.pii else []          # two language models: load them once
        return Pipeline(input_scanners=scanners(self.input, INPUT), output_scanners=scanners(self.output, OUTPUT),
                        redactors=pii if self.input.pii else [],
                        output_redactors=([REDACT["links"](self.output.links.hosts)] if self.output.links else [])
                        + (pii if self.output.pii else []),
                        enforce=self.mode == "enforce", canary=self.output.leak is not None,
                        log_only={name for name, rule in rules.items() if rule.action == "log"})


def load(path: str | Path) -> Policy:
    raw = Path(path).read_bytes()
    policy = Policy.model_validate(yaml.safe_load(raw) or {})
    policy.version = hashlib.sha256(raw).hexdigest()[:12]
    return policy
