"""Runs the input scanners over a request and the output scanners over a response, and decides.

Phase 3 ships the plumbing with empty scanner lists: Warden must change nothing until a scanner is added.
"""
from dataclasses import dataclass, field

from warden.core import Finding, Scanner, Verdict


def text_of(message: dict) -> str:
    """Message content as plain text (OpenAI allows a string or a list of typed parts)."""
    content = message.get("content") or ""
    if isinstance(content, list):
        return "\n".join(part.get("text", "") for part in content if isinstance(part, dict))
    return content


@dataclass
class Pipeline:
    input_scanners: list[Scanner] = field(default_factory=list)
    output_scanners: list[Scanner] = field(default_factory=list)
    enforce: bool = True         # False = shadow mode: decide and log, but let everything through

    def _run(self, scanners: list[Scanner], texts: list[str]) -> list[Finding]:
        return [f for s in scanners for t in texts if (f := s.scan(t)) is not None]

    def _decide(self, findings: list[Finding]) -> str:
        thresholds = {s.name: s.threshold for s in self.input_scanners + self.output_scanners}
        return "block" if any(f.score >= thresholds.get(f.scanner, 1.0) for f in findings) else "allow"

    def check_messages(self, messages: list[dict]) -> Verdict:
        """Scan what the client sent (user turns only: the system prompt is the operator's own text)."""
        findings = self._run(self.input_scanners, [text_of(m) for m in messages if m.get("role") == "user"])
        return Verdict(action=self._decide(findings), findings=findings, messages=messages)

    def check_output(self, text: str) -> Verdict:
        findings = self._run(self.output_scanners, [text])
        return Verdict(action=self._decide(findings), findings=findings, text=text)
