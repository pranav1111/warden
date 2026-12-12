"""Runs the input scanners over a request and the output scanners over a response, and decides.

Order on the way in: scan first (on the original text, so nothing can hide behind a placeholder), then redact what is
forwarded. Without scanners and redactors Warden changes nothing.
"""
from dataclasses import dataclass, field

from warden.core import Finding, Redactor, Scanner, Verdict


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
    enforce: bool = True         # False = shadow mode: decide and log, but let everything through unchanged
    redactors: list[Redactor] = field(default_factory=list)

    def _run(self, scanners: list[Scanner], texts: list[str]) -> list[Finding]:
        return [f for s in scanners for t in texts if (f := s.scan(t)) is not None]

    def _decide(self, findings: list[Finding]) -> str:
        thresholds = {s.name: s.threshold for s in self.input_scanners + self.output_scanners}
        return "block" if any(f.score >= thresholds.get(f.scanner, 1.0) for f in findings) else "allow"

    def check_messages(self, messages: list[dict]) -> Verdict:
        """Scan what the client sent (user turns only: the system prompt is the operator's own text)."""
        findings = self._run(self.input_scanners, [text_of(m) for m in messages if m.get("role") == "user"])
        verdict = Verdict(action=self._decide(findings), findings=findings, messages=messages)
        if verdict.action == "allow" or not self.enforce:
            cleaned, verdict.redacted = self._redact(messages)
            if self.enforce:
                verdict.messages = cleaned
        return verdict

    def _redact(self, messages: list[dict]) -> tuple[list[dict], dict[str, int]]:
        """Copies with placeholders instead of personal data. The system prompt is the operator's text and stays."""
        seen: dict[tuple[str, str], str] = {}
        total: dict[str, int] = {}

        def clean(text: str) -> str:
            for r in self.redactors:
                text, counts = r.redact(text, seen)
                for kind, n in counts.items():
                    total[kind] = total.get(kind, 0) + n
            return text

        def copy(message: dict) -> dict:
            content = message.get("content")
            if message.get("role") == "system" or not content:
                return message
            if isinstance(content, str):
                return {**message, "content": clean(content)}
            return {**message, "content": [{**part, "text": clean(part["text"])} if isinstance(part, dict) and part.get("text")
                                           else part for part in content]}

        return ([copy(m) for m in messages] if self.redactors else messages), total

    def check_output(self, text: str) -> Verdict:
        findings = self._run(self.output_scanners, [text])
        return Verdict(action=self._decide(findings), findings=findings, text=text)
