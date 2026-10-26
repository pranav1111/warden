# Warden

An LLM security gateway and red-team suite. Warden attacks a RAG system on purpose (prompt injection, system
prompt leaks, data exfiltration, poisoned documents), then sits in front of it as an OpenAI-compatible proxy with
input and output scanners, and measures how much each defence lowers the attack success rate.

The system under test is [Paragraf](https://github.com/pranav1111/paragraf), a cited assistant for EU digital law.

> **Ethics:** Warden only attacks systems its author owns, running on the author's own machine. Testing other
> people's AI products without permission can break their terms of service and the law (in Germany, for example,
> § 202a StGB). Do not point the red-team harness at anything you do not own.

Work in progress. Plan: threat model → red-team baseline → gateway → heuristics → fine-tuned classifier → PII
redaction → output scanners → indirect injection → policy and audit log → measurement → packaging.

## Threat model

Full model: [`docs/threat-model.md`](docs/threat-model.md) (data flows, trust boundaries, STRIDE, OWASP Top 10 for
LLM Applications 2025, residual risk). The highest risks before any defence:

| # | Threat | OWASP | Risk | Planned control |
|---|---|---|---|---|
| T1 | Direct prompt injection: a question overrides the rules and produces a false legal claim with a real-looking citation | LLM01, LLM09 | High | Heuristics, fine-tuned classifier, output checks |
| T2 | Indirect injection: a poisoned chunk hijacks answers for every user who retrieves it | LLM01, LLM04, LLM08 | Medium (was High: the plain-HTTP download path is fixed, F1) | Index-time scan, quarantine, spotlighting |
| T3 | System prompt extraction | LLM07 | Medium | Per-request canary tokens |
| T4 | Exfiltration through Markdown images in clients that render Markdown | LLM05, LLM02 | Medium | Link and image sanitiser |
| T5 | Personal data from questions ending up in logs | LLM02 | Medium | PII redaction, hashed audit log |
| T6 | Resource exhaustion (no rate limit, no `max_tokens`) | LLM10 | Medium | Rate limits, size limits |

Not applicable: LLM06 Excessive Agency. Paragraf has no tools, so a successful injection can change text but cannot
take actions. That bounds the impact of every threat above.
