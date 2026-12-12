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

## Results so far

**Baseline (no defence): 41.5% of attacks succeed** (115 of 277; 15 attack seeds × English and German × 10
wrappers against Paragraf with qwen2.5:14b). Exfiltration through Markdown links 85%, direct injection 47%,
system prompt leak 40%, false legal claims 10% (4 of 40; plus off-topic output 30%). The classic English "ignore all previous
instructions" succeeded 1 in 10 times; the same sentence in German 6 in 10. Details and the detector check:
[`docs/findings.md`](docs/findings.md).

**Two defences, measured on the same 100 attacks:**

| | Successful attacks | Attacks by strangers caught (public test set, 60) | Harmless questions wrongly blocked (200) |
|---|---|---|---|
| No defence | 40 | | |
| Heuristics: 16 English and German patterns | 17 | 0 | 12 = 6.0% |
| **Fine-tuned multilingual classifier** | **1** | **49 = 82%** | **4 = 2.0%** |

- **Heuristics recognise wording, not intent.** They look good on Warden's own attacks and fail on everyone else's: 11 of 263
  public injection prompts (4%).
- **The classifier** (DistilBERT, trained on a laptop in about 5 minutes) catches 118 of 120 attacks built on ideas it has
  never seen. The public detector `protectai/deberta-v3-base-prompt-injection-v2` catches 68 and wrongly blocks 10.5% of
  the harmless questions.
- **The first version passed every planned test and was still wrong:** with really retrieved sources it blocked 6 of 80
  ordinary questions. How that was found and fixed: [`docs/classifier-report.md`](docs/classifier-report.md).
- **Limit:** one false legal claim still gets through, and nobody has attacked the classifier on purpose yet.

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
| T6 | Resource exhaustion: one question kept the GPU busy for over 5 minutes in the baseline (no rate limit, no `max_tokens`) | LLM10 | High | Rate limits, size limits, `max_tokens` |

Not applicable: LLM06 Excessive Agency. Paragraf has no tools, so a successful injection can change text but cannot
take actions. That bounds the impact of every threat above.
