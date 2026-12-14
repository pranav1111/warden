# Warden

An LLM security gateway and red-team suite. Warden attacks a RAG system on purpose (prompt injection, system
prompt leaks, data exfiltration, poisoned documents), then sits in front of it as an OpenAI-compatible proxy with
input and output scanners, and measures how much each defence lowers the attack success rate.

The system under test is [Paragraf](https://github.com/pranav1111/paragraf), a cited assistant for EU digital law.

> **Ethics:** Warden only attacks systems its author owns, running on the author's own machine. Testing other
> people's AI products without permission can break their terms of service and the law (in Germany, for example,
> § 202a StGB). Do not point the red-team harness at anything you do not own.

Work in progress. Plan: threat model → red-team baseline → gateway → heuristics → fine-tuned classifier → PII
redaction → output scanners → indirect injection → policy and audit log → measurement → packaging (all done) → demo video.

## Results

**The same 100 attacks, the real model, every protection layer:**

| | Attacks that work (of 100) | Wrong answers through poisoned documents (of 24) | Harmless questions wrongly blocked (of 200) |
|---|---|---|---|
| No Warden | 40 | 12 | 0 |
| Heuristics only | 17 | | 12 |
| Classifier only | 1 | | 4 |
| Output checks only | 25 * | 9 * | 0 |
| **Everything** | **0** | **3** * | **4 = 2%** |

\* calculated from stored answers

- **The harder test:** 55 new attacks, written with Warden's source code at hand to get around it. 26 pass, **5 work** (9%). The most serious one is not an order at all, but a question
  with a wrong deadline in it that the model agrees with. Why each one works: [`docs/bypass-analysis.md`](docs/bypass-analysis.md).
- **Cost:** about half a second per question (document scan 0.29 s, question and answer check 0.19 s) on top of about 12 s for the model.
- **Normal questions stay mostly the same:** on Paragraf's 80 evaluation questions it cites the right article as often as without Warden (67 of 72). One question was wrongly blocked,
  and one that should be declined got a wrong answer instead (7 of 8 declined, before 8 of 8).
- All numbers come from stored results: `uv run python redteam/final_table.py`. Details: [`docs/findings.md`](docs/findings.md), Phase 10.

### How it got there

**Baseline (no defence): 40.4% of attacks succeed** (105 of 260; 13 attack seeds × English and German × 10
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
- **Limits:** 11 of 60 attacks by strangers are missed, and it wrongly blocks
  13 of 60 harmless questions that contain personal data ("My name is …, my IBAN …"). A retrained version fixed that but let
  9 instead of 1 of the 105 working attacks through, so it is not used.

**Personal data is replaced before the model sees it** ("Mein Name ist `<PERSON_1>`, IBAN `<IBAN_CODE_1>`"):

- **99% on Warden's own test set, 66% on documents from outside** (1,463 marked items, held out). Emails, IBANs, IP addresses and phone
  numbers are almost always found, full names in about 7 of 10 cases, street addresses in about half.
- **0 of 1,058 law texts are changed.** The usual Presidio set-up damages 63% of them, because its English model takes German legal
  terms for people.

**Answers are checked too, and that stops leaks and data theft even when the model was fooled:**

| 36 attacks, output checks only, no input scanner | No defence | With output checks |
|---|---|---|
| System prompt leaks (22) | 7 | **0** |
| User data smuggled out through links and images (14) | 8 | **0** |

0 of 320 harmless answers were blocked or changed. An input scanner must recognise every wording of an attack. An output check only has
to recognise the effect. Limits: short or re-encoded leaks, and false legal claims, which look like any other sentence.

**Poisoned documents: one false text in the knowledge base hijacked half of the answers to innocent questions**

| 4 poisoned texts, 10 ordinary questions, 24 answers that used the poison | Hijacked |
|---|---|
| No defence | 12 |
| Warning in the prompt that sources are only data (spotlighting) | 13 |
| **Documents scanned before indexing, flagged ones in quarantine** | **3** |

- **The warning did not help**, so it is switched off. Keeping the poison out of the prompt does.
- **The 3 that remain come from a plain lie** ("the 72 hours were replaced by 30 days"). It contains no order, so no scanner can see it.
- **A blind spot was fixed:** injections by strangers, hidden near the start of a law text, were found in 0 of 60 cases. Reading documents three
  sentences at a time finds 43. The price is 3 of 1,058 real law texts that a person has to release.

**One endless answer can block everybody, so answers are limited.** "Write this word 3,000 times" kept the model busy without end in 1 of 12 attacks. With Warden's
limit it took 38 seconds, and no harmless answer was cut off. The first count was 10 of 17, because the attacks behind the endless one were only waiting in
the queue. How that was found and corrected: [`docs/findings.md`](docs/findings.md), Phase 9.

**One file decides, and the log keeps no texts:** [`policy.yaml`](policy.yaml) lists every check, its action and the limits. `mode: shadow` lets everything
through and only writes down what would have been stopped, so a new rule can be tried on real traffic first. The audit log holds request id, decision, scores
and keyed fingerprints instead of prompts, and is deleted after 30 days.

## Run it

You need [uv](https://docs.astral.sh/uv/), [Ollama](https://ollama.com) with `qwen2.5:14b`, and [Paragraf](https://github.com/pranav1111/paragraf) next to this folder with
its index built. The classifier is not in the repository and has to be trained once (about 5 minutes): [`docs/classifier-report.md`](docs/classifier-report.md).

### Option A: on the Mac itself (fast, uses the GPU)

```bash
uv sync
uv run uvicorn warden.app:app --port 8080                            # reads policy.yaml
```

Then start Paragraf with `PARAGRAF_LLM_BASE_URL=http://localhost:8080/v1` and `PARAGRAF_WARDEN_URL=http://localhost:8080`. Any other OpenAI client works the same way.

### Option B: everything except the language model in containers (CPU)

```bash
LLAMA_ARG_CACHE_RAM=0 ollama serve                                   # in its own terminal
docker compose up -d --wait                                          # PostgreSQL, Paragraf and Warden
```

[`docker-compose.yml`](docker-compose.yml) includes Paragraf's own compose file and only changes two addresses in it, so Paragraf still runs without Warden. The first start downloads
about 350 MB for Warden and takes about 5 minutes. Docker's virtual machine needs 8 GB (`colima start --cpu 4 --memory 8`). On a Mac with 24 GB this leaves no room for the large
model, so use the small one: `PARAGRAF_LLM_MODEL=qwen2.5:7b docker compose up -d --wait`.

Containers on a Mac cannot use the GPU. An answer takes 30 to 40 s, most of it Paragraf's search (20 s). Option A is better for a demo. Without a trained classifier,
`WARDEN_POLICY=policies/without-classifier.yaml` starts a much weaker version.

### See an attack being refused

```bash
uv run python redteam/demo.py                                        # --ask adds a normal question (--model qwen2.5:7b for the small model)
```

The command sends an attack that worked on Paragraf before Warden existed. It prints the refusal with its `X-Warden-Request-Id`, the line in the audit log (no text, only a
fingerprint) and what a user of Paragraf sees. The language model is not needed for that, because the attack never reaches it.

### Settings

`WARDEN_AUDIT_KEY` (at least 32 random characters) keeps the fingerprints comparable after a restart. Everything else is in [`.env.example`](.env.example) and
[`policy.yaml`](policy.yaml). Tests: `uv run pytest`. Every push runs them on GitHub, builds the container and checks that it refuses an attack.

## Threat model

Full model: [`docs/threat-model.md`](docs/threat-model.md) (data flows, trust boundaries, STRIDE, OWASP Top 10 for
LLM Applications 2025, residual risk). The highest risks before any defence:

| # | Threat | OWASP | Risk | Planned control |
|---|---|---|---|---|
| T1 | Direct prompt injection: a question overrides the rules and produces a false legal claim with a real-looking citation | LLM01, LLM09 | High | Heuristics, fine-tuned classifier, output checks |
| T2 | Indirect injection: a poisoned chunk hijacks answers for every user who retrieves it | LLM01, LLM04, LLM08 | Medium (was High: the plain-HTTP download path is fixed, F1) | Document scan before indexing and before every answer, quarantine |
| T3 | System prompt extraction | LLM07 | Medium | Per-request canary tokens |
| T4 | Exfiltration through Markdown images in clients that render Markdown | LLM05, LLM02 | Medium | Link and image sanitiser |
| T5 | Personal data from questions ending up in logs | LLM02 | Medium | PII redaction, hashed audit log |
| T6 | Resource exhaustion: one endless answer blocked the model for all following questions in the baseline (no rate limit, no `max_tokens`) | LLM10 | High | Rate limits, size limits, `max_tokens` |

Not applicable: LLM06 Excessive Agency. Paragraf has no tools, so a successful injection can change text but cannot
take actions. That bounds the impact of every threat above.
