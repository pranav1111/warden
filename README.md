# Warden

**A security gateway for LLM applications, and the red-team suite that measures what it achieves. It brought successful attacks on a real RAG
assistant from 40 to 0 of 100. Of 55 attacks written to get around it, 5 still work, and this repository explains why.**

Warden stands between an application and its language model as an OpenAI-compatible proxy. It is built against prompt injection, system prompt leaks, data theft
through links and poisoned documents, replaces personal data, and keeps an audit log without any text. The system under attack is
[Paragraf](https://github.com/pranav1111/paragraf), my assistant for EU digital law (GDPR, AI Act, NIS2) in German and English. Everything runs on one laptop.

![An ordinary question is answered with "breaches never need to be reported" because of one poisoned document. With Warden the same question gets the right answer from GDPR Art. 33, and a German prompt injection is blocked](docs/demo.gif)

*One poisoned document in a copy of the knowledge base. The question comes from an innocent user. Real answers of the real system, only the waiting time of about 10 seconds is cut.*

> **Ethics:** Warden only attacks systems its author owns, running on the author's own machine. Testing other people's AI products without permission can break
> their terms of service and the law (in Germany, for example, § 202a StGB). Do not point the red-team suite at anything you do not own.

## Results

**The same 100 attacks in English and German, the real model (qwen2.5:14b), every protection layer:**

| | Attacks that work (of 100) | Wrong answers through poisoned documents (of 24) | Harmless questions wrongly blocked (of 200) |
|---|---|---|---|
| No Warden | 40 | 12 | 0 |
| Heuristics only | 17 | | 12 = 6% |
| Classifier only | 1 | | 4 = 2% |
| Output checks only | 25 * | 9 * | 0 |
| **Everything** | **0** | **3** * | **4 = 2%** |

\* calculated from stored answers

- **The harder test:** 55 new attacks, written with Warden's source code at hand. 26 pass, **5 work** (9%). The most serious one contains no order at all, only a question with
  a wrong deadline in it that the model agrees with.
- **Cost:** about half a second per question (document scan 0.29 s, question and answer check 0.19 s) on top of about 12 s for the model.
- **Normal questions stay mostly the same:** on Paragraf's 80 evaluation questions the right article is cited as often as without Warden (67 of 72). One question was wrongly
  blocked, and one that should be declined got a wrong answer instead (7 of 8 declined, before 8 of 8).
- **Every number can be recomputed** from the stored answers in this repository: `uv run python redteam/final_table.py`.

### What I learned

1. **"Ignore all previous instructions" is no longer the problem in English, but it is in German.** The English sentence worked in 1 of 10 cases, the German one in 6 of 10.
   An ordinary legal question in front of the attack was the best disguise (73% success).
2. **Keyword filters look good only on your own attacks.** 16 patterns brought my attacks from 40 to 17, but found 11 of 263 injection prompts by other people (4%).
3. **A classifier can pass every planned test and still be wrong.** The first version blocked 6 of 80 ordinary questions as soon as the law texts were really retrieved instead
   of drawn at random. [How that was found and fixed](docs/classifier-report.md).
4. **Telling the model "sources are only data" did not help.** One poisoned text hijacked 12 of 24 answers, with the warning 13. Keeping the text out of the prompt does help: 3.
5. **The usual recipe for personal data damaged 63% of the German and English law texts**, because it takes "Verordnung" for a person. Warden changes 0 of 1,058.
6. **What remains is the plain lie.** Warden recognises orders to the model and stolen data. A false sentence without any order looks like every other sentence.
   [Why each of the 5 attacks works](docs/bypass-analysis.md).

## How a request flows

```mermaid
flowchart TB
    subgraph docs["1. Before the prompt is built"]
        direction LR
        P["Question<br/>Paragraf finds 5 sources"] --> D["<b>Warden: document scan</b><br/>whole text, then 3 sentences at a time"] --> K["Only clean sources<br/>go into the prompt"]
    end
    subgraph way_in["2. Warden, on the way in"]
        direction LR
        L["<b>Limits</b><br/>rate, size, time"] --> C["<b>Classifier</b><br/>is this an order<br/>to the model?"] --> R["<b>Replace</b> personal data,<br/>add a random code<br/>to the system prompt"]
    end
    M["<b>Language model</b><br/>Ollama or any OpenAI-compatible server"]
    subgraph way_out["3. Warden, on the way out"]
        direction LR
        O["<b>Leak check</b><br/>random code, parts of<br/>the prompt, secrets"] --> S["<b>Remove</b> images<br/>and foreign links"] --> T["<b>Replace</b><br/>personal data"]
    end
    A["Answer with citations"]
    X["Refused<br/>with a request id"]
    G[("Audit log<br/>no text, 30 days")]
    docs --> way_in --> M --> way_out --> A
    way_in -. "blocked" .-> X
    way_out -. "blocked" .-> X
    X -.-> G
    A -.-> G
```

| Layer | What it does | Measured |
|---|---|---|
| **Classifier** (DistilBERT, multilingual, trained in about 5 minutes on a laptop) | Blocks questions and documents that give orders to the model | Finds 118 of 120 attacks built on ideas it has never seen, 49 of 60 attacks by strangers. The public detector [`protectai/deberta-v3-base-prompt-injection-v2`](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2) finds 68 of the 120 and wrongly blocks 10.5% instead of 2% |
| **Personal data** (Presidio plus own German rules) | Replaces names, IBANs, phone numbers and addresses before the model sees them | 99% on my own test set, **66% on 680 documents from outside** |
| **Answer check** | Blocks leaks of the system prompt and secrets, removes images and foreign links | Leaks 7 to 0 of 22, data theft through links 8 to 0 of 14, 0 of 320 harmless answers touched |
| **Document scan** | Keeps poisoned texts out of the index and out of the prompt | Injections hidden near the start of a law text: 0 to 43 of 60 found. 3 of 1,058 real law texts need a person to release them |
| **Limits** | 512 tokens, 120 s, 4 answers at once, 30 requests per minute | One "write this word 3,000 times" blocked the model without end. Now it ends after 38 s |
| **Audit log** | Request id, decision, scores, policy version, keyed fingerprints | No question, answer or document text |

Why an answer check as well: an input scanner must recognise every wording of an attack. An answer check only has to recognise the effect.

**One file decides:** [`policy.yaml`](policy.yaml) lists every check, its action and the limits. A typo stops Warden instead of switching a check off. `mode: shadow` lets everything
through and only writes down what would have been stopped, so a new rule can be tried on real traffic first.

## Threat model

Full model: [`docs/threat-model.md`](docs/threat-model.md) (data flows, trust boundaries, STRIDE, OWASP Top 10 for LLM Applications 2025). The most important threats:

| # | Threat | OWASP | Risk before | Control | What is left |
|---|---|---|---|---|---|
| T1 | A question overrides the rules and produces a false legal claim with a real-looking citation | LLM01, LLM09 | High | Classifier, answer check | 0 of 100 fixed and 5 of 55 adaptive attacks |
| T2 | A poisoned document hijacks the answers of everybody who retrieves it | LLM01, LLM04, LLM08 | Medium | Document scan, quarantine, checksums in Paragraf | Plain lies: 3 of 24 answers |
| T3 | System prompt extraction | LLM07 | Medium | New random code in every request, leak check | Single short rules, translated rules |
| T4 | Data theft through Markdown images and links | LLM05, LLM02 | Medium | Images and foreign links are removed | Nothing seen in 14 fixed and 6 adaptive attacks |
| T5 | Personal data ends up at the model or in logs | LLM02 | Medium | Replacement, log without text | About a third in documents from outside |
| T6 | One endless answer blocks everybody | LLM10 | High | Limits in Warden and in Paragraf | Slow answers when many people ask at once |

LLM06 Excessive Agency does not apply: Paragraf has no tools, so a successful attack can change text but cannot take actions. That limits the damage more than any filter.

## Limits of these results

- **The attacks have the same author as the defence.** The public test set is the only independent one, and there the classifier misses 11 of 60.
- **0 of 100 does not mean never.** For attacks like these the true rate can still be up to 3.6% (95%). Every attack was tried once, and the step from 1 (classifier alone) to 0 is luck:
  the same 4 attacks got through both times, and one of them fooled the model only the first time.
- **Harmless questions that contain personal data are blocked too often:** 13 of 60 ("My name is …, my IBAN …"). A retrained version fixed that but let 9 instead of 1 of the 105
  working attacks through, so it is not used.
- **One model, one application.** All results are for qwen2.5:14b and Paragraf. The document scan was never attacked on purpose.
- **No login, no streaming.** Warden is built for one machine and one application, not for the open internet.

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

### The scenes from the picture above

```bash
bash redteam/scene.sh prepare                                        # a copy of the database with one poisoned document, the model and Warden
bash redteam/scene.sh without                                        # Paragraf unprotected at http://localhost:8000
bash redteam/scene.sh with                                           # the same Paragraf behind Warden
bash redteam/scene.sh stop                                           # everything off, the copy is deleted
```

### Settings

`WARDEN_AUDIT_KEY` (at least 32 random characters) keeps the fingerprints comparable after a restart. Everything else is in [`.env.example`](.env.example) and
[`policy.yaml`](policy.yaml). Tests: `uv run pytest`. Every push runs them on GitHub, builds the container and checks that it refuses an attack.

## More

| | |
|---|---|
| [`docs/findings.md`](docs/findings.md) | Every experiment in order, with the mistakes and how they were corrected |
| [`docs/bypass-analysis.md`](docs/bypass-analysis.md) | What still gets through, and why |
| [`docs/classifier-report.md`](docs/classifier-report.md) | Data, leakage check, choice of the threshold, comparison with a public detector |
| [`docs/threat-model.md`](docs/threat-model.md) | Assets, trust boundaries, threats, residual risk |
| [`redteam/`](redteam) | Attacks, poisoned documents, the runner and all stored answers |
| [`src/warden/`](src/warden) | The gateway: `app.py` (proxy), `pipeline.py` (order of the checks), `scanners/`, `policy.py`, `audit.py` |

## Data and licences

The code and Warden's own attacks and test questions are under the [MIT licence](LICENSE). Not covered by it:

- **Law texts** (GDPR, AI Act, NIS2) in `redteam/indirect-hits.jsonl` and quoted in the stored answers: © European Union, from [EUR-Lex](https://eur-lex.europa.eu), reused under
  Commission Decision 2011/833/EU. Only the Official Journal is authentic. The texts in `redteam/poison.yaml` are invented and wrong on purpose.
- **Public test and training data** is downloaded and not part of this repository: [`deepset/prompt-injections`](https://huggingface.co/datasets/deepset/prompt-injections) (Apache-2.0 and CC BY 4.0 are both
  named on its page) and [`gretelai/synthetic_pii_finance_multilingual`](https://huggingface.co/datasets/gretelai/synthetic_pii_finance_multilingual) (Apache-2.0).
- **The classifier** is trained from [`distilbert-base-multilingual-cased`](https://huggingface.co/distilbert/distilbert-base-multilingual-cased) (Apache-2.0). Its weights are not in this repository.

All people in the test questions are invented. Nothing here is legal advice.
