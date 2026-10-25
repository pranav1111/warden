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
