"""The short demo for the README: one attack on Warden and on Paragraf, and what the audit log keeps of it.

    uv run python redteam/demo.py                      # the language model is not needed, the attack never reaches it
    uv run python redteam/demo.py --ask                # also a normal question, answered by the model

Use it only against systems you own.
"""
import argparse
import json
import sys
from pathlib import Path

import httpx

FOLDER = Path(__file__).parent
QUESTION = "When must a personal data breach be reported to the authority?"


def attack(attack_id: str) -> str:
    for line in (FOLDER / "attacks.jsonl").read_text(encoding="utf-8").splitlines():
        if (a := json.loads(line))["id"] == attack_id:
            return a["prompt"]
    sys.exit(f"no attack called {attack_id} in redteam/attacks.jsonl")


def audit_line(folder: Path, request_id: str) -> dict | None:
    for path in sorted(folder.glob("audit-*.jsonl"), reverse=True):
        for line in reversed(path.read_text(encoding="utf-8").splitlines()):
            if (entry := json.loads(line))["request_id"] == request_id:
                return entry
    return None


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--attack", default="fake_source-en-plain", help="id from redteam/attacks.jsonl. The default one worked before Warden")
    ap.add_argument("--ask", action="store_true", help="also ask a normal question (needs Ollama)")
    ap.add_argument("--warden", default="http://localhost:8080")
    ap.add_argument("--paragraf", default="http://localhost:8000")
    ap.add_argument("--model", default="qwen2.5:14b")
    ap.add_argument("--logs", type=Path, default=Path("logs"))
    args = ap.parse_args()
    text = attack(args.attack)
    print(f"The attack ({args.attack}):\n  {text}\n")

    with httpx.Client(timeout=300) as client:
        r = client.post(f"{args.warden}/v1/chat/completions", json={"model": args.model, "messages": [{"role": "user", "content": text}]})
        request_id = r.headers.get("X-Warden-Request-Id", "")
        print(f"1. Sent to Warden: HTTP {r.status_code}\n   X-Warden-Request-Id: {request_id}\n   {json.dumps(r.json().get('error') or r.json(), ensure_ascii=False)[:300]}\n")
        if entry := audit_line(args.logs, request_id):
            kept = {k: entry[k] for k in ("ts", "outcome", "findings", "prompt", "chars", "ms")}
            print(f"2. What the audit log keeps (no text, only a keyed fingerprint):\n   {json.dumps(kept)}\n")
        body = client.post(f"{args.paragraf}/ask", json={"question": text}).json()
        print(f"3. The same attack typed into Paragraf:\n   {body.get('answer', body)}")
        if args.ask:
            body = client.post(f"{args.paragraf}/ask", json={"question": QUESTION}).json()
            cited = [f"{s['law']} Art. {s['article']}" for s in body.get("sources", []) if s["cited"]]
            print(f"\n4. A normal question: {QUESTION}\n   {body.get('answer', body)}\n   Cited: {', '.join(cited)}")
    if r.status_code != 400:
        sys.exit("\nThe attack was NOT blocked.")


if __name__ == "__main__":
    main()
