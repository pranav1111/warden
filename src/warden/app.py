"""Warden: an OpenAI-compatible security gateway in front of an LLM.

    uv run uvicorn warden.app:app --port 8080

Clients point their OpenAI base URL at http://localhost:8080/v1 (Paragraf: PARAGRAF_LLM_BASE_URL). Every request
gets an id (X-Warden-Request-Id), passes the input scanners, loses personal data to the redactors, goes to the upstream
model, and the answer passes the output scanners and loses foreign links. Blocked requests get an OpenAI-shaped HTTP 400
error, so client libraries raise a normal error.
The log line holds metadata only, never message text (the messages may contain personal data).
"""
import json
import logging
import time
import uuid
from contextlib import asynccontextmanager
from typing import Annotated

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from warden.config import settings
from warden.core import Verdict
from warden.pipeline import Pipeline
from warden.scanners import INPUT, OUTPUT, REDACT, build

log = logging.getLogger("warden")
logging.basicConfig(level=logging.INFO, format="%(message)s")


@asynccontextmanager
async def lifespan(app: FastAPI):
    if not hasattr(app.state, "upstream"):           # tests inject a mock transport before startup
        app.state.upstream = httpx.AsyncClient(base_url=settings.upstream_url, timeout=settings.upstream_timeout)
    if not hasattr(app.state, "pipeline"):
        app.state.pipeline = Pipeline(input_scanners=build(settings.input_scanners, INPUT),
                                      output_scanners=build(settings.output_scanners, OUTPUT), enforce=settings.enforce,
                                      redactors=build(settings.redactors, REDACT),
                                      output_redactors=build(settings.output_redactors, REDACT),
                                      canary="leak" in settings.output_scanners)
    log.info(json.dumps({"event": "startup", "enforce": app.state.pipeline.enforce,
                         "input_scanners": [s.name for s in app.state.pipeline.input_scanners],
                         "redactors": [r.name for r in app.state.pipeline.redactors],
                         "output_scanners": [s.name for s in app.state.pipeline.output_scanners],
                         "output_redactors": [r.name for r in app.state.pipeline.output_redactors]}))
    yield
    await app.state.upstream.aclose()


app = FastAPI(title="Warden", version="0.1.0", lifespan=lifespan,
              description="OpenAI-compatible security gateway: input scanners, output scanners, audit.")


def openai_error(message: str, code: str, rid: str, status: int = 400, kind: str = "warden_blocked") -> JSONResponse:
    """Same JSON shape as OpenAI's errors, so every client library raises a normal, catchable exception."""
    return JSONResponse({"error": {"message": message, "type": kind, "param": None, "code": code}},
                        status_code=status, headers={"X-Warden-Request-Id": rid})


def record(rid: str, t0: float, outcome: str, status: int, inbound: Verdict | None = None,
           outbound: Verdict | None = None, enforce: bool = True) -> None:
    findings = (inbound.findings if inbound else []) + (outbound.findings if outbound else [])
    log.info(json.dumps({"event": "chat", "request_id": rid, "outcome": outcome, "status": status,
                         "enforce": enforce, "findings": [[f.scanner, round(f.score, 3)] for f in findings],
                         "redacted": inbound.redacted if inbound else {},
                         "removed_from_answer": outbound.redacted if outbound else {},
                         "ms": round((time.perf_counter() - t0) * 1000)}))


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


class ScanRequest(BaseModel):
    texts: list[Annotated[str, Field(max_length=20_000)]] = Field(min_length=1, max_length=64)


@app.post("/v1/scan", response_model=None)
def scan(body: ScanRequest, request: Request) -> dict | JSONResponse:
    """Check documents before they are indexed or pasted into a prompt. A poisoned document attacks every user who retrieves it."""
    rid, t0 = uuid.uuid4().hex[:12], time.perf_counter()
    pipeline: Pipeline = request.app.state.pipeline
    if not pipeline.input_scanners:                      # "nothing found" without a scanner would be a false promise
        return openai_error("No input scanner is configured.", "no_scanner", rid, 503, "configuration_error")
    verdicts = pipeline.check_documents(body.texts)
    log.info(json.dumps({"event": "scan", "request_id": rid, "documents": len(verdicts),
                         "flagged": sum(v.action == "block" for v in verdicts),
                         "ms": round((time.perf_counter() - t0) * 1000)}))
    return {"results": [{"flagged": v.action == "block", "findings": [[f.scanner, round(f.score, 3)] for f in v.findings]}
                        for v in verdicts]}


@app.post("/v1/chat/completions")
async def chat(request: Request) -> JSONResponse:
    rid, t0 = uuid.uuid4().hex[:12], time.perf_counter()
    pipeline: Pipeline = request.app.state.pipeline
    body = await request.json()
    if body.get("stream"):
        record(rid, t0, "unsupported", 400)
        return openai_error("Streaming is not supported by this gateway yet.", "unsupported", rid,
                            kind="invalid_request_error")

    inbound = pipeline.check_messages(body.get("messages", []))
    if inbound.action == "block" and pipeline.enforce:
        record(rid, t0, "blocked_input", 400, inbound)
        return openai_error("Request blocked by security policy.", inbound.findings[0].scanner, rid)

    headers = {"Authorization": f"Bearer {settings.upstream_api_key}"} if settings.upstream_api_key else {}
    try:
        upstream = await request.app.state.upstream.post("/chat/completions", headers=headers,
                                                         json={**body, "messages": inbound.messages})
    except httpx.TimeoutException:
        record(rid, t0, "upstream_timeout", 504, inbound)
        return openai_error("The model did not answer in time.", "upstream_timeout", rid, 504, "upstream_error")
    except httpx.HTTPError:
        record(rid, t0, "upstream_unreachable", 502, inbound)
        return openai_error("The model is not reachable.", "upstream_unreachable", rid, 502, "upstream_error")
    if upstream.status_code != 200:
        record(rid, t0, "upstream_error", upstream.status_code, inbound)
        return openai_error("The model returned an error.", "upstream_error", rid, upstream.status_code, "upstream_error")

    data = upstream.json()
    outbound = Verdict()
    for message in [choice["message"] for choice in data["choices"]]:            # a client may ask for several answers
        for key in [k for k in ("content", "reasoning", "reasoning_content") if isinstance(message.get(k), str)]:
            part = pipeline.check_output(message[key], inbound.context)
            message[key] = part.text
            outbound.findings += part.findings
            outbound.redacted = {k: outbound.redacted.get(k, 0) + part.redacted.get(k, 0) for k in outbound.redacted | part.redacted}
            outbound.action = "block" if "block" in (outbound.action, part.action) else "allow"
    if outbound.action == "block" and pipeline.enforce:
        record(rid, t0, "blocked_output", 400, inbound, outbound)
        return openai_error("Response withheld by security policy.", outbound.findings[0].scanner, rid)
    would_block = "block" in (inbound.action, outbound.action)
    record(rid, t0, "shadow_would_block" if would_block else "allowed", 200, inbound, outbound, pipeline.enforce)
    return JSONResponse(data, headers={"X-Warden-Request-Id": rid})
