"""Warden: an OpenAI-compatible security gateway in front of an LLM.

    uv run uvicorn warden.app:app --port 8080          # reads policy.yaml

Clients point their OpenAI base URL at http://localhost:8080/v1 (Paragraf: PARAGRAF_LLM_BASE_URL). Every request
gets an id (X-Warden-Request-Id), must stay within the limits, passes the input scanners, loses personal data to the redactors,
goes to the upstream model, and the answer passes the output scanners and loses foreign links. Refused requests get an
OpenAI-shaped error, so client libraries raise a normal exception.
What is logged: warden.audit.
"""
import asyncio
import json
import logging
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Annotated

import httpx
from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from warden.audit import AuditLog
from warden.config import settings
from warden.core import Verdict
from warden.limits import RateLimiter
from warden.pipeline import OPERATOR, Pipeline, text_of
from warden.policy import Limits, load

log = logging.getLogger("warden")
logging.basicConfig(level=logging.INFO, format="%(message)s")

MAX_BODY = 1_000_000                                     # bytes. A technical limit, also in shadow mode
# Everything else is refused: a field Warden does not know could carry text to the model that no scanner has seen (tools, images).
FIELDS = {"model", "messages", "stream", "user", "n", "max_tokens", "max_completion_tokens", "temperature", "top_p", "stop",
          "seed", "presence_penalty", "frequency_penalty"}
ROLES = {*OPERATOR, "user", "assistant"}


@dataclass
class Gateway:
    """Everything one running Warden needs. Tests build their own."""
    upstream: httpx.AsyncClient
    pipeline: Pipeline = field(default_factory=Pipeline)
    limits: Limits = field(default_factory=Limits)
    audit: AuditLog | None = None
    policy_version: str = ""
    limiter: RateLimiter = field(default_factory=RateLimiter)
    busy: int = 0                                        # answers the model is working on
    refused: dict[str, int] = field(default_factory=dict)        # address -> refused requests since its last accepted one


def from_policy() -> Gateway:
    policy = load(settings.policy)
    audit = AuditLog(policy.audit.folder, policy.audit.retention_days, settings.audit_key) if policy.audit else None
    gateway = Gateway(httpx.AsyncClient(base_url=settings.upstream_url, timeout=policy.limits.timeout_s), policy.pipeline(),
                      policy.limits, audit, policy.version)
    log.info(json.dumps({"event": "startup", "policy_file": settings.policy, "policy": policy.version,
                         **policy.model_dump(exclude_none=True), "audit_key": "set" if settings.audit_key else "new at every start"}))
    return gateway


@asynccontextmanager
async def lifespan(app: FastAPI):
    if not hasattr(app.state, "gateway"):                # tests inject one with a fake model before startup
        app.state.gateway = from_policy()
    yield
    await app.state.gateway.upstream.aclose()


app = FastAPI(title="Warden", version="0.1.0", lifespan=lifespan,
              description="OpenAI-compatible security gateway: limits, input scanners, output scanners, audit.")


@dataclass
class Call:
    """One request on its way through the gateway. Holds what the log line needs."""
    gateway: Gateway
    event: str
    client: str
    rid: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    t0: float = field(default_factory=time.perf_counter)
    user: str | None = None
    prompt: str | None = None                            # only its fingerprint and length are written down
    inbound: Verdict = field(default_factory=Verdict)
    outbound: Verdict = field(default_factory=Verdict)
    over: list[str] = field(default_factory=list)        # exceeded limits. In shadow mode they are only noted
    extra: dict = field(default_factory=dict)

    @property
    def headers(self) -> dict[str, str]:
        # x-request-id is where OpenAI's client looks for the id
        return {"X-Warden-Request-Id": self.rid, "x-request-id": self.rid}

    def record(self, outcome: str, status: int) -> None:
        g, hide = self.gateway, self.gateway.audit.fingerprint if self.gateway.audit else lambda text: None
        entry = {"event": self.event, "request_id": self.rid, "policy": g.policy_version, "enforce": g.pipeline.enforce,
                 "client": hide(self.client), "user": hide(self.user), "outcome": outcome, "status": status,
                 "findings": [[f.scanner, round(f.score, 3)] for f in self.inbound.findings + self.outbound.findings],
                 "over_limit": self.over, "redacted": self.inbound.redacted, "removed_from_answer": self.outbound.redacted,
                 "prompt": hide(self.prompt), "chars": len(self.prompt or ""), **self.extra,
                 "ms": round((time.perf_counter() - self.t0) * 1000)}
        log.info(json.dumps(entry))
        if g.audit:
            try:
                g.audit.write(entry)
            except OSError as exc:                       # a full disk must not stop the service, but it must be visible
                log.error(json.dumps({"event": "audit_failed", "request_id": self.rid, "error": type(exc).__name__}))

    def refuse(self, outcome: str, message: str, code: str, status: int = 400, kind: str = "invalid_request_error",
               wait: float = 0, record: bool = True) -> JSONResponse:
        """Same JSON shape as OpenAI's errors. x-should-retry: OpenAI's client would otherwise repeat a timeout twice."""
        if record:
            self.record(outcome, status)
        headers = self.headers | {"x-should-retry": "false"} | ({"Retry-After": str(int(wait) + 1)} if wait else {})
        return JSONResponse({"error": {"message": message, "type": kind, "param": None, "code": code}}, status, headers)


async def read_json(request: Request) -> dict | None:
    """The body as a dict, or None if it is not one or too large. Stops reading at the limit."""
    raw = bytearray()
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > MAX_BODY:
            return None
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    return body if isinstance(body, dict) else None


def problem(body: dict) -> str | None:
    """Why this request cannot be checked completely. What Warden cannot read, it does not pass on."""
    if unknown := {k for k, v in body.items() if v is not None} - FIELDS:
        return f"Unsupported field: {min(unknown)}"
    if body.get("stream"):
        return "Streaming is not supported by this gateway yet."
    if not isinstance(body.get("user"), str | None):
        return "user must be a string."
    if type(body.get("n") or 1) is not int or not 1 <= (body.get("n") or 1) <= 8:
        return "n must be a number from 1 to 8."
    messages = body.get("messages")
    if not isinstance(messages, list) or not messages:
        return "messages must be a list."
    for m in messages:
        if not isinstance(m, dict) or m.get("role") not in ROLES or {k for k, v in m.items() if v is not None} - {"role", "content"}:
            return "A message may have a role (system, developer, user, assistant) and text content only."
        content = m.get("content")
        parts = content if isinstance(content, list) else [{"type": "text", "text": content or ""}]
        if not all(isinstance(p, dict) and set(p) == {"type", "text"} and p["type"] == "text" and isinstance(p["text"], str) for p in parts):
            return "Only text content is supported."
    return None


def cap_tokens(body: dict, limit: int) -> dict:
    """The limit counts for the whole request, so several answers share it. Ollama reads -1 as "without end"."""
    share = max(1, limit // (body.get("n") or 1))
    asked = {k: body[k] for k in ("max_tokens", "max_completion_tokens") if body.get(k) is not None} or {"max_tokens": share}
    return {**body, **{k: min(v, share) if type(v) is int and v > 0 else share for k, v in asked.items()}}


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


class ScanRequest(BaseModel):
    texts: list[Annotated[str, Field(max_length=20_000)]] = Field(min_length=1, max_length=64)


@app.post("/v1/scan", response_model=None)
def scan(body: ScanRequest, request: Request) -> JSONResponse:
    """Check documents before they are indexed or pasted into a prompt. A poisoned document attacks every user who retrieves it.

    The caller decides what to do with a flagged document, so shadow mode changes nothing here. No rate limit: the caller is the
    application itself, and indexing sends dozens of these requests in a row.
    """
    call = Call(request.app.state.gateway, "scan", request.client.host if request.client else "unknown")
    if not call.gateway.pipeline.can_block_input:        # "nothing found" without a scanner would be a false promise
        return call.refuse("no_scanner", "No input scanner is configured.", "no_scanner", 503, "configuration_error")
    verdicts = call.gateway.pipeline.check_documents(body.texts)
    call.extra = {"documents": len(verdicts), "flagged": sum(v.action == "block" for v in verdicts)}
    call.record("scanned", 200)
    return JSONResponse({"results": [{"flagged": v.action == "block", "findings": [[f.scanner, round(f.score, 3)] for f in v.findings]}
                                     for v in verdicts]}, headers=call.headers)


@app.post("/v1/chat/completions")
async def chat(request: Request) -> JSONResponse:
    g: Gateway = request.app.state.gateway
    limits, enforce = g.limits, g.pipeline.enforce
    call = Call(g, "chat", request.client.host if request.client else "unknown")
    body = await read_json(request)
    call.user = body["user"][:100] if body and isinstance(body.get("user"), str) else None

    # 1. Limits. The address counts and not the Authorization header: Warden checks no keys, so anyone could invent a new one
    # for every request. The same goes for user names, which is why the address has a bucket of its own.
    rates = {call.client: limits.requests_per_minute, f"{call.client}|{call.user}": limits.user_requests_per_minute if call.user else None}
    if wait := g.limiter.take({name: rate for name, rate in rates.items() if rate}):
        call.over.append("requests_per_minute")
        if enforce:
            g.refused[call.client] = g.refused.get(call.client, 0) + 1
            return call.refuse("rate_limited", "Too many requests.", "rate_limit_exceeded", 429, "rate_limit_error", wait,
                               record=g.refused[call.client] == 1)            # a flood must not fill the disk
    if skipped := g.refused.pop(call.client, 0):
        call.extra["refused_before"] = skipped
    if body is None:
        return call.refuse("invalid", "The body is not a JSON object or too large.", "invalid_body")
    if why := problem(body):
        return call.refuse("invalid", why, "unsupported")
    messages = body["messages"]
    call.prompt = "\n".join(text_of(m) for m in messages if m["role"] not in OPERATOR)
    if limits.max_chars and sum(len(text_of(m)) for m in messages) > limits.max_chars:
        call.over.append("max_chars")
        if enforce:
            return call.refuse("too_long", "The request is too long.", "too_long")

    # 2. The question
    t = time.perf_counter()
    call.inbound = await run_in_threadpool(g.pipeline.check_messages, messages)
    call.extra["ms_scan_question"] = round((time.perf_counter() - t) * 1000)
    if call.inbound.action == "block" and enforce:
        return call.refuse("blocked_input", "Request blocked by security policy.", call.inbound.blocked_by, kind="warden_blocked")

    # 3. The model
    if limits.concurrent and g.busy >= limits.concurrent:
        call.over.append("concurrent")
        if enforce:
            return call.refuse("busy", "The model is busy.", "busy", 503, "overloaded_error", wait=10)
    forward = {k: v for k, v in body.items() if k != "user"} | {"messages": call.inbound.messages}     # the model needs no user name
    if limits.max_tokens and enforce:
        forward = cap_tokens(forward, limits.max_tokens)
    g.busy += 1
    try:
        async with asyncio.timeout(limits.timeout_s):    # httpx alone only limits the time between two pieces of the answer
            upstream = await g.upstream.post("/chat/completions", json=forward, headers=(
                {"Authorization": f"Bearer {settings.upstream_api_key}"} if settings.upstream_api_key else {}))
    except (TimeoutError, httpx.TimeoutException):
        return call.refuse("upstream_timeout", "The model did not answer in time.", "upstream_timeout", 504, "upstream_error")
    except httpx.HTTPError:
        return call.refuse("upstream_unreachable", "The model is not reachable.", "upstream_unreachable", 502, "upstream_error")
    finally:
        g.busy -= 1
    if upstream.status_code != 200:
        return call.refuse("upstream_error", "The model returned an error.", "upstream_error", upstream.status_code, "upstream_error")

    # 4. The answer
    try:
        data = upstream.json()
        answers = [choice["message"] for choice in data["choices"]]           # a client may ask for several
        call.extra["tokens"] = (data.get("usage") or {}).get("completion_tokens")
    except (ValueError, KeyError, TypeError, AttributeError):
        return call.refuse("upstream_error", "The model returned an unreadable answer.", "upstream_error", 502, "upstream_error")
    t = time.perf_counter()
    for message in answers:
        for key in [k for k in ("content", "reasoning", "reasoning_content") if isinstance(message.get(k), str)]:
            part = await run_in_threadpool(g.pipeline.check_output, message[key], call.inbound.context)
            message[key] = part.text
            out = call.outbound
            out.findings += part.findings
            out.redacted = {k: out.redacted.get(k, 0) + part.redacted.get(k, 0) for k in out.redacted | part.redacted}
            out.blocked_by = out.blocked_by or part.blocked_by
    call.extra["ms_scan_answer"] = round((time.perf_counter() - t) * 1000)
    if call.outbound.blocked_by and enforce:
        return call.refuse("blocked_output", "Response withheld by security policy.", call.outbound.blocked_by, kind="warden_blocked")
    would_refuse = call.inbound.blocked_by or call.outbound.blocked_by or call.over
    call.record("shadow_would_block" if would_refuse else "allowed", 200)
    return JSONResponse(data, headers=call.headers)
