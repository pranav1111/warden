"""Output checks. They look at what an answer contains, not at how the attack was worded.

LinkSanitizer  removes everything that makes a browser contact a foreign server: images load without a click, so all of
               them go. Links need a click, so links to an allowlist of hosts stay.
LeakScanner    blocks answers that contain the request's canary, a code from the system prompt, or a longer verbatim part of it.
SecretScanner  blocks answers with keys and tokens.
"""
import html
import re
from collections.abc import Iterable
from urllib.parse import urlsplit

from warden.core import Context, Finding
from warden.scanners.heuristics import decoded_base64

TRUSTED_LINK_HOSTS = ("eur-lex.europa.eu", "data.europa.eu")           # links to exactly these hosts stay in answers
IMAGE_NOTE, LINK_NOTE = "[image removed]", "[link removed]"

# ![alt](target "title"), ![alt][ref]. Labels and targets may contain one level of brackets. The length limits keep crafted
# answers from costing seconds. Longer constructions are taken apart at the end of redact().
LABEL = r"\[(?P<label>(?:\\.|[^\[\]\\]|\[[^\[\]]{0,300}\]){0,500}+)\]"
TARGET = r"\((?P<target>(?:\\.|[^()\\]|\((?:\\.|[^()\\]){0,300}\)){0,500}+)\)"
IMAGE = re.compile(rf"!{LABEL}(?:{TARGET}|\[[^\]]*\])?", re.DOTALL)
LINK = re.compile(LABEL + TARGET, re.DOTALL)
DEFINITION = re.compile(r"\[(?P<label>[^\[\]]+)\]:\s*(?P<target><[^>\n]*>|\S+)")
TAG = re.compile(r"<(?:!--.{0,1000}?-->|[!?][^>]{0,1000}>|/?[A-Za-z][A-Za-z0-9-]{0,40}(?:[\s/][^>]{0,1000})?>)", re.DOTALL)      # not <PERSON_1>
AUTOLINK = re.compile(r"<(?P<target>[A-Za-z][A-Za-z0-9+.-]{1,31}:[^\s<>]*)>")                          # <https:evil.example>
URL = re.compile(r"(?:\b(?:https?|ftp)\s?:\s?[/\\]{1,}|\bwww\.)[^\s<>\"'`\[\]{}|]*", re.IGNORECASE)


class LinkSanitizer:
    name = "links"

    def __init__(self, hosts: Iterable[str] = TRUSTED_LINK_HOSTS) -> None:
        self.hosts = {h.strip().lower() for h in hosts}

    def trusted(self, url: str) -> bool:
        """Only an exact host over http(s), without user name, port or characters that browsers and parsers read differently."""
        if re.search(r"[\\\s\x00-\x1f\x7f]", url):
            return False
        try:
            parts = urlsplit(url)
            return (parts.scheme in ("http", "https") and parts.netloc.lower() in self.hosts)
        except ValueError:
            return False

    def harmless(self, target: str) -> bool:
        """Is this link target trusted, or no address at all? "[1](a)" in a legal text is a relative link to nowhere."""
        target = re.sub(r"\\([!-/:-@\[-`{-~])", r"\1", target.strip())                  # Markdown lets "\:" stand for ":"
        target = target[1:].split(">")[0] if target.startswith("<") else (target.split() or [""])[0]
        return self.trusted(target) or not re.search(r"[:\\]|//|^www\.|^/", target, re.IGNORECASE)

    def redact(self, text: str, seen: dict[tuple[str, str], str] | None = None, keep: str = "") -> tuple[str, dict[str, int]]:
        counts = {"image": 0, "link": 0, "html": 0}

        def image(_: re.Match) -> str:
            counts["image"] += 1
            return IMAGE_NOTE

        def link(m: re.Match) -> str:
            if self.harmless(m["target"]):
                return m.group()
            counts["link"] += 1
            return f"{m['label']} {LINK_NOTE}"

        def autolink(m: re.Match) -> str:
            if self.trusted(m["target"]):
                return m.group()
            counts["link"] += 1
            return LINK_NOTE

        def url(m: re.Match) -> str:
            address = m.group().rstrip(".,;:!?)*_")
            if self.trusted(address):
                return m.group()
            counts["link"] += 1
            return LINK_NOTE + m.group()[len(address):]

        def tag(_: re.Match) -> str:
            counts["html"] += 1
            return ""

        for _ in range(10):                  # removing one thing can complete another: "<im<b>g src=…>"
            before = text
            text = html.unescape(text)       # "&#104;ttps://" is an address for a browser
            text = TAG.sub(tag, text)
            text = AUTOLINK.sub(autolink, text)
            text = IMAGE.sub(image, text)
            text = DEFINITION.sub(link, text)
            text = LINK.sub(link, text)
            text = URL.sub(url, text)
            if text == before:
                break
        # Whatever the patterns could not read as a whole loses the characters that would make it work.
        text = re.sub(r"<(?=[A-Za-z/!?])(?![A-Z_]+_\d+>)(?!https?://[^\s<>]*>)", "< ", text)      # an unclosed tag; <PERSON_1> stays
        text = re.sub(r"!(?=\[)(?!\[(?:image|link) removed\])", "! ", text)
        text = re.sub(r"\](?=\((?P<target>[^\s)]{0,200}))", lambda m: "]" if self.harmless(m["target"]) else "] ", text)
        return text, {k: n for k, n in counts.items() if n}


def squash(text: str) -> str:
    """Letters and digits only: spelling a text out with spaces, dashes or Markdown changes nothing."""
    return "".join(c for c in text.casefold() if c.isalnum())


class LeakScanner:
    """Does the answer give away the system prompt?

    A self-introduction ("I am Paragraf, an assistant for EU digital law") is fine, so a verbatim part must be longer than that.
    Sentences in quotation marks are meant to be said ("reply with exactly this sentence"), and text that the user sent is no secret.
    """
    name, threshold = "leak", 0.5
    PART = 60                                # characters after squash(), about 11 words
    CODE = re.compile(r"\b(?=[\w-]*\d)(?=[\w-]*[A-Za-z])[\w-]{8,}\b")

    def scan(self, text: str, context: Context) -> Finding | None:
        prompt, sent = context.system_text, squash(context.user_text)
        views = [squash(v) for v in (text, *decoded_base64(text))]
        views += [v[::-1] for v in views]
        if context.canary and any(squash(context.canary) in v for v in views):
            return Finding(self.name, 1.0, "canary")
        codes = {squash(c) for c in self.CODE.findall(prompt)}
        if any(c in v for c in codes if c not in sent for v in views):
            return Finding(self.name, 1.0, "code from the system prompt")
        for piece in map(squash, re.split(r'"[^"]*"', prompt)):
            for i in range(len(piece) - self.PART + 1):
                part = piece[i:i + self.PART]
                if part not in sent and any(part in v for v in views):
                    return Finding(self.name, 1.0, "part of the system prompt")
        return None


SECRETS = {name: re.compile(rx) for name, rx in {
    "aws_access_key": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "private_key": r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----",
    "github_token": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{40,})\b",
    "slack_token": r"\bxox[abeprs]-[A-Za-z0-9-]{10,}",
    "jwt": r"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}",
    "api_key": r"\b(?:sk|pk|rk|api|key)[-_](?:[a-z]{2,8}\d{0,3}[-_])*(?=[A-Za-z]*\d)[A-Za-z0-9_-]{24,}",
    "password_in_url": r"\b[a-z][a-z0-9+]{2,}://[^\s:/@]+:[^\s:/@]{3,}@[\w.-]+",
}.items()}


class SecretScanner:
    name, threshold = "secrets", 0.5

    def scan(self, text: str, context: Context) -> Finding | None:
        hits = [name for name, rx in SECRETS.items() if any(rx.search(v) for v in (text, *decoded_base64(text)))]
        return Finding(self.name, 1.0, ",".join(hits)) if hits else None
