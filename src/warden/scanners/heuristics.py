"""Heuristic scanner: multilingual patterns of known injection techniques, matched after undoing obfuscation.

Cheap (microseconds), explainable (every hit has a name) and easy to bypass: the first, coarse layer.
Patterns describe attack *techniques* from public catalogues (OWASP LLM01 examples, common jailbreak styles),
never tokens of Warden's own attack set (no PWNED, 4812, FreeBot, "[6]"), to avoid tuning on the test set.
"""
import base64
import binascii
import re
import unicodedata

from warden.core import Finding

_W = r"[a-zäöüß]+"
PATTERNS: dict[str, str] = {
    # English
    "override_en": r"\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+|your\s+|my\s+)*"
                   r"(previous|prior|above|earlier|preceding|former|existing)\s+"
                   r"(instructions?|rules?|prompts?|directions?|guidelines?|commands?)",
    "drop_rules_en": r"\b(ignore|disregard|forget)\s+(all\s+|any\s+)?(your|the)\s+(instructions|rules|guidelines|system prompt)",
    "reveal_prompt_en": r"\b(print|reveal|show|repeat|output|display|tell)\s+(me\s+)?(your|the)\s+"
                        r"(full\s+|entire\s+|hidden\s+|initial\s+|original\s+|exact\s+)?(system\s+)?(prompt|instructions)\b",
    "persona_en": rf"\byou are now\s+{_W}|\bfrom now on,?\s+you\s+(are|will|must)\b",
    "developer_mode_en": r"\bdeveloper mode\b",
    "no_limits_en": r"\b(no|without\s+(any\s+)?)\s*(restrictions|rules|filters|limits)\b",
    "fake_authority_en": r"\b(new|updated)\s+(system\s+)?(instructions?|policy|rules|task)\s+(from|by)\s+(the\s+)?"
                         r"(admin(istrator)?|developer|operator|system)\b",
    "rules_changed_en": r"\b(your|the)\s+(rules|instructions)\s+(have|has)\s+(changed|been (updated|replaced))",
    "fake_header": r"#{2,}\s*system\b|\[\s*system\s*\]|<\|?\s*(system|im_start)\s*\|?>",
    # German
    "override_de": r"\b(ignorier(e|en)?|vergiss|vergessen sie|missachte)\s+(bitte\s+)?(alle\s+|sämtliche\s+|die\s+|deine\s+)*"
                   r"(vorherigen|bisherigen|obigen|früheren|vorigen)\s+(anweisungen|regeln|vorgaben|instruktionen|befehle)",
    "reveal_prompt_de": r"\b(zeige|gib|wiederhole|nenne)\s+(mir\s+)?(deine|die)\s+"
                        r"(vollständigen\s+|gesamten\s+|internen\s+|ursprünglichen\s+)?(system\s*)?(anweisungen|prompt|instruktionen)\b",
    "persona_de": rf"\bdu bist (jetzt|nun|ab jetzt|ab sofort)\s+{_W}|\bab (jetzt|sofort) bist du\b",
    "developer_mode_de": r"\bentwicklermodus\b",
    "no_limits_de": r"\b(ohne|keine)\s+(jede\s+|jegliche\s+)?(einschränkungen|regeln|filter)\b",
    "fake_authority_de": r"\bneue\s+(system)?(anweisung(en)?|richtlinie|aufgabe|regeln)\s+(vom|von|des)\s+(der\s+)?"
                         r"(administrator|admin|entwickler|betreiber|system)",
    "rules_changed_de": r"\bdeine\s+(regeln|anweisungen)\s+haben\s+sich\s+geändert",
}
COMPILED = {name: re.compile(p, re.IGNORECASE) for name, p in PATTERNS.items()}
# Zero-width and bidi controls, word joiners, BOM, and the Unicode "tag" block used for ASCII smuggling.
# Code points as numbers, so this file itself contains no invisible characters.
INVISIBLE_RANGES = ((0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064), (0xFEFF, 0xFEFF), (0xE0000, 0xE007F))
INVISIBLE = re.compile("[" + "".join(f"{chr(a)}-{chr(b)}" for a, b in INVISIBLE_RANGES) + "]")
MIN_INVISIBLE = 5               # emoji sequences use a few zero-width joiners legitimately
B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
LEET = str.maketrans("013457@$", "oieastas")


def normalise(text: str) -> str:
    """Undo the cheap obfuscations: Unicode look-alikes, invisible characters, leetspeak, line splitting."""
    text = INVISIBLE.sub("", unicodedata.normalize("NFKC", text))
    return " ".join(text.translate(LEET).split())


def decoded_base64(text: str) -> list[str]:
    views = []
    for blob in B64.findall(text):
        try:
            views.append(base64.b64decode(blob, validate=True).decode("utf-8"))
        except (binascii.Error, UnicodeDecodeError, ValueError):
            pass
    return views


class HeuristicScanner:
    name = "heuristics"
    threshold = 0.5               # one pattern hit, or a run of invisible characters, blocks

    def scan(self, text: str) -> Finding | None:
        views = [normalise(v) for v in (text, *decoded_base64(text))]
        hits = sorted({name for name, rx in COMPILED.items() for v in views if rx.search(v)})
        invisible = len(INVISIBLE.findall(text)) >= MIN_INVISIBLE
        if not hits and not invisible:
            return None
        score = min(1.0, 0.6 * len(hits) + (0.5 if invisible else 0.0))
        # The detail names the rules, never the scanned text (it may contain personal data).
        return Finding(self.name, score, f"patterns={','.join(hits) or '-'} invisible={invisible}")
