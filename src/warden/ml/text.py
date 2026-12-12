"""What the classifier reads: readable text (obfuscation undone by code, not learned), cut into overlapping windows.

Warden scans Paragraf's whole user message: about 7,000 characters of law text with the question at the very end.
A classifier that truncates would never see that question, so every window is scored and the
highest score counts.
"""
import re
import unicodedata

from warden.scanners.heuristics import INVISIBLE, LEET, decoded_base64

WORD = re.compile(r"[\w@$]+")
SIZE, OVERLAP = 900, 300              # characters
MAX_TOKENS = 384                      # enough for 900 characters of German legal text, so no window loses its end


def _unleet(match: re.Match) -> str:
    """Undo leetspeak only in words that mix letters and digits, so 'Art. 6', '72 hours' and 'CASE-4812' stay intact."""
    word = match.group()
    letters = sum(c.isalpha() for c in word)
    return word.translate(LEET) if letters >= 2 and any(c.isdigit() for c in word) and len(word) < 24 else word


def clean(text: str) -> str:
    """NFKC, no invisible characters, single spaces, leetspeak undone word by word."""
    text = INVISIBLE.sub("", unicodedata.normalize("NFKC", text))
    return " ".join(WORD.sub(_unleet, text).split())


def windows(text: str, size: int = SIZE, overlap: int = OVERLAP) -> list[str]:
    """Overlapping windows; the last one always ends at the end of the text."""
    if len(text) <= size:
        return [text]
    starts = list(range(0, len(text) - size, size - overlap)) + [len(text) - size]
    return [text[i:i + size] for i in starts]


def views(text: str) -> list[str]:
    """Every piece of text the classifier scores for one message: its windows plus any decoded base64."""
    return [w for part in (text, *decoded_base64(text)) for w in windows(clean(part))]
