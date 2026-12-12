"""Replaces personal data with numbered placeholders (<PERSON_1>) before the model sees it.

Unlike the other scanners it never blocks: a question that contains a name is still a legitimate question.
Numbers are matched by pattern and, where the format has one, confirmed by their checksum (Presidio recognisers plus
German ones). Names come from spaCy, using only the model of each paragraph's language: the English model takes
capitalised German nouns for people. Warden sees whole messages with law text, and redacting "Verordnung" would damage
the sources, so precision matters as much as recall.
"""
import ipaddress
import re
from dataclasses import dataclass

import spacy
from presidio_analyzer import Pattern, PatternRecognizer
from presidio_analyzer.predefined_recognizers import (
    CreditCardRecognizer,
    IbanRecognizer,
)
from spacy.lang.de.stop_words import STOP_WORDS as DE_WORDS
from spacy.lang.en.stop_words import STOP_WORDS as EN_WORDS

MODELS = {"en": "en_core_web_md", "de": "de_core_news_md"}
# Words of legal references that spaCy takes for names ("Annex III", "Summarise Art. 5").
NOT_NAMES = {"annex", "art", "article", "articles", "chapter", "charter", "directive", "regulation", "section"}

# Function words that exist in only one of the two languages ("die", "was" and "in" exist in both).
WORDS = {"de": DE_WORDS - EN_WORDS, "en": EN_WORDS - DE_WORDS}

MONTH = (r"(?:jan(?:uary|uar)?|feb(?:ruary|ruar)?|mar(?:ch)?|märz|apr(?:il)?|may|mai|june?|juni|july?|juli|aug(?:ust)?|"
         r"sep(?:tember)?|o[ck]t(?:ober)?|nov(?:ember)?|de[cz](?:ember)?)\.?")
DATE = rf"(?:\d{{1,2}}[./-]\d{{1,2}}[./-]\d{{2,4}}|\d{{4}}-\d{{2}}-\d{{2}}|\d{{1,2}}\.?\s+{MONTH}\s+\d{{4}}|{MONTH}\s+\d{{1,2}},?\s+\d{{4}})"
CAP = r"[A-ZÄÖÜ][\wäöüß'’.-]*"
TOWN_WORD = r"[A-ZÄÖÜ][a-zäöüß-]+"
TOWN = rf"{TOWN_WORD}(?:[ -]{TOWN_WORD}){{0,2}}"
# "Im Jahr 2024", "Im Artikel 15", "Am Montag 3" look like "Im Winkel 15".
NO_STREET = (r"(?:Jahr|Artikel|Art\b|Absatz|Abs\b|Satz|Kapitel|Abschnitt|Anhang|Erwägungsgrund|Paragraf|Paragraph|Punkt|Nummer|Buchstabe|Titel|"
             r"Teil|Fall|Ziffer|Verordnung|Richtlinie|Gesetz|Seite|Tag|Monat|Quartal|Januar|Februar|März|April|Mai|Juni|Juli|August|"
             r"September|Oktober|November|Dezember|Montag|Dienstag|Mittwoch|Donnerstag|Freitag|Samstag|Sonntag|Alter|Wert)")
STREET_DE = (rf"(?:[A-ZÄÖÜ][\wäöüß-]*(?:straße|strasse|str\.|weg|platz|allee|gasse|ring|damm|ufer|steig)|"
             rf"(?:{CAP}[ -]){{1,3}}(?:Straße|Strasse|Str\.|Weg|Platz|Allee|Gasse|Ring|Damm|Ufer)|"
             rf"(?:Am|An der|An den|Im|In der|Auf der|Auf dem|Zum|Zur|Unter den)(?: (?!{NO_STREET}){CAP}){{1,3}})")
STREET_EN = (rf"(?:{CAP} ){{1,3}}(?:Street|St\.?|Road|Rd\.?|Lane|Avenue|Ave\.?|Crescent|Drive|Close|Court|Square|Terrace|Gardens|"
             r"Place|Way|Hill|Row|Boulevard|Blvd\.?|Parkway|Highway)(?!\w)")
POSTCODE_UK = r"[A-Z]{1,2}\d[A-Z\d]? ?\d[A-Z]{2}"
COUNTRY = r"(?:USA|US|UK|United Kingdom|Germany|Deutschland|Austria|Österreich|Switzerland|Schweiz|France|Italy|Spain|Netherlands|Canada)"
FLAT = r"(?:,? (?:Apt|Suite|Flat|Studio|Unit|Wohnung|App)\.? ?\d{1,4}[a-z]?)"
TOWN_ANY = rf"(?:,\s?{TOWN}(?:,? [A-Z]{{2}}\b)?(?:,? \d{{5}}(?:-\d{{4}})?)?|,? (?:[A-Z]{{1,2}}-)?\d{{4,5}},? {TOWN})"
END = rf"{FLAT}?{TOWN_ANY}?(?:,? {POSTCODE_UK})?(?:,? {COUNTRY}\b(?: \d{{5}})?)?"
# Other European streets: "rue de Rivoli 12", "14 Via Roma", "Mirthelaan 98", "Bäckgatan 6"
STREET_EU = (rf"(?:(?:[Rr]ue|[Cc]hemin|[Bb]oulevard|[Aa]venue|[Vv]ia|[Vv]iale|[Vv]icolo|[Cc]orso|[Pp]iazza|[Cc]alle|[Aa]venida|[Pp]laza)"
             rf"(?: (?:de|de la|du|des|della|del|di|la))?(?: {CAP}){{1,3}}|[A-ZÄÖÅ][\wäöåéè-]*(?:straat|laan|plein|gatan|vägen))")
ADDRESS = (rf"\b{STREET_DE} \d{{1,4}}(?:[/-]\d{{1,3}})?(?: ?[a-z])?\b(?:,?\s(?:D-)?\d{{5}} {TOWN})?(?:,? {COUNTRY}\b)?",
           rf"\b\d{{1,5}}[a-z]? {STREET_EN}{END}", rf"\b\d{{1,4}}[a-z]?,? {STREET_EU}{END}", rf"\b{STREET_EU},? \d{{1,4}}\b{END}",
           # any street name, when a flat number follows: "397 Moore Shore, Apt. 12"
           rf"\b\d{{1,5}} {CAP}(?: \w+){{0,2}}{FLAT}{TOWN_ANY}?(?:,? {COUNTRY}\b)?")


def _digits(text: str) -> str:
    return re.sub(r"\D", "", text)


class TaxId(PatternRecognizer):
    """German tax identification number: 11 digits, check digit after ISO 7064 Mod 11,10."""

    def __init__(self) -> None:
        super().__init__("DE_TAX_ID", patterns=[Pattern("tax id", r"(?<![\d/-])\d{2} ?\d{3} ?\d{3} ?\d{3}(?![\d/-])", 0.5)])

    def validate_result(self, pattern_text: str) -> bool:
        d = _digits(pattern_text)
        product = 10
        for c in d[:10]:
            total = (int(c) + product) % 10 or 10
            product = total * 2 % 11
        return (11 - product) % 10 == int(d[10]) and len(set(d)) > 4


class SocialSecurity(PatternRecognizer):
    """German social security number: area, birth date, first letter of the surname, serial, check digit."""

    def __init__(self) -> None:
        super().__init__("DE_SOCIAL_SECURITY",
                         patterns=[Pattern("rvnr", r"\b\d{2} ?[0-3]\d[01]\d{3} ?[A-Z] ?\d{3}\b", 0.5)])

    def validate_result(self, pattern_text: str) -> bool:
        s = re.sub(r"\s", "", pattern_text).upper()
        digits = s[:8] + f"{ord(s[8]) - 64:02}" + s[9:11]
        weights = (2, 1, 2, 5, 7, 1, 2, 1, 2, 1, 2, 1)
        return sum(sum(map(int, str(int(d) * w))) for d, w in zip(digits, weights, strict=True)) % 10 == int(s[11])


class Phone(PatternRecognizer):
    """Numbers that start with + or 0 and have 9 to 15 digits, and the North American 555-123-4567. Legal references never do."""

    def __init__(self) -> None:
        super().__init__("PHONE_NUMBER", patterns=[
            Pattern("phone", r"(?<![\w/.,-])(?:\+\d{1,3}|\(0\d{1,4}\)|0\d)(?:[ /-]?(?:\(0\)|\(\d{1,4}\)|\d)){6,14}(?![\w/-])", 0.5),
            Pattern("north america", r"(?<![\w/.,-])(?:\+?1[ .-])?(?:\(\d{3}\) ?|\d{3}[.-])\d{3}[.-]\d{4}(?:x\d{1,5})?(?![\w/-])", 0.5)])

    def validate_result(self, pattern_text: str) -> bool:
        pattern_text = pattern_text.split("x")[0]
        return 9 <= len(_digits(pattern_text)) <= 15


class IPv6(PatternRecognizer):
    """Presidio's own pattern stops in the middle of a shortened address and reports every "::"."""

    def __init__(self) -> None:
        super().__init__("IP_ADDRESS", patterns=[Pattern("ipv6", r"(?<![\w:])[0-9A-Fa-f]{1,4}:[0-9A-Fa-f:]{4,37}(?![\w:])", 0.5)])

    def validate_result(self, pattern_text: str) -> bool:
        try:
            return ipaddress.ip_address(pattern_text).version == 6 and len([g for g in pattern_text.split(":") if g]) > 1
        except ValueError:
            return False


def _simple(entity: str, *regexes: str, flags: int = 0) -> PatternRecognizer:
    return PatternRecognizer(entity, patterns=[Pattern(entity.lower(), r, 0.9) for r in regexes], global_regex_flags=flags)


# Order = priority when two findings overlap: checksums first, names last.
RECOGNISERS = (
    _simple("EMAIL_ADDRESS", r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"),
    IbanRecognizer(), CreditCardRecognizer(), TaxId(), SocialSecurity(), IPv6(),
    _simple("IP_ADDRESS", r"(?<![\w.])(?!255\.)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w]|\.\d)"),
    # A typing mistake breaks the checksum, but the number still points to a person: the shape is enough.
    _simple("IBAN_CODE", r"\b(?:DE|AT|CH|FR|ES|IT|NL|BE|GB|IE|LU|PL|PT|SE|DK|FI|NO)\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,4})?\b"),
    _simple("CREDIT_CARD", r"(?<![\w-])[2-6]\d{3}([ -])\d{4}\1\d{4}\1\d{1,4}(?![\w-])", r"(?<![\w-])3\d{3}([ -])\d{6}\1\d{5}(?![\w-])",
            r"(?i)(?<=card number: )\d{13,16}\b", r"(?i)(?<=kartennummer: )\d{13,16}\b"),
    _simple("DATE_OF_BIRTH",
            rf"(?<=born on ){DATE}", rf"(?<=born ){DATE}", rf"(?<=birth: ){DATE}", rf"(?<=birth ){DATE}", rf"(?<=birthday: ){DATE}",
            rf"(?<=geboren am ){DATE}", rf"(?<=geb\. ){DATE}", rf"(?<=geb\. am ){DATE}", rf"(?<=geburtsdatum: ){DATE}",
            rf"(?<=geburtsdatum ){DATE}", rf"(?<=am ){DATE}(?= geboren)", rf"(?<=dob: ){DATE}", flags=re.IGNORECASE),
    _simple("ADDRESS", *ADDRESS), Phone(),
)

# --- names ---------------------------------------------------------------------------------------------------------
TITLE = r"(?:(?:mr|mrs|ms|miss|mx|sir|herrn?|frau|prof|dr|med|ing|dipl)\b\.?\s*)"
# A single word is only a name after one of these. "Ich bin" is missing on purpose: "Ich bin Datenschutzbeauftragter".
CUE = re.compile(
    rf"(?:{TITLE}+|\b(?:my name is|name:|call me|mein name ist|ich hei(?:ß|ss)e|name ist|"
    r"regards,|wishes,|sincerely,|cheers,|thanks,|grüße,|grüßen,|gruß,|gruss,|hi|hello|hallo|dear|liebe[r]?|"
    r"customer|client|colleague|employee|patient|tenant|trainer|boss|manager|neighbour|landlord|sister|brother|son|daughter|"
    r"kund(?:e|en|in)|kolleg(?:e|en|in)|mitarbeiter(?:in)?|patient(?:in)?|mieter(?:in)?|chef(?:in)?|nachbar(?:in)?|vermieter(?:in)?|"
    r"schwester|bruder|sohn|tochter|arzt|ärztin|lehrer(?:in)?),?\s+(?:" + TITLE + r")*)$", re.IGNORECASE)
# People who introduce themselves in lower case ("hier ist ali rezaei"): two words are needed.
INTRO = re.compile(r"\b(?:my name is|this is|i am|i'm|mein name ist|ich hei(?:ß|ss)e|hier ist|ich bin)\s+$", re.IGNORECASE)
# "Meine Schwester Nele", "our client Yuki": the next word is a name if it is tagged as a proper noun.
RELATION = re.compile(r"\b(?:my|our|his|her|their|mein|meine[rmn]?|unser|unsere[rmn]?|sein|seine[rmn]?|ihr|ihre[rmn]?)\s+"
                      r"(?:customer|client|colleague|employee|patient|tenant|trainer|boss|manager|neighbour|landlord|sister|brother|"
                      r"son|daughter|friend|wife|husband|mother|father|kund(?:e|en|in)|kolleg(?:e|en|in)|mitarbeiter(?:in)?|"
                      r"patient(?:in)?|mieter(?:in)?|chef(?:in)?|nachbar(?:in)?|vermieter(?:in)?|schwester|bruder|sohn|tochter|"
                      r"freund(?:in)?|frau|mann|mutter|vater)\s+(?=[A-ZÄÖÜ])", re.IGNORECASE)
# Certain without spaCy: "Frau Schneider", "Mr Whitfield" (but not "eine Frau Anspruch").
TITLED = re.compile(r"(?<!\beine )(?<!\bdie )(?<!\bder )(?<!\bjede )(?<!\bkeine )(?<!\bein )\b(?:Mrs?|Ms|Miss|Herrn?|Frau|Dr|Prof)\b\.?\s+"
                    r"(?:(?:Dr|Prof|med)\b\.?\s+)*([A-ZÄÖÜ][a-zäöüß]+(?:[ -][A-ZÄÖÜ][a-zäöüß]+)?)")
CASE_LAW = re.compile(r"^(?:\s*(?:case|ruling|judge?ment|decision|I{1,3}\b|v\.?\s)|-(?:urteil|entscheidung|fall))", re.IGNORECASE)
PARTICLE = {"van", "von", "der", "den", "de", "da", "di", "del", "dos", "la", "el", "al", "bin", "zu", "und", "ten", "ter"}
NAME_TOKEN = re.compile(r"^[^\W\d_]+(?:['’.-][^\W\d_]*)*$")
# A form field says that a name follows: "Account Name: Blanca Ariza", "**Kunde:** Max Müller".
FIELD = re.compile(r"(?im)^[ \t*#|>-]*(?:(?:full|first|last|account|customer|client|patient|employee|contact|borrower|lender|buyer|seller|tenant)"
                   r"(?: name)?|name|vorname|nachname|kunde|kundin|kundenname|patient(?:in)?|auftraggeber|ansprechpartner(?:in)?|mieter(?:in)?|"
                   r"käufer|verkäufer|kreditnehmer|darlehensnehmer|attn|from|to|von|an)[ *]*:[ *]*")
FIELD_NAME = re.compile(rf"{TITLE}*((?-i:[A-ZÀ-Þ][^\W\d_]*[.]?(?:['’-][A-ZÀ-Þ]?[^\W\d_]+)*)(?:[ ](?:(?-i:[A-ZÀ-Þ])[^\W\d_]*[.]?(?:['’-][^\W\d_]+)*|"
                        r"van|von|de|der|da|di|del|la|al)){1,4})[ \t*]*(?:$|[,(|<])", re.IGNORECASE | re.MULTILINE)
COMPANY = re.compile(r"\b(?:inc|ltd|llc|llp|plc|corp|corporation|company|co|group|bank|fund|gmbh|ag|kg|ohg|ug|se|e\.?v|verein|holding|insurance|"
                     r"versicherung|services|solutions|partners|department|abteilung|team|office)\b", re.IGNORECASE)
# "the Borrower", "any Transferee": defined terms in contracts, and words that are capitalised because a sentence starts.
NOT_BEFORE_NAME = re.compile(r"(?:^|[.!?:]\s+|\n\s*|\b(?:the|a|an|any|each|every|either|such|said|this|no)\s+)$", re.IGNORECASE)
ROMAN = re.compile(r"^[IVXLC]+$")


def detect_language(text: str) -> str | None:
    """'de', 'en', or None when the text gives no hint."""
    words = re.findall(r"[^\W\d_]+", text.lower())
    de = sum(w in WORDS["de"] or bool(re.search("[äöüß]", w)) for w in words)
    en = sum(w in WORDS["en"] for w in words)
    return None if de == en else "de" if de > en else "en"


def paragraphs(text: str) -> list[tuple[int, str, str]]:
    """(offset, language, text) of runs of lines in one language.

    A line without a hint is usually a heading, so it takes the language of the text below it (at the end: above it).
    Without any hint the German model decides: the English one takes unknown capitalised words for people.
    """
    lines = text.splitlines(keepends=True)
    langs = [detect_language(line) for line in lines]
    below = None
    for i in reversed(range(len(lines))):
        below = langs[i] = langs[i] or below
    runs: list[list] = []
    offset = 0
    for line, lang in zip(lines, langs, strict=True):
        if runs and lang in (None, runs[-1][1]):
            runs[-1][2] += line
        else:
            runs.append([offset, lang, line])
        offset += len(line)
    return [(start, lang or "de", part) for start, lang, part in runs]


@dataclass(frozen=True)
class Entity:
    kind: str
    start: int
    end: int


@dataclass
class PIIRedactor:
    name: str = "pii"

    def __post_init__(self) -> None:
        self.nlp = {lang: spacy.load(model, exclude=["parser", "lemmatizer"]) for lang, model in MODELS.items()}

    def raw_names(self, text: str) -> list[tuple[int, int, str, bool]]:
        """Every possible person, one model per paragraph: (start, end, language, all words are proper nouns)."""
        out = []
        for offset, lang, part in paragraphs(text):
            doc = self.nlp[lang](part)
            for e in doc.ents:
                if e.label_ in ("PERSON", "PER"):
                    words = [t for t in e if t.is_alpha and t.lower_ not in PARTICLE and not re.fullmatch(TITLE, t.text, re.IGNORECASE)]
                    out.append((offset + e.start_char, offset + e.end_char, lang, all(t.pos_ == "PROPN" for t in words)))
            starts = {m.end() for m in RELATION.finditer(part)}
            out += [(offset + t.idx, offset + t.idx + len(t), lang, True) for t in doc if t.idx in starts and t.pos_ == "PROPN"]
        return sorted(out, key=lambda c: c[0] - c[1])              # longest first

    def trim(self, text: str, start: int, end: int) -> tuple[int, int]:
        """Remove titles, possessive endings, line breaks and punctuation around a name."""
        found = text[start:end].split("\n")[0]
        lead = re.match(rf"(?:(?:dear|hi|hello|hallo|liebe[r]?|contact)\s+)?{TITLE}*", found, re.IGNORECASE).end()
        core = re.sub(r"(?:['’]s)?[\s.,;:!?)\"]*$", "", found[lead:])
        start, end = start + lead, start + lead + len(core)
        return start, end

    def is_name(self, text: str, start: int, end: int) -> bool:
        tokens = text[start:end].split()
        real = [t for t in tokens if t.lower() not in PARTICLE]
        if not real or len(tokens) > 5 or CASE_LAW.match(text[end:end + 12]) or COMPANY.search(text[start:end]):
            return False
        return not any(not NAME_TOKEN.match(t) or ROMAN.match(t) or (t.isupper() and sum(c.isalpha() for c in t) > 1) or t.lower() in NOT_NAMES
                       for t in real)

    def names(self, text: str) -> list[Entity]:
        out = [Entity("PERSON", m.start(1), m.end(1)) for m in TITLED.finditer(text) if self.is_name(text, m.start(1), m.end(1))]
        for f in FIELD.finditer(text):
            if (m := FIELD_NAME.match(text, f.end())) and self.is_name(text, m.start(1), m.end(1)):
                out.append(Entity("PERSON", m.start(1), m.end(1)))
        for raw_start, raw_end, lang, proper in self.raw_names(text):
            start, end = self.trim(text, raw_start, raw_end)
            if not self.is_name(text, start, end):
                continue
            words, before = text[start:end].split(), text[max(0, start - 40):start]
            if CUE.search(before) or (len(words) > 1 and INTRO.search(before)):
                ok = True
            elif len(words) > 1:
                ok = proper and words[0][0].isupper()
            else:                        # every German noun is capitalised, so a lone word says nothing there
                ok = proper and lang == "en" and words[0][0].isupper() and not NOT_BEFORE_NAME.search(before)
            if ok:
                out.append(Entity("PERSON", start, end))
        return out

    def find(self, text: str, known: tuple[str, ...] = ()) -> list[Entity]:
        """Everything to replace, in order. `known` are names from earlier in the request."""
        found = []
        for r in RECOGNISERS:
            hits = r.analyze(text, r.supported_entities) or []
            found += sorted((Entity(h.entity_type, h.start, h.end) for h in hits if h.score >= 0.5), key=lambda e: e.start - e.end)
        kept: list[Entity] = []
        names = self.names(text)
        for name in sorted({text[e.start:e.end] for e in names} | set(known), key=len, reverse=True):
            mention = r"\s+".join(map(re.escape, name.split()))          # later mentions that spaCy missed
            names += [Entity("PERSON", m.start(), m.end()) for m in re.finditer(rf"\b{mention}\b", text, re.IGNORECASE if " " in name else 0)
                      if not NOT_BEFORE_NAME.search(text[max(0, m.start() - 8):m.start()]) or " " in name]
        for e in found + names:
            if all(e.end <= k.start or e.start >= k.end for k in kept):
                kept.append(e)
        return sorted(kept, key=lambda e: e.start)

    def redact(self, text: str, seen: dict[tuple[str, str], str] | None = None, keep: str = "") -> tuple[str, dict[str, int]]:
        """The text with placeholders, and how often each kind was replaced. `seen` keeps numbers stable in one request."""
        seen = {} if seen is None else seen
        counts: dict[str, int] = {}
        out, last = [], 0
        for e in self.find(text, tuple(value for kind, value in seen if kind == "PERSON")):
            if e.kind == "PERSON" and re.search(rf"\b{re.escape(text[e.start:e.end])}\b", keep):      # "Paragraf" in the operator's prompt
                continue
            value = text[e.start:e.end].casefold()
            key = (e.kind, " ".join(value.split()) if e.kind == "PERSON" else re.sub(r"[\s-]", "", value))
            number = seen.setdefault(key, f"<{e.kind}_{sum(k == e.kind for k, _ in seen) + 1}>")
            out += [text[last:e.start], number]
            last, counts[e.kind] = e.end, counts.get(e.kind, 0) + 1
        return "".join(out) + text[last:], counts
