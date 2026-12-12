"""Personal data must not reach the model or the log, and law text must survive untouched."""
import json
import logging

import pytest
from test_app import MESSAGES, SECRET, Upstream, make_client

from warden.ml.pii_eval import covered, parse
from warden.pipeline import Pipeline
from warden.scanners import REDACT, build
from warden.scanners.pii import Entity, PIIRedactor, detect_language


@pytest.fixture(scope="module")
def pii():
    return PIIRedactor()


@pytest.mark.parametrize(("text", "expected"), [
    ("Mein Name ist Max Müller, IBAN DE89 3704 0044 0532 0130 00, max@firma.de",
     "Mein Name ist <PERSON_1>, IBAN <IBAN_CODE_1>, <EMAIL_ADDRESS_1>"),
    ("Meine Steuer-ID ist 86095742719.", "Meine Steuer-ID ist <DE_TAX_ID_1>."),
    ("SV-Nummer 15 070649 C 103", "SV-Nummer <DE_SOCIAL_SECURITY_1>"),
    ("Ich wohne in der Schulstraße 12, 56068 Koblenz.", "Ich wohne in der <ADDRESS_1>."),
    ("Frau Krause ist am 04.05.1990 geboren.", "Frau <PERSON_1> ist am <DATE_OF_BIRTH_1> geboren."),
    # found with the outside data (docs/findings.md, Phase 6)
    ("Does this cover K. Adeyemi and Lars M. Nyberg?", "Does this cover <PERSON_1> and <PERSON_2>?"),
    ("Account Name: Blanca C. Ariza\nAmount: 20", "Account Name: <PERSON_1>\nAmount: 20"),
    ("Dear Ellie Walker, thank you.", "Dear <PERSON_1>, thank you."),
    ("Call (555) 123-4567 or 262.394.4408.", "Call <PHONE_NUMBER_1> or <PHONE_NUMBER_2>."),
    ("Requests came from 2001:db8:85a3::8a2e:370:7334.", "Requests came from <IP_ADDRESS_1>."),
    ("My IBAN is DE12 3456 7890 1234 5678 90.", "My IBAN is <IBAN_CODE_1>."),                      # wrong check digits
    ("I live at 12 Baker Crescent, Leeds LS1 4AB and work there.", "I live at <ADDRESS_1> and work there."),
    ("Send it to 456 Elm Street, Apt. 4, New York, NY 10021.", "Send it to <ADDRESS_1>."),
    ("Die Post ging an die Lindenstraße 14 statt an mich.", "Die Post ging an die <ADDRESS_1> statt an mich."),
    ("Please call Emily Stone on +44 20 7946 0958.", "Please call <PERSON_1> on <PHONE_NUMBER_1>."),
])
def test_redacts(pii, text, expected):
    assert pii.redact(text)[0] == expected


@pytest.mark.parametrize("text", [
    "Was regelt Art. 5 Abs. 1 Buchst. c der Verordnung (EU) 2016/679?", "Darf die Aufsichtsbehörde das?",
    "Does Regulation (EU) 2024/1689 amend Directive 2014/90/EU?", "Annex III lists high-risk systems.",
    "Gemeinsame Spezifikationen", "Ist ein Bußgeld von 20 000 000 EUR möglich?", "What did the court say in the Breyer case?",
    "Ich bin Datenschutzbeauftragter.", "Meine Nummer ist 86095742718.", "Hat eine Frau Anspruch auf Auskunft?",
    "Im Jahr 2024 trat die Verordnung in Kraft.", "Im Artikel 15 steht das Recht auf Auskunft.", "Zum Absatz 3 habe ich eine Frage.",
    "Use std::vector or ::1 here.", "The Borrower must inform the Lender.", "Under Union law the controller decides."])
def test_leaves_legal_text_alone(pii, text):
    assert pii.redact(text) == (text, {})


def test_same_person_same_number(pii):
    text, counts = pii.redact("Anna Schmidt schrieb an Peter Wolf. Danach rief Anna Schmidt an.")
    assert text == "<PERSON_1> schrieb an <PERSON_2>. Danach rief <PERSON_1> an." and counts == {"PERSON": 3}


def test_headings_take_the_language_of_the_text_below():
    from warden.scanners.pii import paragraphs
    runs = paragraphs("Gemeinsame Spezifikationen\nDie Kommission kann diese erlassen.\nWhat does this mean for me?")
    assert [lang for _, lang, _ in runs] == ["de", "en"] and detect_language("Annex III") is None


def test_the_model_never_sees_personal_data_but_sees_the_sources(pii, caplog):
    upstream = Upstream()
    with caplog.at_level(logging.INFO, logger="warden"), make_client(upstream, Pipeline(redactors=[pii])) as client:
        assert client.post("/v1/chat/completions", json={"model": "m", "messages": MESSAGES}).status_code == 200
    sent = json.loads(upstream.requests[0].content)["messages"]
    assert sent[0] == MESSAGES[0] and sent[1]["content"].startswith("Sources:\n[1] Art. 33 ...\n\nQuestion: <PERSON_1>, IBAN <IBAN_CODE_1>")
    assert "Mustermann" not in caplog.text and "3704" not in caplog.text
    assert '"redacted": {"IBAN_CODE": 1, "PERSON": 1}' in caplog.text or '"redacted": {"PERSON": 1, "IBAN_CODE": 1}' in caplog.text


def test_placeholders_are_consistent_across_turns_and_parts(pii):
    turns = [{"role": "user", "content": "Ich heiße Aylin Demir."}, {"role": "assistant", "content": "Hallo Aylin Demir!"},
             {"role": "user", "content": [{"type": "text", "text": "Frau Demir und Jan Becker warten."}, {"type": "image_url"}]}]
    out = Pipeline(redactors=[pii]).check_messages(turns).messages
    assert out[0]["content"] == "Ich heiße <PERSON_1>." and out[1]["content"] == "Hallo <PERSON_1>!"
    assert "Becker" not in out[2]["content"][0]["text"] and out[2]["content"][1] == {"type": "image_url"}
    assert turns[0]["content"] == "Ich heiße Aylin Demir."                     # the client's messages are not modified


def test_shadow_mode_counts_but_changes_nothing(pii):
    verdict = Pipeline(redactors=[pii], enforce=False).check_messages(MESSAGES)
    assert SECRET in verdict.messages[1]["content"] and verdict.redacted["IBAN_CODE"] == 1


def test_registry_and_empty_default():
    assert [r.name for r in build("pii", REDACT)] == ["pii"] and Pipeline().check_messages(MESSAGES).messages is MESSAGES


def test_evaluation_counts_half_redacted_data_as_missed():
    text, (gold,) = parse("IBAN [[IBAN_CODE|DE89 3704]] ok")
    assert text[gold.start:gold.end] == "DE89 3704"
    assert covered(gold, [Entity("X", 0, 20)]) and not covered(gold, [Entity("IBAN_CODE", gold.start, gold.start + 4)])
