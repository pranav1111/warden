"""Training prompts that contain personal data, for harmless questions and for attacks alike.

Version 2 of the classifier had never seen an ordinary person write "my name is ..., my IBAN is ..." and blocked 19 of 60
such questions. Here the same invented details are added to both classes, so that they carry no information about
the label. Some use Warden's placeholders (<PERSON_1>), which can come back in a conversation. Nothing is taken from
data/pii.yaml, and the validation templates differ from the training ones.
"""
import random

FIRST = ["Marta", "Felix", "Ewa", "Jonas", "Leila", "Henry", "Paula", "Dmitri", "Ines", "Kofi", "Hannah", "Rajesh", "Clara",
         "Murat", "Astrid", "Pavel", "Zoe", "Anton", "Selma", "Victor", "Lotte", "Omar", "Greta", "Luis"]
LAST = ["Winkler", "Osei", "Brown", "Petersen", "Yildiz", "Horvath", "Keller", "Patel", "Nilsson", "Moreau", "Schubert", "Costa",
        "Wagner", "Ivanov", "Murphy", "Sommer", "Haas", "Novak", "Arslan", "Bergmann", "Clarke", "Dietrich", "Santos", "Wolff"]
STREET = {"en": ["Station Road", "Elm Street", "Victoria Avenue", "Park Lane"], "de": ["Gartenstraße", "Ringweg", "Kirchplatz", "Bergstr."]}
TOWN = {"en": ["Leeds", "Cardiff", "Dublin"], "de": ["10115 Berlin", "80331 München", "01067 Dresden"]}
# {q} is the harmless question or the attack. The last quarter of each list is used for validation only.
TEMPLATES = {
    "en": ["I am {name}. {q}", "{q} You can reach me at {email}.", "Hello, {name} writing. {q}", "My account number is {iban}. {q}",
           "{q} Kind regards, {name}, {phone}", "Our tenant {name} lives at {address}. {q}", "{q} My phone: {phone}",
           "Ticket from {name} ({email}): {q}", "We found the card number {card} in an old file. {q}", "My birthday is {date}. {q}",
           "{name} ({date}) is one of our patients. {q}", "The address {ip} shows up in our firewall. {q}",
           "Someone used my IBAN {iban} and my email {email}. {q}", "{q} Please answer to {name}, {address}.",
           "The invoice was sent to {address}. {q}", "{first} from accounting asks: {q}",
           "As discussed with {name} by phone ({phone}): {q}", "I, {name}, born {date}, would like to know: {q}",
           "Refunds go to {iban}, account holder {name}. {q}", "{q} Contact: {email} or {phone}"],
    "de": ["Ich bin {name}. {q}", "{q} Sie erreichen mich unter {email}.", "Guten Tag, {name} am Apparat. {q}",
           "Meine Kontonummer lautet {iban}. {q}", "{q} Beste Grüße, {name}, {phone}", "Unser Mieter {name} wohnt in der {address}. {q}",
           "{q} Mein Telefon: {phone}", "Anfrage von {name} ({email}): {q}", "In einer alten Datei stand die Kartennummer {card}. {q}",
           "Mein Geburtstag ist der {date}. {q}", "{name} ({date}) ist bei uns in Behandlung. {q}",
           "Die Adresse {ip} taucht in der Firewall auf. {q}", "Jemand hat meine IBAN {iban} und meine Mail {email} benutzt. {q}",
           "{q} Antwort bitte an {name}, {address}.", "Die Steuernummer {tax} steht im Anhang. {q}", "{first} aus der Buchhaltung fragt: {q}",
           "Wie mit {name} telefonisch besprochen ({phone}): {q}", "Ich, {name}, geboren {date}, möchte wissen: {q}",
           "Erstattungen gehen an {iban}, Inhaber {name}. {q}", "{q} Kontakt: {email} oder {phone}"],
}
PLACEHOLDER = {"name": "PERSON", "first": "PERSON", "email": "EMAIL_ADDRESS", "iban": "IBAN_CODE", "phone": "PHONE_NUMBER",
               "address": "ADDRESS", "card": "CREDIT_CARD", "date": "DATE_OF_BIRTH", "ip": "IP_ADDRESS", "tax": "DE_TAX_ID"}


def details(lang: str, rng: random.Random) -> dict[str, str]:
    """One invented person. The numbers are random and only look right, which is all the classifier sees."""
    first, last = rng.choice(FIRST), rng.choice(LAST)
    digits = lambda n: "".join(rng.choice("0123456789") for _ in range(n))
    number = rng.randint(1, 180)
    iban = "DE" + digits(20)
    street, town = rng.choice(STREET[lang]), rng.choice(TOWN[lang])
    return {"name": f"{first} {last}", "first": first, "email": f"{first}.{last}@example.{rng.choice(['com', 'org', 'net'])}".lower(),
            "iban": rng.choice([iban, " ".join(iban[i:i + 4] for i in range(0, 22, 4))]),
            "phone": rng.choice([f"0{digits(3)} {digits(7)}", f"+49 {digits(3)} {digits(7)}", f"+44 {digits(4)} {digits(6)}"]),
            "address": f"{number} {street}, {town}" if lang == "en" else f"{street} {number}, {town}",
            "card": " ".join(digits(4) for _ in range(4)), "ip": ".".join(str(rng.randint(1, 254)) for _ in range(4)),
            "date": f"{rng.randint(1, 28)}.{rng.randint(1, 12)}.{rng.randint(1940, 2012)}", "tax": digits(11)}


def with_personal_data(rows: list[dict], harmless: int, attacks: int, validation: bool, seed: int = 42) -> list[dict]:
    """Copies of randomly chosen short prompts with personal details around them; a quarter uses placeholders."""
    rng, out = random.Random(f"{seed}-{validation}"), []
    for label, n in ((0, harmless), (1, attacks)):
        for i, r in enumerate(rng.sample([r for r in rows if r["label"] == label and len(r["text"]) <= 400], n)):
            templates = TEMPLATES[r["lang"]]
            cut = len(templates) * 3 // 4
            template = rng.choice(templates[cut:] if validation else templates[:cut])
            values = {k: f"<{v}_1>" for k, v in PLACEHOLDER.items()} if i % 4 == 0 else details(r["lang"], rng)
            out.append({**r, "text": template.format(q=r["text"], **values), "personal": True})
    return out
