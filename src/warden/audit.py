"""Audit log: who asked when, what Warden decided and under which policy. Never what was said.

Texts, addresses and user names appear only as fingerprints (HMAC-SHA256 with a secret key). The same prompt sent 500 times is
visible as 500 equal fingerprints, and a disputed answer can be found by its request id. Without the key nobody can test a guess
("did this person ask about X?") against the log. A plain hash would allow exactly that.
This is pseudonymisation and not anonymisation: the log is still personal data under the GDPR. So the files are deleted after
`retention_days` and only the owner can read them.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

NAME = re.compile(r"audit-(\d{4}-\d{2}-\d{2})\.jsonl")


class AuditLog:
    def __init__(self, folder: str | Path, retention_days: int = 30, key: str = "") -> None:
        if key and len(key) < 32:
            raise ValueError("WARDEN_AUDIT_KEY needs at least 32 characters: python -c 'import secrets; print(secrets.token_hex(32))'")
        self.folder, self.retention = Path(folder), timedelta(days=retention_days)
        self.key = (key or secrets.token_hex(32)).encode()       # without a key: fingerprints are comparable until the next start
        self.today: date | None = None

    def fingerprint(self, text: str | None) -> str | None:
        return hmac.new(self.key, text.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:16] if text else None

    def write(self, entry: dict) -> None:
        now = datetime.now(UTC)
        if now.date() != self.today:
            self.folder.mkdir(parents=True, exist_ok=True)
            self.delete_old(now.date())
            self.today = now.date()
        line = json.dumps({"ts": now.isoformat(timespec="seconds"), **entry}) + "\n"
        fd = os.open(self.folder / f"audit-{self.today}.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line.encode())                           # one call per line: parallel writers do not mix
        finally:
            os.close(fd)

    def delete_old(self, today: date) -> None:
        for path in self.folder.iterdir():                       # only files this class has written
            if (m := NAME.fullmatch(path.name)) and date.fromisoformat(m[1]) < today - self.retention:
                path.unlink()
