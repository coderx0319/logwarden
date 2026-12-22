"""Data protection by design: pseudonymise and minimise before anything is stored.

HMAC pseudonyms remain personal data under UK GDPR, because whoever holds the key can
re-identify people. The key is therefore kept in a separate file from the database.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import stat
from dataclasses import replace
from pathlib import Path

from .models import Event

_REDACTIONS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,4}"), "[email]"),
    (re.compile(r"\b[A-CEGHJ-PR-TW-Z]{2}\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]\b", re.I), "[ni-number]"),
    (re.compile(r"(?<!\d)(?:\+44\s?\d{2,4}|0\d{3,4})\s?\d{3}\s?\d{3,4}(?!\d)"), "[phone]"),
)


def load_or_create_key(path: Path) -> bytes:
    """Load the pseudonymisation key, creating it with owner-only permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        if os.name == "posix" and stat.S_IMODE(path.stat().st_mode) & 0o077:
            raise PermissionError(f"{path} must not be readable by group or others") from None
        key = path.read_bytes()
    else:
        key = secrets.token_bytes(32)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(key)
    if len(key) != 32:
        raise ValueError("pseudonymisation key must be exactly 32 bytes")
    return key


def redact(text: str) -> str:
    """Strip common direct identifiers from free text."""
    for pattern, label in _REDACTIONS:
        text = pattern.sub(label, text)
    return text


class Pseudonymiser:
    def __init__(self, key: bytes) -> None:
        if len(key) < 32:
            raise ValueError("key must be at least 32 bytes")
        self._key = key

    def token(self, kind: str, value: str) -> str:
        """Return a stable token. `kind` separates domains, so a user never equals an IP."""
        message = f"{kind}\x00{value.strip().casefold()}".encode()
        return f"{kind}_{hmac.new(self._key, message, hashlib.sha256).hexdigest()[:16]}"

    def apply(self, event: Event) -> Event:
        return replace(
            event,
            actor=self.token("usr", event.actor),
            ip=self.token("ip", event.ip),
            user_agent=redact(event.user_agent)[:512],
        )
