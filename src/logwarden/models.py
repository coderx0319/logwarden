"""Shared, immutable data types."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime
from enum import IntEnum, StrEnum
from typing import Any


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Action(StrEnum):
    LOGIN = "login"
    MFA_PUSH = "mfa_push"
    DEVICE_CODE = "device_code_login"
    DEVICE_REGISTER = "device_register"
    MFA_RESET = "mfa_reset"
    FILE_DOWNLOAD = "file_download"


class Outcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"


@dataclass(frozen=True, slots=True)
class Event:
    """One identity log record. After ingestion `actor` and `ip` are pseudonyms."""

    event_id: str
    ts: datetime
    actor: str
    action: Action
    outcome: Outcome
    ip: str
    country: str
    user_agent: str

    def __post_init__(self) -> None:
        if self.ts.tzinfo is None:
            raise ValueError("event timestamps must be timezone-aware")

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "ts": self.ts.isoformat()}

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Event:
        """Strictly parse an external record; unknown or missing fields are rejected."""
        expected = set(cls.__dataclass_fields__)
        if set(raw) != expected:
            raise ValueError(f"fields must be exactly {sorted(expected)}")
        text = {k: raw[k] for k in expected}
        if not all(isinstance(v, str) and len(v) <= 2048 for v in text.values()):
            raise ValueError("every field must be a string of at most 2048 characters")
        return cls(
            event_id=text["event_id"],
            ts=datetime.fromisoformat(text["ts"]),
            actor=text["actor"],
            action=Action(text["action"]),
            outcome=Outcome(text["outcome"]),
            ip=text["ip"],
            country=text["country"],
            user_agent=text["user_agent"],
        )


@dataclass(frozen=True, slots=True)
class Alert:
    alert_id: str
    ts: datetime
    rule_id: str
    title: str
    severity: Severity
    technique: str
    entity: str
    evidence: tuple[str, ...]
    explanation: str
