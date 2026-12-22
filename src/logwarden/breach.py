"""Personal data breach assessment aid for UK GDPR Articles 33 and 34.

It calculates the clock and prompts for the facts. A person makes and owns the decision.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum


class Risk(StrEnum):
    UNLIKELY = "unlikely"
    LIKELY = "likely"
    HIGH = "high"


@dataclass(frozen=True, slots=True)
class Assessment:
    aware_at: datetime
    deadline: datetime
    remaining: timedelta
    notify_ico: bool
    tell_people: bool


def assess(aware_at: datetime, risk: Risk, now: datetime) -> Assessment:
    if aware_at.tzinfo is None or now.tzinfo is None:
        raise ValueError("times must include a timezone")
    if aware_at > now:
        raise ValueError("awareness time cannot be in the future")
    deadline = aware_at + timedelta(hours=72)
    return Assessment(
        aware_at, deadline, deadline - now, risk is not Risk.UNLIKELY, risk is Risk.HIGH
    )


def report(item: Assessment, risk: Risk) -> str:
    hours = item.remaining.total_seconds() / 3600
    clock = f"{hours:.1f} hours left" if hours >= 0 else f"OVERDUE by {-hours:.1f} hours"
    return f"""# Personal data breach record (draft for human review)

- Became aware: {item.aware_at.isoformat()}
- 72-hour point: {item.deadline.isoformat()} ({clock})
- Assessed risk to people: {risk}
- Notify the ICO: {"yes, without undue delay" if item.notify_ico else "no, record the reasons"}
- Tell affected people: {"yes, without undue delay" if item.tell_people else "not indicated"}

## Facts to complete (Article 33(3))
- Nature of the breach:
- Categories and approximate number of people:
- Categories and approximate number of records:
- Data protection contact:
- Likely consequences:
- Measures taken or proposed:
- Reasons for any delay beyond 72 hours:

## Decision
- Decision, reasons, and name of the person deciding:
"""
