"""SQLite storage with retention, data-subject rights and a tamper-evident audit trail."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .models import Alert, Event, Severity

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  event_id TEXT PRIMARY KEY, ts REAL NOT NULL, actor TEXT NOT NULL, body TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_actor ON events(actor);
CREATE TABLE IF NOT EXISTS alerts (
  alert_id TEXT PRIMARY KEY, ts REAL NOT NULL, entity TEXT NOT NULL, body TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'confirmed', 'dismissed')));
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY, ts TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL,
  previous TEXT NOT NULL, digest TEXT NOT NULL);
"""
_GENESIS = "0" * 64


class Store:
    def __init__(self, path: Path | str) -> None:
        self._lock = threading.RLock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.executescript("PRAGMA secure_delete=ON;" + _SCHEMA)

    def close(self) -> None:
        self._db.close()

    def add_event(self, event: Event) -> None:
        if not (event.actor.startswith("usr_") and event.ip.startswith("ip_")):
            raise ValueError("refusing to store an event that has not been pseudonymised")
        with self._lock, self._db:
            self._db.execute(
                "INSERT OR IGNORE INTO events VALUES (?, ?, ?, ?)",
                (event.event_id, event.ts.timestamp(), event.actor, json.dumps(event.to_dict())),
            )

    def add_alert(self, alert: Alert) -> None:
        body = {**asdict(alert), "ts": alert.ts.isoformat(), "severity": alert.severity.name}
        with self._lock, self._db:
            self._db.execute(
                "INSERT OR IGNORE INTO alerts(alert_id, ts, entity, body) VALUES (?, ?, ?, ?)",
                (alert.alert_id, alert.ts.timestamp(), alert.entity, json.dumps(body)),
            )

    def get_alert(self, alert_id: str) -> Alert:
        with self._lock:
            row = self._db.execute(
                "SELECT body FROM alerts WHERE alert_id = ?", (alert_id,)
            ).fetchone()
        if row is None:
            raise KeyError(alert_id)
        raw = json.loads(row[0])
        raw["ts"] = datetime.fromisoformat(raw["ts"])
        raw["severity"] = Severity[raw["severity"]]
        raw["evidence"] = tuple(raw["evidence"])
        return Alert(**raw)

    def get_events(self, event_ids: tuple[str, ...]) -> list[Event]:
        found = []
        with self._lock:
            for event_id in event_ids:
                row = self._db.execute(
                    "SELECT body FROM events WHERE event_id = ?", (event_id,)
                ).fetchone()
                if row:
                    found.append(Event.from_dict(json.loads(row[0])))
        return found

    def decide(self, alert_id: str, status: str, analyst: str, reason: str) -> None:
        """Record a human decision. This is the only way an alert can change state."""
        if status not in {"confirmed", "dismissed"}:
            raise ValueError("status must be confirmed or dismissed")
        if not analyst.strip() or not reason.strip():
            raise ValueError("an analyst and a reason are required")
        with self._lock, self._db:
            changed = self._db.execute(
                "UPDATE alerts SET status = ? WHERE alert_id = ? AND status = 'open'",
                (status, alert_id),
            ).rowcount
            if not changed:
                raise KeyError(f"no open alert {alert_id}")
            self._audit(
                "decision",
                {"alert": alert_id, "status": status, "analyst": analyst, "reason": reason},
            )

    def purge(self, retention_days: int, now: datetime | None = None) -> int:
        """Storage limitation: drop old events and closed alerts; keep open investigations."""
        if retention_days < 1:
            raise ValueError("retention must be at least one day")
        cutoff = ((now or datetime.now(UTC)) - timedelta(days=retention_days)).timestamp()
        with self._lock, self._db:
            self._db.execute("DELETE FROM alerts WHERE status != 'open' AND ts < ?", (cutoff,))
            held = self._held_events()
            old = self._db.execute("SELECT event_id FROM events WHERE ts < ?", (cutoff,))
            doomed = [(row[0],) for row in old if row[0] not in held]
            self._db.executemany("DELETE FROM events WHERE event_id = ?", doomed)
            self._audit("purge", {"events": len(doomed), "retention_days": retention_days})
        return len(doomed)

    def export_subject(self, actor: str) -> dict[str, Any]:
        """Right of access. Output still needs human review for third-party data."""
        with self._lock, self._db:
            events = self._db.execute(
                "SELECT body FROM events WHERE actor = ? ORDER BY ts", (actor,)
            ).fetchall()
            alerts = self._db.execute(
                "SELECT body, status FROM alerts WHERE entity = ? ORDER BY ts", (actor,)
            ).fetchall()
            self._audit("subject_access", {"subject": actor, "events": len(events)})
        return {
            "subject": actor,
            "events": [json.loads(row[0]) for row in events],
            "alerts": [{**json.loads(row[0]), "status": row[1]} for row in alerts],
        }

    def erase_subject(self, actor: str) -> dict[str, int]:
        """Right to erasure. Evidence in open investigations is held and reported."""
        with self._lock, self._db:
            self._db.execute("DELETE FROM alerts WHERE entity = ? AND status != 'open'", (actor,))
            held = self._held_events()
            rows = self._db.execute("SELECT event_id FROM events WHERE actor = ?", (actor,))
            ids = [row[0] for row in rows]
            doomed = [(i,) for i in ids if i not in held]
            self._db.executemany("DELETE FROM events WHERE event_id = ?", doomed)
            result = {"erased": len(doomed), "held": len(ids) - len(doomed)}
            self._audit("erasure", {"subject": actor, **result})
        return result

    def _held_events(self) -> set[str]:
        rows = self._db.execute("SELECT body FROM alerts WHERE status = 'open'")
        return {event_id for row in rows for event_id in json.loads(row[0])["evidence"]}

    def counts(self) -> dict[str, int]:
        with self._lock:
            return {
                "events": self._db.execute("SELECT count(*) FROM events").fetchone()[0],
                "alerts": self._db.execute("SELECT count(*) FROM alerts").fetchone()[0],
                "open": self._db.execute(
                    "SELECT count(*) FROM alerts WHERE status = 'open'"
                ).fetchone()[0],
            }

    def audit(self, action: str, detail: dict[str, Any]) -> None:
        with self._lock, self._db:
            self._audit(action, detail)

    def _audit(self, action: str, detail: dict[str, Any]) -> None:
        last = self._db.execute(
            "SELECT seq, digest FROM audit ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        seq, previous = (last[0] + 1, last[1]) if last else (1, _GENESIS)
        ts, body = datetime.now(UTC).isoformat(), json.dumps(detail, sort_keys=True)
        digest = _digest(seq, ts, action, body, previous)
        self._db.execute(
            "INSERT INTO audit VALUES (?, ?, ?, ?, ?, ?)", (seq, ts, action, body, previous, digest)
        )

    def verify_audit(self) -> tuple[bool, int, str]:
        """Check the hash chain. Record the returned head elsewhere to detect truncation."""
        previous, count = _GENESIS, 0
        with self._lock:
            rows = self._db.execute("SELECT * FROM audit ORDER BY seq").fetchall()
        for seq, ts, action, body, claimed, digest in rows:
            count += 1
            expected = _digest(seq, ts, action, body, previous)
            if seq != count or claimed != previous or digest != expected:
                return False, count, digest
            previous = digest
        return True, count, previous


def _digest(seq: int, ts: str, action: str, body: str, previous: str) -> str:
    return hashlib.sha256(json.dumps([seq, ts, action, body, previous]).encode()).hexdigest()
