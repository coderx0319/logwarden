"""Local live dashboard. Binds to loopback only and has no external assets."""

from __future__ import annotations

import json
import secrets
import threading
import time
from collections import deque
from dataclasses import asdict
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from typing import Any

from .analyst import ACTIONS, Model, Triage, triage
from .detect import Detector
from .evaluate import red_team, train_behaviour
from .feeds import Catalogue, load_epss, load_inventory, load_kev, match_exposures
from .models import Alert, Event
from .privacy import Pseudonymiser
from .simulate import scenario_day
from .store import Store

FEED_REFRESH_SECONDS = 6 * 3600
_STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; "
    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


class LiveLab:
    """Owns the pipeline: pseudonymise, store, detect, triage."""

    def __init__(self, store: Store, key: Pseudonymiser, model: Model | None, online: bool) -> None:
        self.store, self.key, self.model, self.online = store, key, model, online
        self.today = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
        self.detector = Detector(train_behaviour(start=self.today, key=key))
        self.triages: dict[str, Triage] = {}
        self.alerts: deque[Alert] = deque(maxlen=200)
        self.decided: dict[str, str] = {}
        self.recent: deque[Event] = deque(maxlen=12)
        self.catalogue: Catalogue | None = None
        self.exposures: list[dict[str, Any]] = []
        self.red_team = [asdict(row) for row in red_team()]
        self.finished = False
        self.lock = threading.Lock()

    def ingest(self, raw: Event) -> list[Alert]:
        event = self.key.apply(raw)
        self.store.add_event(event)
        alerts = self.detector.process(event)
        for alert in alerts:
            self.store.add_alert(alert)
            result = triage(alert, self.store.get_events(alert.evidence), self.model)
            with self.lock:
                self.alerts.appendleft(alert)
                self.triages[alert.alert_id] = result
        with self.lock:
            self.recent.appendleft(event)
        return alerts

    def refresh_feeds(self) -> None:
        catalogue = load_kev() if self.online else load_kev(fetch=None)
        matches = match_exposures(catalogue, load_inventory())[:40]
        epss = load_epss(e.vulnerability.cve for e in matches) if self.online else {}
        rows = [
            {
                "asset": e.asset,
                "cve": e.vulnerability.cve,
                "name": e.vulnerability.name,
                "added": e.vulnerability.added.isoformat(),
                "patch_by": e.patch_by.isoformat(),
                "overdue": e.patch_by < datetime.now(UTC).date(),
                "priority": e.priority,
                "epss": e.epss,
            }
            for e in match_exposures(catalogue, load_inventory(), epss)[:40]
        ]
        with self.lock:
            self.catalogue = catalogue
            self.exposures = sorted(rows, key=lambda r: r["priority"], reverse=True)

    def replay(self, seed: int, delay: float) -> None:
        for item in scenario_day(seed, self.today):
            self.ingest(item.event)
            if item.event.ts >= self.today:
                time.sleep(delay)
        self.finished = True

    def feed_loop(self) -> None:
        while True:
            self.refresh_feeds()
            time.sleep(FEED_REFRESH_SECONDS)

    def decide(self, alert_id: str, status: str, reason: str) -> None:
        self.store.decide(alert_id, status, "dashboard-analyst", reason)
        with self.lock:
            self.decided[alert_id] = status

    def state(self) -> dict[str, Any]:
        with self.lock:
            alerts = [
                {
                    **asdict(alert),
                    "ts": alert.ts.isoformat(),
                    "severity": alert.severity.name,
                    "status": self.decided.get(alert.alert_id, "open"),
                    "triage": {
                        **asdict(self.triages[alert.alert_id]),
                        "actions": [ACTIONS[a] for a in self.triages[alert.alert_id].actions],
                    },
                }
                for alert in self.alerts
            ]
            feed = self.catalogue
            snapshot = {
                "alerts": alerts,
                "recent": [e.to_dict() for e in self.recent],
                "exposures": self.exposures,
                "feed": feed
                and {
                    "live": feed.live,
                    "source": feed.source,
                    "released": feed.released,
                    "size": len(feed.vulnerabilities),
                },
                "red_team": self.red_team,
                "finished": self.finished,
                "model": self.model.name if self.model else "playbook (no AI model connected)",
            }
        return {**snapshot, "counts": self.store.counts(), "audit_ok": self.store.verify_audit()[0]}


def make_server(lab: LiveLab, port: int) -> ThreadingHTTPServer:
    token = secrets.token_urlsafe(32)

    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "LogWarden", ""

        def _send(self, status: int, body: bytes, kind: str = "application/json") -> None:
            self.send_response(status)
            for name, value in {**_HEADERS, "Content-Type": kind}.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _error(self, status: int, message: str) -> None:
            self._send(status, json.dumps({"error": message}).encode())

        def _local(self) -> bool:
            """Reject foreign Host headers, which defeats DNS rebinding."""
            return self.headers.get("Host") in {f"127.0.0.1:{bound}", f"localhost:{bound}"}

        def do_GET(self) -> None:
            if not self._local():
                self._error(403, "unexpected host")
            elif self.path == "/api/state":
                self._send(200, json.dumps({**lab.state(), "token": token}).encode())
            elif self.path in _STATIC:
                name, kind = _STATIC[self.path]
                self._send(200, (files("logwarden") / "static" / name).read_bytes(), kind)
            else:
                self._error(404, "not found")

        def do_POST(self) -> None:
            supplied = self.headers.get("X-LogWarden-Token", "")
            if not self._local() or not secrets.compare_digest(supplied.encode(), token.encode()):
                self._error(403, "forbidden")
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if self.path != "/api/decision" or not 0 < length <= 4096:
                    raise ValueError("bad request")
                body = json.loads(self.rfile.read(length))
                alert_id, status, reason = body["alert_id"], body["status"], body["reason"]
                if not all(isinstance(v, str) for v in (alert_id, status, reason)):
                    raise ValueError("fields must be text")
                lab.decide(alert_id, status, reason)
            except (ValueError, KeyError, TypeError):
                self._error(400, "invalid decision")
                return
            self._send(200, b'{"ok": true}')

        def log_message(self, format: str, *args: Any) -> None:
            """Stay quiet: request logs would be extra data nobody needs."""

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    bound = server.server_port
    return server
