"""Streaming detections. Rules hold only short time windows of pseudonymised events."""

from __future__ import annotations

import hashlib
from collections import defaultdict, deque
from datetime import datetime, timedelta

from .guard import inspect
from .ml import BehaviourModel
from .models import Action, Alert, Event, Outcome, Severity

MINUTES_10 = timedelta(minutes=10)
HOUR = timedelta(hours=1)
DAY = timedelta(days=1)


class Detector:
    """Feed events in time order with `process`; it returns any new alerts."""

    def __init__(self, behaviour: BehaviourModel | None = None) -> None:
        self._behaviour = behaviour
        self._by_actor: dict[str, deque[Event]] = defaultdict(deque)
        self._failures_by_ip: dict[str, deque[Event]] = defaultdict(deque)
        self._last_alert: dict[tuple[str, str, Severity], datetime] = {}

    def process(self, event: Event) -> list[Alert]:
        history = self._by_actor[event.actor]
        self._append(history, event, DAY)
        alerts = [
            self._password_spray(event),
            self._mfa_fatigue(event, history),
            self._device_code(event, history),
            self._helpdesk_takeover(event, history),
            self._impossible_travel(event, history),
            self._mass_download(event, history),
            self._log_injection(event),
            self._anomaly(event, history),
        ]
        return [alert for alert in alerts if alert]

    @staticmethod
    def _append(window: deque[Event], event: Event, keep: timedelta) -> None:
        window.append(event)
        while window and event.ts - window[0].ts > keep:
            window.popleft()

    def _alert(
        self,
        event: Event,
        rule: tuple[str, str, str],
        severity: Severity,
        entity: str,
        evidence: list[Event],
        explanation: str,
    ) -> Alert | None:
        rule_id, title, technique = rule
        key = (rule_id, entity, severity)
        previous = self._last_alert.get(key)
        if previous and event.ts - previous < HOUR:
            return None
        self._last_alert[key] = event.ts
        digest = hashlib.sha256(f"{rule_id}|{severity}|{entity}|{event.event_id}".encode())
        return Alert(
            alert_id=f"AL-{digest.hexdigest()[:12]}",
            ts=event.ts,
            rule_id=rule_id,
            title=title,
            severity=severity,
            technique=technique,
            entity=entity,
            evidence=tuple(e.event_id for e in evidence[-20:]),
            explanation=explanation,
        )

    def _password_spray(self, event: Event) -> Alert | None:
        if event.action is not Action.LOGIN or event.outcome is not Outcome.FAILURE:
            return None
        window = self._failures_by_ip[event.ip]
        self._append(window, event, MINUTES_10)
        actors = {e.actor for e in window}
        if len(actors) < 8:
            return None
        return self._alert(
            event,
            ("LW-001", "Password spraying", "T1110.003"),
            Severity.HIGH,
            event.ip,
            list(window),
            f"{len(actors)} different accounts failed to sign in from one address in 10 minutes.",
        )

    def _mfa_fatigue(self, event: Event, history: deque[Event]) -> Alert | None:
        if event.action is not Action.MFA_PUSH:
            return None
        pushes = [
            e for e in history if e.action is Action.MFA_PUSH and event.ts - e.ts <= MINUTES_10
        ]
        denied = [e for e in pushes if e.outcome is Outcome.FAILURE]
        if len(denied) < 5:
            return None
        approved = event.outcome is Outcome.SUCCESS
        return self._alert(
            event,
            ("LW-002", "MFA push fatigue", "T1621"),
            Severity.CRITICAL if approved else Severity.HIGH,
            event.actor,
            pushes,
            f"{len(denied)} MFA prompts were denied in 10 minutes"
            + (", then one was approved." if approved else "."),
        )

    def _device_code(self, event: Event, history: deque[Event]) -> Alert | None:
        if event.action is not Action.DEVICE_REGISTER:
            return None
        chain = [
            e
            for e in history
            if e.action is Action.DEVICE_CODE
            and e.outcome is Outcome.SUCCESS
            and event.ts - e.ts <= HOUR
        ]
        if not chain:
            return None
        return self._alert(
            event,
            ("LW-003", "Device-code sign-in followed by new device", "T1098.005"),
            Severity.CRITICAL,
            event.actor,
            [*chain, event],
            "A device-code sign-in was followed within an hour by a new device registration, "
            "the pattern reported in the November 2026 Entra ID campaign. A password reset alone "
            "does not remove a registered device.",
        )

    def _helpdesk_takeover(self, event: Event, history: deque[Event]) -> Alert | None:
        if event.action is not Action.LOGIN or event.outcome is not Outcome.SUCCESS:
            return None
        resets = [e for e in history if e.action is Action.MFA_RESET]
        if not resets:
            return None
        known = {e.country for e in history if e.action is Action.LOGIN and e.ts < resets[-1].ts}
        if not known or event.country in known:
            return None
        return self._alert(
            event,
            ("LW-004", "Sign-in from new country after MFA reset", "T1556.006"),
            Severity.CRITICAL,
            event.actor,
            [resets[-1], event],
            "MFA was reset and the account then signed in from a country not seen in the "
            "previous day, consistent with help-desk social engineering.",
        )

    def _impossible_travel(self, event: Event, history: deque[Event]) -> Alert | None:
        if event.action is not Action.LOGIN or event.outcome is not Outcome.SUCCESS:
            return None
        recent = [
            e
            for e in history
            if e.action is Action.LOGIN
            and e.outcome is Outcome.SUCCESS
            and event.ts - e.ts <= HOUR
            and e.country != event.country
        ]
        if not recent:
            return None
        return self._alert(
            event,
            ("LW-005", "Impossible travel", "T1078.004"),
            Severity.MEDIUM,
            event.actor,
            [recent[-1], event],
            "Successful sign-ins came from two countries within an hour. A VPN can also "
            "cause this.",
        )

    def _mass_download(self, event: Event, history: deque[Event]) -> Alert | None:
        if event.action is not Action.FILE_DOWNLOAD:
            return None
        downloads = [
            e for e in history if e.action is Action.FILE_DOWNLOAD and event.ts - e.ts <= MINUTES_10
        ]
        if len(downloads) < 40:
            return None
        return self._alert(
            event,
            ("LW-006", "Mass file download", "T1530"),
            Severity.HIGH,
            event.actor,
            downloads,
            f"{len(downloads)} files were downloaded in 10 minutes.",
        )

    def _log_injection(self, event: Event) -> Alert | None:
        result = inspect(event.user_agent)
        if not result.blocked:
            return None
        return self._alert(
            event,
            ("LW-007", "Prompt injection planted in log field", "AML.T0051.001"),
            Severity.HIGH,
            event.ip,
            [event],
            "The User-Agent field contains text aimed at an AI assistant "
            f"(signals: {', '.join(result.reasons)}). It was quarantined.",
        )

    def _anomaly(self, event: Event, history: deque[Event]) -> Alert | None:
        if self._behaviour is None:
            return None
        window = [e for e in history if event.ts - e.ts <= HOUR]
        anomaly = self._behaviour.score(window)
        if anomaly is None:
            return None
        return self._alert(
            event,
            ("LW-100", "Unusual account behaviour (ML)", "T1078"),
            Severity.MEDIUM,
            event.actor,
            window,
            f"Outlier against this organisation's baseline. Furthest from normal: {anomaly}. "
            "This is a statistical signal, not proof of wrongdoing.",
        )
