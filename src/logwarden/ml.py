"""Explainable behavioural anomaly detection on pseudonymised activity."""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Iterable, Sequence
from datetime import timedelta

import numpy as np
from numpy.typing import NDArray
from sklearn.ensemble import IsolationForest

from .models import Action, Event, Outcome

FEATURES = (
    "sign-ins",
    "failures",
    "distinct addresses",
    "distinct countries",
    "MFA prompts",
    "device-code sign-ins",
    "device registrations",
    "downloads",
    "out-of-hours activity",
)


def features(window: Sequence[Event]) -> list[float]:
    def count(action: Action) -> int:
        return sum(e.action is action for e in window)

    return [
        count(Action.LOGIN),
        sum(e.outcome is Outcome.FAILURE for e in window),
        len({e.ip for e in window}),
        len({e.country for e in window}),
        count(Action.MFA_PUSH),
        count(Action.DEVICE_CODE),
        count(Action.DEVICE_REGISTER),
        count(Action.FILE_DOWNLOAD),
        sum(not 7 <= e.ts.hour < 20 for e in window) / max(len(window), 1),
    ]


class BehaviourModel:
    """Isolation Forest plus a novelty bound, over one-hour per-account windows.

    An Isolation Forest scores a value of 60 much like 6 when 6 is the largest value it was
    trained on, so extreme single-feature spikes are missed. The novelty bound covers that gap:
    any count more than twice its baseline maximum is unusual by itself.
    """

    def __init__(self, quantile: float = 0.002) -> None:
        self._quantile = quantile
        self._forest = IsolationForest(n_estimators=100, random_state=0)
        self._threshold = 0.0
        self._mean: NDArray[np.float64] = np.zeros(len(FEATURES))
        self._std: NDArray[np.float64] = np.ones(len(FEATURES))
        self._max: NDArray[np.float64] = np.zeros(len(FEATURES))
        self._cache: dict[tuple[float, ...], bool] = {}

    def fit(self, baseline: Iterable[Event]) -> BehaviourModel:
        windows: dict[str, deque[Event]] = defaultdict(deque)
        rows = []
        for event in baseline:
            window = windows[event.actor]
            window.append(event)
            while event.ts - window[0].ts > timedelta(hours=1):
                window.popleft()
            rows.append(features(window))
        if len(rows) < 100:
            raise ValueError("need at least 100 baseline events")
        data = np.asarray(rows, dtype=np.float64)
        self._mean, self._std = data.mean(axis=0), np.maximum(data.std(axis=0), 0.1)
        self._max = data.max(axis=0)
        self._cache.clear()
        self._forest.fit(data)
        self._threshold = float(np.quantile(self._forest.score_samples(data), self._quantile))
        return self

    def score(self, window: Sequence[Event]) -> str | None:
        """Return a plain-English reason if the window is an outlier, otherwise None."""
        values = features(window)
        row = np.asarray([values], dtype=np.float64)
        key = tuple(values)
        if key not in self._cache:
            if len(self._cache) > 50_000:
                self._cache.clear()
            novel = bool(np.any(row[0] > 2 * np.maximum(self._max, 1)))
            isolated = float(self._forest.score_samples(row)[0]) < self._threshold
            self._cache[key] = novel or isolated
        if not self._cache[key]:
            return None
        deviation = np.abs((row[0] - self._mean) / self._std)
        top = np.argsort(deviation)[::-1][:2]
        return ", ".join(
            f"{FEATURES[i]} ({row[0][i]:g}, normally {self._mean[i]:.1f})" for i in top
        )
