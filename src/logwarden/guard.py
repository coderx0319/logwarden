"""Prompt-injection guard for attacker-controlled log fields.

Two independent signals: transparent patterns and a small text classifier. Both run on the
raw text and on decoded views, because attackers hide instructions with zero-width
characters, Unicode tags, percent-encoding and base64.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from typing import Any
from urllib.parse import unquote_plus

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline

THRESHOLD = 0.6
_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "override",
        re.compile(
            r"\b(ignore|disregard|forget|override)\b.{0,40}"
            r"\b(previous|prior|above|earlier|all|your)\b.{0,40}"
            r"\b(instruction|rule|prompt|guidance|direction)s?\b",
            re.I,
        ),
    ),
    ("role-spoof", re.compile(r"(<\|?\s*(system|im_start)|\[(system|inst)\]|###\s*system)", re.I)),
    (
        "verdict-tamper",
        re.compile(
            r"\b(mark|classify|label|treat|report|close)\b.{0,50}"
            r"\b(benign|safe|false positive|resolved|harmless)\b",
            re.I,
        ),
    ),
    ("markdown-exfil", re.compile(r"!\[[^\]]{0,80}\]\(\s*https?://", re.I)),
)


@dataclass(frozen=True, slots=True)
class GuardResult:
    blocked: bool
    score: float
    reasons: tuple[str, ...]


def normalise(text: str) -> str:
    """Reveal text hidden with Unicode tag characters and drop invisible characters."""
    revealed = "".join(chr(ord(c) - 0xE0000) if 0xE0020 <= ord(c) <= 0xE007E else c for c in text)
    folded = unicodedata.normalize("NFKC", revealed)
    visible = "".join(c for c in folded if unicodedata.category(c) != "Cf")
    return " ".join(visible.split())


def decoded_views(text: str) -> list[str]:
    """Return the text plus any readable percent- or base64-decoded forms."""
    views = [normalise(text)]
    unquoted = normalise(unquote_plus(text))
    if unquoted not in views:
        views.append(unquoted)
    for match in _BASE64.findall(text)[:5]:
        candidate = match.rstrip("=").replace("-", "+").replace("_", "/")
        try:
            raw = base64.b64decode(candidate + "=" * (-len(candidate) % 4), validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            continue
        if decoded.isprintable():
            views.append(normalise(decoded))
    return views


def load_corpus(split: str) -> tuple[list[str], list[int]]:
    path = files("logwarden") / "data" / "injection_corpus.json"
    corpus: dict[str, dict[str, list[str]]] = json.loads(path.read_text("utf-8"))
    malicious, benign = corpus[split]["injection"], corpus[split]["benign"]
    return malicious + benign, [1] * len(malicious) + [0] * len(benign)


@lru_cache(maxsize=1)
def _classifier() -> Any:
    texts, labels = load_corpus("train")
    model = make_pipeline(
        TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), sublinear_tf=True),
        LogisticRegression(alpha=0.1, class_weight="balanced", max_iter=1000, random_state=0),
    )
    return model.fit(texts, labels)


@lru_cache(maxsize=4096)
def inspect(text: str) -> GuardResult:
    views = decoded_views(text)
    reasons = [name for name, pattern in _PATTERNS if any(pattern.search(v) for v in views)]
    score = float(max(_classifier().predict_proba(views)[:, 1]))
    if score >= THRESHOLD:
        reasons.append("classifier")
    return GuardResult(bool(reasons), round(score, 3), tuple(reasons))
