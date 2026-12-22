"""Live threat intelligence: CISA KEV and FIRST EPSS.

Feeds are untrusted input. Requests are HTTPS-only (redirects included), size-capped and
schema-checked. No personal data is ever sent: only public CVE identifiers leave the machine.
"""

from __future__ import annotations

import json
import re
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import date, timedelta
from importlib.resources import files
from typing import Any

KEV_SOURCES = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
)
EPSS_API = "https://api.first.org/data/v1/epss?cve="
MAX_BYTES = 20_000_000
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")
Fetcher = Callable[[str], bytes]


class FeedError(RuntimeError):
    """A feed could not be fetched or failed validation."""


@dataclass(frozen=True, slots=True)
class Vulnerability:
    cve: str
    vendor: str
    product: str
    name: str
    added: date
    due: date
    ransomware: bool


@dataclass(frozen=True, slots=True)
class Catalogue:
    source: str
    live: bool
    released: str
    vulnerabilities: tuple[Vulnerability, ...]


@dataclass(frozen=True, slots=True)
class Exposure:
    asset: str
    vulnerability: Vulnerability
    epss: float | None
    priority: int
    patch_by: date


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> urllib.request.Request | None:
        if not newurl.startswith("https://"):
            raise FeedError("refused redirect to a non-HTTPS address")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def https_get(url: str) -> bytes:
    if not url.startswith("https://"):
        raise FeedError("only HTTPS feeds are allowed")
    request = urllib.request.Request(  # noqa: S310 - scheme checked above
        url, headers={"User-Agent": "logwarden/1.0"}
    )
    try:
        with urllib.request.build_opener(_HttpsOnly).open(request, timeout=20) as response:
            body: bytes = response.read(MAX_BYTES + 1)
    except OSError as error:
        raise FeedError(str(error)) from error
    if len(body) > MAX_BYTES:
        raise FeedError("feed is larger than the size limit")
    return body


def parse_kev(body: bytes, source: str, live: bool) -> Catalogue:
    try:
        raw = json.loads(body)
        items = []
        for entry in raw["vulnerabilities"]:
            if not _CVE.fullmatch(entry["cveID"]):
                raise ValueError("invalid CVE identifier")
            items.append(
                Vulnerability(
                    cve=entry["cveID"],
                    vendor=str(entry["vendorProject"])[:200],
                    product=str(entry["product"])[:200],
                    name=str(entry["vulnerabilityName"])[:300],
                    added=date.fromisoformat(entry["dateAdded"]),
                    due=date.fromisoformat(entry["dueDate"]),
                    ransomware=entry["knownRansomwareCampaignUse"] == "Known",
                )
            )
        released = str(raw["dateReleased"])
    except (ValueError, KeyError, TypeError) as error:
        raise FeedError(f"KEV feed failed validation: {error}") from error
    items.sort(key=lambda v: (v.added, v.cve), reverse=True)
    return Catalogue(source, live, released, tuple(items))


def load_kev(fetch: Fetcher | None = https_get) -> Catalogue:
    """Try each live source, then fall back to the bundled snapshot (clearly marked)."""
    for url in KEV_SOURCES if fetch else ():
        try:
            return parse_kev(fetch(url), url, live=True)  # type: ignore[misc]
        except FeedError:
            continue
    body = (files("logwarden") / "data" / "kev_snapshot.json").read_bytes()
    return parse_kev(body, "bundled snapshot", live=False)


def load_epss(cves: Iterable[str], fetch: Fetcher = https_get) -> dict[str, float]:
    """Return exploit-probability scores. Missing scores are left out, never guessed."""
    wanted, scores = sorted(set(cves)), {}
    for start in range(0, len(wanted), 50):
        try:
            raw = json.loads(fetch(EPSS_API + ",".join(wanted[start : start + 50])))
            for row in raw["data"]:
                score = float(row["epss"])
                if row["cve"] in wanted and 0 <= score <= 1:
                    scores[row["cve"]] = score
        except (FeedError, ValueError, KeyError, TypeError):
            continue
    return scores


def load_inventory(text: str | None = None) -> list[dict[str, Any]]:
    if text is None:
        text = (files("logwarden") / "data" / "inventory.json").read_text("utf-8")
    inventory: list[dict[str, Any]] = json.loads(text)
    return inventory


def _words(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", text.lower()))


def match_exposures(
    catalogue: Catalogue, inventory: list[dict[str, Any]], epss: dict[str, float] | None = None
) -> list[Exposure]:
    """Match by vendor and product. A match means "check this version", not "vulnerable"."""
    scores, found = epss or {}, []
    for asset in inventory:
        vendor, product = _words(asset["vendor"]), _words(asset["product"])
        for vuln in catalogue.vulnerabilities:
            if not (vendor <= _words(vuln.vendor) and product <= _words(vuln.product)):
                continue
            score = scores.get(vuln.cve)
            priority = (
                40
                + 25 * bool(asset["internet_facing"])
                + 15 * bool(asset["critical"])
                + 10 * vuln.ransomware
                + round(10 * (score or 0))
            )
            patch_by = min(vuln.due, vuln.added + timedelta(days=14))
            found.append(Exposure(asset["asset"], vuln, score, priority, patch_by))
    found.sort(key=lambda e: (e.vulnerability.added, e.priority), reverse=True)
    return found
