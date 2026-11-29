"""
MalSight :: VirusTotal comparison.

Looks up a sample's SHA-256 on VirusTotal so an analyst can set the antivirus
engines' votes beside MalSight's own evidence. Three rules:

* Only the hash leaves this machine - never the file, its name or anything
  MalSight found in it.
* It runs only when an analyst asks, and only with the analyst's own API key
  (``MALSIGHT_VT_API_KEY``); every lookup is written to the audit log.
* The result is a comparison, not evidence: it is stored on its own and never
  changes MalSight's verdict.
"""
from __future__ import annotations

import datetime as dt

from malsight.config import settings
from malsight.core.logging_conf import get_logger

log = get_logger("malsight.intel.virustotal")

API = "https://www.virustotal.com/api/v3/files/{0}"
PERMALINK = "https://www.virustotal.com/gui/file/{0}"

# Engines that answered "this file type is not for me" or failed are not
# votes either way, so they are left out of the "x of y" count.
_ABSTAINED = ("type-unsupported", "timeout", "failure", "confirmed-timeout")


class LookupResult(dict):
    """``status`` is found, not_found or error; ``summary`` and ``detections``
    are filled when found; ``error`` explains anything else in plain words."""


def configured() -> bool:
    return bool(settings.VT_API_KEY.strip())


def lookup(sha256: str, *, api_key: str | None = None, client=None) -> LookupResult:
    """Look one SHA-256 up. Never raises: every failure becomes a message."""
    sha256 = (sha256 or "").strip().lower()
    if len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256):
        return LookupResult(status="error", summary={}, detections=[],
                            error="Not a SHA-256 hash.")
    key = (api_key if api_key is not None else settings.VT_API_KEY).strip()
    if not key:
        return LookupResult(status="error", summary={}, detections=[],
                            error="No VirusTotal API key is configured (MALSIGHT_VT_API_KEY).")

    import httpx

    own_client = client is None
    client = client or httpx.Client(timeout=settings.VT_TIMEOUT)
    try:
        response = client.get(API.format(sha256), headers={"x-apikey": key,
                                                           "accept": "application/json"})
    except httpx.HTTPError as exc:
        log.warning("VirusTotal lookup failed", extra={"error": type(exc).__name__})
        return LookupResult(status="error", summary={}, detections=[],
                            error="Could not reach VirusTotal ({0}). Check the internet "
                                  "connection and try again.".format(type(exc).__name__))
    finally:
        if own_client:
            client.close()

    if response.status_code == 404:
        return LookupResult(status="not_found", summary={"permalink": PERMALINK.format(sha256)},
                            detections=[], error=None)
    if response.status_code in (401, 403):
        return LookupResult(status="error", summary={}, detections=[],
                            error="VirusTotal refused the API key. Check MALSIGHT_VT_API_KEY.")
    if response.status_code == 429:
        return LookupResult(status="error", summary={}, detections=[],
                            error="VirusTotal's rate limit was reached (the free key allows "
                                  "4 lookups a minute and 500 a day). Try again in a minute.")
    if response.status_code != 200:
        return LookupResult(status="error", summary={}, detections=[],
                            error="VirusTotal answered HTTP {0}.".format(response.status_code))
    try:
        attributes = response.json()["data"]["attributes"]
    except (ValueError, KeyError, TypeError):
        return LookupResult(status="error", summary={}, detections=[],
                            error="VirusTotal's answer could not be read.")
    summary, detections = parse(sha256, attributes)
    return LookupResult(status="found", summary=summary, detections=detections, error=None)


def parse(sha256: str, attributes: dict) -> tuple:
    """The parts of a VirusTotal file report worth comparing."""
    stats = attributes.get("last_analysis_stats") or {}
    results = attributes.get("last_analysis_results") or {}
    detections, abstained = [], 0
    for engine, verdict in sorted(results.items(), key=lambda kv: kv[0].lower()):
        category = (verdict or {}).get("category", "")
        if category in ("malicious", "suspicious"):
            detections.append({"engine": engine, "category": category,
                               "result": (verdict or {}).get("result") or category})
        elif category in _ABSTAINED:
            abstained += 1
    flagged = int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))
    voted = sum(int(stats.get(k, 0)) for k in ("malicious", "suspicious", "undetected", "harmless"))

    popular = attributes.get("popular_threat_classification") or {}
    summary = {
        "flagged": flagged,
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "engines": voted,
        "abstained": abstained,
        "label": popular.get("suggested_threat_label"),
        "categories": [c.get("value") for c in popular.get("popular_threat_category") or []
                       if c.get("value")][:4],
        "families": [c.get("value") for c in popular.get("popular_threat_name") or []
                     if c.get("value")][:4],
        "tags": [str(t) for t in (attributes.get("tags") or [])][:12],
        "type": attributes.get("type_description"),
        "first_seen": _date(attributes.get("first_submission_date")),
        "last_analysed": _date(attributes.get("last_analysis_date")),
        "permalink": PERMALINK.format(sha256),
    }
    return summary, detections


def _date(epoch) -> str | None:
    try:
        return dt.datetime.fromtimestamp(int(epoch), dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def comparison(summary: dict, verdict: str) -> str:
    """One sentence on whether the engines and MalSight agree."""
    flagged, engines = summary.get("flagged", 0), summary.get("engines", 0)
    engines_say = "flag it" if flagged else "flag nothing"
    if verdict in ("malicious", "suspicious") and flagged:
        return ("Agreement: {0} of {1} engines flag it, and MalSight independently calls it "
                "{2}.").format(flagged, engines, verdict)
    if verdict == "benign" and not flagged:
        return "Agreement: no engine flags it, and MalSight calls it benign."
    if verdict in ("malicious", "suspicious"):
        return ("MalSight calls it {0} while no engine has a signature for it yet: "
                "a new or rare file, or a MalSight false alarm. The evidence tab shows "
                "which.").format(verdict)
    return ("Disagreement: {0} of {1} engines {2}, but MalSight calls it {3}. Review the "
            "evidence before trusting either.").format(flagged, engines, engines_say, verdict)
