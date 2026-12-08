"""MalSight :: identifier generation.

Sample identifiers follow the ``MS-YYYY-XXXXX`` convention required by the
architecture.  ``XXXXX`` is drawn from a Crockford-style base32 alphabet
(digits plus uppercase letters, minus I/L/O/U) using :mod:`secrets`, giving
28^5 == 17.2 million values per year with no ambiguous glyphs - important for
identifiers that get read aloud in a SOC handover or typed from a PDF report.
"""
from __future__ import annotations

import datetime as _dt
import re
import secrets
import uuid

# Crockford base32 minus the glyphs that are misread on a console/printout.
_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_SAMPLE_ID_RE = re.compile(r"^MS-(\d{4})-([0-9A-HJKMNP-TV-Z]{5})$")
_SUFFIX_LENGTH = 5


def generate_sample_id(year: int | None = None) -> str:
    """Return a fresh ``MS-YYYY-XXXXX`` sample identifier.

    Uniqueness is additionally enforced by a UNIQUE constraint on the samples
    table; the ingest pipeline retries on collision.
    """
    year = year or _dt.datetime.now(_dt.timezone.utc).year
    suffix = "".join(secrets.choice(_ALPHABET) for _ in range(_SUFFIX_LENGTH))
    return "MS-{0:04d}-{1}".format(year, suffix)


def is_valid_sample_id(value: str) -> bool:
    """Validate a user-supplied sample id before it reaches the database.

    Cheap, total, and injection-proof: every id that reaches a query or a file
    path is first passed through here.
    """
    return bool(value) and _SAMPLE_ID_RE.match(value) is not None


def generate_run_id() -> str:
    """Analysis-run identifier, e.g. ``RUN-3f9c2a81b4d6``."""
    return "RUN-" + uuid.uuid4().hex[:12]


def generate_evidence_id() -> str:
    return "EV-" + uuid.uuid4().hex[:10]


def generate_report_id() -> str:
    return "RPT-" + uuid.uuid4().hex[:10]


def short_uid(prefix: str = "", length: int = 8) -> str:
    token = uuid.uuid4().hex[:length]
    return "{0}{1}".format(prefix, token) if prefix else token


def generate_alert_id(year: int | None = None) -> str:
    """Monitoring alert identifier, e.g. ``AL-2026-7KQ2M``."""
    year = year or _dt.datetime.now(_dt.timezone.utc).year
    suffix = "".join(secrets.choice(_ALPHABET) for _ in range(_SUFFIX_LENGTH))
    return "AL-{0:04d}-{1}".format(year, suffix)


_ALERT_ID_RE = re.compile(r"^AL-(\d{4})-([0-9A-HJKMNP-TV-Z]{5})$")


def is_valid_alert_id(value: str) -> bool:
    return bool(value) and _ALERT_ID_RE.match(value) is not None
