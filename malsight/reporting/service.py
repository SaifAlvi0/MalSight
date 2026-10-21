"""
MalSight :: Component 14 - report generation service.

Thin layer tying the payload builder, the renderers and the database together.
Reports are written under ``data/reports`` - outside the web document root
(SC-3) - and served only through an authenticated route that looks the record
up by its report id, never by a client-supplied path.
"""
from __future__ import annotations

from pathlib import Path

from sqlalchemy.orm import Session

from malsight.config import settings
from malsight.core.exceptions import AnalysisNotFoundError, PathTraversalError
from malsight.core.logging_conf import get_logger
from malsight.db import repository as repo
from malsight.reporting.builder import build_payload
from malsight.reporting.renderers import available_formats, render, write_report

log = get_logger("malsight.reporting.service")

CONTENT_TYPES = {
    "json": "application/json",
    "html": "text/html; charset=utf-8",
    "pdf": "application/pdf",
}


def generate(session: Session, run_id: str, fmt: str = "html", *,
             tier: str = "full", actor: str = "analyst"):
    """Render a report for a completed run and record it."""
    if fmt not in available_formats():
        raise ValueError(
            "Unsupported or unavailable format '{0}'. Available: {1}".format(
                fmt, ", ".join(available_formats()))
        )

    run = repo.get_run_full(session, run_id)
    if run is None:
        raise AnalysisNotFoundError("No analysis run with id {0}".format(run_id))

    payload = build_payload(run, tier=tier)
    written = write_report(payload, fmt, run.sample.sample_id, run.run_id)

    report = repo.create_report(
        session, run, run.sample, fmt=fmt, path=written["path"],
        title="{0} - {1} ({2})".format(run.sample.sample_id,
                                       run.sample.safe_filename, run.verdict),
        size=written["size"], sha256=written["sha256"],
        report_type=tier, generated_by=actor,
    )
    repo.audit(session, action="report.generate", actor=actor,
               target_type="run", target_id=run.run_id,
               detail={"format": fmt, "tier": tier, "report_id": report.report_id,
                       "bytes": written["size"]})
    session.commit()
    return report


def render_inline(session: Session, run_id: str, fmt: str = "html",
                  tier: str = "full") -> bytes:
    """Render without persisting - used for the in-browser preview."""
    run = repo.get_run_full(session, run_id)
    if run is None:
        raise AnalysisNotFoundError("No analysis run with id {0}".format(run_id))
    return render(build_payload(run, tier=tier), fmt)


def read_report(session: Session, report_id: str) -> tuple:
    """Return ``(bytes, content_type, download_name)`` for a stored report.

    The path is taken from the database row, never from the request, and is
    re-validated against the report directory before being read - so even a
    corrupted row cannot be used to read an arbitrary file.
    """
    report = repo.get_report(session, report_id)
    if report is None:
        raise AnalysisNotFoundError("No report with id {0}".format(report_id))

    path = Path(report.path).resolve()
    root = settings.REPORT_DIR.resolve()
    if root not in path.parents:
        raise PathTraversalError(
            "Stored report path escapes the report directory: {0}".format(path)
        )
    if not path.is_file():
        raise AnalysisNotFoundError(
            "Report {0} is recorded but its file is missing".format(report_id)
        )

    download_name = "{0}_{1}{2}".format(
        report.sample.sample_id, report.run.run_id, path.suffix)
    return path.read_bytes(), CONTENT_TYPES.get(report.fmt, "application/octet-stream"), \
        download_name
