"""
MalSight :: alert export for Wazuh.

MalSight detects and explains; a SIEM collects alerts from every product in
one place. This writes each finished verdict and each engine detection as one
line of JSON to a log file that a Wazuh agent on this computer reads
(``integrations/wazuh/``: the agent's configuration and the rules that rank
the events). Any SIEM that reads JSON logs can use the same file.

Off unless MALSIGHT_WAZUH_EXPORT=1. Nothing is sent over the network from
here, no sample content or file bytes are written, and a failure is logged and
never affects an analysis. Indicators recovered from strings are left out:
they need an analyst's review before another product acts on them.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import threading
from pathlib import Path

from malsight.config import settings
from malsight.core.logging_conf import get_logger

log = get_logger("malsight.wazuh")
_LOCK = threading.Lock()
MAX_LOG_BYTES = 20 * 1024 * 1024
SCHEMA = 1


def _text(value, limit: int = 300) -> str:
    """One printable line: names and commands in here come from malware."""
    return "".join(ch if ch.isprintable() else " " for ch in str(value or ""))[:limit]


def _when(value) -> str:
    value = value or dt.datetime.now(dt.timezone.utc)
    if value.tzinfo is None:                                   # SQLite stores UTC without a zone
        value = value.replace(tzinfo=dt.timezone.utc)
    return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000"


def _event(kind: str, when, **fields) -> dict:
    kept = {k: v for k, v in fields.items() if v not in (None, "", [])}
    return {"timestamp": _when(when), "integration": "malsight",
            "malsight": {"schema": SCHEMA, "kind": kind, **kept}}


def verdict_event(run, sample) -> dict:
    techniques = sorted({m.full_id for m in run.attack_mappings})
    return _event(
        "verdict", run.completed_at, run_id=run.run_id, sample_id=sample.sample_id,
        file=_text(sample.safe_filename), sha256=sample.sha256, verdict=run.verdict,
        severity=run.severity, threat_score=round(float(run.threat_score or 0), 1),
        family=_text(run.malware_family, 96), ran_in_vm=bool(run.dynamic_performed),
        techniques=techniques[:30])


def detection_event(row: dict, sha256: str) -> dict:
    return _event(
        "detection", row["when"], run_id=row["run_id"], sample_id=row["sample_id"],
        file=_text(row["file"]), sha256=sha256, severity=row["severity"],
        findings=", ".join(row["findings"]) or ", ".join(r["name"] for r in row["rules"]),
        rules=[r["id"] for r in row["rules"]], techniques=row["techniques"],
        time_to_detect_s=row["time_to_detect"], files_lost_before_alert=row["files_lost"],
        family=_text(row["family"], 96), verdict=row["verdict"])


def monitor_event(alert, sensor) -> dict:
    return _event(
        "monitor_alert", alert.detected_at, alert_id=alert.alert_id, engine=alert.engine,
        severity=alert.severity, title=_text(alert.title, 255), summary=_text(alert.summary, 600),
        host=_text(sensor.hostname or sensor.sensor_id, 120),
        techniques=[a.get("technique_id") for a in alert.attack or [] if a.get("technique_id")])


def write(events: list[dict]) -> int:
    """Append events to the log. Returns how many were written."""
    if not events:
        return 0
    path = Path(settings.WAZUH_LOG)
    lines = "".join(json.dumps(e, ensure_ascii=True, separators=(",", ":")) + "\n" for e in events)
    with _LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and path.stat().st_size + len(lines) > MAX_LOG_BYTES:
            os.replace(path, path.with_suffix(path.suffix + ".1"))
        # Group-readable, so the Wazuh agent's user can be given access.
        with open(os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640), "a",
                  encoding="utf-8") as handle:
            handle.write(lines)
    return len(events)


def run_events(session, run_id: str) -> list[dict]:
    """Everything a finished run has to tell a SIEM."""
    from malsight.db import repository as repo
    from malsight.web.library import detections

    run = repo.get_run(session, run_id)
    if run is None or run.status != "completed":
        return []
    events = [verdict_event(run, run.sample)]
    events += [detection_event(row, run.sample.sha256) for row in detections(session, run_id=run_id)]
    return events


def export_run(session, run_id: str) -> None:
    """Called after a run is saved. Never raises."""
    if not settings.WAZUH_EXPORT:
        return
    try:
        write(run_events(session, run_id))
    except Exception:  # noqa: BLE001 - an export must never spoil an analysis
        log.exception("Could not write the Wazuh log", extra={"run_id": run_id})


def queue_alert(session, alert, sensor) -> None:
    """Hold a folder-monitor alert until its transaction is saved."""
    if settings.WAZUH_EXPORT:
        session.info.setdefault("wazuh", []).append(monitor_event(alert, sensor))


def flush_alerts(session) -> None:
    events = session.info.pop("wazuh", [])
    try:
        write(events)
    except Exception:  # noqa: BLE001
        log.exception("Could not write the Wazuh log")
