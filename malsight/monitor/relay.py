"""
MalSight :: relay of the analysis VM's file changes to the Monitor.

The analysis VM has no network adapter, so no sensor inside it can stream to
the server while a sample runs. Every VM run already watches the guest's file
lab (baseline scan, decoys, scan after the run; :mod:`malsight.dynamic.guest_fim`).
This module hands those changes, with the sample's command lines from Sysmon,
to the Monitor as the sensor ``win10-sandbox`` once the run is over.

They go through the same path as a live sensor's batch: stored as events,
scored by the ransomware engine, FIM-location and ransomware alerts raised.
One difference: each run gets a fresh detector that judges by the events' own
times (file modification times in the guest), so time to detect and files
lost describe the run itself, not the minutes it took to collect them.
"""
from __future__ import annotations

from sqlalchemy.orm import Session

from malsight.config import settings
from malsight.core.logging_conf import get_logger
from malsight.monitor.ransomware import RansomwareDetector
from malsight.monitor.service import RELAY_VERSION, get_service

log = get_logger("malsight.monitor.relay")

SENSOR_ID = "win10-sandbox"


def relay_vm_run(session: Session, payload: dict, *, sample_id: str, run_id: str) -> dict:
    """Register the VM as a sensor and replay one run's changes into the Monitor."""
    service = get_service()
    service.register(session, {
        "sensor_id": SENSOR_ID,
        "hostname": "analysis VM ({0})".format(sample_id),
        "platform": "Windows 10 x64, VMware, no network",
        "roots": ["C:/Users (file lab with decoys), Startup, scheduled tasks"],
        "baseline_files": int(payload.get("baseline_files") or 0),
        "decoys": int(payload.get("decoys") or 0),
        "baseline_digest": str(payload.get("baseline_digest") or ""),
        # Every run starts from the clean snapshot with a fresh baseline: a new
        # digest each time is expected, not tampering.
        "rebaseline": True,
        "version": RELAY_VERSION,
    })
    detector = RansomwareDetector(window=settings.MONITOR_WINDOW_SECONDS,
                                  threshold=settings.MONITOR_ALERT_THRESHOLD)  # event times
    events = list(payload.get("events") or [])
    result = service.ingest(session, SENSOR_ID, events, detector=detector)
    log.info("VM run relayed to the Monitor", extra={
        "run": run_id, "sample": sample_id, "events": result.get("stored"),
        "alerts": result.get("alerts")})
    return result
