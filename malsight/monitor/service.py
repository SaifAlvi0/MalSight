"""
MalSight :: monitoring service (server side of Mode B).

Receives what sensors send, and turns it into SOC work:

1. **Events** are normalised (ECS-style), stored append-only and fed to the
   sensor's :class:`RansomwareDetector`.
2. **Alerts** are raised by MalSight's own engines: the ransomware score
   crossing its threshold, a change in a persistence location (FIM), or a
   sensor presenting a baseline the server never approved.
3. **Hand-off**: an executable or script that appears in a monitored folder
   is sealed into the vault and investigated by the agent, and the run is
   linked to the open alert. *The monitor detects, the agent explains.*
"""
from __future__ import annotations

import datetime as dt
import threading
import time
from pathlib import PurePosixPath

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from malsight.config import settings
from malsight.core.ids import generate_alert_id
from malsight.core.logging_conf import get_logger
from malsight.db import repository as repo
from malsight.db.models import MonitorAlert, MonitorEvent, MonitorSensor
from malsight.integrations import wazuh
from malsight.monitor.fim import FimEvent
from malsight.monitor.ransomware import RansomwareDetector, severity

log = get_logger("malsight.monitor")

RANSOMWARE_ATTACK = {"technique_id": "T1486", "technique": "Data Encrypted for Impact",
                     "why": "files encrypted in place"}
RECOVERY_ATTACK = {"technique_id": "T1490", "technique": "Inhibit System Recovery",
                   "why": "shadow copies or backups deleted"}
DECOY_ATTACK = {"technique_id": "T1485", "technique": "Data Destruction",
                "why": "a decoy file was destroyed or altered"}
TAMPER_ATTACK = {"technique_id": "T1562.001", "technique": "Impair Defenses: Disable or Modify Tools",
                 "why": "the integrity baseline was replaced"}
# How long a persistence-location alert suppresses repeats for the same path.
FIM_ALERT_COOLDOWN = dt.timedelta(minutes=10)
DROP_MERGE_WINDOW = dt.timedelta(minutes=2)
DROP_ATTACK = {"technique_id": "T1105", "technique": "Ingress Tool Transfer",
               "why": "a program was written into a monitored folder"}


def _utc(ts: float) -> dt.datetime:
    return dt.datetime.fromtimestamp(float(ts), tz=dt.timezone.utc)


RELAY_VERSION = "vm-relay"


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def ecs_document(event: FimEvent, sensor: MonitorSensor) -> dict:
    """The event in an Elastic Common Schema shape, as a SIEM would store it."""
    after, before = event.after, event.before
    current = after or before
    pure = PurePosixPath(event.path)
    doc = {
        "@timestamp": _utc(event.timestamp).isoformat(),
        "event": {"kind": "event", "category": ["file"], "action": event.action,
                  "type": ["creation" if event.action == "created" else
                           "deletion" if event.action == "deleted" else "change"],
                  "module": "malsight-fim", "dataset": "malsight.fim"},
        "host": {"name": sensor.hostname, "os": {"platform": sensor.platform}},
        "file": {"path": event.path, "name": pure.name, "extension": pure.suffix.lstrip("."),
                 "size": current.size if current else None,
                 "hash": {"sha256": current.sha256 if current else None},
                 "mtime": current.mtime if current else None},
        "malsight": {"sensor_id": sensor.sensor_id, "decoy": event.decoy,
                     "changed": event.changed,
                     "entropy": {"before": before.entropy if before else None,
                                 "after": after.entropy if after else None,
                                 "head_after": after.head_entropy if after else None},
                     "real_type": {"before": before.real_type if before else None,
                                   "after": after.real_type if after else None}},
    }
    if event.old_path:
        doc["file"]["x_old_path"] = event.old_path
    if event.attack:
        doc["threat"] = {"framework": "MITRE ATT&CK",
                         "technique": [{"id": a["technique_id"], "name": a["technique"]}
                                       for a in event.attack]}
    return doc


class MonitorService:
    """One detector per sensor, held in memory; everything else in the database."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._detectors: dict[str, RansomwareDetector] = {}
        self._open_alert: dict[str, tuple[int, object]] = {}   # sensor -> (alert pk, incident)

    def detector(self, sensor_id: str) -> RansomwareDetector:
        with self._lock:
            if sensor_id not in self._detectors:
                self._detectors[sensor_id] = RansomwareDetector(
                    window=settings.MONITOR_WINDOW_SECONDS,
                    threshold=settings.MONITOR_ALERT_THRESHOLD, clock=time.time)
            return self._detectors[sensor_id]

    # ------------------------------------------------------------------
    def register(self, session: Session, payload: dict, *, source_ip: str | None = None) -> dict:
        """A sensor (re)starts and presents its baseline."""
        sensor_id = str(payload.get("sensor_id", ""))[:64]
        if not sensor_id:
            raise ValueError("sensor_id is required")
        digest = str(payload.get("baseline_digest", ""))[:64]
        rebaseline = bool(payload.get("rebaseline"))
        sensor = session.execute(select(MonitorSensor).where(
            MonitorSensor.sensor_id == sensor_id)).scalar_one_or_none()
        tampered = False
        if sensor is None:
            sensor = MonitorSensor(sensor_id=sensor_id)
            session.add(sensor)
        elif sensor.baseline_digest and digest != sensor.baseline_digest and not rebaseline:
            tampered = True
        sensor.hostname = str(payload.get("hostname", ""))[:255]
        sensor.platform = str(payload.get("platform", ""))[:64]
        sensor.roots = [str(r)[:1024] for r in (payload.get("roots") or [])][:16]
        sensor.baseline_files = int(payload.get("baseline_files") or 0)
        sensor.decoys = int(payload.get("decoys") or 0)
        sensor.last_seen = _now()
        sensor.status = "online"
        previous = sensor.baseline_digest
        sensor.baseline_digest = digest
        sensor.detail = {"version": payload.get("version"), "rescan_s": payload.get("rescan_s"),
                         "web_roots": payload.get("web_roots") or []}
        session.flush()
        repo.audit(session, action="sensor.register", actor="sensor:" + sensor_id,
                   target_type="sensor", target_id=sensor_id, source_ip=source_ip,
                   control="FIM", detail={"baseline": digest[:16], "files": sensor.baseline_files,
                                          "decoys": sensor.decoys, "rebaseline": rebaseline})
        alert = None
        if tampered:
            alert = self._new_alert(
                session, sensor, engine="baseline", severity_="high", score=1.0,
                title="Integrity baseline replaced without approval on {0}".format(
                    sensor.hostname or sensor_id),
                summary=("The sensor presented baseline {0}, but the server holds {1}. "
                         "Someone rebuilt or edited the baseline outside the approved "
                         "procedure (python main.py sensor --rebaseline), which is how an "
                         "intruder would hide changed files.").format(digest[:16], previous[:16]),
                attack=[TAMPER_ATTACK], signals={}, incident={})
        return {"sensor_id": sensor_id, "accepted": True,
                "alert_id": alert.alert_id if alert else None}

    # ------------------------------------------------------------------
    def ingest(self, session: Session, sensor_id: str, events: list[dict],
               detector: RansomwareDetector | None = None) -> dict:
        """Store a batch and score it. ``detector`` replaces the sensor's live
        one for a replay (the VM relay), which judges by event times."""
        sensor = self._sensor(session, sensor_id)
        sensor.last_seen = _now()
        sensor.status = "online"        # an empty batch is the sensor's heartbeat
        detector = detector or self.detector(sensor_id)
        alerts, stored = [], 0
        with self._lock:
            for item in events[:5000]:
                kind = item.get("kind", "file")
                if kind == "command":
                    text = str(item.get("command", ""))[:8192]
                    ts = float(item.get("timestamp") or _now().timestamp())
                    update = detector.observe_command(text, ts, source=str(item.get("source", "")))
                    row = MonitorEvent(sensor_pk=sensor.id, event_time=_utc(ts),
                                       category="process", action=str(item.get("action", "command"))[:24],
                                       path=str(item.get("path", ""))[:4096], score=update.score,
                                       raw={"command": text[:2048], "source": item.get("source")})
                else:
                    event = FimEvent.from_dict(item["fim"])
                    update = detector.observe(event)
                    current = event.after or event.before
                    row = MonitorEvent(
                        sensor_pk=sensor.id, event_time=_utc(event.timestamp), category="file",
                        action=event.action, path=event.path[:4096], old_path=event.old_path,
                        sha256=current.sha256 if current else None,
                        real_type=current.real_type if current else None,
                        entropy_before=event.before.entropy if event.before else None,
                        entropy_after=event.after.entropy if event.after else None,
                        decoy=event.decoy, attack=event.attack, score=update.score,
                        raw=ecs_document(event, sensor))
                    if event.attack and not event.decoy:
                        alert = self._fim_location_alert(session, sensor, event)
                        if alert:
                            alerts.append(alert.alert_id)
                session.add(row)
                stored += 1
                alert = self._track_incident(session, sensor, update)
                if alert is not None:
                    alerts.append(alert.alert_id)
                open_alert = self._open_alert.get(sensor_id)
                if open_alert is not None and update.incident is open_alert[1]:
                    row.alert_pk = open_alert[0]
            # Commit while still holding the lock: a hand-off arriving in a
            # parallel request must see an alert this batch has just opened.
            session.commit()
        return {"stored": stored, "alerts": alerts, "score": detector.score_of(
            detector.signals(_now().timestamp())) if events else 0.0}

    def _track_incident(self, session: Session, sensor: MonitorSensor, update):
        """Raise the ransomware alert once per incident, and keep it current."""
        sensor_id = sensor.sensor_id
        current = self._open_alert.get(sensor_id)
        if current is not None and current[1] is not update.incident:
            self._open_alert.pop(sensor_id, None)        # that incident is over
            current = None
        if update.new_alert and update.incident is not None:
            incident = update.incident
            attack = self._ransomware_attack(update.signals)
            alert = self._new_alert(
                session, sensor, engine="ransomware", severity_=severity(update.score),
                score=update.score,
                title="Ransomware behaviour on {0}".format(sensor.hostname or sensor_id),
                summary=self._ransomware_summary(update.signals, incident),
                attack=attack, signals=update.signals, incident=incident.to_dict(),
                first_event_at=_utc(incident.started), detected_at=_utc(incident.alerted_at))
            self._open_alert[sensor_id] = (alert.id, incident)
            self._absorb_drops(session, sensor, alert)
            # Events of this incident stored before the alert belong to it too.
            session.flush()
            session.query(MonitorEvent).filter(
                MonitorEvent.sensor_pk == sensor.id, MonitorEvent.alert_pk.is_(None),
                MonitorEvent.event_time >= _utc(incident.started)).update(
                {MonitorEvent.alert_pk: alert.id}, synchronize_session=False)
            return alert
        if current is not None and update.incident is not None:
            alert = session.get(MonitorAlert, current[0])
            if alert is not None:
                # Counters (files encrypted, peak) keep growing; the score and
                # its explanation only move up, so the alert shows its worst.
                alert.incident = update.incident.to_dict()
                # Techniques seen later in the incident (shadow copies deleted
                # after the first files were encrypted) are added, never lost.
                known = {a["technique_id"] for a in alert.attack or []}
                extra = [a for a in self._ransomware_attack(update.signals)
                         if a["technique_id"] not in known]
                if extra:
                    alert.attack = list(alert.attack or []) + extra
                if update.score >= alert.score:
                    alert.score = update.score
                    alert.severity = severity(update.score)
                    alert.signals = update.signals
                    alert.summary = self._ransomware_summary(update.signals, update.incident)
                alert.updated_at = _now()
        return None

    @staticmethod
    def _absorb_drops(session: Session, sensor: MonitorSensor, alert: MonitorAlert) -> None:
        """Programs dropped just before the encryption started are part of the
        same incident (the dropper usually arrives first): move their hand-offs
        onto the ransomware alert and close the separate drop alerts."""
        since = _now() - DROP_MERGE_WINDOW
        drops = session.execute(select(MonitorAlert).where(
            MonitorAlert.sensor_pk == sensor.id, MonitorAlert.engine == "fim",
            MonitorAlert.status == "open", MonitorAlert.created_at >= since,
            MonitorAlert.title.like("Executable or script dropped:%"))).scalars().all()
        if not drops:
            return
        handoffs = list(alert.handoffs or [])
        for drop in drops:
            handoffs.extend(drop.handoffs or [])
            drop.status = "closed"
            drop.summary = (drop.summary + " Merged into {0}: the file was dropped as part of "
                            "that ransomware incident.").format(alert.alert_id)
        alert.handoffs = handoffs
        known = {a["technique_id"] for a in alert.attack or []}
        if "T1105" not in known:
            alert.attack = list(alert.attack or []) + [DROP_ATTACK]

    @staticmethod
    def _ransomware_attack(signals: dict) -> list:
        attack = [RANSOMWARE_ATTACK]
        if "recovery_inhibition" in signals:
            attack.append(RECOVERY_ATTACK)
        if "decoy_touched" in signals:
            attack.append(DECOY_ATTACK)
        return attack

    @staticmethod
    def _ransomware_summary(signals: dict, incident) -> str:
        parts = [s["summary"] for s in sorted(signals.values(), key=lambda s: -s["value"])]
        ttd = incident.time_to_detect
        tail = ""
        if ttd is not None:
            tail = " Detected {0:.1f} s after the first suspicious change. By then at least " \
                   "{1} file(s) had been encrypted; a fast attack may have reached more.".format(ttd, incident.files_lost_before_alert)
        return "; ".join(parts) + "." + tail

    def _fim_location_alert(self, session: Session, sensor: MonitorSensor, event: FimEvent):
        recent = session.execute(select(MonitorAlert).where(
            MonitorAlert.sensor_pk == sensor.id, MonitorAlert.engine == "fim",
            MonitorAlert.created_at >= _now() - FIM_ALERT_COOLDOWN,
            MonitorAlert.title.like("%" + event.path[-120:]))).first()
        if recent:
            return None
        techniques = ", ".join("{0} {1}".format(a["technique_id"], a["technique"])
                               for a in event.attack)
        return self._new_alert(
            session, sensor, engine="fim", severity_="medium", score=0.5,
            title="Sensitive location {0}: {1}".format(event.action, event.path),
            summary="A file in a location attackers use for {0} was {1} ({2}).".format(
                event.attack[0]["why"], event.action, techniques),
            attack=event.attack, signals={}, incident={"path": event.path,
                                                      "action": event.action},
            first_event_at=_utc(event.timestamp), detected_at=_now())

    def _new_alert(self, session: Session, sensor: MonitorSensor, *, engine: str,
                   severity_: str, score: float, title: str, summary: str, attack: list,
                   signals: dict, incident: dict, first_event_at=None, detected_at=None):
        alert = MonitorAlert(
            alert_id=generate_alert_id(), sensor_pk=sensor.id, engine=engine,
            title=title[:255], severity=severity_, score=round(score, 3), attack=attack,
            signals=signals, incident=incident, summary=summary,
            first_event_at=first_event_at, detected_at=detected_at or _now(), updated_at=_now())
        session.add(alert)
        session.flush()
        repo.audit(session, action="monitor.alert", actor="engine:" + engine,
                   target_type="alert", target_id=alert.alert_id, control="DETECT",
                   detail={"severity": severity_, "score": round(score, 3),
                           "sensor": sensor.sensor_id, "title": title[:120]})
        log.warning("Monitoring alert", extra={"alert": alert.alert_id, "engine": engine,
                                               "severity": severity_, "score": round(score, 3)})
        if (sensor.detail or {}).get("version") != RELAY_VERSION:   # a VM run reports itself
            wazuh.queue_alert(session, alert, sensor)
        return alert

    # ------------------------------------------------------------------
    def handoff(self, session: Session, sensor_id: str, *, filename: str, data: bytes,
                path: str, source_ip: str | None = None) -> dict:
        """Seal a file a sensor found and start an agent investigation of it."""
        from malsight.agent.runner import get_runner
        from malsight.ingest.pipeline import ingest_sample

        sensor = self._sensor(session, sensor_id)
        result = ingest_sample(session, filename=filename, data=data,
                               submitted_by="sensor:" + sensor_id, source_ip=source_ip,
                               channel="monitor")
        session.flush()
        latest = repo.latest_run_for_sample(session, result.sample)
        if result.is_duplicate and latest is not None:
            run = latest
            queued = False
        else:
            run = repo.create_run(session, result.sample, config_snapshot=settings.describe())
            queued = True
        link = {"path": path[:1024], "filename": filename[:255],
                "sample_id": result.sample.sample_id, "run_id": run.run_id,
                "at": _now().isoformat()}
        with self._lock:
            open_alert = self._open_alert.get(sensor_id)
            alert = session.get(MonitorAlert, open_alert[0]) if open_alert else None
            self._attach_handoff(session, sensor, alert, link, path, source_ip, result, run)
            session.commit()
        if queued:
            get_runner().submit(result.sample.sample_id, run.run_id)
        return {**link, "alert_id": link["alert_id"], "queued": queued}

    def _attach_handoff(self, session, sensor, alert, link, path, source_ip, result, run):
        sensor_id = sensor.sensor_id
        if alert is None:
            alert = self._new_alert(
                session, sensor, engine="fim", severity_="medium", score=0.5,
                title="Executable or script dropped: {0}".format(path[-160:]),
                summary=("A program or script appeared in a monitored folder. It was sealed "
                         "into the vault and the agent is investigating it."),
                attack=[DROP_ATTACK],
                signals={}, incident={"path": path}, first_event_at=_now(), detected_at=_now())
        alert.handoffs = list(alert.handoffs or []) + [link]
        alert.updated_at = _now()
        repo.audit(session, action="monitor.handoff", actor="sensor:" + sensor_id,
                   target_type="run", target_id=run.run_id, source_ip=source_ip,
                   control="SC-1", detail={"path": path[:200], "sample": result.sample.sample_id,
                                           "alert": alert.alert_id})
        link["alert_id"] = alert.alert_id

    # ------------------------------------------------------------------
    @staticmethod
    def _sensor(session: Session, sensor_id: str) -> MonitorSensor:
        sensor = session.execute(select(MonitorSensor).where(
            MonitorSensor.sensor_id == sensor_id)).scalar_one_or_none()
        if sensor is None:
            raise LookupError("Unknown sensor {0!r}: it must register first".format(sensor_id))
        return sensor


_service: MonitorService | None = None


def get_service() -> MonitorService:
    global _service
    if _service is None:
        _service = MonitorService()
    return _service


# --------------------------------------------------------------------------
# Read side, for the pages and the API
# --------------------------------------------------------------------------
def _shown_sensor_pks(session: Session) -> list[int] | None:
    """Sensors the Monitor pages show: all, or only the analysis VM
    (MALSIGHT_MONITOR_VM_ONLY). Nothing is deleted; others are only hidden."""
    if not settings.MONITOR_VM_ONLY:
        return None
    from malsight.monitor.relay import SENSOR_ID
    return list(session.execute(select(MonitorSensor.id).where(
        MonitorSensor.sensor_id == SENSOR_ID)).scalars())


def overview(session: Session) -> dict:
    shown = _shown_sensor_pks(session)
    query = select(MonitorSensor).order_by(MonitorSensor.last_seen.desc())
    if shown is not None:
        query = query.where(MonitorSensor.id.in_(shown))
    sensors = session.execute(query).scalars().all()
    now = _now()
    for sensor in sensors:
        seen = sensor.last_seen
        if seen is not None and seen.tzinfo is None:      # SQLite stores naive UTC
            seen = seen.replace(tzinfo=dt.timezone.utc)
        if (sensor.detail or {}).get("version") == RELAY_VERSION:
            sensor.status = "vm relay"     # reports after each VM run, not continuously
        elif seen and now - seen > dt.timedelta(minutes=2):
            sensor.status = "offline"
    count_alerts = select(MonitorAlert.status, func.count(MonitorAlert.id))
    count_severity = (select(MonitorAlert.severity, func.count(MonitorAlert.id))
                      .where(MonitorAlert.status != "closed"))
    count_events = select(func.count(MonitorEvent.id))
    if shown is not None:
        count_alerts = count_alerts.where(MonitorAlert.sensor_pk.in_(shown))
        count_severity = count_severity.where(MonitorAlert.sensor_pk.in_(shown))
        count_events = count_events.where(MonitorEvent.sensor_pk.in_(shown))
    counts = dict(session.execute(count_alerts.group_by(MonitorAlert.status)).all())
    by_severity = dict(session.execute(count_severity.group_by(MonitorAlert.severity)).all())
    events_total = session.execute(count_events).scalar_one()
    return {"sensors": sensors, "alert_counts": counts, "open_by_severity": by_severity,
            "events_total": events_total}


def list_alerts(session: Session, *, status: str = "", limit: int = 50) -> list[MonitorAlert]:
    query = select(MonitorAlert).order_by(MonitorAlert.created_at.desc()).limit(limit)
    if status:
        query = query.where(MonitorAlert.status == status)
    shown = _shown_sensor_pks(session)
    if shown is not None:
        query = query.where(MonitorAlert.sensor_pk.in_(shown))
    return list(session.execute(query).scalars())


def recent_events(session: Session, *, limit: int = 100, alert_pk: int | None = None,
                  sensor_pk: int | None = None) -> list[MonitorEvent]:
    query = select(MonitorEvent).order_by(MonitorEvent.event_time.desc(),
                                          MonitorEvent.id.desc()).limit(limit)
    if alert_pk is not None:
        query = query.where(MonitorEvent.alert_pk == alert_pk)
    if sensor_pk is not None:
        query = query.where(MonitorEvent.sensor_pk == sensor_pk)
    shown = _shown_sensor_pks(session) if alert_pk is None else None
    if shown is not None:
        query = query.where(MonitorEvent.sensor_pk.in_(shown))
    return list(session.execute(query).scalars())


def get_alert(session: Session, alert_id: str) -> MonitorAlert | None:
    return session.execute(select(MonitorAlert).where(
        MonitorAlert.alert_id == alert_id)).scalar_one_or_none()
