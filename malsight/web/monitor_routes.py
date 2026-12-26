"""
MalSight :: monitoring console and sensor API (Mode B).

Pages
    /monitor            sensors, open alerts, the live event timeline
    /alert/{id}         one alert: score breakdown, ATT&CK, the incident's
                        files, metrics (time to detect, files lost) and the
                        agent investigations it handed off

Sensor API (token in ``X-MalSight-Sensor-Token``; refused while
``MALSIGHT_SENSOR_TOKEN`` is unset)
    POST /api/monitor/register   baseline digest and sensor details
    POST /api/monitor/events     a batch of FIM / command events
    POST /api/monitor/handoff    a dropped program or script, for the agent

Read API
    GET  /api/monitor/summary, /api/monitor/alerts, /api/monitor/events,
         /api/alert/{id}
"""
from __future__ import annotations

import base64
import binascii
import hmac
import json
import re

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from malsight.integrations import wazuh
from malsight.config import settings
from malsight.core.ids import is_valid_alert_id
from malsight.db import repository as repo
from malsight.db.base import SessionLocal, get_session
from malsight.monitor import service as monitor

MAX_EVENTS_BODY = 8 * 1024 * 1024
ALERT_STATUSES = ("open", "investigating", "contained", "false-positive", "closed")
_SENSOR_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _alert_dict(alert, *, full: bool = False) -> dict:
    data = {
        "alert_id": alert.alert_id, "engine": alert.engine, "title": alert.title,
        "severity": alert.severity, "score": alert.score, "status": alert.status,
        "sensor": alert.sensor.sensor_id if alert.sensor else None,
        "attack": alert.attack, "summary": alert.summary,
        "first_event_at": alert.first_event_at.isoformat() if alert.first_event_at else None,
        "detected_at": alert.detected_at.isoformat() if alert.detected_at else None,
        "handoffs": alert.handoffs,
    }
    if full:
        data.update(signals=alert.signals, incident=alert.incident)
    return data


def _event_dict(event) -> dict:
    return {
        "time": event.event_time.isoformat() if event.event_time else None,
        "category": event.category, "action": event.action, "path": event.path,
        "old_path": event.old_path, "sha256": event.sha256, "real_type": event.real_type,
        "entropy_before": event.entropy_before, "entropy_after": event.entropy_after,
        "decoy": event.decoy, "attack": event.attack, "score": event.score,
        "alert": event.alert_pk,
    }


def register_routes(app: FastAPI, templates, *, actor, client_ip) -> None:

    # ------------------------------------------------------------------
    # Sensor authentication
    # ------------------------------------------------------------------
    def _authorise(request: Request) -> None:
        expected = settings.SENSOR_TOKEN
        if not expected:
            raise HTTPException(503, "Monitoring is disabled: set MALSIGHT_SENSOR_TOKEN on the server")
        given = request.headers.get("x-malsight-sensor-token", "")
        if not hmac.compare_digest(given.encode("utf-8"), expected.encode("utf-8")):
            raise HTTPException(401, "Invalid sensor token")

    async def _json_body(request: Request, limit: int) -> dict:
        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > limit:
            raise HTTPException(413, "Request too large")
        body = await request.body()
        if len(body) > limit:
            raise HTTPException(413, "Request too large")
        try:
            payload = json.loads(body or b"{}")
        except ValueError:
            raise HTTPException(400, "Body is not JSON") from None
        if not isinstance(payload, dict):
            raise HTTPException(400, "Body must be a JSON object")
        return payload

    def _sensor_id(payload: dict) -> str:
        sensor_id = str(payload.get("sensor_id", ""))
        if not _SENSOR_ID_RE.match(sensor_id):
            raise HTTPException(400, "Invalid sensor_id")
        return sensor_id

    def _in_session(work):
        with SessionLocal() as session:
            try:
                result = work(session)
                session.commit()
                wazuh.flush_alerts(session)
                return result
            except LookupError as exc:
                session.rollback()
                raise HTTPException(404, str(exc)) from exc
            except (ValueError, KeyError, TypeError) as exc:
                session.rollback()
                raise HTTPException(422, "Malformed event: {0}".format(exc)) from exc
            except Exception:
                session.rollback()
                raise

    # ------------------------------------------------------------------
    # Sensor API
    # ------------------------------------------------------------------
    @app.post("/api/monitor/register")
    async def api_monitor_register(request: Request):
        _authorise(request)
        payload = await _json_body(request, 256 * 1024)
        _sensor_id(payload)
        ip = client_ip(request)
        result = await run_in_threadpool(
            _in_session, lambda s: monitor.get_service().register(s, payload, source_ip=ip))
        return JSONResponse(result)

    @app.post("/api/monitor/events")
    async def api_monitor_events(request: Request):
        _authorise(request)
        payload = await _json_body(request, MAX_EVENTS_BODY)
        sensor_id = _sensor_id(payload)
        events = payload.get("events")
        if not isinstance(events, list):
            raise HTTPException(400, "events must be a list")
        result = await run_in_threadpool(
            _in_session, lambda s: monitor.get_service().ingest(s, sensor_id, events))
        return JSONResponse(result)

    @app.post("/api/monitor/handoff")
    async def api_monitor_handoff(request: Request):
        _authorise(request)
        if not settings.MONITOR_HANDOFF:
            raise HTTPException(403, "Hand-off is disabled on this server (MALSIGHT_MONITOR_HANDOFF)")
        limit = settings.MONITOR_HANDOFF_MAX_BYTES * 4 // 3 + 64 * 1024
        payload = await _json_body(request, limit)
        sensor_id = _sensor_id(payload)
        try:
            data = base64.b64decode(str(payload.get("content_b64", "")), validate=True)
        except (binascii.Error, ValueError):
            raise HTTPException(400, "content_b64 is not valid base64") from None
        if not data or len(data) > settings.MONITOR_HANDOFF_MAX_BYTES:
            raise HTTPException(413, "File empty or larger than the hand-off limit")
        filename = str(payload.get("filename") or "dropped.bin")[:255]
        path = str(payload.get("path") or filename)[:1024]
        ip = client_ip(request)
        result = await run_in_threadpool(
            _in_session, lambda s: monitor.get_service().handoff(
                s, sensor_id, filename=filename, data=data, path=path, source_ip=ip))
        return JSONResponse(result)

    # ------------------------------------------------------------------
    # Read API
    # ------------------------------------------------------------------
    @app.get("/api/monitor/summary")
    def api_monitor_summary(session: Session = Depends(get_session)):
        view = monitor.overview(session)
        return {
            "enabled": bool(settings.SENSOR_TOKEN),
            "sensors": [{"sensor_id": s.sensor_id, "hostname": s.hostname, "platform": s.platform,
                         "status": s.status, "roots": s.roots, "baseline_files": s.baseline_files,
                         "decoys": s.decoys,
                         "last_seen": s.last_seen.isoformat() if s.last_seen else None}
                        for s in view["sensors"]],
            "alert_counts": view["alert_counts"], "open_by_severity": view["open_by_severity"],
            "events_total": view["events_total"],
        }

    @app.get("/api/monitor/alerts")
    def api_monitor_alerts(status: str = "", limit: int = 50,
                           session: Session = Depends(get_session)):
        return [_alert_dict(a) for a in monitor.list_alerts(
            session, status=status, limit=max(1, min(limit, 500)))]

    @app.get("/api/monitor/events")
    def api_monitor_events_list(limit: int = 100, session: Session = Depends(get_session)):
        return [_event_dict(e) for e in monitor.recent_events(session, limit=max(1, min(limit, 1000)))]

    @app.get("/api/alert/{alert_id}")
    def api_alert(alert_id: str, session: Session = Depends(get_session)):
        alert = _require_alert(session, alert_id)
        data = _alert_dict(alert, full=True)
        data["events"] = [_event_dict(e) for e in monitor.recent_events(
            session, limit=500, alert_pk=alert.id)]
        return data

    # ------------------------------------------------------------------
    # Pages
    # ------------------------------------------------------------------
    @app.get("/monitor", response_class=HTMLResponse)
    def monitor_page(request: Request, status: str = "", session: Session = Depends(get_session)):
        view = monitor.overview(session)
        return templates.TemplateResponse("monitor.html", {
            "request": request, "nav": "detections", "view": view,
            "alerts": monitor.list_alerts(session, status=status, limit=100),
            "events": monitor.recent_events(session, limit=80),
            "status": status, "statuses": ALERT_STATUSES,
            "enabled": bool(settings.SENSOR_TOKEN),
        })

    @app.get("/alert/{alert_id}", response_class=HTMLResponse)
    def alert_page(alert_id: str, request: Request, session: Session = Depends(get_session)):
        alert = _require_alert(session, alert_id)
        events = monitor.recent_events(session, limit=400, alert_pk=alert.id)
        runs = {}
        for link in alert.handoffs or []:
            run = repo.get_run(session, link.get("run_id")) if link.get("run_id") else None
            if run is not None:
                runs[link["run_id"]] = run
        return templates.TemplateResponse("alert.html", {
            "request": request, "nav": "detections", "alert": alert,
            "events": list(reversed(events)), "runs": runs, "statuses": ALERT_STATUSES,
        })

    @app.post("/alert/{alert_id}/status")
    def alert_status(alert_id: str, request: Request, status: str = Form(...),
                     session: Session = Depends(get_session)):
        alert = _require_alert(session, alert_id)
        if status not in ALERT_STATUSES:
            raise HTTPException(400, "Unknown status")
        previous = alert.status
        alert.status = status
        repo.audit(session, action="monitor.alert.status", actor=actor(request),
                   target_type="alert", target_id=alert.alert_id, source_ip=client_ip(request),
                   control="DETECT", detail={"from": previous, "to": status})
        session.commit()
        return RedirectResponse("/alert/{0}".format(alert.alert_id), status_code=303)


def _require_alert(session: Session, alert_id: str):
    if not is_valid_alert_id(alert_id):
        raise HTTPException(404, "No such alert")
    alert = monitor.get_alert(session, alert_id)
    if alert is None:
        raise HTTPException(404, "No such alert")
    return alert
