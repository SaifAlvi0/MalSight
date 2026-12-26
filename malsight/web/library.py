"""
MalSight :: Detections, Reports, Rules and ML model pages, and the exports.

Read-only views over what is already stored: nothing here analyses a file or
changes a record. Every number comes from the database, the rule files or the
model's own results file.
"""
from __future__ import annotations

import csv
import io
import json
import re
import uuid
from functools import lru_cache

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from malsight.config import settings
from malsight.db import repository as repo
from malsight.db.base import get_session
from malsight.db.models import (AnalysisRun, AttackMapping, DynamicEvent, DynamicRun, Evidence, Ioc, Report,
                                Sample)

# What an engine concluded, as opposed to a single recorded event.
DETECTION_OPS = {
    "RansomwareBehaviour": ("Ransomware behaviour", "critical"),
    "DecoyFileTouched": ("Decoy file touched", "critical"),
    "RansomNoteDropped": ("Ransom note dropped", "high"),
    "MassExtensionChange": ("Many files renamed", "high"),
    "LlmReplyExecuted": ("AI reply executed", "critical"),
    "EventLogUnavailable": ("Sysmon log destroyed", "medium"),
}
_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}


def detections(session: Session, *, limit: int = 200, run_id: str | None = None) -> list[dict]:
    """One row per VM run in which an engine raised something, newest first."""
    wanted = (AnalysisRun.run_id == run_id,) if run_id else ()
    rows = session.execute(
        select(DynamicEvent, DynamicRun, AnalysisRun, Sample)
        .join(DynamicRun, DynamicEvent.dynamic_run_pk == DynamicRun.id)
        .join(AnalysisRun, DynamicRun.run_pk == AnalysisRun.id)
        .join(Sample, AnalysisRun.sample_pk == Sample.id)
        .where(DynamicRun.simulated.is_(False), *wanted)
        .where(DynamicEvent.operation.in_([*DETECTION_OPS, "RuleAlert"]))
        .order_by(AnalysisRun.id.desc(), DynamicEvent.offset_ms)).all()
    found: dict[int, dict] = {}
    for event, dynamic, run, sample in rows:
        row = found.get(run.id)
        if row is None:
            if len(found) >= limit:
                break
            row = found[run.id] = {
                "run_id": run.run_id, "sample_id": sample.sample_id, "file": sample.safe_filename,
                "verdict": run.verdict, "family": run.malware_family, "when": dynamic.created_at,
                "severity": "informational", "findings": [], "rules": [], "techniques": [],
                "time_to_detect": None, "files_lost": None}
        detail = event.detail or {}
        technique = detail.get("attack_technique")
        if technique and technique not in row["techniques"]:
            row["techniques"].append(technique)
        if event.operation == "RuleAlert":
            severity = str(detail.get("rule_severity") or "medium")
            if event.event_code not in [r["id"] for r in row["rules"]]:
                row["rules"].append({"id": event.event_code, "name": (event.target or "").split(" ", 1)[-1]})
        else:
            label, severity = DETECTION_OPS[event.operation]
            if label not in row["findings"]:
                row["findings"].append(label)
            if event.operation == "RansomwareBehaviour" and detail.get("time_to_detect_s") is not None:
                row["time_to_detect"] = detail["time_to_detect_s"]
                row["files_lost"] = detail.get("files_lost_before_alert")
        if _RANK.get(severity, 0) > _RANK[row["severity"]]:
            row["severity"] = severity
    return list(found.values())


def reports(session: Session, *, limit: int = 200) -> list[tuple]:
    return session.execute(
        select(Report, AnalysisRun, Sample).join(AnalysisRun, Report.run_pk == AnalysisRun.id)
        .join(Sample, Report.sample_pk == Sample.id).order_by(Report.id.desc()).limit(limit)).all()


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------
@lru_cache(maxsize=1)
def community_yara() -> dict:
    """How many community YARA rules are installed, and where they come from."""
    total, sources = 0, {}
    for path in sorted((settings.RULES_DIR / "yara").glob("*.yar")):
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                match = re.match(r"(?:private\s+|global\s+)*rule\s+([A-Za-z0-9]+)_", line)
                if match:
                    total += 1
                    sources[match.group(1)] = sources.get(match.group(1), 0) + 1
    return {"total": total, "sources": sorted(sources.items(), key=lambda kv: -kv[1])[:8]}


def rules_view(session: Session) -> dict:
    from malsight.behaviour.rules import load_rules
    from malsight.intel import sigma
    from malsight.tools.yara_rules import RULES

    hits = dict(session.execute(
        select(DynamicEvent.event_code, func.count(func.distinct(DynamicEvent.dynamic_run_pk)))
        .join(DynamicRun, DynamicEvent.dynamic_run_pk == DynamicRun.id)
        .where(DynamicEvent.operation == "RuleAlert", DynamicRun.simulated.is_(False))
        .group_by(DynamicEvent.event_code)).all())
    yara_hits: dict[str, int] = {}
    for key, value, count in session.execute(
            select(Evidence.key, Evidence.value, func.count(func.distinct(Evidence.sample_pk)))
            .where(Evidence.source_tool == "yara").group_by(Evidence.key, Evidence.value)):
        for name in (key.split(".", 1)[-1], value):
            yara_hits[name] = max(yara_hits.get(name, 0), count)
    return {
        "behaviour": [{"id": r["id"], "name": r["name"], "severity": r["severity"], "mitre": r["mitre"],
                       "description": " ".join(str(r.get("description", "")).split()),
                       "false_positives": r.get("false_positives") or [], "hits": hits.get(r["id"], 0)}
                      for r in load_rules()],
        "sigma": [{"title": r["title"], "level": r.get("level", ""),
                   "techniques": [t.split(".", 1)[1].upper() for t in r.get("tags", [])
                                  if re.match(r"attack\.t\d", t)],
                   "description": " ".join(str(r.get("description", "")).split())}
                  for r in sigma.load_rules()],
        "yara": [{"name": r.name, "severity": r.severity, "technique": r.technique,
                  "hits": yara_hits.get(r.name, 0)} for r in RULES],
        "community": community_yara(),
        "runs": session.scalar(select(func.count()).select_from(DynamicRun)
                               .where(DynamicRun.simulated.is_(False))) or 0,
    }


# --------------------------------------------------------------------------
# ML model
# --------------------------------------------------------------------------
def operating_points(metrics: dict) -> list[dict]:
    """The same model at each threshold, so no figure is read at the wrong
    one: accuracy and F1 in results.json belong to 0.5, not to the threshold
    MalSight uses (audit F-10)."""
    def number(key):
        value = metrics.get(key)
        return float(value) if isinstance(value, (int, float)) else None

    points = []
    tn, fp, fn, tp = (number(k) for k in ("true_neg", "false_pos", "false_neg", "true_pos"))
    if None not in (tn, fp, fn, tp) and tn + fp and fn + tp:
        points.append({"name": "Textbook setting", "threshold": 0.5, "caught": tp / (tp + fn),
                       "false_alarms": fp / (fp + tn), "used": False})
    for suffix, name, used in (("1pct", "Used by MalSight", True), ("0.1pct", "Strict setting", False)):
        cut, caught, false = (number(k + suffix) for k in ("threshold_", "recall_at_", "real_false_alarms_"))
        if None not in (cut, caught, false):
            points.append({"name": name, "threshold": cut, "caught": caught, "false_alarms": false,
                           "used": used})
    for point in points:
        point["accuracy"] = (point["caught"] + 1 - point["false_alarms"]) / 2     # equal halves
        point["precision"] = {share: _precision(point, share) for share in (0.1, 0.01)}
    return points


def _precision(point: dict, share: float) -> float | None:
    right, wrong = share * point["caught"], (1 - share) * point["false_alarms"]
    return right / (right + wrong) if right + wrong else None


# --------------------------------------------------------------------------
# Exports
# --------------------------------------------------------------------------
def indicators(session: Session, limit: int = 20_000) -> list[dict]:
    """Distinct indicators with their real values (not defanged): for tools."""
    samples = func.count(func.distinct(Ioc.sample_pk))
    rows = session.execute(
        select(Ioc.ioc_type, Ioc.value, samples, func.max(Ioc.confidence), func.min(Ioc.created_at),
               func.max(Ioc.created_at))
        .where(Ioc.is_benign_known.is_(False)).where(~repo.file_name_domain())
        .group_by(Ioc.ioc_type, Ioc.value).order_by(samples.desc(), Ioc.value).limit(limit)).all()
    return [{"type": t, "value": v, "samples": n, "confidence": round(float(c or 0), 2),
             "first_seen": first.isoformat() if first else None,
             "last_seen": last.isoformat() if last else None} for t, v, n, c, first, last in rows]


_STIX_PATTERN = {"domain": "domain-name:value", "onion": "domain-name:value", "url": "url:value",
                 "ipv4": "ipv4-addr:value", "email": "email-addr:value", "mutex": "mutex:name",
                 "registry": "windows-registry-key:key"}
_STIX_SPACE = uuid.UUID("0b7a6a44-6f0e-4b0f-9d0c-6d1f6e4f2a10")


def stix_bundle(rows: list[dict]) -> dict:
    """STIX 2.1 indicators. Ids depend only on the content, so importing the
    same export twice does not create duplicates."""
    def stamp(value: str | None) -> str:
        return (value or "2026-01-01T00:00:00")[:19] + ".000Z"

    author = "identity--" + str(uuid.uuid5(_STIX_SPACE, "malsight"))
    objects = [{"type": "identity", "spec_version": "2.1", "id": author, "name": "MalSight",
                "identity_class": "system", "created": stamp(None), "modified": stamp(None)}]
    for row in rows:
        path = _STIX_PATTERN.get(row["type"])
        if path is None:
            continue
        value = row["value"].replace("\\", "\\\\").replace("'", "\\'")
        objects.append({
            "type": "indicator", "spec_version": "2.1",
            "id": "indicator--" + str(uuid.uuid5(_STIX_SPACE, row["type"] + "|" + row["value"])),
            "created_by_ref": author, "created": stamp(row["first_seen"]),
            "modified": max(stamp(row["last_seen"]), stamp(row["first_seen"])),
            "name": "{0}: {1}".format(row["type"], row["value"])[:250],
            "description": "Recovered by MalSight from {0} sample(s). Review before blocking.".format(
                row["samples"]),
            "indicator_types": ["unknown"], "pattern_type": "stix",
            "pattern": "[{0} = '{1}']".format(path, value), "valid_from": stamp(row["first_seen"]),
            "confidence": int(row["confidence"] * 100)})
    return {"type": "bundle", "id": "bundle--" + str(uuid.uuid5(
        _STIX_SPACE, json.dumps([o["id"] + o["modified"] for o in objects]))), "objects": objects}


def navigator_layer(session: Session) -> dict:
    """A layer file for MITRE's ATT&CK Navigator, scored by number of samples."""
    counts = session.execute(
        select(AttackMapping.technique_id, AttackMapping.subtechnique_id,
               func.count(func.distinct(AnalysisRun.sample_pk)))
        .join(AnalysisRun, AnalysisRun.id == AttackMapping.run_pk)
        .group_by(AttackMapping.technique_id, AttackMapping.subtechnique_id)).all()
    scores: dict[str, int] = {}
    for technique, sub, count in counts:
        name = technique if not sub else sub if sub.startswith("T") else "{0}.{1}".format(technique, sub)
        scores[name] = max(scores.get(name, 0), count)
    return {"name": "MalSight: techniques seen", "versions": {"layer": "4.5", "navigator": "5.1.0"},
            "domain": "enterprise-attack",
            "description": "ATT&CK techniques MalSight mapped, scored by number of samples.",
            "techniques": [{"techniqueID": t, "score": n, "comment": "{0} sample(s)".format(n)}
                           for t, n in sorted(scores.items())],
            "gradient": {"colors": ["#ffffff", "#1d6fa5"], "minValue": 0,
                         "maxValue": max(scores.values(), default=1)}}


def _csv_safe(value) -> str:
    """Indicators come from malware: a value starting with = + - @ would run
    as a formula when the file is opened in a spreadsheet."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in "=+-@\t\r" else text


def _attachment(body: str, media: str, name: str) -> Response:
    return Response(body, media_type=media,
                    headers={"Content-Disposition": 'attachment; filename="{0}"'.format(name)})


# --------------------------------------------------------------------------
def register_routes(app: FastAPI, templates) -> None:
    def page(name: str, request: Request, nav: str, **context):
        return templates.TemplateResponse(name, {"request": request, "nav": nav, **context})

    @app.get("/detections", response_class=HTMLResponse)
    def detections_page(request: Request, session: Session = Depends(get_session)):
        return page("detections.html", request, "detections", rows=detections(session),
                    runs=session.scalar(select(func.count()).select_from(DynamicRun)
                                        .where(DynamicRun.simulated.is_(False))) or 0)

    @app.get("/api/detections")
    def api_detections(session: Session = Depends(get_session)):
        return [{**r, "when": r["when"].isoformat() if r["when"] else None} for r in detections(session)]

    @app.get("/reports", response_class=HTMLResponse)
    def reports_page(request: Request, session: Session = Depends(get_session)):
        return page("reports.html", request, "reports", rows=reports(session))

    @app.get("/rules", response_class=HTMLResponse)
    def rules_page(request: Request, session: Session = Depends(get_session)):
        return page("rules.html", request, "rules", view=rules_view(session))

    @app.get("/model", response_class=HTMLResponse)
    def model_page(request: Request):
        from malsight.ml.classifier import get_classifier
        from malsight.ml.ember2024 import active_engine
        from malsight.ml.explain import global_importances

        engine = active_engine()
        if engine is not None:
            card, top, points = engine.model_card(), engine.importances(top_k=15), operating_points(engine.metrics)
        else:
            classifier = get_classifier()
            card, top, points = classifier.model_card(), global_importances(classifier, top_k=15), []
        return page("model.html", request, "model", card=card, importances=top, points=points)

    @app.get("/intel/export/{kind}")
    def export_indicators(kind: str, session: Session = Depends(get_session)):
        rows = indicators(session)
        if kind == "csv":
            out = io.StringIO()
            writer = csv.writer(out)
            fields = ["type", "value", "samples", "confidence", "first_seen", "last_seen"]
            writer.writerow(fields)
            writer.writerows([_csv_safe(row[f]) for f in fields] for row in rows)
            return _attachment(out.getvalue(), "text/csv; charset=utf-8", "malsight-indicators.csv")
        if kind == "json":
            return _attachment(json.dumps(rows, indent=1), "application/json", "malsight-indicators.json")
        if kind == "stix":
            return _attachment(json.dumps(stix_bundle(rows), indent=1), "application/json",
                               "malsight-indicators.stix.json")
        if kind == "navigator":
            return _attachment(json.dumps(navigator_layer(session), indent=1), "application/json",
                               "malsight-attack-layer.json")
        raise HTTPException(404, "Unknown export format")
