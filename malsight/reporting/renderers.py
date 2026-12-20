"""
MalSight :: Component 14 - report renderers (JSON, HTML, PDF).

All three consume the single payload from :mod:`malsight.reporting.builder`,
so the formats cannot drift apart.

* **JSON** - machine-readable, for MISP/TheHive ingestion and for an API client.
* **HTML** - fully self-contained (inline CSS, no external requests), because a
  report emailed to an analyst must render the same on a machine with no
  network access.
* **PDF** - ReportLab, for the artefact that gets attached to a ticket.

Every indicator rendered for a human is defanged. A report is read in a browser
and an email client, and one mis-click on a live URL in an incident report is
one infection too many.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import html
import json
from pathlib import Path

from malsight.config import settings
from malsight.core.logging_conf import get_logger
from malsight.presentation import duration, insight_blocks, tidy
from malsight.specimen import LABELS as SPECIMEN_LABELS
from malsight.specimen import svg_paths

log = get_logger("malsight.reporting")

try:  # pragma: no cover - optional dependency
    from reportlab.graphics.shapes import Drawing, Rect
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        CondPageBreak,
        KeepTogether,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    _REPORTLAB = True
except Exception:  # noqa: BLE001
    _REPORTLAB = False

# The same palette as the web interface's light theme, so a printed report and
# the screen it came from agree: red, amber and green mean a verdict, and the
# highlighter marks the finding that decided the case.
INK, SOFT, MUTED, RULE, FILL = "#171716", "#42423f", "#656561", "#dededb", "#efefed"
MARK = "#ffe14d"
VERDICT_COLOURS = {"malicious": "#c62020", "suspicious": "#e0a400", "benign": "#11764f",
                   "unknown": "#656561"}
VERDICT_TEXT = {"suspicious": INK}
SEVERITY_COLOURS = {"critical": "#7a1414", "high": "#c9501a", "medium": "#e0a400",
                    "low": "#1d6fa5", "informational": "#c6c6c1"}
STAGE_COLOURS = {"sealed": "#c6c6c1", "baseline": "#1d6fa5", "assessed": INK,
                 "escalated": "#c9501a", "behaviour": "#aeaea8", "weighed": "#96968f"}
SPECIMEN_COLOURS = {"c": "#c9501a", "d": SOFT, "t": "#1d6fa5", "e": RULE}
SPECIMEN_OPACITY = {"0": .34, "1": .5, "2": .72, "3": 1.0}


# ==========================================================================
# JSON
# ==========================================================================
def render_json(payload: dict) -> bytes:
    return json.dumps(payload, indent=2, ensure_ascii=False, default=str).encode("utf-8")


# ==========================================================================
# HTML
# ==========================================================================
def _font_face() -> str:
    """The interface fonts, inlined: the report makes no external request."""
    faces = []
    for name, family, weight in (("ibm-plex-sans-400", "Plex Sans", 400),
                                 ("ibm-plex-sans-600", "Plex Sans", 600),
                                 ("ibm-plex-mono-400", "Plex Mono", 400)):
        path = Path(__file__).resolve().parents[1] / "web" / "static" / "fonts" / (name + ".woff2")
        try:
            blob = base64.b64encode(path.read_bytes()).decode("ascii")
        except OSError:
            continue
        faces.append('@font-face{{font-family:"{0}";font-weight:{1};src:url(data:font/woff2;'
                     'base64,{2}) format("woff2")}}'.format(family, weight, blob))
    return "".join(faces)


_HTML_CSS = """
*{box-sizing:border-box}
body{margin:0;background:#fff;color:#171716;font:14px/20px "Plex Sans","Segoe UI",Arial,sans-serif}
.wrap{max-width:960px;margin:0 auto;padding:40px 32px 64px}
.mast{display:flex;justify-content:space-between;gap:16px;padding-bottom:12px;border-bottom:1px solid #171716;font-size:13px;color:#656561}
.mast b{color:#171716;font-weight:600}
h1{margin:32px 0 4px;font-size:28px;line-height:36px;font-weight:600;letter-spacing:-.01em;overflow-wrap:anywhere}
h2{margin:40px 0 12px;font-size:20px;line-height:28px;font-weight:600}
h3{margin:24px 0 8px;font-size:16px;line-height:20px;font-weight:600}
p{margin:0 0 8px}
.sub{color:#656561;font-size:13px}
.mono,code{font-family:"Plex Mono",Consolas,monospace;font-size:12px;overflow-wrap:anywhere}
.answer{display:flex;flex-wrap:wrap;align-items:baseline;gap:8px 16px;margin:16px 0}
.verdict{padding:4px 12px;border-radius:4px;font-weight:600}
.score{font-size:28px;line-height:32px;font-weight:600}
.score small{font-size:14px;font-weight:400;color:#656561}
.facts{display:flex;flex-wrap:wrap;margin:16px 0 24px;border-block:1px solid #dededb}
.facts div{flex:1 1 120px;padding:12px 16px 12px 0}
.facts span{display:block;font-size:13px;color:#656561}
.decided{max-width:72ch;margin:0 0 24px;font-size:16px;line-height:28px;color:#42423f}
.decided mark{padding:2px 4px;margin:0 4px 0 -4px;border-radius:6px 3px 5px 2px;background:#ffe14d;color:#171716;-webkit-box-decoration-break:clone;box-decoration-break:clone}
table{width:100%;border-collapse:collapse;margin:8px 0 16px}
th{padding:8px 12px 8px 0;text-align:left;font-size:13px;font-weight:400;color:#656561;border-bottom:1px solid #a8a8a3;white-space:nowrap}
td{padding:8px 12px 8px 0;border-bottom:1px solid #dededb;vertical-align:top}
td.k{width:160px;color:#656561}
.r{text-align:right}
td:last-child,th:last-child{padding-right:0}
.sev{white-space:nowrap;text-transform:capitalize}
.sev i{display:inline-block;width:8px;height:8px;margin-right:8px;border-radius:2px}
.note{padding:12px 16px;border-radius:8px;background:#efefed;color:#42423f}
.note ul{margin:8px 0 0;padding-left:20px}
.find{margin:0 0 12px;padding:0;list-style:none}
.find li{padding:8px 0;border-top:1px solid #dededb}
.find li:first-child{border-top:0}
.find .from{font-size:13px;color:#656561}
.plate svg{display:block;width:100%;max-width:640px;height:auto}
.legend{display:flex;flex-wrap:wrap;gap:4px 16px;margin-top:12px;font-size:13px;color:#656561}
.legend i{display:inline-block;width:8px;height:8px;margin-right:8px;border-radius:2px}
.path{display:flex;margin:8px 0 4px}
.path>div{flex:1 1 0;min-width:0;padding-right:12px}
.path .bar{display:flex;gap:2px;height:20px;margin:0 -10px 8px 0}
.path>div:last-child,.path>div:last-child .bar{padding-right:0;margin-right:0}
.path .bar i{flex:1}
.path b{display:block;font-weight:600;font-size:13px}
.path span{display:block;font-size:12px;line-height:16px;color:#656561}
footer{margin-top:48px;padding-top:16px;border-top:1px solid #dededb;color:#656561;font-size:12px;line-height:16px}
*{-webkit-print-color-adjust:exact;print-color-adjust:exact}
@media print{.wrap{max-width:none;padding:0}h2,h3{break-after:avoid}tr,.find li{break-inside:avoid}}
@media(max-width:640px){.path{display:block}.path>div{margin-bottom:12px}.wrap{padding:24px 16px}table{display:block;overflow-x:auto}}
"""


def render_html(payload: dict) -> bytes:
    verdict, sample, run = payload["verdict"], payload["sample"], payload["run"]
    e = html.escape
    parts: list[str] = []
    add = parts.append
    colour = VERDICT_COLOURS.get(verdict["verdict"], MUTED)
    text_on = VERDICT_TEXT.get(verdict["verdict"], "#fff")

    add('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<title>{0} - MalSight report</title><style>{1}{2}</style></head><body><div class="wrap">'
        .format(e(sample["sample_id"]), _font_face(), _HTML_CSS))
    add('<div class="mast"><span><b>{g}</b> malware analysis report</span>'
        '<span>{id}, generated {ts} UTC</span></div>'.format(
            g=e(payload["meta"]["generator"]), id=e(sample["sample_id"]),
            ts=e(payload["meta"]["generated_at"][:19].replace("T", " "))))

    # ---- the answer ------------------------------------------------------
    add("<h1>{0}</h1>".format(e(sample["filename"])))
    add('<div class="mono sub">SHA-256 {0}</div>'.format(
        e(str(sample.get("hashes", {}).get("sha256") or ""))))
    add('<div class="answer"><span class="verdict" style="background:{c};color:{t}">{v}</span>'
        '<span class="score">{s:.0f}<small> / 100</small></span></div>'.format(
            c=colour, t=text_on, v=e(verdict["verdict"].capitalize()), s=verdict["threat_score"]))
    decisive = payload.get("decisive_finding")
    if decisive:
        add('<p class="decided"><mark>{0}</mark> {1}<br><span class="sub">Decisive finding, from '
            '{2}{3}</span></p>'.format(e(decisive["lead"]), e(decisive["rest"]), e(decisive["source"]),
                                       ", " + e(decisive["technique"]) if decisive["technique"] else ""))
    add('<div class="facts">')
    for label, value in (
            ("Severity", verdict["severity"].capitalize()),
            ("Confidence", "{0:.0%}".format(verdict["confidence"])),
            ("Family", verdict["malware_family"] or "Not attributed"),
            ("ATT&CK techniques", payload["attack"]["technique_count"]),
            ("Actionable indicators", payload["iocs"]["actionable_count"])):
        add("<div><span>{0}</span>{1}</div>".format(e(str(label)), e(str(value))))
    add("</div>")
    if verdict["summary"]:
        add("<p>{0}</p>".format(e(tidy(verdict["summary"]))))
    view = classification_view(payload.get("malware_classification"))
    if view:
        add(_html_classification(view))

    add('<h3>Scope and limitations</h3><div class="note"><ul style="margin:0">')
    for item in payload["limitations"]:
        add("<li>{0}</li>".format(e(tidy(item))))
    add("</ul></div>")

    # ---- decision path ----------------------------------------------------
    if payload.get("decision_path"):
        add("<h2>How the agent decided</h2>")
        add(_html_path(payload, colour))

    # ---- specimen ----------------------------------------------------------
    add("<h2>Specimen</h2>")
    if payload.get("specimen"):
        add(_html_specimen(payload["specimen"]))
    add("<table><tbody>")
    for label, value in _identity_rows(sample):
        add('<tr><td class="k">{0}</td><td class="mono">{1}</td></tr>'.format(e(label), e(str(value or "-"))))
    add("</tbody></table>")

    # ---- evidence ------------------------------------------------------------
    ev = payload["evidence"]
    add('<h2>Evidence</h2><p class="sub">{0} supporting, {1} contradictory and {2} contextual '
        "records</p>".format(ev["supporting_count"], ev["contradictory_count"], ev["neutral_count"]))
    add("<h3>Supporting</h3>" + _html_evidence(ev["supporting"]))
    if ev["contradictory"]:
        add("<h3>Contradictory</h3>" + _html_evidence(ev["contradictory"]))

    # ---- ATT&CK ----------------------------------------------------------------
    if payload["attack"]["techniques"]:
        add("<h2>MITRE ATT&amp;CK</h2><table><thead><tr><th>Tactic</th><th>Technique</th>"
            '<th>Basis</th><th class="r">Confidence</th></tr></thead><tbody>')
        for m in payload["attack"]["techniques"]:
            add('<tr><td>{t}</td><td>{n}<div class="mono sub">{i}</div></td><td class="sub">{r}</td>'
                '<td class="r">{c:.0%}</td></tr>'.format(
                    t=e(m["tactic"]), n=e(m["subtechnique"] or m["technique"]), i=e(m["display_id"]),
                    c=m["confidence"], r=e(tidy(m["rationale"])[:260])))
        add("</tbody></table>")

    # ---- indicators --------------------------------------------------------------
    add("<h2>Indicators of compromise</h2>")
    if payload["iocs"]["actionable"]:
        add('<p class="sub">Shown defanged. Known-benign values are left out</p><table><thead><tr>'
            '<th>Type</th><th>Indicator</th><th>Source</th><th class="r">Confidence</th></tr></thead><tbody>')
        for i in payload["iocs"]["actionable"]:
            add('<tr><td>{t}</td><td class="mono">{v}</td><td class="sub">{s}</td><td class="r">{c:.0%}</td></tr>'
                .format(t=e(i["type"]), v=e(i["value"]), s=e(str(i["source_tool"])), c=i["confidence"]))
        add("</tbody></table>")
    else:
        add('<p class="sub">No actionable indicators were recovered</p>')

    # ---- classification -------------------------------------------------------------
    if payload["classification"]:
        c = payload["classification"]
        add('<h2>Classification</h2><p>Model {m} ({src}, {cal} calibration) returned a {p:.1%} '
            "probability of malice, {b} confidence.</p>".format(
                m=e(c["model"]), src=e(c["model_source"]), cal=e(c["calibration_method"]),
                p=c["calibrated_probability"], b=e(c["confidence_band"].replace("_", " "))))
        if payload["explainability"]["top_features"]:
            engine = payload["explainability"].get("engine")
            note = payload["explainability"].get("unit_note")
            if engine or note:
                add('<p class="sub">Attribution engine: {0}. {1}</p>'.format(
                    e(str(engine or "unknown")), e(str(note or ""))))
            add('<table><thead><tr><th>Feature</th><th>Interpretation</th><th class="r">Value</th>'
                '<th class="r">Contribution</th></tr></thead><tbody>')
            for s in payload["explainability"]["top_features"]:
                add('<tr><td>{l}</td><td class="sub">{x}</td><td class="r mono">{v}</td>'
                    '<td class="r mono">{sv:+.4f}</td></tr>'.format(
                        l=e(s["label"]), v=e(str(s["value"])), sv=s["shap_value"], x=e(s["explanation"])))
            add("</tbody></table>")

    # ---- behaviour ------------------------------------------------------------------------
    if payload["dynamic"]:
        d = payload["dynamic"]
        add('<h2>Behaviour</h2><div class="note">{0}</div><p class="sub" style="margin-top:8px">Backend {1}, '
            "{2} events</p>".format(e(tidy(d["caveat"])), e(d["backend"]), d.get("event_count", 0)))
        ai = (d.get("artifacts") or {}).get("llm") or {}
        if ai.get("summary"):
            add("<h3>AI-driven behaviour</h3><p>{0}</p>".format(e(ai["summary"])))
        if ai.get("prompts"):
            add("<table><thead><tr><th>Asked</th><th>Answered (by MalSight's stand-in)</th></tr></thead><tbody>")
            for p in ai["prompts"][:20]:
                add('<tr><td>{0}</td><td class="mono">{1}</td></tr>'.format(
                    e(p["prompt"][:300]), e(p["reply"][:150])))
            add("</tbody></table>")
        if d.get("events"):
            add('<table><thead><tr><th class="r">+ms</th><th>Source</th><th>Operation</th><th>Target</th>'
                "<th>Severity</th></tr></thead><tbody>")
            for row in d["events"][:80]:
                add('<tr><td class="r mono">{o}</td><td>{s}</td><td>{op}</td><td class="mono">{t}</td><td>{sv}</td></tr>'
                    .format(o=row["offset_ms"], s=e(row["source"]), op=e(row["operation"]),
                            t=e(str(row["target"])[:90]), sv=_html_severity(row["severity"])))
            add("</tbody></table>")

    # ---- narrative -----------------------------------------------------------------------------
    add("<h2>Analyst narrative</h2>")
    for insight in payload["insights"]:
        if insight["kind"] == "summary":
            continue                        # already printed at the top
        add("<h3>{0}</h3>".format(e(insight["title"])))
        add(_html_blocks(insight["body"]))

    # ---- provenance ---------------------------------------------------------------------------------
    add('<h2>Tool provenance</h2><p class="sub">Every finding traces to one of these executions. '
        '"fallback" means MalSight\'s internal parser produced the result because the native tool '
        'was not installed.</p><table><thead><tr><th>Tool</th><th>Implementation</th><th>Status</th>'
        '<th class="r">Evidence</th><th class="r">Time</th></tr></thead><tbody>')
    for t in payload["tooling"]["executions"]:
        add('<tr><td>{n}</td><td>{i}</td><td>{s}</td><td class="r">{v}</td><td class="r">{d}</td></tr>'.format(
            n=e(t["tool"]), i=e(t["implementation"]), s=e(t["status"]), v=t["evidence_count"],
            d=duration(t["duration_ms"])))
    add("</tbody></table>")

    if payload["timeline"]:
        add('<h2>Investigation timeline</h2><table><thead><tr><th>Step</th><th>Phase</th><th>Action</th>'
            "<th>Reasoning</th></tr></thead><tbody>")
        for s in payload["timeline"]:
            add('<tr><td class="mono">{i}</td><td>{p}</td><td>{a}</td><td class="sub">{r}</td></tr>'.format(
                i=s["step_index"], p=e(s["phase"]), a=e(s["action"].replace("_", " ")),
                r=e(tidy(s["rationale"])[:400])))
        add("</tbody></table>")

    add("<footer>Generated by {g}, run {r}, feature schema {f}. Indicators are defanged for safe display. "
        "This report is analysis assistance and does not replace analyst judgement.</footer>".format(
            g=e(payload["meta"]["generator"]), r=e(run["run_id"]), f=e(payload["meta"]["feature_schema"])))
    add("</div></body></html>")
    return "".join(parts).encode("utf-8")


def classification_view(mc: dict | None) -> dict | None:
    """Plain rows for the "Malware classification" section of every format."""
    if not mc:
        return None
    def band(value: str) -> str:
        return str(value or "insufficient_evidence").replace("_", " ")
    if mc.get("status") in ("not_classified", "unclassified"):
        rows = [("Category", "Not classified"), ("Family", "Not attributed")]
    else:
        rows = [("Category", "{0} ({1} confidence)".format(
                    mc.get("malware_category") or "Unknown malware",
                    band(mc.get("category_confidence")))),
                ("Family", "{0} ({1} confidence)".format(
                    mc.get("malware_family") or "Unknown", band(mc.get("family_confidence"))))]
    rules = [r["id"] for r in mc.get("matched_rules", [])
             if r.get("category") == mc.get("category_id")][:3]
    if rules:
        rows.append(("Rules", ", ".join(rules)))
    if mc.get("mitre_attack"):
        rows.append(("ATT&CK", ", ".join(mc["mitre_attack"][:10])))
    if mc.get("classification_method"):
        rows.append(("Evidence layers", ", ".join(mc["classification_method"])))
    ml = mc.get("machine_learning") or {}
    rows.append(("ML model", "{0}: {1:.0%} malicious (verdict input only)".format(
        ml.get("model", "?"), ml.get("probability_malicious", 0.0))
        if ml.get("applicable") else "not applicable to this file type"))
    supporting = ["{0} [{1}; {2}]".format(s["description"], s["layer"],
                                          ", ".join(s["tools"]) or "-")
                  for s in mc.get("supporting_evidence", [])]
    contradictory = ["{0} (weight {1})".format(c["description"], c["weight"])
                     for c in mc.get("contradictory_evidence", [])]
    candidates = ["{0}: {1}".format(c["family"], ", ".join(c["rules"]) or "threat intel")
                  for c in mc.get("family_candidates", [])][:5]
    return {"rows": rows, "supporting": supporting, "contradictory": contradictory,
            "candidates": candidates, "reason": mc.get("classification_reason", ""),
            "not_counted": len(mc.get("not_counted", []))}


def _html_classification(view: dict) -> str:
    e = html.escape
    out = ['<h2>Malware classification</h2><div class="facts">']
    out += ["<div><span>{0}</span>{1}</div>".format(e(k), e(str(v))) for k, v in view["rows"]]
    out.append("</div>")
    if view["reason"]:
        out.append("<p>{0}</p>".format(e(view["reason"])))
    for title, items in (("Supporting evidence", view["supporting"]),
                         ("Contradicting evidence", view["contradictory"]),
                         ("Family signatures matched", view["candidates"])):
        if items:
            out.append("<h3>{0}</h3><ul>{1}</ul>".format(
                e(title), "".join("<li>{0}</li>".format(e(i)) for i in items)))
    return "".join(out)


def _identity_rows(sample: dict) -> list:
    hashes = sample.get("hashes", {})
    return [
        ("Filename", sample["filename"]),
        ("Size", "{0:,} bytes".format(sample["size"])),
        ("Format", " / ".join(str(v) for v in (sample["file_format"], sample.get("architecture"),
                                               sample.get("pe_subsystem")) if v)),
        ("SHA-256", hashes.get("sha256")), ("SHA-1", hashes.get("sha1")), ("MD5", hashes.get("md5")),
        ("TLSH", hashes.get("tlsh")), ("ssdeep", hashes.get("ssdeep")),
        ("Entropy", "{0:.4f}".format(sample["entropy"])),
        ("Submitted", "{0} by {1}".format((sample.get("created_at") or "")[:19].replace("T", " "),
                                          sample.get("submitted_by"))),
        ("Quarantine", "Sealed with {0}".format(sample.get("defang_method"))),
    ]


def _html_severity(severity: str) -> str:
    return '<span class="sev"><i style="background:{0}"></i>{1}</span>'.format(
        SEVERITY_COLOURS.get(severity, FILL), html.escape(severity))


def _html_evidence(rows: list) -> str:
    if not rows:
        return '<p class="sub">None recorded</p>'
    out = ['<table><thead><tr><th>Severity</th><th>Finding</th><th>Source</th><th class="r">Weight</th>'
           "</tr></thead><tbody>"]
    for row in rows:
        out.append('<tr><td>{s}</td><td>{d}<div class="mono sub">{k}</div></td><td class="sub">{t}, {i}</td>'
                   '<td class="r mono">{w:.2f}</td></tr>'.format(
                       s=_html_severity(row["severity"]), k=html.escape(row["key"]),
                       d=html.escape(tidy(row["description"])[:320]), t=html.escape(row["source_tool"]),
                       i=html.escape(row["implementation"]), w=row["weight"]))
    out.append("</tbody></table>")
    return "".join(out)


def _html_blocks(body: str) -> str:
    e, out = html.escape, []
    for block in insight_blocks(body):
        if block["type"] == "text":
            out.append("<p>{0}</p>".format(e(block["text"])))
            continue
        out.append('<ul class="find">')
        for item in block["items"]:
            origin = ", ".join(filter(None, (
                "{0}, weight {1}".format(item["source"], item["weight"]) if item["source"] else "",
                item["technique"] or "")))
            severity = item["severity"]
            out.append("<li>{0}{1}{2}{3}</li>".format(
                _html_severity(severity) + "<br>" if severity else "", e(item["text"]),
                "".join('<div class="from">{0}: {1}</div>'.format(e(a), e(b)) for a, b in item["notes"]),
                '<div class="from">{0}</div>'.format(e(origin)) if origin else ""))
        out.append("</ul>")
    return "".join(out)


def _stage_note(stage: dict, payload: dict) -> str:
    if stage["kind"] == "verdict":
        return "{0:.0f} of 100".format(payload["verdict"]["threat_score"])
    if stage["kind"] == "assessed":
        number = "{0:.2f} ".format(stage["sufficiency"]) if stage["sufficiency"] is not None else ""
        return number + stage["note"]
    if stage["kind"] == "sealed":
        return stage["note"]
    if stage["kind"] in ("baseline", "escalated"):
        return "{0} in {1}".format(", ".join(s["name"] for s in stage["steps"]), duration(stage["ms"]))
    return duration(stage["ms"])


def _stage_title(stage: dict, payload: dict) -> str:
    return payload["verdict"]["verdict"].capitalize() if stage["kind"] == "verdict" else stage["title"]


def _html_path(payload: dict, colour: str) -> str:
    out = ['<div class="path">']
    for stage in payload["decision_path"]:
        fill = colour if stage["kind"] == "verdict" else STAGE_COLOURS.get(stage["kind"], FILL)
        bar = "".join('<i style="background:{0}"></i>'.format(fill) for _ in stage["steps"])
        out.append('<div style="flex-grow:{g}"><div class="bar">{b}</div><b>{t}</b><span>{n}</span></div>'.format(
            g=2 if stage["kind"] == "baseline" else 1, b=bar, t=html.escape(_stage_title(stage, payload)),
            n=html.escape(_stage_note(stage, payload))))
    out.append("</div>")
    return "".join(out)


def _html_specimen(spec: dict) -> str:
    paths = "".join('<path fill="{0}" fill-opacity="{1}" d="{2}"/>'.format(
        SPECIMEN_COLOURS[p["kind"]], SPECIMEN_OPACITY[p["level"]] if p["kind"] in "dt" else 1, p["d"])
        for p in svg_paths(spec))
    legend = "".join('<span><i style="background:{0}"></i>{1} {2:.0f}%</span>'.format(
        SPECIMEN_COLOURS[k], html.escape(label), spec["shares"][k])
        for k, label in SPECIMEN_LABELS.items() if spec["shares"][k])
    return ('<div class="plate"><svg viewBox="0 0 {0} {1}">{2}</svg><div class="legend">{3}'
            "<span>The file's own bytes, in order. One square is about {4:,} bytes</span></div></div>"
            .format(spec["columns"], spec["rows"], paths, legend, spec["bytes_per_cell"]))


# ==========================================================================
# PDF
# ==========================================================================
def render_pdf(payload: dict) -> bytes:
    if not _REPORTLAB:
        raise RuntimeError(
            "reportlab is not installed; PDF export is unavailable. "
            "Install it with: pip install reportlab"
        )

    import io

    verdict, sample = payload["verdict"], payload["sample"]
    e = html.escape
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4, leftMargin=18 * mm - 6, rightMargin=18 * mm - 6,   # frames pad by 6pt
        topMargin=22 * mm, bottomMargin=18 * mm,
        title="MalSight report {0}".format(sample["sample_id"]), author="MalSight")
    width = doc.width - 12

    styles = getSampleStyleSheet()

    def style(name, **kw):
        kw.setdefault("textColor", colors.HexColor(SOFT))
        kw.setdefault("alignment", TA_LEFT)
        return ParagraphStyle(name, parent=styles["BodyText"], **kw)

    body = style("body", fontSize=9, leading=13, spaceAfter=4)
    small = style("small", fontSize=8, leading=11, spaceBefore=0, spaceAfter=0)
    muted = style("muted", fontSize=8, leading=11, spaceBefore=0, spaceAfter=0, textColor=colors.HexColor(MUTED))
    mono = style("mono", fontName="Courier", fontSize=7.5, leading=10, spaceBefore=0, spaceAfter=0, splitLongWords=1)
    h1 = style("h1", fontName="Helvetica-Bold", fontSize=20, leading=25, spaceAfter=2, textColor=colors.HexColor(INK))
    h2 = style("h2", fontName="Helvetica-Bold", fontSize=13, leading=17, spaceBefore=18, spaceAfter=6,
               textColor=colors.HexColor(INK))
    h3 = style("h3", fontName="Helvetica-Bold", fontSize=10, leading=14, spaceBefore=10, spaceAfter=3,
               textColor=colors.HexColor(INK))

    def heading(text, kind=None):
        # A heading never sits alone at the foot of a page.
        return [CondPageBreak(34 * mm), Paragraph(text, kind or h2)]
    decided = style("decided", fontSize=11, leading=17, spaceBefore=6, spaceAfter=6)

    flow = [Paragraph(e(sample["filename"]), h1),
            Paragraph("SHA-256 " + e(str(sample.get("hashes", {}).get("sha256") or "")), mono),
            Spacer(1, 5 * mm)]

    # ---- the answer --------------------------------------------------------
    accent = colors.HexColor(VERDICT_COLOURS.get(verdict["verdict"], MUTED))
    on_accent = colors.HexColor(VERDICT_TEXT.get(verdict["verdict"], "#ffffff"))
    chip = Table([[Paragraph("<b>{0}</b>".format(e(verdict["verdict"].capitalize())),
                             style("chip", fontSize=12, leading=15, textColor=on_accent, alignment=1))]],
                 colWidths=[34 * mm])
    chip.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), accent), ("ROUNDEDCORNERS", [4] * 4),
                              ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
    score = Paragraph('<font size="18"><b>{0:.0f}</b></font> <font color="{1}">of 100 threat score</font>'.format(
        verdict["threat_score"], MUTED), style("score", fontSize=9, leading=20, textColor=colors.HexColor(INK)))
    answer = Table([[chip, score]], colWidths=[40 * mm, None], hAlign="LEFT")
    answer.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 0)]))
    flow.append(answer)
    decisive = payload.get("decisive_finding")
    if decisive:
        flow.append(Paragraph('<font backColor="{0}" color="{1}">{2}</font> {3}'.format(
            MARK, INK, e(decisive["lead"]), e(decisive["rest"])), decided))
        flow.append(Paragraph("Decisive finding, from {0}{1}".format(
            e(decisive["source"]), ", " + e(decisive["technique"]) if decisive["technique"] else ""), muted))
    flow.append(Spacer(1, 4 * mm))
    facts = [("Severity", verdict["severity"].capitalize()), ("Confidence", "{0:.0%}".format(verdict["confidence"])),
             ("Family", verdict["malware_family"] or "Not attributed"),
             ("ATT&amp;CK techniques", payload["attack"]["technique_count"]),
             ("Indicators", payload["iocs"]["actionable_count"])]
    table = Table([[Paragraph('<font color="{0}" size="8">{1}</font><br/>{2}'.format(MUTED, k, e(str(v))),
                              style("fact", fontSize=10, leading=14, textColor=colors.HexColor(INK)))
                    for k, v in facts]], colWidths=[width / len(facts)] * len(facts), hAlign="LEFT")
    table.setStyle(TableStyle([("LINEABOVE", (0, 0), (-1, 0), .6, colors.HexColor(RULE)),
                               ("LINEBELOW", (0, 0), (-1, 0), .6, colors.HexColor(RULE)),
                               ("LEFTPADDING", (0, 0), (-1, -1), 0), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 7)]))
    flow.append(table)

    if verdict["summary"]:
        flow += heading("Executive summary") + [Paragraph(e(tidy(verdict["summary"])), body)]

    view = classification_view(payload.get("malware_classification"))
    if view:
        flow += heading("Malware classification")
        flow.append(_pdf_table([[Paragraph(e(k), muted), Paragraph(e(str(v)), body)]
                                for k, v in view["rows"]], [35 * mm, width - 35 * mm], body))
        if view["reason"]:
            flow.append(Paragraph(e(view["reason"]), body))
        for title, items in (("Supporting evidence", view["supporting"]),
                             ("Contradicting evidence", view["contradictory"]),
                             ("Family signatures matched", view["candidates"])):
            if items:
                flow.append(Paragraph("<b>{0}</b>".format(e(title)), body))
                flow += [Paragraph("- " + e(i), body) for i in items]

    if payload.get("decision_path"):
        flow.append(KeepTogether([Paragraph("How the agent decided", h2),
                                  _pdf_path(payload, width, muted, small, accent)]))

    flow += heading("Scope and limitations")
    for item in payload["limitations"]:
        flow.append(Paragraph("&bull; " + e(tidy(item)), body))

    # ---- specimen ------------------------------------------------------------
    if not payload.get("specimen"):
        flow += heading("Specimen")
    else:
        spec = payload["specimen"]
        legend = "&nbsp;&nbsp;&nbsp;".join('<font color="{0}">&#9632;</font> {1} {2:.0f}%'.format(
            SPECIMEN_COLOURS[k], e(label), spec["shares"][k])
            for k, label in SPECIMEN_LABELS.items() if spec["shares"][k])
        flow.append(KeepTogether([
            Paragraph("Specimen", h2), _pdf_specimen(spec, width), Spacer(1, 2 * mm), Paragraph(legend, muted),
            Paragraph("The file's own bytes, in order. One square is about {0:,} bytes".format(
                spec["bytes_per_cell"]), muted), Spacer(1, 3 * mm)]))
    flow.append(_pdf_table([[Paragraph(e(k), muted), Paragraph(e(str(v or "-")), mono)]
                            for k, v in _identity_rows(sample)], [30 * mm, width - 30 * mm], small))

    # ---- evidence ---------------------------------------------------------------
    ev = payload["evidence"]
    flow += heading("Evidence")
    flow.append(Paragraph("{0} supporting, {1} contradictory and {2} contextual records".format(
        ev["supporting_count"], ev["contradictory_count"], ev["neutral_count"]), muted))
    for title, rows, limit in (("Supporting", ev["supporting"], 26), ("Contradictory", ev["contradictory"], 14)):
        if not rows:
            continue
        shown = [["Severity", "Finding", "Source", "Weight"]]
        for row in rows[:limit]:
            shown.append([
                Paragraph('<font color="{0}">&#9632;</font> {1}'.format(
                    SEVERITY_COLOURS.get(row["severity"], MUTED), e(row["severity"].capitalize())), small),
                Paragraph('{0}<br/><font name="Courier" size="7" color="{1}">{2}</font>'.format(
                    e(tidy(row["description"])[:260]), MUTED, e(row["key"])), small),
                row["source_tool"], "{0:.2f}".format(row["weight"])])
        flow += heading(title, h3)
        flow.append(_pdf_table(shown, [26 * mm, width - 66 * mm, 24 * mm, 16 * mm], small, header=muted))
        if len(rows) > limit:
            flow.append(Paragraph("{0} further records are in the HTML and JSON reports".format(
                len(rows) - limit), muted))

    if payload["attack"]["techniques"]:
        flow += heading("MITRE ATT&amp;CK")
        rows = [["Tactic", "Technique", "Id", "Confidence"]]
        for m in payload["attack"]["techniques"][:30]:
            rows.append([m["tactic"], m["subtechnique"] or m["technique"], Paragraph(e(m["display_id"]), mono),
                         "{0:.0%}".format(m["confidence"])])
        flow.append(_pdf_table(rows, [42 * mm, width - 86 * mm, 22 * mm, 22 * mm], small, header=muted))

    flow += heading("Indicators of compromise")
    if payload["iocs"]["actionable"]:
        rows = [["Type", "Indicator (defanged)", "Confidence"]]
        for i in payload["iocs"]["actionable"][:40]:
            rows.append([i["type"], Paragraph(e(i["value"][:110]), mono), "{0:.0%}".format(i["confidence"])])
        flow.append(_pdf_table(rows, [26 * mm, width - 48 * mm, 22 * mm], small, header=muted))
    else:
        flow.append(Paragraph("No actionable indicators were recovered", muted))

    if payload["explainability"]["top_features"]:
        flow += heading("Classification")
        c = payload["classification"]
        flow.append(Paragraph("Model {0} returned a {1:.1%} probability of malice. Positive contributions push "
                              "toward malicious, negative toward benign.".format(
                                  e(c["model"]), c["calibrated_probability"]), body))
        rows = [["Feature", "Value", "Contribution"]]
        for s in payload["explainability"]["top_features"]:
            rows.append([s["label"], str(s["value"]), "{0:+.4f}".format(s["shap_value"])])
        flow.append(_pdf_table(rows, [width - 56 * mm, 28 * mm, 28 * mm], small, header=muted))

    flow += heading("Analyst narrative")
    for insight in payload["insights"]:
        if insight["kind"] == "summary":
            continue                        # already printed on the first page
        flow += heading(e(insight["title"]), h3)
        for block in insight_blocks(insight["body"]):
            if block["type"] == "text":
                flow.append(Paragraph(e(block["text"]), body))
                continue
            for item in block["items"]:
                severity = item["severity"]
                lead = '<font color="{0}">&#9632;</font> {1}. '.format(
                    SEVERITY_COLOURS.get(severity, MUTED), e(severity.capitalize())) if severity else "&bull; "
                notes = "".join("<br/><font color='{0}'>{1}: {2}</font>".format(MUTED, e(a), e(b))
                                for a, b in item["notes"])
                origin = ", ".join(filter(None, (item["source"], item["technique"])))
                tail = " <font color='{0}'>({1})</font>".format(MUTED, e(origin)) if origin else ""
                flow.append(Paragraph(lead + e(item["text"]) + tail + notes, body))

    flow += heading("Tool provenance")
    rows = [["Tool", "Implementation", "Status", "Evidence", "Time"]]
    for t in payload["tooling"]["executions"]:
        rows.append([t["tool"], t["implementation"], t["status"], str(t["evidence_count"]), duration(t["duration_ms"])])
    flow.append(_pdf_table(rows, [width * .28, width * .2, width * .2, width * .14, width * .18], small, header=muted))

    chrome = _pdf_chrome(payload)
    doc.build(flow, onFirstPage=chrome, onLaterPages=chrome)
    return buffer.getvalue()


def _pdf_table(rows, widths, cell_style, header=None):
    wrapped = [[cell if hasattr(cell, "wrap")
                else Paragraph(html.escape(str(cell)), header if header and index == 0 else cell_style)
                for cell in row] for index, row in enumerate(rows)]
    table = Table(wrapped, colWidths=widths, repeatRows=1 if header else 0, hAlign="LEFT")
    commands = [("LINEBELOW", (0, 0), (-1, -1), .4, colors.HexColor(RULE)), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]
    if header:
        commands.append(("LINEBELOW", (0, 0), (-1, 0), .6, colors.HexColor("#a8a8a3")))
    table.setStyle(TableStyle(commands))
    return table


def _pdf_specimen(spec: dict, width: float):
    side = min(width / spec["columns"], 6.2 * mm)
    drawing = Drawing(side * spec["columns"], side * spec["rows"])
    for index, (kind, level) in enumerate(zip(spec["cells"], spec["levels"])):
        y, x = divmod(index, spec["columns"])
        base = colors.HexColor(SPECIMEN_COLOURS[kind])
        mix = SPECIMEN_OPACITY[level] if kind in "dt" else 1.0
        fill = colors.Color(*(1 - (1 - part) * mix for part in (base.red, base.green, base.blue)))
        drawing.add(Rect(x * side, (spec["rows"] - 1 - y) * side, side * .86, side * .86, fillColor=fill, strokeColor=None))
    return drawing


def _pdf_path(payload: dict, width: float, muted, small, accent):
    stages = payload["decision_path"]
    per_row = len(stages) if len(stages) <= 6 else 5
    out = []
    for start in range(0, len(stages), per_row):
        row = stages[start:start + per_row]
        share = width / per_row
        bars, titles = [], []
        for stage in row:
            fill = accent if stage["kind"] == "verdict" else colors.HexColor(STAGE_COLOURS.get(stage["kind"], FILL))
            count, span = len(stage["steps"]), share - 4
            bar = Drawing(span, 12)
            each = span / count
            for i in range(count):
                bar.add(Rect(i * each, 0, max(1.0, each - 1), 12, fillColor=fill, strokeColor=None))
            bars.append(bar)
            titles.append(Paragraph('<font color="{0}"><b>{1}</b></font><br/><font size="7">{2}</font>'.format(
                INK, html.escape(_stage_title(stage, payload)), html.escape(_stage_note(stage, payload))), muted))
        table = Table([bars, titles], colWidths=[share] * len(row), hAlign="LEFT")
        table.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                                   ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                                   ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        out.append(table)
    holder = Table([[t] for t in out], colWidths=[width], hAlign="LEFT")
    holder.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0)]))
    return holder


def _pdf_chrome(payload: dict):
    def draw(canvas, doc) -> None:
        canvas.saveState()
        left, right, top = 18 * mm, A4[0] - 18 * mm, A4[1] - 14 * mm
        canvas.setFillColor(colors.HexColor(MARK))
        canvas.roundRect(left, top - 2.4 * mm, 5 * mm, 5 * mm, 1 * mm, stroke=0, fill=1)
        canvas.setStrokeColor(colors.HexColor(INK))
        canvas.setLineWidth(.9)
        canvas.circle(left + 2.2 * mm, top + .35 * mm, 1.2 * mm, stroke=1, fill=0)
        canvas.line(left + 3.1 * mm, top - .5 * mm, left + 4.1 * mm, top - 1.5 * mm)
        canvas.setFillColor(colors.HexColor(INK))
        canvas.setFont("Helvetica-Bold", 9)
        canvas.drawString(left + 7 * mm, top - .8 * mm, settings.APP_NAME)
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor(MUTED))
        canvas.drawString(left + 25 * mm, top - .8 * mm, "Malware analysis report")
        canvas.drawRightString(right, top - .8 * mm, "{0}, {1} UTC".format(
            payload["sample"]["sample_id"], payload["meta"]["generated_at"][:16].replace("T", " ")))
        canvas.setStrokeColor(colors.HexColor(RULE))
        canvas.setLineWidth(.6)
        canvas.line(left, top - 4.5 * mm, right, top - 4.5 * mm)
        canvas.setFont("Helvetica", 7)
        canvas.drawString(left, 10 * mm, "Analysis assistance; does not replace analyst judgement. "
                                         "Indicators are defanged.")
        canvas.drawRightString(right, 10 * mm, "Page {0}".format(doc.page))
        canvas.restoreState()
    return draw


# ==========================================================================
# Dispatch
# ==========================================================================
RENDERERS = {"json": render_json, "html": render_html, "pdf": render_pdf}
EXTENSIONS = {"json": ".json", "html": ".html", "pdf": ".pdf"}


def available_formats() -> list:
    formats = ["json", "html"]
    if _REPORTLAB:
        formats.append("pdf")
    return formats


def render(payload: dict, fmt: str) -> bytes:
    renderer = RENDERERS.get(fmt)
    if renderer is None:
        raise ValueError("Unsupported report format: {0}".format(fmt))
    return renderer(payload)


def write_report(payload: dict, fmt: str, sample_id: str, run_id: str) -> dict:
    """Render and persist a report under the (non-web-readable) report dir."""
    blob = render(payload, fmt)
    settings.REPORT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    filename = "{0}_{1}_{2}{3}".format(sample_id, run_id, stamp, EXTENSIONS[fmt])
    path = settings.REPORT_DIR / filename
    path.write_bytes(blob)
    log.info("Report written", extra={"path": str(path), "format": fmt,
                                      "bytes": len(blob)})
    return {
        "path": str(path),
        "size": len(blob),
        "sha256": hashlib.sha256(blob).hexdigest(),
        "filename": filename,
    }
