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

import datetime as dt
import hashlib
import html
import json
from pathlib import Path

from malsight.config import settings
from malsight.core.logging_conf import get_logger

log = get_logger("malsight.reporting")

try:  # pragma: no cover - optional dependency
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        KeepTogether,
        PageBreak,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    _REPORTLAB = True
except Exception:  # noqa: BLE001
    _REPORTLAB = False

# Muted to match the dashboard's "quiet forensics" palette. These sit on a
# light ground (a report gets printed and emailed), so the tones are darker
# than their on-screen counterparts while keeping the same hue family -
# rose, clay, wheat, sage - and the same instant severity ordering.
SEVERITY_COLOURS = {
    "critical": "#9c4a56",
    "high": "#a06a42",
    "medium": "#8a7038",
    "low": "#4f7589",
    "informational": "#6b6477",
}
VERDICT_COLOURS = {
    "malicious": "#9c4a56",
    "suspicious": "#9c7a3e",
    "benign": "#4f7a5e",
    "unknown": "#6b6477",
}


# ==========================================================================
# JSON
# ==========================================================================
def render_json(payload: dict) -> bytes:
    return json.dumps(payload, indent=2, ensure_ascii=False, default=str).encode("utf-8")


# ==========================================================================
# HTML
# ==========================================================================
def render_html(payload: dict) -> bytes:
    verdict = payload["verdict"]
    sample = payload["sample"]
    run = payload["run"]
    e = html.escape

    accent = VERDICT_COLOURS.get(verdict["verdict"], "#6b6477")
    parts: list[str] = []
    add = parts.append

    add("""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MalSight Report {sid}</title><style>
:root{{--accent:{accent};--ink:#2b2533;--muted:#6f677d;--line:#e8e4ec;--bg:#faf8fb}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--ink);
 font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}}
.wrap{{max-width:1040px;margin:0 auto;padding:32px 24px 72px}}
header{{border-left:6px solid var(--accent);padding:4px 0 4px 20px;margin-bottom:28px}}
h1{{margin:0 0 6px;font-size:26px;letter-spacing:-.02em}}
h2{{margin:36px 0 12px;font-size:17px;letter-spacing:-.01em;
 padding-bottom:7px;border-bottom:2px solid var(--line)}}
h3{{margin:20px 0 8px;font-size:14px;color:var(--muted);
 text-transform:uppercase;letter-spacing:.07em}}
.sub{{color:var(--muted);font-size:13px}}
.verdict{{display:inline-block;background:var(--accent);color:#fff;font-weight:700;
 padding:5px 14px;border-radius:5px;text-transform:uppercase;letter-spacing:.06em;
 font-size:13px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;
 margin:18px 0}}
.card{{background:#fff;border:1px solid var(--line);border-radius:9px;padding:13px 15px}}
.card .k{{font-size:11px;color:var(--muted);text-transform:uppercase;
 letter-spacing:.07em;margin-bottom:4px}}
.card .v{{font-size:19px;font-weight:650;letter-spacing:-.01em}}
table{{width:100%;border-collapse:collapse;background:#fff;font-size:13px;
 border:1px solid var(--line);border-radius:9px;overflow:hidden;margin:10px 0}}
th{{text-align:left;background:#f3f0f6;padding:9px 11px;font-size:11px;
 text-transform:uppercase;letter-spacing:.06em;color:var(--muted);
 border-bottom:1px solid var(--line)}}
td{{padding:9px 11px;border-bottom:1px solid #f2eff5;vertical-align:top}}
tr:last-child td{{border-bottom:none}}
code,.mono{{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px}}
.pill{{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;
 font-weight:650;color:#fff;letter-spacing:.03em}}
.narr{{background:#fff;border:1px solid var(--line);border-left:4px solid var(--accent);
 border-radius:9px;padding:15px 18px;margin:12px 0;white-space:pre-wrap}}
.narr h4{{margin:0 0 7px;font-size:14px}}
.warn{{background:#fffbeb;border:1px solid #fde68a;border-left:4px solid #d97706;
 border-radius:9px;padding:14px 18px;margin:12px 0}}
.warn ul{{margin:7px 0 0;padding-left:20px}}
.warn li{{margin:5px 0}}
footer{{margin-top:44px;padding-top:16px;border-top:1px solid var(--line);
 color:var(--muted);font-size:12px}}
@media print{{body{{background:#fff}}.wrap{{max-width:none;padding:0}}}}
</style></head><body><div class="wrap">""".format(
        sid=e(sample["sample_id"]), accent=accent))

    # ---- header -------------------------------------------------------
    add('<header><h1>Malware Analysis Report</h1>'
        '<div class="sub"><span class="mono">{sid}</span> &middot; {fn} &middot; '
        'generated {ts}</div></header>'.format(
            sid=e(sample["sample_id"]), fn=e(sample["filename"]),
            ts=e(payload["meta"]["generated_at"][:19].replace("T", " ") + " UTC")))

    # ---- verdict ------------------------------------------------------
    add('<p><span class="verdict">{v}</span></p>'.format(e_=None, v=e(verdict["verdict"])))
    add('<div class="grid">')
    for label, value in (
        ("Threat score", "{0:.0f} / 100".format(verdict["threat_score"])),
        ("Severity", verdict["severity"]),
        ("Confidence", "{0:.0%}".format(verdict["confidence"])),
        ("Family class", verdict["malware_family"] or "not attributed"),
        ("ATT&CK techniques", payload["attack"]["technique_count"]),
        ("Actionable IOCs", payload["iocs"]["actionable_count"]),
    ):
        add('<div class="card"><div class="k">{k}</div><div class="v">{v}</div></div>'
            .format(k=e(str(label)), v=e(str(value))))
    add('</div>')

    if verdict["summary"]:
        add('<div class="narr"><h4>Executive summary</h4>{0}</div>'.format(
            e(verdict["summary"])))

    # ---- limitations (deliberately high in the document) --------------
    add('<div class="warn"><strong>Scope and limitations</strong><ul>')
    for item in payload["limitations"]:
        add("<li>{0}</li>".format(e(item)))
    add('</ul></div>')

    # ---- sample ---------------------------------------------------------
    add("<h2>Sample</h2><table><tbody>")
    hashes = sample.get("hashes", {})
    for label, value in (
        ("Filename", sample["filename"]),
        ("Size", "{0:,} bytes".format(sample["size"])),
        ("Format", "{0} / {1} / {2}".format(
            sample["file_format"], sample.get("architecture") or "?",
            sample.get("pe_subsystem") or "?")),
        ("SHA-256", hashes.get("sha256")),
        ("SHA-1", hashes.get("sha1")),
        ("MD5", hashes.get("md5")),
        ("TLSH", "{0} ({1})".format(hashes.get("tlsh") or "-", hashes.get("tlsh_impl"))),
        ("ssdeep", "{0} ({1})".format(hashes.get("ssdeep") or "-", hashes.get("ssdeep_impl"))),
        ("Entropy", "{0:.4f}".format(sample["entropy"])),
        ("Submitted", "{0} by {1}".format(sample.get("created_at", "")[:19],
                                          sample.get("submitted_by"))),
        ("Quarantine", "sealed with {0}".format(sample.get("defang_method"))),
    ):
        add('<tr><th style="width:170px">{k}</th><td class="mono">{v}</td></tr>'.format(
            k=e(label), v=e(str(value or "-"))))
    add("</tbody></table>")

    # ---- evidence -------------------------------------------------------
    ev = payload["evidence"]
    add("<h2>Evidence</h2>")
    add('<p class="sub">{0} item(s): <strong>{1}</strong> supporting, '
        '<strong>{2}</strong> contradictory, {3} contextual.</p>'.format(
            ev["total"], ev["supporting_count"], ev["contradictory_count"],
            ev["neutral_count"]))

    add("<h3>Supporting</h3>")
    add(_evidence_table(ev["supporting"], e))
    if ev["contradictory"]:
        add("<h3>Contradictory</h3>")
        add(_evidence_table(ev["contradictory"], e))

    # ---- ATT&CK ----------------------------------------------------------
    if payload["attack"]["techniques"]:
        add("<h2>MITRE ATT&amp;CK</h2><table><thead><tr>"
            "<th>Tactic</th><th>Technique</th><th>ID</th><th>Conf.</th>"
            "<th>Basis</th></tr></thead><tbody>")
        for m in payload["attack"]["techniques"]:
            add("<tr><td>{t}</td><td>{n}</td><td class='mono'>{i}</td>"
                "<td>{c:.0%}</td><td class='sub'>{r}</td></tr>".format(
                    t=e(m["tactic"]),
                    n=e(m["subtechnique"] or m["technique"]),
                    i=e(m["display_id"]), c=m["confidence"],
                    r=e(m["rationale"][:200])))
        add("</tbody></table>")

    # ---- IOCs -------------------------------------------------------------
    add("<h2>Indicators of compromise</h2>")
    if payload["iocs"]["actionable"]:
        add('<p class="sub">Rendered defanged. '
            'Known-benign values are excluded from this table.</p>')
        add("<table><thead><tr><th>Type</th><th>Indicator</th><th>Source</th>"
            "<th>Conf.</th></tr></thead><tbody>")
        for i in payload["iocs"]["actionable"]:
            add("<tr><td>{t}</td><td class='mono'>{v}</td><td class='sub'>{s}</td>"
                "<td>{c:.0%}</td></tr>".format(
                    t=e(i["type"]), v=e(i["value"]),
                    s=e("{0} / {1}".format(i["source_tool"], i["source_component"])),
                    c=i["confidence"]))
        add("</tbody></table>")
    else:
        add('<p class="sub">No actionable indicators were recovered.</p>')

    # ---- classification + SHAP --------------------------------------------
    if payload["classification"]:
        c = payload["classification"]
        add("<h2>Classification and explainability</h2>")
        add('<p class="sub">Model <strong>{m}</strong> ({src}, {cal} calibration) '
            'returned <strong>{p:.1%}</strong> probability of malice at a {b} '
            'confidence band.</p>'.format(
                m=e(c["model"]), src=e(c["model_source"]),
                cal=e(c["calibration_method"]), p=c["calibrated_probability"],
                b=e(c["confidence_band"].replace("_", " "))))
        if payload["explainability"]["top_features"]:
            engine = payload["explainability"].get("engine")
            note = payload["explainability"].get("unit_note")
            if engine or note:
                add('<p class="sub">Attribution engine: <strong>{0}</strong>. {1}</p>'.format(
                    e(str(engine or "unknown")), e(str(note or ""))))
            add("<table><thead><tr><th>#</th><th>Feature</th><th>Value</th>"
                "<th>Contribution</th><th>Interpretation</th></tr></thead><tbody>")
            for s in payload["explainability"]["top_features"]:
                colour = "#b91c1c" if s["shap_value"] > 0 else "#15803d"
                add("<tr><td>{r}</td><td>{l}</td><td class='mono'>{v}</td>"
                    "<td class='mono' style='color:{col};font-weight:650'>{sv:+.4f}</td>"
                    "<td class='sub'>{x}</td></tr>".format(
                        r=s["rank"], l=e(s["label"]), v=e(str(s["value"])),
                        col=colour, sv=s["shap_value"], x=e(s["explanation"])))
            add("</tbody></table>")

    # ---- dynamic ------------------------------------------------------------
    if payload["dynamic"]:
        d = payload["dynamic"]
        add("<h2>Behavioural analysis</h2>")
        add('<div class="warn">{0}</div>'.format(e(d["caveat"])))
        add('<p class="sub">Backend <strong>{b}</strong>, {n} event(s).</p>'.format(
            b=e(d["backend"]), n=d.get("event_count", 0)))
        if d.get("events"):
            add("<table><thead><tr><th>+ms</th><th>Source</th><th>Operation</th>"
                "<th>Target</th><th>Sev</th></tr></thead><tbody>")
            for ev_row in d["events"][:80]:
                add("<tr><td class='mono'>{o}</td><td>{s}</td><td>{op}</td>"
                    "<td class='mono'>{t}</td><td>{sv}</td></tr>".format(
                        o=ev_row["offset_ms"], s=e(ev_row["source"]),
                        op=e(ev_row["operation"]), t=e(str(ev_row["target"])[:90]),
                        sv=e(ev_row["severity"])))
            add("</tbody></table>")

    # ---- narrative -----------------------------------------------------------
    add("<h2>Analyst narrative</h2>")
    for insight in payload["insights"]:
        add('<div class="narr"><h4>{t}</h4>{b}</div>'.format(
            t=e(insight["title"]), b=e(insight["body"])))

    # ---- tooling -------------------------------------------------------------
    add("<h2>Tool provenance</h2>")
    add('<p class="sub">Every finding above traces to one of these executions. '
        '&quot;fallback&quot; means MalSight\'s internal parser produced the result '
        'because the native tool was not installed.</p>')
    add("<table><thead><tr><th>Tool</th><th>Implementation</th><th>Status</th>"
        "<th>Evidence</th><th>Duration</th></tr></thead><tbody>")
    for t in payload["tooling"]["executions"]:
        add("<tr><td>{n}</td><td>{i}</td><td>{s}</td><td>{e_}</td>"
            "<td class='mono'>{d} ms</td></tr>".format(
                n=e(t["tool"]), i=e(t["implementation"]), s=e(t["status"]),
                e_=t["evidence_count"], d=t["duration_ms"]))
    add("</tbody></table>")

    # ---- agent timeline -------------------------------------------------------
    if payload["timeline"]:
        add("<h2>Investigation timeline</h2>")
        add('<p class="sub">The orchestrator agent\'s decisions, in order, with the '
            'reasoning recorded at each step.</p>')
        add("<table><thead><tr><th>#</th><th>Phase</th><th>Action</th>"
            "<th>Reasoning</th></tr></thead><tbody>")
        for s in payload["timeline"]:
            add("<tr><td class='mono'>{i}</td><td>{p}</td><td>{a}</td>"
                "<td class='sub'>{r}</td></tr>".format(
                    i=s["step_index"], p=e(s["phase"]), a=e(s["action"]),
                    r=e(s["rationale"][:400])))
        add("</tbody></table>")

    add('<footer>Generated by {g} &middot; run {r} &middot; feature schema {f}. '
        'Indicators are defanged for safe display. This report is analysis '
        'assistance and does not replace analyst judgement.</footer>'.format(
            g=e(payload["meta"]["generator"]), r=e(run["run_id"]),
            f=e(payload["meta"]["feature_schema"])))
    add("</div></body></html>")
    return "".join(parts).encode("utf-8")


def _evidence_table(rows: list, e) -> str:
    if not rows:
        return '<p class="sub">None recorded.</p>'
    out = ["<table><thead><tr><th>Severity</th><th>Finding</th><th>Source</th>"
           "<th>Weight</th></tr></thead><tbody>"]
    for row in rows:
        colour = SEVERITY_COLOURS.get(row["severity"], "#6b6477")
        out.append(
            "<tr><td><span class='pill' style='background:{c}'>{s}</span></td>"
            "<td><strong>{k}</strong><br><span class='sub'>{d}</span></td>"
            "<td class='sub'>{t}<br><span class='mono'>{i}</span></td>"
            "<td class='mono'>{w:.2f}</td></tr>".format(
                c=colour, s=e(row["severity"]), k=e(row["key"]),
                d=e(row["description"][:320]), t=e(row["source_tool"]),
                i=e(row["implementation"]), w=row["weight"]))
    out.append("</tbody></table>")
    return "".join(out)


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

    verdict = payload["verdict"]
    sample = payload["sample"]
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4,
        leftMargin=18 * mm, rightMargin=18 * mm,
        topMargin=16 * mm, bottomMargin=16 * mm,
        title="MalSight Report {0}".format(sample["sample_id"]),
        author="MalSight",
    )

    styles = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=styles["BodyText"], fontSize=8.5,
                          leading=12, alignment=TA_LEFT)
    small = ParagraphStyle("small", parent=body, fontSize=7.5, leading=10,
                           textColor=colors.HexColor("#6f677d"))
    h1 = ParagraphStyle("h1", parent=styles["Heading1"], fontSize=17, spaceAfter=4,
                        textColor=colors.HexColor("#2b2533"))
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], fontSize=11.5,
                        spaceBefore=13, spaceAfter=5,
                        textColor=colors.HexColor("#2b2533"))

    accent = colors.HexColor(VERDICT_COLOURS.get(verdict["verdict"], "#6b6477"))
    flow = []

    flow.append(Paragraph("Malware Analysis Report", h1))
    flow.append(Paragraph(
        "{0} &middot; {1} &middot; generated {2} UTC".format(
            sample["sample_id"], html.escape(sample["filename"]),
            payload["meta"]["generated_at"][:19].replace("T", " ")), small))
    flow.append(Spacer(1, 7 * mm))

    # Verdict band
    summary_table = Table([[
        Paragraph("<b>{0}</b>".format(verdict["verdict"].upper()),
                  ParagraphStyle("v", parent=body, fontSize=14,
                                 textColor=colors.white)),
        Paragraph(
            "Threat score <b>{0:.0f}/100</b><br/>Severity <b>{1}</b><br/>"
            "Confidence <b>{2:.0%}</b><br/>Family <b>{3}</b>".format(
                verdict["threat_score"], verdict["severity"],
                verdict["confidence"], verdict["malware_family"] or "not attributed"),
            ParagraphStyle("vd", parent=body, textColor=colors.white, fontSize=8.5)),
    ]], colWidths=[46 * mm, None])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), accent),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 9),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
    ]))
    flow.append(summary_table)
    flow.append(Spacer(1, 5 * mm))

    if verdict["summary"]:
        flow.append(Paragraph("Executive summary", h2))
        flow.append(Paragraph(html.escape(verdict["summary"]), body))

    flow.append(Paragraph("Scope and limitations", h2))
    for item in payload["limitations"]:
        flow.append(Paragraph("&bull; " + html.escape(item), small))

    # Sample identity
    flow.append(Paragraph("Sample", h2))
    hashes = sample.get("hashes", {})
    flow.append(_pdf_table([
        ["Filename", sample["filename"]],
        ["Size", "{0:,} bytes".format(sample["size"])],
        ["Format", "{0} / {1}".format(sample["file_format"],
                                      sample.get("architecture") or "?")],
        ["SHA-256", hashes.get("sha256", "")],
        ["MD5", hashes.get("md5", "")],
        ["Entropy", "{0:.4f}".format(sample["entropy"])],
    ], [34 * mm, None], body))

    # Evidence
    ev = payload["evidence"]
    flow.append(Paragraph("Supporting evidence ({0})".format(ev["supporting_count"]), h2))
    rows = [["Sev", "Finding", "Source", "Wt"]]
    for row in ev["supporting"][:26]:
        rows.append([
            row["severity"][:4],
            Paragraph("<b>{0}</b><br/>{1}".format(
                html.escape(row["key"]), html.escape(row["description"][:210])), small),
            row["source_tool"],
            "{0:.2f}".format(row["weight"]),
        ])
    flow.append(_pdf_table(rows, [13 * mm, None, 20 * mm, 12 * mm], small, header=True))

    if ev["contradictory"]:
        flow.append(Paragraph("Contradictory evidence ({0})".format(
            ev["contradictory_count"]), h2))
        rows = [["Finding", "Source", "Wt"]]
        for row in ev["contradictory"][:14]:
            rows.append([
                Paragraph("<b>{0}</b><br/>{1}".format(
                    html.escape(row["key"]),
                    html.escape(row["description"][:210])), small),
                row["source_tool"], "{0:.2f}".format(row["weight"]),
            ])
        flow.append(_pdf_table(rows, [None, 22 * mm, 12 * mm], small, header=True))

    # ATT&CK
    if payload["attack"]["techniques"]:
        flow.append(PageBreak())
        flow.append(Paragraph("MITRE ATT&amp;CK", h2))
        rows = [["Tactic", "Technique", "ID", "Conf"]]
        for m in payload["attack"]["techniques"][:30]:
            rows.append([m["tactic"], m["subtechnique"] or m["technique"],
                         m["display_id"], "{0:.0%}".format(m["confidence"])])
        flow.append(_pdf_table(rows, [34 * mm, None, 20 * mm, 13 * mm],
                               small, header=True))

    # IOCs
    flow.append(Paragraph("Indicators of compromise (defanged)", h2))
    if payload["iocs"]["actionable"]:
        rows = [["Type", "Indicator", "Conf"]]
        for i in payload["iocs"]["actionable"][:40]:
            rows.append([i["type"], Paragraph(html.escape(i["value"][:110]), small),
                         "{0:.0%}".format(i["confidence"])])
        flow.append(_pdf_table(rows, [22 * mm, None, 13 * mm], small, header=True))
    else:
        flow.append(Paragraph("No actionable indicators were recovered.", small))

    # Explainability
    if payload["explainability"]["top_features"]:
        flow.append(Paragraph("Classification drivers", h2))
        rows = [["#", "Feature", "Value", "Contribution"]]
        for s in payload["explainability"]["top_features"]:
            rows.append([str(s["rank"]), s["label"], str(s["value"]),
                         "{0:+.4f}".format(s["shap_value"])])
        flow.append(_pdf_table(rows, [8 * mm, None, 24 * mm, 26 * mm],
                               small, header=True))

    # Narrative
    flow.append(PageBreak())
    flow.append(Paragraph("Analyst narrative", h2))
    for insight in payload["insights"]:
        block = [Paragraph("<b>{0}</b>".format(html.escape(insight["title"])), body)]
        for line in insight["body"].split("\n"):
            if line.strip():
                block.append(Paragraph(html.escape(line), small))
        block.append(Spacer(1, 3 * mm))
        flow.append(KeepTogether(block))

    doc.build(flow, onFirstPage=_pdf_footer, onLaterPages=_pdf_footer)
    return buffer.getvalue()


def _pdf_table(rows, widths, style, header: bool = False):
    wrapped = []
    for index, row in enumerate(rows):
        cells = []
        for cell in row:
            cells.append(cell if hasattr(cell, "wrap")
                         else Paragraph(html.escape(str(cell)), style))
        wrapped.append(cells)

    table = Table(wrapped, colWidths=widths, repeatRows=1 if header else 0)
    commands = [
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#e8e4ec")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 3.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
    ]
    if header:
        commands.append(("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f3f0f6")))
    table.setStyle(TableStyle(commands))
    return table


def _pdf_footer(canvas, doc) -> None:
    canvas.saveState()
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(colors.HexColor("#9a93a6"))
    canvas.drawString(18 * mm, 10 * mm,
                      "MalSight {0} - analysis assistance; indicators are "
                      "defanged".format(settings.VERSION))
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, "Page {0}".format(doc.page))
    canvas.restoreState()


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
