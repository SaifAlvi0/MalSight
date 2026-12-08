"""
Build the FYP-II revised scope proposal (Word) for the supervisor.

    ~/reportenv/bin/python docs/scope-proposal/build_proposal.py [out.docx]

Needs python-docx. The figure is architecture_v2.png, rendered from
architecture_v2.dot with Graphviz. Fill in the names marked [ ... ] before
sending.
"""
from __future__ import annotations

import sys
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

HERE = Path(__file__).resolve().parent
FONT = "Times New Roman"
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "MalSight_FYP-II_Scope_Proposal.docx"


def set_font(run, size=None, bold=None, italic=None):
    run.font.name = FONT
    run._element.rPr.rFonts.set(qn("w:eastAsia"), FONT)
    if size:
        run.font.size = Pt(size)
    if bold is not None:
        run.bold = bold
    if italic is not None:
        run.italic = italic


def para(doc, text="", size=11, bold=False, italic=False, align=None, after=4, before=0):
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(after)
    p.paragraph_format.space_before = Pt(before)
    if align:
        p.alignment = align
    # **bold** segments inside the text
    for i, part in enumerate(text.split("**")):
        if part:
            set_font(p.add_run(part), size, bold or i % 2 == 1, italic)
    return p


def heading(doc, text):
    return para(doc, text, size=12, bold=True, before=6, after=2)


def bullet(doc, text, size=11):
    p = para(doc, "", size=size, after=1)
    p.paragraph_format.left_indent = Cm(0.6)
    p.paragraph_format.first_line_indent = Cm(-0.4)
    set_font(p.add_run("•  "), size)
    for i, part in enumerate(text.split("**")):
        if part:
            set_font(p.add_run(part), size, i % 2 == 1)
    return p


def shade(cell, hex_fill):
    tc_pr = cell._element.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_fill)
    tc_pr.append(shd)


def table(doc, header, rows, widths, size=9.5):
    t = doc.add_table(rows=1, cols=len(header))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, h in enumerate(header):
        c = t.rows[0].cells[i]
        c.text = ""
        set_font(c.paragraphs[0].add_run(h), size, True)
        shade(c, "E8E8E8")
    for row in rows:
        cells = t.add_row().cells
        for i, val in enumerate(row):
            cells[i].text = ""
            p = cells[i].paragraphs[0]
            for j, part in enumerate(val.split("**")):
                if part:
                    set_font(p.add_run(part), size, j % 2 == 1)
    # Fixed layout with explicit grid widths: Word and LibreOffice both honour
    # these, whereas per-cell widths alone are ignored by LibreOffice.
    t.autofit = False
    tbl_pr = t._tbl.tblPr
    layout = OxmlElement("w:tblLayout")
    layout.set(qn("w:type"), "fixed")
    tbl_pr.append(layout)
    for gc, w in zip(t._tbl.tblGrid.findall(qn("w:gridCol")), widths):
        gc.set(qn("w:w"), str(int(w * 567)))
    for row in t.rows:
        for i, w in enumerate(widths):
            row.cells[i].width = Cm(w)
            for p in row.cells[i].paragraphs:
                p.paragraph_format.space_after = Pt(0)
    return t


def build():
    doc = Document()
    sec = doc.sections[0]
    sec.page_height, sec.page_width = Cm(29.7), Cm(21.0)
    sec.top_margin = sec.bottom_margin = Cm(1.8)
    sec.left_margin = sec.right_margin = Cm(2.0)
    normal = doc.styles["Normal"]
    normal.font.name = FONT
    normal.font.size = Pt(11)

    # ---- title block ------------------------------------------------------
    para(doc, "MalSight: Agentic Malware Analysis and Detection Platform", 15, True,
         align=WD_ALIGN_PARAGRAPH.CENTER, after=0)
    para(doc, "Revised scope proposal for FYP-II", 12.5, align=WD_ALIGN_PARAGRAPH.CENTER, after=6)
    para(doc, "**To:** [Supervisor name], Supervisor; [Co-supervisor name], Co-supervisor", 10.5, after=0)
    para(doc, "**From:** [Student 1 name and roll no.], [Student 2 name and roll no.], BS Cyber Security", 10.5, after=0)
    para(doc, "**Date:** 6 December 2026        **FYP-II defence:** 15 December 2026", 10.5, after=4)

    # ---- 1 ----------------------------------------------------------------
    heading(doc, "1.  Feedback and the reason for this proposal")
    para(doc, "Your feedback was that MalSight, as presented, mainly integrates existing tools, and that "
              "running CAPEv2 in a virtual machine would only add one more tool. You asked us to work on "
              "**fileless malware detection**, a **SIEM** and **file integrity monitoring (FIM)**. We also "
              "propose **ransomware detection**, because it builds directly on FIM and can be measured "
              "clearly. The existing platform (agentic static analysis, ML classification, correlation and "
              "reporting) is complete and passes all 628 checks of its acceptance tests on PE, Office, PDF "
              "and script samples; the new work below is added on top of it.", after=3)

    # ---- 2 ----------------------------------------------------------------
    heading(doc, "2.  Proposed scope statement")
    p = para(doc, "“MalSight is an agentic malware analysis and detection platform with its own "
                  "behaviour-based ransomware detection, fileless malware detection and file integrity "
                  "monitoring, feeding a SIEM-style alert and investigation console.”",
             italic=True, after=2)
    p.paragraph_format.left_indent = Cm(0.8)
    p.paragraph_format.right_indent = Cm(0.8)
    para(doc, "External tools (YARA, capa, Ghidra, Sysmon and others) remain evidence sources only. "
              "The three detection engines, their rules and their evaluation are our own design and code.",
         after=3)

    # ---- 3 ----------------------------------------------------------------
    heading(doc, "3.  Our own contribution")
    table(doc, ["Component", "What we build", "How it is measured"], [
        ["**FIM engine**",
         "Baseline of watched files (SHA-256, size, owner, entropy, real type from magic bytes); real-time "
         "change events plus a periodic rescan; baseline signed with HMAC (key in the existing AES vault) so "
         "tampering is detected; changes mapped to ATT&CK (e.g. T1547 autostart, T1565 data manipulation).",
         "Changes detected vs. changes made; baseline tampering detected"],
        ["**Ransomware engine**",
         "Weighted score from several signals, none decisive alone: many files changed by one process within "
         "seconds; entropy jump together with loss of the file header; mass renaming to one new extension; "
         "the same note in many folders; decoy (canary) files touched; recovery-inhibition commands "
         "(T1490, e.g. vssadmin delete shadows).",
         "Detection rate, false alarms, time to detect, files lost before the alert"],
        ["**Fileless engine**",
         "Rules on Windows event data: PowerShell script-block logging (Event 4104, decoded text passed to our "
         "script analyser); suspicious command lines (encoded PowerShell, mshta / regsvr32 / rundll32 / "
         "certutil abuse); WMI subscription persistence (T1546.003); script payloads hidden in the registry; "
         "process injection and LSASS access. Stretch goal: memory analysis of the VM snapshot with Volatility 3.",
         "Detection rate on harmless test techniques; false alarms during normal use"],
        ["**SIEM layer**",
         "One normalised event format in the database; detection rules in the Sigma standard, ATT&CK-mapped; "
         "Alerts and Timeline pages; each alert automatically starts an agent investigation of the file or "
         "script involved (“the SIEM detects, MalSight explains”). Not a full SIEM product.",
         "Time from alert to verdict"],
    ], widths=[3.0, 10.3, 3.7])

    # ---- 4 ----------------------------------------------------------------
    heading(doc, "4.  How it works: two modes (Figure 1)")
    bullet(doc, "**Mode A, sample analysis (existing, extended):** an uploaded sample is analysed statically and, "
                "with recorded approval, run in the isolated Windows 10 VM. The new engines read the VM’s "
                "Sysmon and FIM events, so the report can state behaviour such as “changed 214 files in "
                "9 seconds, entropy 4.1 → 7.98, deleted shadow copies” (example).")
    bullet(doc, "**Mode B, monitoring (new):** a small MalSight sensor on a monitored machine (the Windows 10 VM) "
                "sends file changes and Sysmon / PowerShell events to the server. The engines raise alerts, and "
                "each alert hands the suspicious file or script to the agent for a full investigation.")

    # ---- page 2: figure ---------------------------------------------------
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
    pic = doc.add_paragraph()
    pic.alignment = WD_ALIGN_PARAGRAPH.CENTER
    pic.paragraph_format.space_after = Pt(0)
    pic.add_run().add_picture(str(HERE / "architecture_v2.png"), width=Cm(14.0))
    para(doc, "Figure 1: Proposed architecture. Yellow: new components (our own work); grey: existing "
              "platform; dashed: optional.", 10, True, align=WD_ALIGN_PARAGRAPH.CENTER, after=4)

    # ---- 5 ----------------------------------------------------------------
    heading(doc, "5.  Safe and honest evaluation")
    bullet(doc, "**No live ransomware:** a harmless ransomware simulator (encrypts copies of dummy files in one "
                "test folder, drops a note, runs a no-op shadow-copy command) and harmless Atomic Red Team-style "
                "fileless tests (e.g. encoded PowerShell that only prints text).")
    bullet(doc, "**False alarms:** normal workload such as 7-Zip archiving, saving Office files, software "
                "installation and backups. Research question: compressed and Office files are also "
                "high-entropy, so entropy alone causes false alarms; we measure how much our combined score reduces them.")
    bullet(doc, "**Isolation:** all tests run inside the isolated Windows 10 VM (no shared folders, no internet), "
                "with a snapshot revert after each run. Results are reported exactly as measured.")

    # ---- 6 ----------------------------------------------------------------
    heading(doc, "6.  Out of scope (future work)")
    para(doc, "A full SIEM product (forwarding alerts to Wazuh is optional future work); the CAPEv2 sandbox; "
              "a production-grade endpoint agent or kernel driver; any live malware outside the isolated VM.",
         after=3)

    # ---- 7 ----------------------------------------------------------------
    heading(doc, "7.  Plan to the defence")
    table(doc, ["Dates (Dec)", "Work"], [
        ["6 – 7", "Event store and FIM engine; Sysmon and PowerShell logging set up in the VM"],
        ["8 – 9", "Ransomware engine and harmless simulator; test runs in the VM"],
        ["10", "Fileless engine (core rules)"],
        ["11", "Alerts and Timeline console, Sigma rules, alert-to-agent hand-off"],
        ["12", "Evaluation: detection rate, false alarms, time to detect, files lost"],
        ["13", "Report Chapters 1, 3, 4, 5 and 6 updated"],
        ["14", "Code freeze, rehearsal, backup demo video"],
    ], widths=[2.6, 14.4], size=10)
    para(doc, "Priority if time is short: FIM and ransomware first (core), fileless second, memory "
              "forensics third.", 10.5, italic=True, before=3, after=4)

    # ---- 8 ----------------------------------------------------------------
    heading(doc, "8.  Request")
    para(doc, "We would be grateful if you could confirm this scope by reply, or tell us what to change, so "
              "that we can proceed and update the report chapters accordingly.", after=0)

    doc.core_properties.title = "MalSight FYP-II revised scope proposal"
    doc.save(OUT)
    print("wrote", OUT)


if __name__ == "__main__":
    build()
