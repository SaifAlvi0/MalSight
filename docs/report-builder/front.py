"""Front pages of the FYP-II report, in the order and wording of the
department's final report template (FYP-grandFinal). Fields that the
students have not given yet are left as blank lines to fill in by hand."""
from pathlib import Path

from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Inches, Pt

from docbuild import BODY_FONT, REPORT_TITLE

ASSETS = Path(__file__).resolve().parent / "assets"
SHORT_TITLE = "MalSight"
SUBTITLE = ("An Explainable Agentic Platform for Malware Analysis, Ransomware Detection and File Integrity "
            "Monitoring")
BLANK = "____________________"

# name, registration number, CGPA, contact number, batch of joining.
# Session and batch below follow the registration numbers (233xxx = Fall
# 2023); check them before printing.
STUDENTS = [
    ("Saif Ur Rehman Alvi", "233629", "3.11", "", "BSCYS-Fall-2023"),
    ("Usaid Riaz", "233662", "", "", "BSCYS-Fall-2023"),
]

# Contact numbers and any missing CGPA stay out of git (the repository is
# public): put them in students.local.json next to this file, for example
# {"233662": {"cgpa": "2.82", "contact": "+92 ..."}}. That file is ignored.
_LOCAL = Path(__file__).resolve().parent / "students.local.json"
if _LOCAL.is_file():
    import json
    _extra = json.loads(_LOCAL.read_text(encoding="utf-8"))
    STUDENTS = [(n, r, _extra.get(r, {}).get("cgpa") or c, _extra.get(r, {}).get("contact") or t, b)
                for n, r, c, t, b in STUDENTS]
DEGREE = "BSCYS"
SESSION = "2023 - 2027"
SUPERVISOR = "Abdul Qadeer"
CO_SUPERVISOR = "Tahir Khalil"

PROBLEM = ("Signature-based antivirus and static classifiers miss much packed and obfuscated malware, and they "
           "cannot see the behaviour that gives ransomware away. Detectors that rely on one signal, such as file "
           "entropy, raise false alarms on ordinary compressed files, and SIEM alerts leave the analysis of the "
           "file behind them to a separate, manual workflow. MalSight is an agentic platform that analyses "
           "Windows programs, Office documents, PDF files and scripts with explained verdicts, detects "
           "ransomware and unauthorised file changes from several behavioural signals together, analyses "
           "AI-enabled malware in an isolated virtual machine, and hands the file behind an alert to an "
           "automatic investigation.")

DEDICATION = ("We dedicate this work to our parents, whose prayers, patience and support carried us through "
              "four years of study, and to our teachers at Air University Multan Campus, who taught us how to "
              "ask the right questions about security.")

ACKNOWLEDGEMENT = [
    "First of all we thank Allah Almighty, the Most Gracious and Most Merciful, who gave us the health and "
    "strength to finish this project.",
    "We are grateful to our supervisor, {0}, and our co-supervisor, {1}, for their guidance during both "
    "semesters of the project. Their feedback after FYP-I changed the direction of this work: they asked us to "
    "build detection methods of our own instead of only connecting existing tools, and the ransomware and file "
    "integrity engines in this report are the result.".format(SUPERVISOR, CO_SUPERVISOR),
    "We also thank the faculty of the Department of Computer Science for what they taught us, and our families "
    "and friends for their patience during the long evenings spent testing in the lab.",
]

ABSTRACT = [
    "Malware analysts still run several tools by hand and combine the results themselves, static classifiers "
    "give a label without the evidence behind it, and behavioural detectors that rely on file entropy alone "
    "flag ordinary compressed files. This project presents MalSight, an agentic malware analysis and detection "
    "platform. An orchestrator agent analyses Windows programs, Office documents, PDF files and scripts with 14 "
    "static evidence sources, measures whether the evidence is sufficient, and runs further tools only to close "
    "named gaps, recording every step so that the analyst can follow it live. A tuned XGBoost model trained on "
    "EMBER2024 with a split by time scores each Windows program; on 150,356 later test files it reached a ROC "
    "AUC of 0.9970 and caught 94.4% of the malware with 0.84% false alarms, and each prediction is explained "
    "with SHAP.",
    "MalSight adds detection engines of its own. A file integrity monitoring engine keeps an HMAC-signed baseline "
    "of watched folders and plants decoy files, and a ransomware engine combines several signals, among them "
    "header loss together with a rise in entropy, so that compression alone does not raise an alarm. In "
    "monitoring tests it detected 40 of 40 simulated attacks with no false alarm in 40 benign workloads, while "
    "an entropy-only detector raised 30 false alarms. A behaviour engine with its own kernel event collector "
    "scores samples detonated in an isolated Windows 10 virtual machine and judged all 16 attack runs as "
    "ransomware and none of 10 benign runs. A stand-in AI service inside the machine records what AI-enabled "
    "malware asks for and links each answer to the actions that follow. On 55 real malware samples MalSight "
    "flagged 53 statically, and 43 were fully detonated in the isolated machine without harm to the host.",
]

KEYWORDS = ("Keywords: malware analysis, agentic AI, explainable machine learning, ransomware detection, file "
            "integrity monitoring, SIEM, LLM-enabled malware")


def _p(doc, text="", size=12, bold=False, align=WD_ALIGN_PARAGRAPH.CENTER, underline=False, after=0,
       italic=False, before=0):
    p = doc.add_paragraph()
    p.alignment = align
    p.paragraph_format.space_after = Pt(after)
    p.paragraph_format.space_before = Pt(before)
    if text:
        r = p.add_run(text)
        r.font.size, r.font.name, r.bold, r.underline, r.italic = Pt(size), BODY_FONT, bold, underline, italic
    return p


def _rule(p):
    p.paragraph_format.space_after = Pt(6)
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    ppr = p._p.get_or_add_pPr()
    bdr = OxmlElement("w:pBdr")
    b = OxmlElement("w:bottom")
    for k, v in (("w:val", "single"), ("w:sz", "8"), ("w:space", "1"), ("w:color", "000000")):
        b.set(qn(k), v)
    bdr.append(b)
    ppr.append(bdr)


def _logo(doc, width=2.2):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.add_run().add_picture(str(ASSETS / "au_logo.png"), width=Inches(width))


def _box(builder, rows, widths, size=10):
    """A plain bordered form table. rows: list of lists of (text, bold,
    underline) or plain strings; a one-item row spans the table."""
    doc = builder.doc
    table = doc.add_table(rows=0, cols=len(widths))
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    builder._borders(table)
    for row in rows:
        r = table.add_row()
        cells = r.cells
        if len(row) == 1:
            cells = [cells[0].merge(cells[-1])]
        for i, item in enumerate(row):
            if isinstance(item, str):
                item = (item, False, False)
            text, bold, underline = item
            lines = text.split("\n")
            for j, line in enumerate(lines):
                p = cells[i].paragraphs[0] if j == 0 else cells[i].add_paragraph()
                p.paragraph_format.space_after = Pt(0)
                run = p.add_run(line)
                run.font.size, run.font.name, run.bold, run.underline = Pt(size), BODY_FONT, bold, underline
            if len(row) > 1:
                cells[i].width = Inches(widths[i])
    return table


def title_pages(builder):
    doc = builder.doc
    # Page 1: title page (no header or footer)
    _p(doc, REPORT_TITLE, 14, after=4)
    _rule(_p(doc))
    _p(doc)
    _logo(doc, 2.6)
    _p(doc)
    _p(doc)
    for name, reg, *_ in STUDENTS:
        _p(doc, "{0} - {1}".format(name, reg), 12, after=12)
    _p(doc, "Session: " + SESSION, 12, before=6, after=12)
    _rule(_p(doc))
    _p(doc)
    _p(doc, "DEPARTMENT OF COMPUTER SCIENCE", 12, after=6)
    _p(doc, "AIR UNIVERSITY MULTAN CAMPUS", 12)
    builder.pagebreak()

    # Page 2: submission page
    _logo(doc, 2.2)
    _p(doc)
    _p(doc, REPORT_TITLE, 13, after=24)
    _p(doc, "Final Year Project report submitted in partial fulfilment of the requirements for the Bachelor of "
            "Science Degree in Department of Computer Science", 11, after=24)
    for name, *_ in STUDENTS:
        _p(doc, "{0} ({1})".format(name, DEGREE), 12, after=6)
    _p(doc)
    _p(doc, "Supervisor", 12, after=4)
    _p(doc, SUPERVISOR, 12, after=12)
    _p(doc, "Co-Supervisor", 12, after=4)
    _p(doc, CO_SUPERVISOR, 12)
    builder.pagebreak()

    # Page 3: Bismillah
    for _ in range(8):
        _p(doc)
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.add_run().add_picture(str(ASSETS / "bismillah.png"), width=Inches(4.0))
    _p(doc, "In the name of Allah Most Gracious, Most Merciful", 14, bold=True, underline=True, before=12)
    builder.pagebreak()


def approval_form(builder):
    doc = builder.doc
    _box(builder, [[("AIR UNIVERSITY MULTAN CAMPUS\nPROJECT SUPERVISOR & TOPIC APPROVEL FORM", True, False)]],
         [6.5])
    _p(doc, after=6)
    for name, reg, _, contact, batch in STUDENTS:
        _box(builder, [
            [("Student Name:", True, True), ("Registration No.", True, True), reg],
            [name, ("Contact No.", True, True), contact],
            [("Degree", True, True), DEGREE, ""],
            [("Batch of Joining", True, True), batch, ""],
        ], [3.1, 1.6, 1.8])
        _p(doc, after=6)
    _box(builder, [[("Supervisor Name: ", True, True)],
                   [("Project Title: " + REPORT_TITLE, True, False)],
                   [("Comments:\n\n\n\n", True, True)]], [6.5])
    t = doc.tables[-1]
    t.rows[0].cells[0].paragraphs[0].add_run(SUPERVISOR).font.size = Pt(10)
    _p(doc, after=10)
    _box(builder, [[("Approval by Final Year Project Committee:\n\n\n\n"
                     "______________________      ______________________      ______________________\n"
                     "      Supervisor                          Internal Examiner                   Faculty "
                     "Member\n\n\n"
                     "______________________                                   ______________________\n"
                     "  Head of Department                                                          Director",
                     True, False)]], [6.5])
    builder.pagebreak()


def proposal_form(builder):
    doc = builder.doc
    rows = [[("AIR UNIVERSITY MULTAN CAMPUS\nDepartment of Computer Science\nPROJECT PROPOSAL SUBMISSION FORM",
              True, False)]]
    _box(builder, rows, [6.5])
    for name, reg, cgpa, _, batch in STUDENTS:
        _box(builder, [[("Personal Information", True, True)]], [6.5])
        _box(builder, [[("Name", True, False), name, ("Registration No.", True, False), reg,
                        ("CGPA", True, False), cgpa or ""],
                       [("Batch of Joining", True, False), batch, "", "", "", ""]],
             [1.2, 1.5, 1.3, 0.9, 0.7, 0.9])
    _box(builder, [
        [("Project Completion Deadline:", True, True)],
        [("Project Title:  " + REPORT_TITLE, True, False)],
        [("Problem Statement:", True, True)],
        [PROBLEM],
        [("Project development:", True, True)],
        [("Supervisor Name:  " + SUPERVISOR, True, False)],
        [("Supervisor Remarks: ________________________________________________", True, False)],
        [("Head of Department Approval\n\nApproved / Not Approved\n\n"
          "Signature: ________________          Date: ________________", True, False)],
    ], [6.5])
    builder.pagebreak()


def defence_sheet(builder):
    doc = builder.doc
    _p(doc, "AIR UNIVERSITY MULTAN CAMPUS", 11, bold=True)
    _p(doc, "Department of Computer Science", 10, bold=True, after=12)
    _p(doc, "DEFENCE APPROVAL SHEET", 11, bold=True, after=18)
    names = ", ".join("{0}, Registration No: {1}".format(n, r) for n, r, *_ in STUDENTS)
    p = doc.add_paragraph(style="Body")
    p.add_run("This is certified that we have read the project entitled ")
    p.add_run("\u201c{0}\u201d".format(REPORT_TITLE)).bold = True
    p.add_run(" submitted by {0}. It is our judgment that this project work is of sufficient standard to "
              "warrant its acceptance by Air University Multan Campus, for the Bachelor of Science Degree."
              .format(names))
    _p(doc, after=12)
    for role, name, lines in (("External Examiner:", BLANK, []),
                              ("Internal Examiner:", BLANK, []),
                              ("Project Supervisor:", SUPERVISOR, ["Department of Computer Science",
                                                                   "Air University Multan"]),
                              ("Chair Department:", BLANK, ["Department of Computer Science",
                                                            "Air University Multan"])):
        _p(doc, role + "\t\t\t\t\t\t\t______________________", 10, bold=True, align=WD_ALIGN_PARAGRAPH.LEFT)
        _p(doc, name, 10, bold=True, align=WD_ALIGN_PARAGRAPH.LEFT)
        for line in lines:
            _p(doc, line, 10, align=WD_ALIGN_PARAGRAPH.LEFT)
        _p(doc, after=14)
    _p(doc, "Date: ________________", 10)
    builder.pagebreak()


def attestation(builder):
    doc = builder.doc
    _p(doc, "Attestation of Authorship", 12, bold=True, after=24)
    p = doc.add_paragraph(style="Body")
    p.paragraph_format.line_spacing = 2.0
    p.add_run("We hereby declare that this submission is our own work and that, to the best of our knowledge "
              "and belief, it contains no material previously published or written by another person nor "
              "material which has been accepted for the award of any other degree or diploma of the university "
              "or other institute of higher learning, except where due acknowledgment has been made in the text.")
    _p(doc, after=24)
    for name, *_ in STUDENTS:
        _p(doc, "Signature: \u2026\u2026\u2026\u2026.", 10, align=WD_ALIGN_PARAGRAPH.RIGHT, after=4)
        _p(doc, "Name: " + name, 10, align=WD_ALIGN_PARAGRAPH.RIGHT, after=18)
    _p(doc, "Date: \u2026\u2026\u2026\u2026\u2026\u2026", 10, align=WD_ALIGN_PARAGRAPH.RIGHT)
    builder.pagebreak()


def completion_certificate(builder):
    doc = builder.doc
    _p(doc, "PROJECT COMPLETION CERTIFICATE", 12, bold=True, after=18)
    names = ", ".join("{0}, Registration No. {1}".format(n, r) for n, r, *_ in STUDENTS[:-1])
    names += " and {0}, Registration No. {1}".format(STUDENTS[-1][0], STUDENTS[-1][1])
    p = doc.add_paragraph(style="Body")
    p.add_run("It is certified that the project entitled ")
    p.add_run(REPORT_TITLE).italic = True
    p.add_run(" has been completed by {0} under my supervision. It is also certified that the project is based "
              "on original project work and meets all criteria and standards laid down for the Bachelor of "
              "Science Degree.".format(names))
    _p(doc, after=12)
    builder.para("The following areas have been critically monitored:")
    builder.bullets(["Conformance of IEEE format.", "Precision & correctness of the language.",
                     "Literature Review is relevant & comprehensive.", "Relevance of Reference with the text.",
                     "Methodology and Estimation techniques are appropriate."], numbered=True)
    _p(doc, after=30)
    for label in ("Name & Signature: ", "Designation: ", "Date: "):
        _p(doc, label + "______________________________", 11, align=WD_ALIGN_PARAGRAPH.LEFT, after=12)
    builder.pagebreak()


def binding_form(builder):
    doc = builder.doc
    _p(doc, "FYP Binding Review Form", 14, bold=True)
    _p(doc, "(To be filled by FYP Coordinator)", 11, after=24)
    _p(doc, "I hereby declare that the submission is as per the AUMC FYP guidelines and includes a signed copy "
            "of the following documents:", 11, align=WD_ALIGN_PARAGRAPH.LEFT, after=18)
    _p(doc, "(please \u2713 the boxes if the documents are placed in the binding)", 10, italic=True,
       align=WD_ALIGN_PARAGRAPH.LEFT, after=12)
    for item in ("Plagiarism Report", "Project Supervisor & Topic Approval Form", "Project Proposal Submission "
                 "Form", "Defence Approval Sheet", "Attestation of Authorship", "Project Completion Certificate"):
        p = _p(doc, "\u2610      " + item, 11, align=WD_ALIGN_PARAGRAPH.LEFT, after=10)
        p.paragraph_format.left_indent = Inches(0.4)
    _p(doc, after=40)
    for label in ("FYP Coordinator Name & Signature", "Designation", "Date"):
        _p(doc, "______________________________", 10, align=WD_ALIGN_PARAGRAPH.LEFT)
        _p(doc, label, 9, align=WD_ALIGN_PARAGRAPH.LEFT, after=14)
    builder.pagebreak()


def plagiarism_notice(builder):
    doc = builder.doc
    _p(doc, "Air University Multan Campus", 12, bold=True)
    _p(doc, "Department of Computer Science", 12, bold=True, after=18)
    _p(doc, "Date: ________________", 11, align=WD_ALIGN_PARAGRAPH.RIGHT, after=18)
    _p(doc, "NOTIFICATION", 11, bold=True, underline=True, after=18)
    names = ", ".join(n for n, *_ in STUDENTS)
    regs = ", ".join(r for _, r, *_ in STUDENTS)
    for label, value in (("Subject", "Plagiarism Checking for BSCYS FYP"), ("Title of FYP", REPORT_TITLE),
                         ("Name of Students", names)):
        p = _p(doc, align=WD_ALIGN_PARAGRAPH.LEFT)
        r = p.add_run(label + ": ")
        r.bold, r.font.size = True, Pt(10)
        p.add_run(value).font.size = Pt(10)
    _p(doc, after=8)
    for label, value in (("Registration ID", regs), ("Name of Supervisor", SUPERVISOR)):
        p = _p(doc, align=WD_ALIGN_PARAGRAPH.LEFT)
        r = p.add_run(label + ": ")
        r.bold, r.font.size = True, Pt(10)
        p.add_run(value).font.size = Pt(10)
    _p(doc, after=8)
    p = _p(doc, align=WD_ALIGN_PARAGRAPH.LEFT)
    r = p.add_run("Department: ")
    r.bold, r.font.size = True, Pt(10)
    p.add_run("Department of Computer Science, Air University Multan Campus. Plagiarism report generated by "
              "Turnitin is placed as Annex-A").font.size = Pt(10)
    _p(doc, "Thesis/FYP Accepted / Rejected / Reconsidered for further processes \u2026\u2026\u2026\u2026\u2026"
            "\u2026\u2026\u2026", 10, align=WD_ALIGN_PARAGRAPH.LEFT, after=60)
    for _ in range(2):
        _p(doc, "______________________________", 10, align=WD_ALIGN_PARAGRAPH.LEFT)
        _p(doc, "Member Plagiarism Checking Committee", 10, align=WD_ALIGN_PARAGRAPH.LEFT, after=40)
    _p(doc, "______________________________", 10, align=WD_ALIGN_PARAGRAPH.LEFT)
    _p(doc, "Member Plagiarism Checking Committee", 10, align=WD_ALIGN_PARAGRAPH.LEFT)
    builder.pagebreak()


def prose_pages(builder):
    builder.heading(1, "Dedication", align=WD_ALIGN_PARAGRAPH.CENTER)
    builder.para(DEDICATION)
    builder.pagebreak()
    builder.heading(1, "Acknowledgement", align=WD_ALIGN_PARAGRAPH.CENTER)
    for text in ACKNOWLEDGEMENT:
        builder.para(text)
    builder.pagebreak()
    builder.heading(1, "Abstract", align=WD_ALIGN_PARAGRAPH.CENTER)
    for text in ABSTRACT:
        builder.para(text)
    builder.para("*" + KEYWORDS + "*")
    builder.pagebreak()


def project_title_page(builder):
    doc = builder.doc
    for _ in range(12):
        _p(doc)
    _p(doc, SHORT_TITLE, 26, bold=True, after=12)
    _p(doc, SUBTITLE, 18, after=0)


def build_front(builder):
    """Everything before the table of contents."""
    builder.front_layout()
    title_pages(builder)
    approval_form(builder)
    proposal_form(builder)
    defence_sheet(builder)
    attestation(builder)
    completion_certificate(builder)
    binding_form(builder)
    plagiarism_notice(builder)
    prose_pages(builder)
    project_title_page(builder)
