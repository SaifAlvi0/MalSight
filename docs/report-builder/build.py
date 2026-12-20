"""Build Chapters 1-6 as separate Word files and one combined report."""
import importlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from docx.enum.text import WD_ALIGN_PARAGRAPH  # noqa: E402
from docx.shared import Inches, Pt  # noqa: E402

import ch1_2, ch3, ch4, ch5, ch6, docbuild  # noqa: E402

for module in (ch1_2, ch3, ch4, ch5, ch6, docbuild):
    importlib.reload(module)

OUT = os.environ.get("MALSIGHT_REPORT_OUT", r"D:\FYP approved\FYP-II")


def references(builder):
    builder.heading(2, "References")
    for i, text in enumerate(ch1_2.REFERENCES, 1):
        p = builder.doc.add_paragraph(style="Normal (Web)")
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p.paragraph_format.left_indent = Inches(0.45)
        p.paragraph_format.first_line_indent = Inches(-0.45)
        p.paragraph_format.line_spacing = 1.15
        p.paragraph_format.space_after = Pt(4)
        p.add_run("[{0}]\t{1}".format(i, text)).font.size = Pt(11)


def title_page(builder):
    doc = builder.doc
    for _ in range(3):
        doc.add_paragraph()
    for text, size, bold in (
            (ch1_2.TITLE, 22, True), ("", 12, False),
            ("Final Year Project II Report: Chapters 1-6", 14, False), ("", 12, False),
            ("Submitted by", 12, False),
            ("Saif Ur Rehman Alvi (233629)", 13, True), ("Muhammad Usaid Riaz (233662)", 13, True),
            ("", 12, False), ("Supervisor: Abdul Qadeer", 13, False), ("Co-Supervisor: Tahir Khalil", 13, False),
            ("", 12, False), ("BS Cyber Security", 13, False),
            ("Department of Computer Science", 13, False), ("Air University, Multan Campus", 13, False),
            ("December 2026", 13, False)):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = p.add_run(text)
        r.font.size = Pt(size)
        r.bold = bold
        r.font.name = docbuild.BODY_FONT
    builder.pagebreak()


CHAPTERS = [
    ("Chapter 01 Introduction", lambda: ch1_2.CH1),
    ("Chapter 02 Literature Review", lambda: ch1_2.CH2),
    ("Chapter 03 Requirement Analysis", ch3.ch3_blocks),
    ("Chapter 04 System Design", ch4.ch4_blocks),
    ("Chapter 05 Threat Modeling", ch5.ch5_blocks),
    ("Chapter 06 Implementation", ch6.ch6_blocks),
]

def to_pdf(path):
    """Convert a Word file to PDF with LibreOffice, when it is installed."""
    import shutil
    import subprocess
    office = shutil.which("soffice") or shutil.which("libreoffice")
    if office:
        subprocess.run([office, "--headless", "--convert-to", "pdf", "--outdir", os.path.dirname(path), path],
                       check=False, capture_output=True, timeout=300)


if __name__ == "__main__":
    # python build.py            -> all chapters and the combined report
    # python build.py 1 3 --pdf  -> only Chapters 1 and 3, each also as PDF
    wanted = {int(a) for a in sys.argv[1:] if a.isdigit()}
    pdf = "--pdf" in sys.argv
    for number, (name, blocks) in enumerate(CHAPTERS, 1):
        if wanted and number not in wanted:
            continue
        b = docbuild.Builder()
        b.add(blocks())
        references(b)
        b.save(os.path.join(OUT, name + ".docx"))
        if pdf:
            to_pdf(os.path.join(OUT, name + ".docx"))
        print("saved", name)
    if wanted:
        sys.exit(0)
    b = docbuild.Builder()
    title_page(b)
    b.toc()
    for _, blocks in CHAPTERS:
        b.add(blocks())
    b.pagebreak()
    references(b)
    b.save(os.path.join(OUT, "MalSight FYP-II Report (Chapters 1-6).docx"))
    if pdf:
        to_pdf(os.path.join(OUT, "MalSight FYP-II Report (Chapters 1-6).docx"))
    print("saved combined")
