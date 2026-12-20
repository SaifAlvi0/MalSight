"""Build the FYP-II report in the layout of the department's final report
template: the full report (front pages, contents, Chapters 1-9, references)
and each chapter as its own file.

    python build.py                 full report and all nine chapters
    python build.py 3 8 --pdf       only Chapters 3 and 8, each also as PDF
    python build.py --full --pdf    only the full report, also as PDF

Page numbers in the table of contents and the lists of figures and tables
are found by converting a first build to PDF with LibreOffice, so the PDF
is right as built. In Word, right-click a list and choose Update Field to
renumber it after editing.
"""
import importlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from docx.enum.text import WD_ALIGN_PARAGRAPH  # noqa: E402
from docx.shared import Inches, Pt  # noqa: E402

import ch1_2, ch3, ch4, ch5, ch6, ch7, ch8, ch9, docbuild, front  # noqa: E402

for module in (docbuild, ch1_2, ch3, ch4, ch5, ch6, ch7, ch8, ch9, front):
    importlib.reload(module)

OUT = os.environ.get("MALSIGHT_REPORT_OUT", r"D:\FYP approved\FYP-II")
FULL_NAME = "MalSight FYP-II Report"

CHAPTERS = [
    ("Chapter 01 Introduction", lambda: ch1_2.CH1),
    ("Chapter 02 Literature Review", lambda: ch1_2.CH2),
    ("Chapter 03 Requirement Analysis", ch3.ch3_blocks),
    ("Chapter 04 System Design", ch4.ch4_blocks),
    ("Chapter 05 Threat Modeling and Security Analysis", ch5.ch5_blocks),
    ("Chapter 06 Implementation", ch6.ch6_blocks),
    ("Chapter 07 Business Plan", ch7.ch7_blocks),
    ("Chapter 08 Testing and Evaluation", ch8.ch8_blocks),
    ("Chapter 09 Conclusion and Future Enhancements", ch9.ch9_blocks),
]


def references(builder):
    builder.heading(1, "References")
    for i, text in enumerate(ch1_2.REFERENCES, 1):
        p = builder.doc.add_paragraph(style="Body")
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p.paragraph_format.left_indent = Inches(0.45)
        p.paragraph_format.first_line_indent = Inches(-0.45)
        p.paragraph_format.line_spacing = 1.15
        p.paragraph_format.space_after = Pt(4)
        p.add_run("[{0}]\t{1}".format(i, text)).font.size = Pt(11)


def to_pdf(path):
    """Convert a Word file to PDF with LibreOffice, when it is installed."""
    office = shutil.which("soffice") or shutil.which("libreoffice")
    if office:
        subprocess.run([office, "--headless", "--convert-to", "pdf", "--outdir", os.path.dirname(path), path],
                       check=False, capture_output=True, timeout=600)
    return os.path.splitext(path)[0] + ".pdf"


def build_full(pages=None):
    chapters = [blocks() for _, blocks in CHAPTERS]
    mapping, _ = docbuild.prescan(chapters)
    b = docbuild.Builder(mapping, pages=pages, page_numbers=True)
    front.build_front(b)
    # The contents lists need the entries of the whole report, so they are
    # built once without entries to learn them, and filled in on later passes.
    entries = (pages or {}).get("__entries__", [])
    b.body_layout()
    b.contents(entries, "toc", "Table of Contents")
    b.contents(entries, "Figure", "List of Figures")
    b.contents(entries, "Table", "List of Tables")
    for blocks in chapters:
        b.add(blocks)
    b.pagebreak()
    references(b)
    return b


def _norm(text):
    return re.sub(r"\s+", " ", text).strip()


def find_pages(pdf, entries):
    """Page of each heading and caption in the PDF, searched in order. A
    line in a contents list ends with leader dots and a page number, so it
    is never taken for the heading itself. Needs pdftotext (poppler)."""
    tool = shutil.which("pdftotext")
    if not tool or not os.path.isfile(pdf):
        return {}
    text = subprocess.run([tool, pdf, "-"], capture_output=True, text=True, check=False).stdout
    texts = [[_norm(l) for l in page.split("\n") if l.strip()] for page in text.split("\f")]
    pages, start = {}, 0
    for kind, _, entry in entries:
        want = _norm(entry)
        for i in range(start, len(texts)):
            lines = texts[i]
            hit = False
            for k in range(len(lines)):
                joined = " ".join(lines[k:k + 3])
                if joined.startswith(want) and not re.search(r"\.{4,}", joined[:len(want) + 6]):
                    hit = True
                    break
            if hit:
                pages[(kind, entry)] = i + 1
                start = i
                break
    return pages


def full_report(pdf):
    path = os.path.join(OUT, FULL_NAME + ".docx")
    first = build_full()
    entries = first.entries
    pages = {"__entries__": entries}
    for _ in range(2):
        b = build_full(pages)
        tmp = os.path.join(tempfile.mkdtemp(), "pass.docx")
        b.save(tmp)
        found = find_pages(to_pdf(tmp), entries)
        missing = [e for e in entries if (e[0], e[2]) not in found]
        if missing:
            print("not found in PDF:", missing[:5])
        pages = dict(found, __entries__=entries)
    b = build_full(pages)
    b.save(path)
    print("saved", path)
    if pdf:
        to_pdf(path)


def chapter(number, pdf):
    name, _ = CHAPTERS[number - 1]
    chapters = [blocks() for _, blocks in CHAPTERS]
    mapping, starts = docbuild.prescan(chapters)
    b = docbuild.Builder(mapping, start=starts[number - 1])
    b.body_layout(new_section=False)
    b.add(chapters[number - 1])
    b.pagebreak()
    references(b)
    path = os.path.join(OUT, name + ".docx")
    b.save(path)
    print("saved", path)
    if pdf:
        to_pdf(path)


if __name__ == "__main__":
    wanted = [int(a) for a in sys.argv[1:] if a.isdigit()]
    pdf = "--pdf" in sys.argv
    if "--full" in sys.argv or not wanted:
        full_report(pdf)
    if "--full" not in sys.argv:
        for n in wanted or range(1, len(CHAPTERS) + 1):
            chapter(n, pdf)
