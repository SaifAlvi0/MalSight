"""Builds the FYP-II chapters as Word documents on top of the approved FYP-I
file, so page size, margins, fonts, header and footer stay identical.

A chapter is a list of blocks:
    ("cover", n, title)            big chapter cover, then a page break
    ("h1", text) / ("h2", text) / ("h3", text)
    ("p", text)                    body paragraph; **bold** and *italic* inline
    ("bullets", [text, ...])
    ("numbers", [text, ...])
    ("table", caption, headers, rows, widths_in_inches)
    ("figure", path, caption, width_in_inches)
    ("landscape_figure", path, caption, width_in_inches)
    ("code", caption, text)
    ("pagebreak",)
"""
from __future__ import annotations

import copy
import re
from pathlib import Path

import docx
from docx.enum.section import WD_ORIENT, WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

TEMPLATE = __import__("os").environ.get(
    "MALSIGHT_REPORT_TEMPLATE", r"D:\FYP approved\approved\Chapter 01 & 02 for FYP-I.docx")
BODY_FONT = "Times New Roman"
# Title of the FYP-II report. It is printed in the page header of every
# chapter and on the title page. Change it here only.
REPORT_TITLE = ("MalSight: An Explainable Agentic Platform for Malware Analysis, "
                "Ransomware Detection and File Integrity Monitoring")
BULLET_NUM_ID = 901
NUMBER_ABSTRACT_BASE = 950


class Builder:
    def __init__(self):
        self.doc = docx.Document(TEMPLATE)
        body = self.doc.element.body
        for child in list(body):
            if child.tag != qn("w:sectPr"):
                body.remove(child)
        self._set_header_title()
        self._clean_styles()
        self._add_numbering()
        self.fig = {}
        self.tab = {}
        self.chapter = 0
        self._number_lists = 0

    # ------------------------------------------------------------ setup
    def _set_header_title(self):
        """Put REPORT_TITLE into the template's "Project Report: ..." header."""
        for section in self.doc.sections:
            for p in section.header.paragraphs:
                if not p.text.startswith("Project Report"):
                    continue
                runs = p.runs
                for r in runs[1:]:
                    r._element.getparent().remove(r._element)
                r = runs[0]._element
                for child in list(r):
                    if child.tag in (qn("w:t"), qn("w:br")):
                        r.remove(child)
                t = OxmlElement("w:t")
                t.text = "Project Report: " + REPORT_TITLE
                r.append(t)

    def _clean_styles(self):
        styles = self.doc.styles
        # Literal numbers go in the heading text, so drop the template's
        # automatic (and inconsistent) heading numbering.
        for name in ("Heading 1", "Heading 2", "Heading 3", "Heading 4"):
            style = styles[name]
            ppr = style.element.find(qn("w:pPr"))
            if ppr is not None:
                for num in ppr.findall(qn("w:numPr")):
                    ppr.remove(num)
            style.font.name = BODY_FONT
            style.font.bold = True
            style.font.color.rgb = RGBColor(0, 0, 0)
            rpr = style.element.get_or_add_rPr()
            fonts = rpr.find(qn("w:rFonts"))
            if fonts is None:
                fonts = OxmlElement("w:rFonts")
                rpr.insert(0, fonts)
            for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
                fonts.set(qn(attr), BODY_FONT)
            for attr in ("w:asciiTheme", "w:hAnsiTheme", "w:cstheme", "w:eastAsiaTheme"):
                if fonts.get(qn(attr)) is not None:
                    del fonts.attrib[qn(attr)]
            pf = style.paragraph_format
            pf.keep_with_next = True
            pf.space_before = Pt({"Heading 1": 0, "Heading 2": 18, "Heading 3": 12, "Heading 4": 10}[name])
            pf.space_after = Pt(8 if name != "Heading 1" else 14)
        styles["Heading 1"].font.size = Pt(20)
        styles["Heading 2"].font.size = Pt(16)
        styles["Heading 3"].font.size = Pt(14)
        styles["Heading 4"].font.size = Pt(12)

        web = styles["Normal (Web)"]
        web.font.name = BODY_FONT
        web.font.size = Pt(12)
        web.paragraph_format.line_spacing = 1.5
        web.paragraph_format.space_before = Pt(0)
        web.paragraph_format.space_after = Pt(8)
        web.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY

        from docx.enum.style import WD_STYLE_TYPE
        if "Caption" not in [s.name for s in styles]:
            cap = styles.add_style("Caption", WD_STYLE_TYPE.PARAGRAPH)
        else:
            cap = styles["Caption"]
        cap.base_style = styles["Normal"]
        cap.font.name = BODY_FONT
        cap.font.size = Pt(11)
        cap.font.bold = True
        cap.font.italic = False
        cap.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
        cap.paragraph_format.space_before = Pt(4)
        cap.paragraph_format.space_after = Pt(12)

        code = styles.add_style("Code Block", WD_STYLE_TYPE.PARAGRAPH)
        code.base_style = styles["Normal"]
        code.font.name = "Consolas"
        code.font.size = Pt(9.5)
        code.paragraph_format.space_after = Pt(0)
        code.paragraph_format.line_spacing = 1.0

        lst = styles.add_style("List Body", WD_STYLE_TYPE.PARAGRAPH)
        lst.base_style = styles["Normal"]
        lst.font.name = BODY_FONT
        lst.font.size = Pt(12)
        lst.paragraph_format.line_spacing = 1.5
        lst.paragraph_format.space_after = Pt(2)
        lst.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY

        cell = styles.add_style("Table Text", WD_STYLE_TYPE.PARAGRAPH)
        cell.base_style = styles["Normal"]
        cell.font.name = BODY_FONT
        cell.font.size = Pt(10.5)
        cell.paragraph_format.space_after = Pt(0)
        cell.paragraph_format.line_spacing = 1.0

    def _add_numbering(self):
        numbering = self.doc.part.numbering_part.element
        bullet = (
            '<w:abstractNum xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
            'w:abstractNumId="{0}"><w:multiLevelType w:val="hybridMultilevel"/>'
            '<w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="bullet"/>'
            '<w:lvlText w:val="\u2022"/><w:lvlJc w:val="left"/>'
            '<w:pPr><w:ind w:left="720" w:hanging="360"/></w:pPr>'
            '<w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/></w:rPr></w:lvl>'
            '<w:lvl w:ilvl="1"><w:start w:val="1"/><w:numFmt w:val="bullet"/>'
            '<w:lvlText w:val="\u2013"/><w:lvlJc w:val="left"/>'
            '<w:pPr><w:ind w:left="1440" w:hanging="360"/></w:pPr></w:lvl>'
            '</w:abstractNum>').format(BULLET_NUM_ID)
        from lxml import etree
        first_num = numbering.find(qn("w:num"))
        el = etree.fromstring(bullet)
        if first_num is not None:
            first_num.addprevious(el)
        else:
            numbering.append(el)
        num = etree.fromstring(
            '<w:num xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
            'w:numId="{0}"><w:abstractNumId w:val="{0}"/></w:num>'.format(BULLET_NUM_ID))
        numbering.append(num)
        self._numbering = numbering

    def _new_number_list(self) -> int:
        """A fresh 1, 2, 3 list (each list restarts at 1)."""
        from lxml import etree
        self._number_lists += 1
        aid = NUMBER_ABSTRACT_BASE + self._number_lists
        abstract = etree.fromstring(
            '<w:abstractNum xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
            'w:abstractNumId="{0}"><w:multiLevelType w:val="hybridMultilevel"/>'
            '<w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="decimal"/>'
            '<w:lvlText w:val="%1."/><w:lvlJc w:val="left"/>'
            '<w:pPr><w:ind w:left="720" w:hanging="360"/></w:pPr></w:lvl></w:abstractNum>'.format(aid))
        first_num = self._numbering.find(qn("w:num"))
        first_num.addprevious(abstract)
        self._numbering.append(etree.fromstring(
            '<w:num xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
            'w:numId="{0}"><w:abstractNumId w:val="{0}"/></w:num>'.format(aid)))
        return aid

    # ------------------------------------------------------------ inline text
    @staticmethod
    def _runs(paragraph, text, size=None, font=None):
        """Add text with **bold**, *italic* and `code` spans."""
        for part in re.split(r"(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`)", text):
            if not part:
                continue
            if part.startswith("**"):
                run = paragraph.add_run(part[2:-2])
                run.bold = True
            elif part.startswith("`"):
                run = paragraph.add_run(part[1:-1])
                run.font.name = "Consolas"
                run.font.size = Pt((size or 12) - 1.5)
                continue
            elif part.startswith("*"):
                run = paragraph.add_run(part[1:-1])
                run.italic = True
            else:
                run = paragraph.add_run(part)
            if size:
                run.font.size = Pt(size)
            if font:
                run.font.name = font

    @staticmethod
    def _numpr(paragraph, num_id, level=0):
        ppr = paragraph._p.get_or_add_pPr()
        numpr = OxmlElement("w:numPr")
        ilvl = OxmlElement("w:ilvl")
        ilvl.set(qn("w:val"), str(level))
        nid = OxmlElement("w:numId")
        nid.set(qn("w:val"), str(num_id))
        numpr.append(ilvl)
        numpr.append(nid)
        ppr.append(numpr)

    # ------------------------------------------------------------ blocks
    def cover(self, number, title):
        self.chapter = number
        self.fig[number] = 0
        self.tab[number] = 0
        for _ in range(6):
            self.doc.add_paragraph()
        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        r = p.add_run("Chapter {0}".format(number))
        r.bold = True
        r.font.size = Pt(48)
        r.font.name = BODY_FONT
        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        r = p.add_run(title)
        r.bold = True
        r.font.size = Pt(20)
        r.font.name = BODY_FONT
        p.paragraph_format.border_bottom = True
        self._rule(p)
        self.pagebreak()

    @staticmethod
    def _rule(paragraph):
        ppr = paragraph._p.get_or_add_pPr()
        bdr = OxmlElement("w:pBdr")
        bottom = OxmlElement("w:bottom")
        bottom.set(qn("w:val"), "single")
        bottom.set(qn("w:sz"), "12")
        bottom.set(qn("w:space"), "4")
        bottom.set(qn("w:color"), "000000")
        bdr.append(bottom)
        ppr.append(bdr)

    def heading(self, level, text):
        self.doc.add_paragraph(text, style="Heading {0}".format(level))

    def para(self, text):
        p = self.doc.add_paragraph(style="Normal (Web)")
        self._runs(p, text)

    def bullets(self, items, numbered=False):
        num_id = self._new_number_list() if numbered else BULLET_NUM_ID
        for item in items:
            level = 0
            if isinstance(item, tuple):
                level, item = item
            p = self.doc.add_paragraph(style="List Body")
            self._numpr(p, num_id, level)
            self._runs(p, item)

    def caption(self, kind, text):
        if kind == "Figure":
            self.fig[self.chapter] += 1
            label = "Figure {0}.{1}: ".format(self.chapter, self.fig[self.chapter])
        else:
            self.tab[self.chapter] += 1
            label = "Table {0}.{1}: ".format(self.chapter, self.tab[self.chapter])
        p = self.doc.add_paragraph(style="Caption")
        r = p.add_run(label)
        r.bold = True
        r2 = p.add_run(text)
        r2.bold = False
        return p

    def table(self, caption, headers, rows, widths):
        cap = self.caption("Table", caption)
        cap.paragraph_format.keep_with_next = True
        cap.paragraph_format.space_before = Pt(10)
        cap.paragraph_format.space_after = Pt(4)
        table = self.doc.add_table(rows=1, cols=len(headers))
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        self._borders(table)
        for i, h in enumerate(headers):
            cell = table.rows[0].cells[i]
            cell.paragraphs[0].style = self.doc.styles["Table Text"]
            run = cell.paragraphs[0].add_run(h)
            run.bold = True
            self._shade(cell, "D9D9D9")
        self._repeat_header(table.rows[0])
        for row in rows:
            cells = table.add_row().cells
            for i, value in enumerate(row):
                cells[i].paragraphs[0].style = self.doc.styles["Table Text"]
                self._runs(cells[i].paragraphs[0], str(value), size=10.5)
        table.autofit = False
        for i, w in enumerate(widths):
            table.columns[i].width = Inches(w)
        grid = table._tbl.tblGrid
        for i, col in enumerate(grid.findall(qn("w:gridCol"))):
            if i < len(widths):
                col.set(qn("w:w"), str(int(widths[i] * 1440)))
        for row in table.rows:
            for i, w in enumerate(widths):
                row.cells[i].width = Inches(w)
        spacer = self.doc.add_paragraph()
        spacer.paragraph_format.space_after = Pt(4)

    @staticmethod
    def _borders(table):
        tbl = table._tbl
        tblpr = tbl.tblPr
        borders = OxmlElement("w:tblBorders")
        for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
            el = OxmlElement("w:" + edge)
            el.set(qn("w:val"), "single")
            el.set(qn("w:sz"), "4")
            el.set(qn("w:space"), "0")
            el.set(qn("w:color"), "808080")
            borders.append(el)
        tblpr.append(borders)
        mar = OxmlElement("w:tblCellMar")
        for edge, val in (("top", 40), ("bottom", 40), ("left", 90), ("right", 90)):
            el = OxmlElement("w:" + edge)
            el.set(qn("w:w"), str(val))
            el.set(qn("w:type"), "dxa")
            mar.append(el)
        tblpr.append(mar)

    @staticmethod
    def _shade(cell, color):
        tcpr = cell._tc.get_or_add_tcPr()
        shd = OxmlElement("w:shd")
        shd.set(qn("w:val"), "clear")
        shd.set(qn("w:color"), "auto")
        shd.set(qn("w:fill"), color)
        tcpr.append(shd)

    @staticmethod
    def _repeat_header(row):
        trpr = row._tr.get_or_add_trPr()
        el = OxmlElement("w:tblHeader")
        el.set(qn("w:val"), "true")
        trpr.append(el)

    def figure(self, path, caption, width):
        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.keep_with_next = True
        p.paragraph_format.space_before = Pt(8)
        path = str(path).replace("\\", "/")
        p.add_run().add_picture(path, width=Inches(width))
        self.caption("Figure", caption)

    def _section(self, landscape):
        current = self.doc.sections[-1]
        new = self.doc.add_section(WD_SECTION.NEW_PAGE)
        w, h = current.page_width, current.page_height
        if landscape and w < h or not landscape and w > h:
            new.orientation = WD_ORIENT.LANDSCAPE if landscape else WD_ORIENT.PORTRAIT
            new.page_width, new.page_height = h, w
        for side in ("left_margin", "right_margin", "top_margin", "bottom_margin"):
            setattr(new, side, Inches(1))
        return new

    def landscape_figure(self, path, caption, width):
        self._section(landscape=True)
        self.figure(path, caption, width)
        self._section(landscape=False)

    def code(self, caption, text):
        table = self.doc.add_table(rows=1, cols=1)
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        self._borders(table)
        cell = table.rows[0].cells[0]
        self._shade(cell, "F4F4F2")
        cell.width = Inches(6.3)
        lines = text.strip("\n").split("\n")
        first = cell.paragraphs[0]
        for i, line in enumerate(lines):
            p = first if i == 0 else cell.add_paragraph()
            p.style = self.doc.styles["Code Block"]
            run = p.add_run(line if line else " ")
            run.font.name = "Consolas"
            run.font.size = Pt(9.5)
        if caption:
            self.caption("Figure", caption)      # under the block, like figures
        else:
            spacer = self.doc.add_paragraph()
            spacer.paragraph_format.space_after = Pt(4)

    def pagebreak(self):
        p = self.doc.add_paragraph()
        p.add_run().add_break(WD_BREAK.PAGE)

    def toc(self, title="Table of Contents"):
        p = self.doc.add_paragraph()
        r = p.add_run(title)
        r.bold = True
        r.font.size = Pt(20)
        r.font.name = BODY_FONT
        p = self.doc.add_paragraph()
        run = p.add_run()
        for kind, text in (("begin", None), (None, 'TOC \\o "1-3" \\h \\z \\u'), ("separate", None),
                           (None, None), ("end", None)):
            if kind:
                fld = OxmlElement("w:fldChar")
                fld.set(qn("w:fldCharType"), kind)
                run._r.append(fld)
            elif text:
                instr = OxmlElement("w:instrText")
                instr.set(qn("xml:space"), "preserve")
                instr.text = text
                run._r.append(instr)
            else:
                t = OxmlElement("w:t")
                t.text = "Right-click and choose Update Field to build the table of contents."
                run._r.append(t)
        self.pagebreak()

    # ------------------------------------------------------------ driver
    def add(self, blocks):
        for block in blocks:
            kind = block[0]
            if kind == "cover":
                self.cover(block[1], block[2])
            elif kind in ("h1", "h2", "h3", "h4"):
                self.heading(int(kind[1]), block[1])
            elif kind == "p":
                self.para(block[1])
            elif kind == "bullets":
                self.bullets(block[1])
            elif kind == "numbers":
                self.bullets(block[1], numbered=True)
            elif kind == "table":
                self.table(*block[1:])
            elif kind == "figure":
                self.figure(*block[1:])
            elif kind == "landscape_figure":
                self.landscape_figure(*block[1:])
            elif kind == "code":
                self.code(*block[1:])
            elif kind == "pagebreak":
                self.pagebreak()
            else:
                raise ValueError(kind)

    def save(self, path):
        settings = self.doc.settings.element
        upd = OxmlElement("w:updateFields")
        upd.set(qn("w:val"), "true")
        settings.append(upd)
        self.doc.save(str(path))
