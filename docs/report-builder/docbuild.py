"""Builds the FYP-II report as a Word document in the plain layout of the
department's final report template (FYP-grandFinal): US Letter, 1 inch
margins, Times New Roman 12, the project title in the page header, the
department name and page number in the footer, and figures and tables
numbered through the whole report ("Figure 1", "Table 1").

A chapter is a list of blocks:
    ("cover", n, title)            chapter cover page ("Chapter n" + title)
    ("h1", text) / ("h2", text) / ("h3", text) / ("h4", text)
    ("p", text)                    body paragraph; **bold** and *italic* inline
    ("lines", [text, ...])         single-spaced lines (no paragraph gap)
    ("bullets", [text, ...])       bullet list; (1, text) is a second level
    ("numbers", [text, ...])
    ("table", caption, headers, rows, widths_in_inches)
                                   a row given as a plain string is a group
                                   row that spans all columns
    ("form", caption, title, rows, widths)
                                   table with a merged title row and no
                                   header row (use case descriptions)
    ("figure", path, caption, width_in_inches)
    ("landscape_figure", path, caption, width_in_inches)
    ("code", caption, text)
    ("pagebreak",)

Cross references such as "Figure 4.2" or "Table 3.1" in the chapter
sources are written chapter by chapter; prescan() works out the number
each one gets in the whole report and the text is rewritten to it.
"""
from __future__ import annotations

import re

import docx
from docx.enum.section import WD_ORIENT, WD_SECTION
from docx.enum.style import WD_STYLE_TYPE
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK, WD_TAB_ALIGNMENT, WD_TAB_LEADER
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt

BODY_FONT = "Times New Roman"
# Title of the FYP-II report. It is printed in the page header and on the
# title pages. Change it here only.
REPORT_TITLE = ("MalSight: An Explainable Agentic Platform for Malware Analysis, "
                "Ransomware Detection and File Integrity Monitoring")
FOOTER_TEXT = "Department of Computer Science, Air University Multan"
BULLET_NUM_ID = 901
NUMBER_ABSTRACT_BASE = 950
W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"

REF = re.compile(r"\b(Figure|Figures|Table|Tables) (\d+)\.(\d+)\b")


def prescan(chapters):
    """chapters: list of block lists in report order. Returns a dict that
    maps (kind, chapter, n) to the number the item gets in the report, and
    the running totals at the start of each chapter."""
    mapping, starts = {}, []
    fig = tab = 0
    for blocks in chapters:
        starts.append((fig, tab))
        chapter, local_fig, local_tab = 0, 0, 0
        for block in blocks:
            kind = block[0]
            if kind == "cover":
                chapter, local_fig, local_tab = block[1], 0, 0
            elif kind in ("figure", "landscape_figure") or (kind == "code" and block[1]):
                fig += 1
                local_fig += 1
                mapping[("Figure", chapter, local_fig)] = fig
            elif kind in ("table", "form"):
                tab += 1
                local_tab += 1
                mapping[("Table", chapter, local_tab)] = tab
    return mapping, starts


class Builder:
    def __init__(self, mapping=None, start=(0, 0), pages=None, page_numbers=False):
        self.doc = docx.Document()
        self.mapping = mapping or {}
        self.fig, self.tab = start
        self.pages = pages or {}
        self.page_numbers = page_numbers
        self.entries = []          # (kind, level, text) for the contents lists
        self.chapter = 0
        self._number_lists = 0
        self._fresh_page = True
        self._page_setup(self.doc.sections[0])
        self._styles()
        self._add_numbering()
        body = self.doc.element.body
        for child in list(body):
            if child.tag != qn("w:sectPr"):
                body.remove(child)

    # ------------------------------------------------------------ setup
    @staticmethod
    def _page_setup(section):
        section.page_width, section.page_height = Inches(8.5), Inches(11)
        for side in ("left_margin", "right_margin", "top_margin", "bottom_margin"):
            setattr(section, side, Inches(1))
        section.header_distance = Inches(0.5)
        section.footer_distance = Inches(0.4)

    @staticmethod
    def _font(style, size, bold=None, italic=None):
        style.font.name = BODY_FONT
        style.font.size = Pt(size)
        if bold is not None:
            style.font.bold = bold
        if italic is not None:
            style.font.italic = italic
        style.font.color.rgb = None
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
        color = rpr.find(qn("w:color"))
        if color is not None:
            rpr.remove(color)

    def _styles(self):
        styles = self.doc.styles
        normal = styles["Normal"]
        self._font(normal, 12)
        normal.paragraph_format.space_after = Pt(0)
        normal.paragraph_format.line_spacing = 1.0

        body = styles.add_style("Body", WD_STYLE_TYPE.PARAGRAPH)
        body.base_style = normal
        self._font(body, 12)
        body.paragraph_format.line_spacing = 1.5
        body.paragraph_format.space_after = Pt(6)
        body.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY

        for name, size, before, after in (("Heading 1", 16, 0, 10), ("Heading 2", 14, 14, 6),
                                          ("Heading 3", 12, 12, 4), ("Heading 4", 12, 10, 4)):
            st = styles[name]
            self._font(st, size, bold=True, italic=(name == "Heading 4"))
            pf = st.paragraph_format
            pf.space_before, pf.space_after = Pt(before), Pt(after)
            pf.keep_with_next = True
            pf.line_spacing = 1.15
            pf.alignment = WD_ALIGN_PARAGRAPH.LEFT

        cap = styles["Caption"]
        self._font(cap, 10, bold=False, italic=False)
        cap.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
        cap.paragraph_format.space_before = Pt(4)
        cap.paragraph_format.space_after = Pt(10)

        code = styles.add_style("Code Block", WD_STYLE_TYPE.PARAGRAPH)
        code.base_style = normal
        self._font(code, 9)
        code.font.name = "Courier New"
        code.element.get_or_add_rPr().find(qn("w:rFonts")).set(qn("w:ascii"), "Courier New")
        code.element.get_or_add_rPr().find(qn("w:rFonts")).set(qn("w:hAnsi"), "Courier New")
        code.paragraph_format.space_after = Pt(0)

        lst = styles.add_style("List Body", WD_STYLE_TYPE.PARAGRAPH)
        lst.base_style = normal
        self._font(lst, 12)
        lst.paragraph_format.line_spacing = 1.5
        lst.paragraph_format.space_after = Pt(0)
        lst.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY

        cell = styles.add_style("Table Text", WD_STYLE_TYPE.PARAGRAPH)
        cell.base_style = normal
        self._font(cell, 10.5)
        cell.paragraph_format.space_after = Pt(0)

        for i, indent in ((1, 0), (2, 0.25), (3, 0.5)):
            st = styles.add_style("TOC {0}".format(i), WD_STYLE_TYPE.PARAGRAPH)
            st.base_style = normal
            self._font(st, 11, bold=(i == 1))
            st.paragraph_format.left_indent = Inches(indent)
            st.paragraph_format.space_after = Pt(2)
            st.paragraph_format.tab_stops.add_tab_stop(Inches(6.49), WD_TAB_ALIGNMENT.RIGHT,
                                                       WD_TAB_LEADER.DOTS)
        st = styles.add_style("Table of Figures", WD_STYLE_TYPE.PARAGRAPH)
        st.base_style = normal
        self._font(st, 11)
        st.paragraph_format.space_after = Pt(2)
        st.paragraph_format.tab_stops.add_tab_stop(Inches(6.49), WD_TAB_ALIGNMENT.RIGHT, WD_TAB_LEADER.DOTS)

    def _add_numbering(self):
        from lxml import etree
        numbering = self.doc.part.numbering_part.element
        bullet = (
            '<w:abstractNum xmlns:w="{1}" w:abstractNumId="{0}"><w:multiLevelType w:val="hybridMultilevel"/>'
            '<w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="bullet"/>'
            '<w:lvlText w:val="\u2022"/><w:lvlJc w:val="left"/>'
            '<w:pPr><w:ind w:left="720" w:hanging="360"/></w:pPr>'
            '<w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/></w:rPr></w:lvl>'
            '<w:lvl w:ilvl="1"><w:start w:val="1"/><w:numFmt w:val="bullet"/>'
            '<w:lvlText w:val="o"/><w:lvlJc w:val="left"/>'
            '<w:pPr><w:ind w:left="1440" w:hanging="360"/></w:pPr>'
            '<w:rPr><w:rFonts w:ascii="Courier New" w:hAnsi="Courier New"/></w:rPr></w:lvl>'
            '</w:abstractNum>').format(BULLET_NUM_ID, W_NS)
        el = etree.fromstring(bullet)
        first_num = numbering.find(qn("w:num"))
        if first_num is not None:
            first_num.addprevious(el)
        else:
            numbering.append(el)
        numbering.append(etree.fromstring(
            '<w:num xmlns:w="{1}" w:numId="{0}"><w:abstractNumId w:val="{0}"/></w:num>'.format(
                BULLET_NUM_ID, W_NS)))
        self._numbering = numbering

    def _new_number_list(self) -> int:
        from lxml import etree
        self._number_lists += 1
        aid = NUMBER_ABSTRACT_BASE + self._number_lists
        abstract = etree.fromstring(
            '<w:abstractNum xmlns:w="{1}" w:abstractNumId="{0}"><w:multiLevelType w:val="hybridMultilevel"/>'
            '<w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="decimal"/>'
            '<w:lvlText w:val="%1."/><w:lvlJc w:val="left"/>'
            '<w:pPr><w:ind w:left="720" w:hanging="360"/></w:pPr></w:lvl></w:abstractNum>'.format(aid, W_NS))
        self._numbering.find(qn("w:num")).addprevious(abstract)
        self._numbering.append(etree.fromstring(
            '<w:num xmlns:w="{1}" w:numId="{0}"><w:abstractNumId w:val="{0}"/></w:num>'.format(aid, W_NS)))
        return aid

    # ------------------------------------------------------------ header and footer
    @staticmethod
    def _field(run, instr, cached):
        for kind, text in (("begin", None), (None, instr), ("separate", None), ("text", cached),
                           ("end", None)):
            if kind == "text":
                t = OxmlElement("w:t")
                t.set(qn("xml:space"), "preserve")
                t.text = text
                run._r.append(t)
            elif kind:
                fld = OxmlElement("w:fldChar")
                fld.set(qn("w:fldCharType"), kind)
                run._r.append(fld)
            else:
                ins = OxmlElement("w:instrText")
                ins.set(qn("xml:space"), "preserve")
                ins.text = " {0} ".format(text)
                run._r.append(ins)

    def _footer(self, section):
        """No footer text (students asked on 20 Dec). The combined report keeps
        a bare page number so that its contents pages can be used; the
        separate chapter files have an empty footer."""
        footer = section.footer
        footer.is_linked_to_previous = False
        p = footer.paragraphs[0]
        p.text = ""
        if self.page_numbers:
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            r = p.add_run()
            r.font.size, r.font.name = Pt(10), BODY_FONT
            self._field(r, "PAGE", "1")

    def _header(self, section, text):
        header = section.header
        header.is_linked_to_previous = False
        p = header.paragraphs[0]
        p.text = ""
        p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        if text:
            r = p.add_run(text)
            r.font.size, r.font.name = Pt(9), BODY_FONT

    def front_layout(self):
        """First section: title page without header or footer, then the
        front pages with the footer only."""
        section = self.doc.sections[0]
        section.different_first_page_header_footer = True
        self._header(section, "")
        self._footer(section)
        section.first_page_header.is_linked_to_previous = False
        section.first_page_footer.is_linked_to_previous = False

    def body_layout(self, new_section=True):
        """From the table of contents on: title in the header, footer below."""
        if new_section:
            section = self.doc.add_section(WD_SECTION.NEW_PAGE)
            self._page_setup(section)
            section.different_first_page_header_footer = False
        else:
            section = self.doc.sections[0]
        self._header(section, "")  # no page header (students asked on 20 Dec)
        self._footer(section)

    # ------------------------------------------------------------ inline text
    def fix_refs(self, text):
        def repl(m):
            kind = m.group(1).rstrip("s")
            n = self.mapping.get((kind, int(m.group(2)), int(m.group(3))))
            return m.group(0) if n is None else "{0} {1}".format(m.group(1), n)
        return REF.sub(repl, text)

    def _runs(self, paragraph, text, size=None, font=None):
        """Add text with **bold**, *italic* and `code` spans."""
        text = self.fix_refs(text)
        for part in re.split(r"(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`)", text):
            if not part:
                continue
            if part.startswith("**"):
                run = paragraph.add_run(part[2:-2])
                run.bold = True
            elif part.startswith("`"):
                run = paragraph.add_run(part[1:-1])
                run.font.name = "Courier New"
                run.font.size = Pt((size or 12) - 1.5)
                continue
            elif part.startswith("*") and len(part) > 2:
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
        if not self._fresh_page:
            self.pagebreak()
        for _ in range(4):
            self.doc.add_paragraph()
        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        r = p.add_run("Chapter {0}".format(number))
        r.bold, r.font.size, r.font.name = True, Pt(40), BODY_FONT
        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        r = p.add_run(title)
        r.bold, r.font.size, r.font.name = True, Pt(16), BODY_FONT
        self.pagebreak()

    def heading(self, level, text, align=None):
        p = self.doc.add_paragraph(text, style="Heading {0}".format(level))
        if align:
            p.alignment = align
        if level <= 3:
            self.entries.append(("toc", level, text))
        return p

    def para(self, text, align=None):
        p = self.doc.add_paragraph(style="Body")
        self._runs(p, text)
        if align is not None:
            p.alignment = align
        return p

    def lines(self, items):
        for i, item in enumerate(items):
            p = self.doc.add_paragraph(style="Normal")
            p.paragraph_format.left_indent = Inches(0.1)
            if i == len(items) - 1:
                p.paragraph_format.space_after = Pt(8)
            self._runs(p, item)

    def bullets(self, items, numbered=False):
        num_id = self._new_number_list() if numbered else BULLET_NUM_ID
        for i, item in enumerate(items):
            level = 0
            if isinstance(item, tuple):
                level, item = item
            p = self.doc.add_paragraph(style="List Body")
            if i == len(items) - 1:
                p.paragraph_format.space_after = Pt(8)
            self._numpr(p, num_id, level)
            self._runs(p, item)

    def caption(self, kind, text):
        if kind == "Figure":
            self.fig += 1
            n = self.fig
        else:
            self.tab += 1
            n = self.tab
        p = self.doc.add_paragraph(style="Caption")
        p.add_run(kind + " ")
        # \r fixes the number, so a single-chapter file shows the same
        # number as the full report and as the references in the text.
        self._field(p.add_run(), "SEQ {0} \\r {1} \\* ARABIC".format(kind, n), str(n))
        text = self.fix_refs(text)
        p.add_run(": " + text)
        self.entries.append((kind, 0, "{0} {1}: {2}".format(kind, n, text)))
        return p

    def _table(self, cols, widths):
        table = self.doc.add_table(rows=0, cols=cols)
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        self._borders(table)
        table.autofit = False
        grid = table._tbl.tblGrid
        for i, col in enumerate(grid.findall(qn("w:gridCol"))):
            col.set(qn("w:w"), str(int(widths[i] * 1440)))
        return table

    def _cell(self, cell, text, bold=False, width=None, align=None):
        p = cell.paragraphs[0]
        p.style = self.doc.styles["Table Text"]
        if align is not None:
            p.alignment = align
        if bold:
            p.add_run(self.fix_refs(str(text))).bold = True
        else:
            self._runs(p, str(text), size=10.5)
        if width:
            cell.width = Inches(width)

    def table(self, caption, headers, rows, widths):
        cap = self.caption("Table", caption)
        cap.paragraph_format.keep_with_next = True
        cap.paragraph_format.space_before = Pt(8)
        cap.paragraph_format.space_after = Pt(4)
        table = self._table(len(widths), widths)
        if headers:
            cells = table.add_row().cells
            for i, h in enumerate(headers):
                self._cell(cells[i], h, bold=True, width=widths[i])
            self._repeat_header(table.rows[0])
        for row in rows:
            r = table.add_row()
            if isinstance(row, str):
                merged = r.cells[0].merge(r.cells[-1])
                self._cell(merged, row, bold=True)
                continue
            for i, value in enumerate(row):
                self._cell(r.cells[i], value, width=widths[i])
        heads = {0} if headers else set()
        heads |= {i + (1 if headers else 0) for i, row in enumerate(rows) if isinstance(row, str)}
        self._keep(table, heads)
        self._spacer()

    def form(self, caption, title, rows, widths):
        cap = self.caption("Table", caption)
        cap.paragraph_format.keep_with_next = True
        cap.paragraph_format.space_before = Pt(8)
        cap.paragraph_format.space_after = Pt(4)
        table = self._table(len(widths), widths)
        r = table.add_row()
        merged = r.cells[0].merge(r.cells[-1])
        self._cell(merged, title, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER)
        for key, value in rows:
            cells = table.add_row().cells
            self._cell(cells[0], key, width=widths[0])
            if isinstance(value, list):
                c = cells[1]
                c.width = Inches(widths[1])
                for i, line in enumerate(value):
                    p = c.paragraphs[0] if i == 0 else c.add_paragraph()
                    p.style = self.doc.styles["Table Text"]
                    self._runs(p, "{0}. {1}".format(i + 1, line), size=10.5)
            else:
                self._cell(cells[1], value, width=widths[1])
        self._keep(table, set(range(len(table.rows) - 1)))
        self._spacer()

    @staticmethod
    def _keep(table, rows=None):
        """Rows never break across pages; the given rows also stay on the
        same page as the row after them."""
        for i, row in enumerate(table.rows):
            trpr = row._tr.get_or_add_trPr()
            el = OxmlElement("w:cantSplit")
            el.set(qn("w:val"), "true")
            trpr.append(el)
            if rows is not None and i in rows:
                for cell in row.cells:
                    for p in cell.paragraphs:
                        p.paragraph_format.keep_with_next = True

    def _spacer(self):
        spacer = self.doc.add_paragraph()
        spacer.paragraph_format.space_after = Pt(4)

    @staticmethod
    def _borders(table):
        tblpr = table._tbl.tblPr
        borders = OxmlElement("w:tblBorders")
        for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
            el = OxmlElement("w:" + edge)
            el.set(qn("w:val"), "single")
            el.set(qn("w:sz"), "4")
            el.set(qn("w:space"), "0")
            el.set(qn("w:color"), "000000")
            borders.append(el)
        tblpr.append(borders)
        mar = OxmlElement("w:tblCellMar")
        for edge, val in (("top", 30), ("bottom", 30), ("left", 80), ("right", 80)):
            el = OxmlElement("w:" + edge)
            el.set(qn("w:w"), str(val))
            el.set(qn("w:type"), "dxa")
            mar.append(el)
        tblpr.append(mar)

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
        p.paragraph_format.space_before = Pt(6)
        p.add_run().add_picture(str(path).replace("\\", "/"), width=Inches(width))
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
        cell.width = Inches(6.3)
        for i, line in enumerate(text.strip("\n").split("\n")):
            p = cell.paragraphs[0] if i == 0 else cell.add_paragraph()
            p.style = self.doc.styles["Code Block"]
            run = p.add_run(line if line else " ")
            run.font.name = "Courier New"
            run.font.size = Pt(9)
            p.paragraph_format.keep_with_next = True
        self._keep(table)
        if caption:
            self.caption("Figure", caption)
        else:
            self._spacer()

    def pagebreak(self):
        self.doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
        self._fresh_page = True

    # ------------------------------------------------------------ contents lists
    def contents(self, entries, kind, title):
        """A Word field (TOC) whose shown result is already filled in, so the
        lists are right when the file is opened and can still be updated in
        Word. entries: [(kind, level, text)] collected by a first build."""
        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER if kind != "toc" else WD_ALIGN_PARAGRAPH.LEFT
        p.paragraph_format.space_after = Pt(10)
        r = p.add_run(title)
        r.bold, r.font.size, r.font.name = True, Pt(14 if kind != "toc" else 16), BODY_FONT
        if kind == "toc":
            self.entries.append(("toc", 1, title))
            instr = 'TOC \\o "1-3" \\h \\z \\u'
        else:
            instr = 'TOC \\h \\z \\c "{0}"'.format(kind)
        rows = [e for e in entries if e[0] == kind]
        if not rows:
            rows = [(kind, 1, "(empty)")]
        for i, (_, level, text) in enumerate(rows):
            style = "TOC {0}".format(max(1, level)) if kind == "toc" else "Table of Figures"
            p = self.doc.add_paragraph(style=style)
            if i == 0:
                run = p.add_run()
                for k, t in (("begin", None), (None, instr), ("separate", None)):
                    if k:
                        fld = OxmlElement("w:fldChar")
                        fld.set(qn("w:fldCharType"), k)
                        run._r.append(fld)
                    else:
                        ins = OxmlElement("w:instrText")
                        ins.set(qn("xml:space"), "preserve")
                        ins.text = " {0} ".format(t)
                        run._r.append(ins)
            p.add_run(text + "\t" + str(self.pages.get((kind, text), "")))
            if i == len(rows) - 1:
                run = p.add_run()
                fld = OxmlElement("w:fldChar")
                fld.set(qn("w:fldCharType"), "end")
                run._r.append(fld)
        self.pagebreak()

    # ------------------------------------------------------------ driver
    def add(self, blocks):
        for block in blocks:
            kind = block[0]
            if kind != "pagebreak" and kind != "cover":
                self._fresh_page = False
            if kind == "cover":
                self.cover(block[1], block[2])
            elif kind in ("h1", "h2", "h3", "h4"):
                self.heading(int(kind[1]), block[1])
            elif kind == "p":
                self.para(block[1])
            elif kind == "lines":
                self.lines(block[1])
            elif kind == "bullets":
                self.bullets(block[1])
            elif kind == "numbers":
                self.bullets(block[1], numbered=True)
            elif kind == "table":
                self.table(*block[1:])
            elif kind == "form":
                self.form(*block[1:])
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
        self.doc.save(str(path))
