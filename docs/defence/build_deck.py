"""Builds docs/defence/MalSight_Defence.pptx (python-pptx).

Run: <python with python-pptx> docs/defence/build_deck.py
Screenshots are in docs/defence/shots/ (headless Firefox, 1440x900).
"""
from pathlib import Path

from pptx import Presentation
from pptx.chart.data import CategoryChartData
from pptx.dml.color import RGBColor
from pptx.enum.chart import XL_CHART_TYPE, XL_LABEL_POSITION
from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Emu, Inches, Pt

HERE = Path(__file__).resolve().parent
SHOTS = HERE / "shots"
OUT = HERE / "MalSight_Defence.pptx"

INK = RGBColor(0x14, 0x18, 0x22)      # dark slides, text
SLATE = RGBColor(0x4A, 0x52, 0x62)    # body text
MUTED = RGBColor(0x7A, 0x82, 0x90)
LINE = RGBColor(0xD9, 0xDC, 0xE2)
TINT = RGBColor(0xF3, 0xF4, 0xF6)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
RED = RGBColor(0xD6, 0x28, 0x39)      # the accent: threat
REDTINT = RGBColor(0xFB, 0xE7, 0xE9)
TEAL = RGBColor(0x1B, 0x8A, 0x7A)     # safe / benign
AMBER = RGBColor(0xE8, 0xA3, 0x17)
FONT = "Calibri"

prs = Presentation()
prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
BLANK = prs.slide_layouts[6]
W = 13.333


BIG = {11: 16, 12: 16, 13: 17, 14: 18, 15: 19, 16: 20, 17: 21}


def big(size):
    return BIG.get(size, size)


def text(slide, x, y, w, h, runs, size=16, color=SLATE, bold=False, align=PP_ALIGN.LEFT,
         anchor=MSO_ANCHOR.TOP, name=None, spacing=6):
    """runs: str, or list of paragraphs; a paragraph is str or list of (text, opts)."""
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    if name:
        box.name = name
    tf = box.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    tf.vertical_anchor = anchor
    paras = runs if isinstance(runs, list) else [runs]
    for i, para in enumerate(paras):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        p.space_after = Pt(spacing)
        parts = para if isinstance(para, list) else [(para, {})]
        for part, opts in parts:
            r = p.add_run()
            r.text = part
            f = r.font
            f.name = FONT
            f.size = Pt(big(opts.get("size", size)))
            f.bold = opts.get("bold", bold)
            f.italic = opts.get("italic", False)
            f.color.rgb = opts.get("color", color)
    return box


def bullets(slide, x, y, w, h, items, size=16, color=SLATE):
    """items: (bold lead, rest) pairs, one paragraph each, with a red square marker."""
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    for i, (head, rest) in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = Pt(10)
        for t_, b_, c_, sz in (("\u25A0  ", False, RED, size - 4), (head, True, INK, size),
                               (rest, False, color, size)):
            r = p.add_run()
            r.text = t_
            r.font.name = FONT
            r.font.size = Pt(big(sz))
            r.font.bold = b_
            r.font.color.rgb = c_
    return box


def rect(slide, x, y, w, h, fill=TINT, line=None, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.08,
         name=None):
    s = slide.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h))
    if shape == MSO_SHAPE.ROUNDED_RECTANGLE:
        s.adjustments[0] = radius
    s.fill.solid()
    s.fill.fore_color.rgb = fill
    if line is None:
        s.line.fill.background()
    else:
        s.line.color.rgb = line
        s.line.width = Pt(1)
    s.shadow.inherit = False
    if name:
        s.name = name
    return s


def label_in(shape, runs, size=14, color=INK, bold=False, align=PP_ALIGN.CENTER):
    tf = shape.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = Inches(0.1)
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    paras = runs if isinstance(runs, list) else [runs]
    for i, para in enumerate(paras):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        parts = para if isinstance(para, list) else [(para, {})]
        for t, o in parts:
            r = p.add_run()
            r.text = t
            r.font.name = FONT
            r.font.size = Pt(big(o.get("size", size)))
            r.font.bold = o.get("bold", bold)
            r.font.color.rgb = o.get("color", color)


def arrow(slide, x1, y1, x2, y2, color=MUTED):
    c = slide.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1), Inches(x2), Inches(y2))
    c.line.color.rgb = color
    c.line.width = Pt(1.75)
    ln = c.line._get_or_add_ln()
    from lxml import etree
    tail = etree.SubElement(ln, "{http://schemas.openxmlformats.org/drawingml/2006/main}tailEnd")
    tail.set("type", "triangle")
    return c


def picture(slide, path, x, y, w, frame=True):
    from PIL import Image
    iw, ih = Image.open(path).size
    h = w * ih / iw
    if frame:
        rect(slide, x - 0.06, y - 0.06, w + 0.12, h + 0.12, fill=WHITE, line=LINE, radius=0.03)
    return slide.shapes.add_picture(str(path), Inches(x), Inches(y), Inches(w), Inches(h))


def slide_base(dark=False):
    s = prs.slides.add_slide(BLANK)
    bg = s.background.fill
    bg.solid()
    bg.fore_color.rgb = INK if dark else WHITE
    return s


def title(s, t, kicker=None, dark=False):
    if kicker:
        text(s, 0.6, 0.42, 9, 0.3, kicker.upper(), size=12, color=RED, bold=True, name="Kicker")
    text(s, 0.6, 0.72, 12.1, 0.8, t, size=32, color=WHITE if dark else INK, bold=True, name="Title")


def footer(s, n=None, dark=False):
    n = n or len(prs.slides)
    text(s, 0.6, 7.0, 8, 0.3, "MalSight  ·  Agentic Malware Analysis Architecture", size=10,
         color=MUTED, name="Footer")
    text(s, W - 1.6, 7.0, 1.0, 0.3, str(n), size=10, color=MUTED, align=PP_ALIGN.RIGHT,
         name="Slide number")


def stat(s, x, y, w, value, label, color=RED, vsize=44, dark=False):
    text(s, x, y, w, 0.8, value, size=vsize, color=color, bold=True)
    text(s, x, y + 0.85, w, 0.9, label, size=14, color=LINE if dark else SLATE)


def timeline(s, events, y=2.9):
    """events: (year, heading, text, highlight). Cards stay inside the margins."""
    n = len(events)
    cw = 2.3 if n <= 5 else 1.95
    x0, x1 = 0.6 + cw / 2, W - 0.6 - cw / 2
    step = (x1 - x0) / (n - 1)
    line = s.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(x0), Inches(y), Inches(x1), Inches(y))
    line.line.color.rgb = LINE
    line.line.width = Pt(3)
    for i, (year, head, body, hot) in enumerate(events):
        cx = x0 + i * step
        rect(s, cx - 0.16, y - 0.16, 0.32, 0.32, fill=RED if hot else INK, shape=MSO_SHAPE.OVAL)
        text(s, cx - cw / 2, y - 0.9, cw, 0.5, year, size=24, bold=True, color=RED if hot else INK,
             align=PP_ALIGN.CENTER)
        text(s, cx - cw / 2, y + 0.4, cw, 0.45, head, size=15, bold=True, color=INK, align=PP_ALIGN.CENTER)
        text(s, cx - cw / 2, y + 0.9, cw, 2.0, body, size=13, color=SLATE, align=PP_ALIGN.CENTER)


def notes(s, t):
    s.notes_slide.notes_text_frame.text = t


n = 0
# ---------------------------------------------------------------- 1 title
s = slide_base(dark=True)
rect(s, 0.6, 1.2, 0.9, 0.9, fill=AMBER, radius=0.2)
label_in(s.shapes[-1], [[("M", {"bold": True, "size": 34, "color": INK})]])
text(s, 0.6, 2.5, 11.5, 1.0, "MalSight", size=60, color=WHITE, bold=True)
text(s, 0.6, 3.5, 11.5, 0.8, "Agentic Malware Analysis Architecture", size=30, color=LINE)
text(s, 0.6, 4.4, 11.5, 0.9,
     "Static analysis, ML classification and an isolated VM sandbox, with behaviour-based ransomware, "
     "file-integrity and AI-malware detection", size=18, color=MUTED)
text(s, 0.6, 5.35, 11.5, 0.7,
     [[("Saif Ur Rehman Alvi  (233629)   ·   Usaid Riaz  (233662)", {"bold": True, "color": WHITE})],
      [("Supervisor: Mr Abdul Qadeer", {"color": LINE})]], size=16, spacing=4)
text(s, 0.6, 6.4, 11.5, 0.4,
     [[("BS Cyber Security  ·  Final Year Project II  ·  Defence, December 2026", {})]],
     size=14, color=MUTED)
notes(s, "Good morning. I am presenting MalSight, our final year project. "
         "MalSight analyses suspicious files and explains its verdict step by step. "
         "We are Saif Ur Rehman Alvi and Usaid Riaz, supervised by Mr Abdul Qadeer.")

# ---------------------------------------------------------------- 2 problem
s = slide_base()
title(s, "Malware changes fast; analysts need explanations, not scores", "The problem")
cards = [("Separate signals", "An antivirus score, a sandbox log or a YARA hit does not say why a file is "
          "dangerous or how sure we are."),
         ("Hides from sandboxes", "Malware checks for a virtual machine, waits, or needs its server "
          "before it acts."),
         ("Code written at run time", "PromptLock (ESET, 2025; a university research prototype) asks a "
          "language model for its attack code.")]
for i, (h, d) in enumerate(cards):
    x = 0.6 + i * 4.1
    rect(s, x, 1.9, 3.8, 2.3, fill=TINT)
    text(s, x + 0.3, 2.1, 3.2, 0.45, h, size=19, bold=True, color=RED if i == 2 else INK)
    text(s, x + 0.3, 2.65, 3.25, 1.5, d, size=14)
text(s, 0.6, 4.4, 12.1, 0.4, [[("History:  ", {"bold": True, "color": INK}),
     ("1989 AIDS Trojan  \u2192  2017 WannaCry  \u2192  2021 Colonial Pipeline  \u2192  "
      "2025 PromptLock (AI-written attack code)", {})]], size=13)
rect(s, 0.6, 5.05, 12.1, 1.5, fill=REDTINT)
text(s, 0.9, 5.25, 11.5, 1.2, [
    [("Our goal: ", {"bold": True, "color": RED}),
     ("one platform that investigates a file like an analyst would, runs it safely, detects "
      "ransomware and AI-driven malware by behaviour, and explains every step and how sure it is.", {})]],
    size=17, anchor=MSO_ANCHOR.MIDDLE)
footer(s)
notes(s, "Existing tools give separate signals, and an analyst still has to put them together. Modern "
         "malware also hides from sandboxes: it checks for a virtual machine, waits, or needs its server. "
         "And in 2025 ESET found PromptLock, which asks a language model to write its attack code; it was "
         "later shown to be a research prototype from New York University. MalSight puts the evidence "
         "together, runs files safely, and explains every step.")

# ---------------------------------------------------------------- 4 architecture
s = slide_base()
title(s, "Architecture: how a file moves through MalSight", "System design")
main = [("1  Upload", "dashboard or CLI"),
        ("2  Intake", "hash, encrypted vault, router"),
        ("3  Orchestrator", "rule-based: scores evidence, picks tools"),
        ("4  Verdict", "score, ATT&CK; then category, family"),
        ("5  Report", "PDF, HTML, JSON")]
for i, (h, d) in enumerate(main):
    x = 0.6 + i * 2.47
    r = rect(s, x, 1.75, 2.2, 1.2, fill=AMBER if i == 2 else TINT)
    label_in(r, [[(h, {"bold": True, "size": 15, "color": INK})], [(d, {"size": 11, "color": SLATE})]])
    if i < 4:
        arrow(s, x + 2.2, 2.35, x + 2.47, 2.35)
ev = [(0.6, "Static analysis", "14 analysers: PE, Office, PDF, script", TINT),
      (3.75, "ML classifier", "EMBER2024 XGBoost, SHAP", TINT),
      (6.9, "Isolated Windows VM", "no network, Sysmon, ETW events", TINT),
      (10.05, "Behaviour engines", "ransomware, FIM, AI-malware", TINT)]
for x, h, d, f in ev:
    r = rect(s, x, 3.65, 2.63 if x > 10 else 2.9, 1.1, fill=f)
    label_in(r, [[(h, {"bold": True, "size": 15, "color": INK})], [(d, {"size": 11, "color": SLATE})]])
arrow(s, 2.05, 3.65, 5.95, 2.95)                  # evidence goes up to the agent
arrow(s, 5.2, 3.65, 6.45, 2.95)
arrow(s, 8.35, 3.65, 7.0, 2.95)
arrow(s, 9.8, 4.2, 10.05, 4.2)                    # VM events feed our engines
arrow(s, 11.36, 3.65, 9.6, 2.95)                  # engines feed the verdict
text(s, 0.6, 4.85, 12.1, 0.35, "The agent asks for evidence round by round: static tools and the ML model "
     "first, the VM only after a person approves the run.", size=12, color=MUTED)
r = rect(s, 0.6, 5.35, 1.9, 0.95, fill=INK)
label_in(r, [[("Mode B", {"bold": True, "size": 15, "color": WHITE})],
             [("monitoring", {"size": 11, "color": LINE})]])
mb = [("Sensor", "watches folders, decoys"),
      ("Monitor", "ransomware + FIM engines"),
      ("Alert", "time to detect, files lost")]
for i, (h, d) in enumerate(mb):
    x = 2.85 + i * 2.75
    r = rect(s, x, 5.35, 2.45, 0.95, fill=TINT)
    label_in(r, [[(h, {"bold": True, "size": 14, "color": INK})], [(d, {"size": 11, "color": SLATE})]])
    arrow(s, x - 0.3, 5.82, x, 5.82)
text(s, 11.05, 5.4, 1.65, 0.9, "hands the dropped file to the agent (step 3)", size=12, bold=True,
     color=RED, anchor=MSO_ANCHOR.MIDDLE)
footer(s)
notes(s, "Read the top row from left to right. A file is uploaded as an encrypted zip, hashed and sealed "
         "in the vault, and the router picks the pipeline. The orchestrator agent then gathers evidence "
         "round by round: static tools and the ML model first, and the isolated VM only after a person "
         "approves. The behaviour engines read what happens in the VM. Correlation gives the verdict with "
         "ATT&CK techniques; a separate rule step then names the category and family with a confidence "
         "band, and a report is written. The orchestrator is rule-based: it "
         "scores the evidence with a fixed formula and does not use a language model. In Mode B a sensor watches a live machine, and an alert "
         "hands the dropped file to the same agent.")

# ---------------------------------------------------------------- 5 agent
s = slide_base()
title(s, "The agent decides which tool to run next, and shows why", "Agentic static analysis")
steps = [("Collect", "Run the baseline tools for the file type, cheapest first, at most 3 per round"),
         ("Assess", "Sufficiency = 0.45 separation + 0.30 coverage + 0.25 volume; enough at 0.72 with 12+ items"),
         ("Choose", "If not enough, name the gaps and pick tools that fill them (Ghidra, similarity)"),
         ("Conclude", "At most 8 rounds; every step is logged live: tool, reason, command, findings")]
for i, (h, d) in enumerate(steps):
    y = 1.85 + i * 1.15
    r = rect(s, 0.6, y, 0.6, 0.6, fill=RED if i == 1 else INK, shape=MSO_SHAPE.OVAL)
    label_in(r, [[(str(i + 1), {"bold": True, "color": WHITE, "size": 16})]])
    text(s, 1.4, y - 0.02, 4.4, 0.35, h, size=17, bold=True, color=INK)
    text(s, 1.4, y + 0.36, 4.4, 0.7, d, size=13)
picture(s, SHOTS / "trace_body.png", 6.2, 1.85, w=6.5)
text(s, 6.2, 3.2, 6.5, 0.6, "Live trace of PromptLock's investigation: 20 steps, decision path and timing",
     size=12, color=MUTED)
rect(s, 6.2, 3.95, 6.5, 2.6, fill=TINT)
text(s, 6.5, 4.12, 5.9, 2.35, [[("What the agent can choose from", {"bold": True, "color": INK, "size": 16})],
     "14 static tools: reputation, Detect It Easy, LIEF, pefile, YARA, FLOSS, capa, UPX unpacker, Ghidra, "
     "TLSH / ssdeep, oletools, PDF, script and AI-service analysers",
     [("Fallback: ", {"bold": True, "color": RED}),
      ("a missing native tool falls back to an internal parser; the report names the source of "
       "each finding", {})]], size=13)
footer(s)
notes(s, "This is what makes MalSight agentic. The decisions are rule-based, with no language model. It does not run every tool blindly. After each round "
         "it scores whether the evidence is enough. If not, it names the gaps and chooses the next "
         "tools. Every decision is shown live with the reason and the exact command.")

# ---------------------------------------------------------------- ML comparison
s = slide_base()
title(s, "Machine learning trained on EMBER2024, tested honestly", "Machine learning")
data = CategoryChartData()
data.categories = ["Logistic", "Neural net", "Random forest", "LightGBM", "XGBoost (tuned)"]
data.add_series("Malware caught at 1% false alarms (%)", (77.8, 84.2, 88.0, 92.9, 94.4))
gf = s.shapes.add_chart(XL_CHART_TYPE.COLUMN_CLUSTERED, Inches(0.6), Inches(1.8), Inches(7.6), Inches(4.8), data)
ch = gf.chart
ch.has_legend = False
ch.has_title = True
ch.chart_title.text_frame.text = "Malware caught at 1% false alarms (%), Win32 + Win64 + .NET test weeks"
ch.chart_title.text_frame.paragraphs[0].runs[0].font.size = Pt(16)
ch.chart_title.text_frame.paragraphs[0].runs[0].font.bold = True
pl = ch.plots[0]
pl.has_data_labels = True
pl.data_labels.font.size = Pt(18)
pl.data_labels.font.bold = True
pl.data_labels.position = XL_LABEL_POSITION.OUTSIDE_END
pl.series[0].format.fill.solid()
pl.series[0].format.fill.fore_color.rgb = LINE
best = pl.series[0].points[4]
best.format.fill.solid()
best.format.fill.fore_color.rgb = RED
ch.value_axis.visible = False
ch.value_axis.has_major_gridlines = False
ch.value_axis.minimum_scale = 0
ch.value_axis.maximum_scale = 100
ch.category_axis.tick_labels.font.size = Pt(16)
bullets(s, 8.6, 1.95, 4.1, 4.6, [
    ("Data: ", "176,000 different Windows programs learned, 75,172 later ones for testing"),
    ("Deployed: ", "tuned XGBoost, ROC AUC 0.997, 94.4% caught at 1% false alarms (actual 0.84%)"),
    ("Honest method: ", "split by time, threshold from validation, test used once"),
    ("Challenge set: ", "harder, evasive samples: 50.4% of PE caught"),
    ("Real malware: ", "50 of 52 programs above the threshold"),
    ("Limits: ", "the official model, trained on 13x more files, reaches 0.998; signed malware 66% caught")], size=13)
footer(s)
notes(s, "Five model types were trained on EMBER2024, split by time. XGBoost catches the most "
         "malware at one percent false alarms, 94.4 percent after tuning. The threshold comes from "
         "validation weeks only, and the test set was used once. The published tables hold every file twice, so we "
         "quote different files, not rows; no file is in both training and test. Accuracy at the setting we use is "
         "96.8 percent. We also compared with the official EMBER2024 model on the same files: it is better, 0.998 "
         "against 0.997, because it learned from about thirteen times more files. Signed malware is our weak spot: 66 percent caught. "
         "The challenge set is much harder: 50.4 percent of its Windows programs are caught. "
         "Logistic regression and the neural net learned from a 100,000-row sample.")

# ---------------------------------------------------------------- category and family
s = slide_base()
title(s, "After the verdict: category and family, each with a confidence", "Category and family")
flow = [("Verdict", "correlation decides; never changed afterwards"),
        ("Category", "20 rules over 34 evidence indicators (ransomware, RAT, stealer, loader ...)"),
        ("Family", "only from family-specific signatures; a tie gives Unknown")]
for i, (h, d) in enumerate(flow):
    x = 0.6 + i * 2.55
    r = rect(s, x, 1.85, 2.3, 1.75, fill=RED if i == 2 else TINT)
    label_in(r, [[(h, {"bold": True, "size": 17, "color": WHITE if i == 2 else INK})],
                 [(d, {"size": 12, "color": WHITE if i == 2 else SLATE})]])
    if i < 2:
        arrow(s, x + 2.3, 2.72, x + 2.55, 2.72)
bullets(s, 0.6, 3.95, 7.4, 2.7, [
    ("Weighted by source: ", "VM behaviour 1.0, YARA 0.9, capa 0.8, strings 0.6; contradicting evidence subtracts"),
    ("High: ", "net score 6+ from two independent kinds of evidence; one tool alone cannot reach it"),
    ("Moderate / Low / Insufficient: ", "one strong indicator / a weak one / no category claimed"),
    ("Every label lists ", "the rules and evidence behind it")], size=14)
stat(s, 8.4, 1.85, 2.1, "39 / 53", "threats given a specific category", color=TEAL, vsize=34)
stat(s, 10.65, 1.85, 2.05, "26 / 53", "given a family (5 high, 21 moderate)", color=TEAL, vsize=34)
stat(s, 8.4, 3.55, 4.3, "0 / 4", "benign controls given a category or family", color=TEAL, vsize=34)
rect(s, 8.4, 5.05, 4.3, 1.6, fill=REDTINT)
text(s, 8.65, 5.15, 3.9, 1.45, [[("Stated limits", {"bold": True, "color": RED})],
     "Independent labels for only 2 samples (both correct); a repacked or new family gets a "
     "category and Unknown family"], size=12)
footer(s)
notes(s, "Before this step, a family was guessed from capability profiles, and Akira was called a process "
         "injector. Now three questions are answered in order. Correlation decides the verdict, and the "
         "classification step never changes it. Twenty rules decide the category from weighted evidence, "
         "and a family is named only when a signature written for that family matches; when two families "
         "tie, the answer is Unknown. Each label has a confidence band and lists the rules behind it. "
         "On the 59 stored runs, 39 of 53 threats got a specific category, 26 a family, and none of the 4 "
         "benign controls got either. Only 2 samples have independent labels, both correct, so we do not "
         "claim an accuracy figure. Agreement with the signatures themselves is circular, so we do not "
         "count it as accuracy.")

# ---------------------------------------------------------------- 7 dynamic
s = slide_base()
title(s, "Dynamic analysis runs files only in an isolated Windows VM", "Sandbox")
flow = ["Isolation check", "Restore clean snapshot", "Copy into Temp folder", "Run 60 s", "Collect logs", "Restore snapshot"]
for i, f in enumerate(flow):
    x = 0.6 + i * 2.07
    r = rect(s, x, 1.9, 1.85, 0.95, fill=RED if i == 3 else TINT)
    label_in(r, [[(f, {"bold": True, "size": 13, "color": WHITE if i == 3 else INK})]])
    if i < len(flow) - 1:
        arrow(s, x + 1.85, 2.37, x + 2.07, 2.37)
bullets(s, 0.6, 3.3, 5.6, 3.4, [
    ("No network: ", "the VM has no network adapter at all"),
    ("Approval: ", "the analyst's tick or button is recorded in the audit log"),
    ("Started as a user would: ", "from Temp, under its own name"),
    ("Watched by: ", "Sysmon, an ETW file collector, a file-integrity lab with decoys, a stand-in AI service"),
    ("Honest limit: ", "the VM can be recognised as VMware, so evasive malware may stay quiet")], size=14)
picture(s, SHOTS / "dynamic.png", 6.6, 3.3, w=6.1)
footer(s)
notes(s, "Dynamic analysis never runs on our host. The VM is checked for isolation before every run, "
         "restored to a clean snapshot before and after, and has no network adapter. The analyst "
         "approves each run. The file starts from the user's Temp folder under its own name. We watch it "
         "with Sysmon, an ETW collector and a file lab. The run time is a setting: 60 seconds in our "
         "tests, 180 by default.")

# ---------------------------------------------------------------- 8 ransomware
s = slide_base()
title(s, "Ransomware detection: a weighted score, never a single signal", "Ransomware detection")
bullets(s, 0.6, 1.85, 6.0, 3.6, [
    ("Mass change: ", "one process modifies or renames many files fast"),
    ("Encryption: ", "entropy jumps above 7.5 bits/byte and the file header is lost"),
    ("Intermittent encryption: ", "header lost and entropy up by 1.5 bits (LockFile style)"),
    ("Same new extension, same note ", "in many folders"),
    ("Decoy (canary) file touched: ", "the strongest single signal"),
    ("Recovery inhibition (T1490): ", "vssadmin, wmic, diskshadow, bcdedit, wbadmin"),
    ("Disguised encryption: ", "header kept or faked, or base64 output; slow attacks can still get through")], size=14)
data = CategoryChartData()
data.categories = ["MalSight engine", "Entropy only"]
data.add_series("False alarms in 40 benign runs", (0, 30))
gf = s.shapes.add_chart(XL_CHART_TYPE.BAR_CLUSTERED, Inches(6.9), Inches(1.85), Inches(5.8), Inches(2.6), data)
ch = gf.chart
ch.has_legend = False
ch.has_title = True
ch.chart_title.text_frame.text = "False alarms in 40 benign runs (zip, Word, backup, installs)"
ch.chart_title.text_frame.paragraphs[0].runs[0].font.size = Pt(16)
ch.chart_title.text_frame.paragraphs[0].runs[0].font.bold = True
plot = ch.plots[0]
plot.has_data_labels = True
plot.data_labels.font.size = Pt(18)
plot.data_labels.font.bold = True
plot.data_labels.position = XL_LABEL_POSITION.OUTSIDE_END
plot.series[0].format.fill.solid()
plot.series[0].format.fill.fore_color.rgb = INK
pt = plot.series[0].points[1]
pt.format.fill.solid()
pt.format.fill.fore_color.rgb = RED
ch.value_axis.visible = False
ch.value_axis.has_major_gridlines = False
ch.value_axis.maximum_scale = 40
ch.category_axis.tick_labels.font.size = Pt(17)
stat(s, 6.9, 4.75, 2.8, "40 / 40", "simulated attacks detected (8 kinds, 5 repeats)", color=TEAL, vsize=36)
stat(s, 9.9, 4.75, 2.8, "0.27-2.24 s", "median time to detect per kind of attack", color=TEAL, vsize=36)
footer(s)
notes(s, "No single signal decides, because zip files and Word documents also have high entropy. "
         "An entropy-only detector raised 30 false alarms in 40 benign runs; the weighted engine "
         "raised none. Both detected all 40 runs of our harmless simulator; the median time to detect was "
         "0.27 to 2.24 seconds depending on the kind of attack, the slowest for a slow attack.")

# ---------------------------------------------------------------- 9 AI malware
s = slide_base()
title(s, "AI-driven malware: we imitate the AI service inside the sandbox", "LLM-enabled malware")
bullets(s, 0.6, 1.85, 5.7, 2.6, [
    ("Static: ", "finds AI endpoints, models and prompts"),
    ("Dynamic: ", "stand-in AI server inside the VM"),
    ("Safe: ", "harmless replies, every request recorded"),
    ("Linked: ", "replies traced to processes and files")], size=14)
rect(s, 0.6, 3.9, 5.7, 2.7, fill=REDTINT)
text(s, 0.9, 4.05, 5.2, 2.45, [[("Real sample: PromptLock", {"bold": True, "color": RED, "size": 17})],
     "Static verdict: malicious, 83/100",
     "In the VM: 50 requests for Lua code, all answered harmlessly; no files encrypted",
     "Harmless lab test programs: 21 / 21 runs correct"], size=13)
picture(s, SHOTS / "promptlock_ai_body.png", 6.7, 1.85, w=6.0)
footer(s)
notes(s, "New malware such as PromptLock carries a question instead of a payload: it asks a language "
         "model to write its attack code. MalSight finds this statically, and in the VM it runs a "
         "stand-in AI service at the exact address the malware uses. PromptLock sent 50 requests; "
         "we recorded all of them and gave it nothing harmful.")

# ---------------------------------------------------------------- 11 monitor
s = slide_base()
title(s, "Mode B: live file-integrity monitoring with ransomware alerts", "Monitoring")
flow = [("Sensor", "watches folders, signed baseline, decoys"), ("Server", "ransomware engine scores the changes"),
        ("Alert", "time to detect, files lost, ATT&CK"), ("Agent", "investigates the dropped file")]
for i, (h, d) in enumerate(flow):
    x = 0.6 + i * 3.1
    r = rect(s, x, 1.95, 2.75, 1.45, fill=RED if i == 2 else TINT)
    label_in(r, [[(h, {"bold": True, "size": 17, "color": WHITE if i == 2 else INK})],
                 [(d, {"size": 12, "color": WHITE if i == 2 else SLATE})]])
    if i < 3:
        arrow(s, x + 2.75, 2.67, x + 3.1, 2.67)
bullets(s, 0.6, 3.9, 6.2, 2.8, [
    ("Baseline per file: ", "SHA-256, size, owner, entropy, real type from magic bytes"),
    ("Tamper-evident: ", "baseline signed with HMAC-SHA-256; the server checks its digest"),
    ("Watched: ", "documents, Startup folders, scheduled tasks, drivers, hosts file, web root"),
    ("Mapped to ATT&CK: ", "T1547 persistence, T1053 tasks, T1565, T1486, T1490")], size=14)
stat(s, 7.4, 3.75, 2.6, "40 / 40", "simulated attacks detected (5 repeats)", color=TEAL, vsize=36)
stat(s, 10.2, 3.75, 2.5, "0 / 40", "false alarms on benign workloads", color=TEAL, vsize=36)
rect(s, 7.4, 5.4, 5.3, 1.3, fill=REDTINT)
text(s, 7.65, 5.5, 4.9, 1.15, [[("Real ransomware, VM relayed to the Monitor", {"bold": True, "color": RED})],
     "Sample 06f6df0f: critical alert 5.1 s after the first change, 4 files lost, 507 encrypted"], size=13)
footer(s)
notes(s, "In monitoring mode a small sensor watches folders on a live machine. The ransomware engine "
         "scores what it reports, raises an alert with time to detect and files lost, and hands "
         "the dropped program to the agent. The analysis VM has no network, so after every VM run "
         "we replay its file changes and command lines into the Monitor as the sensor win10-sandbox, "
         "judged by the run's own event times. With real ransomware 06f6df0f this raised a critical "
         "alert 5.1 seconds after the first change, with 4 files lost and 507 encrypted in total.")

# ---------------------------------------------------------------- 12 security
s = slide_base()
title(s, "Handling live malware safely", "Security controls")
ctrl = [("SC-1  Quarantine vault", "AES-256-GCM, never stored runnable, files mode 0600"),
        ("SC-2  Execution guard", "no shell, tool allow-list, clean environment, timeouts, memory limit"),
        ("SC-3  Path containment", "every file path is checked against its folder"),
        ("VM isolation", "no network, checked before each run, snapshot restored after"),
        ("Human approval", "each VM run is approved and written to the audit log"),
        ("Local only", "bound to 127.0.0.1; samples arrive as encrypted zips, never unzipped")]
for i, (h, d) in enumerate(ctrl):
    x = 0.6 + (i % 2) * 6.15
    y = 1.85 + (i // 2) * 1.6
    rect(s, x, y, 5.95, 1.35, fill=TINT)
    rect(s, x + 0.3, y + 0.42, 0.5, 0.5, fill=TEAL, shape=MSO_SHAPE.OVAL)
    text(s, x + 1.05, y + 0.25, 4.7, 0.4, h, size=16, bold=True, color=INK)
    text(s, x + 1.05, y + 0.68, 4.7, 0.6, d, size=13)
footer(s)
notes(s, "Because we handle real malware, security is built in. Samples are encrypted at rest, tools "
         "run without a shell under strict limits, paths are contained, the VM is isolated and "
         "reset, and a person approves every run. These controls are analysed with STRIDE in our report.")

# ---------------------------------------------------------------- 13 real malware results
s = slide_base()
title(s, "Tested on real malware: 55 samples, static and in the VM", "Evaluation")
stat(s, 0.6, 1.9, 3.0, "53 / 55", "flagged by static analysis (96.4%); 35 malicious, 18 suspicious")
stat(s, 3.75, 1.9, 3.0, "43 / 55", "fully run in the VM; 24 active within 60 s; no verdict changed")
stat(s, 6.9, 1.9, 2.8, "69", "ATT&CK techniques mapped (median 9 per sample)")
stat(s, 9.85, 1.9, 2.85, "21 + 12", "all ransomware and all RATs flagged")
rect(s, 0.6, 4.1, 7.3, 2.55, fill=TINT)
text(s, 0.9, 4.28, 6.8, 2.3, [[("Category for 39 and family for 26 of 53 threats", {"bold": True, "color": INK, "size": 17})],
     "Categories: ransomware 22, RAT 7, trojan 4, loader 3, stealer 2, backdoor 1",
     "Akira and Umbral Stealer match independently labelled reports",
     [("Static analysis missed 2: ", {"bold": True, "color": RED}),
      ("a 69 MB signed program and a 274-byte script", {})]], size=14)
rect(s, 8.2, 4.1, 4.5, 2.55, fill=TINT)
text(s, 8.5, 4.28, 4.0, 2.3, [[("Also measured", {"bold": True, "color": INK, "size": 17})],
     "706 tests pass, 6 skipped",
     "195 / 195 static acceptance checks",
     "21 / 21 AI-malware lab runs correct"], size=14)
footer(s)
notes(s, "We tested MalSight on 64 real samples; 55 were Windows files in scope. Static analysis flagged "
         "53 of 55, 96.4 percent. 43 ran fully in the isolated VM; for 7 the event log could not be collected, "
         "1 froze the VM, and scripts are not run by design. Every ransomware and every remote access "
         "trojan was flagged. The VM runs added behaviour evidence but changed no verdict. We also report the "
         "two misses.")

# ---------------------------------------------------------------- demo
s = slide_base()
title(s, "Live demonstration", "Demo")
steps = [("1", "Static analysis", "Upload PromptLock's encrypted zip; watch the agent choose tools live"),
         ("2", "Verdict", "Malicious 83/100, decisive finding, ATT&CK, SHAP explanation"),
         ("3", "Dynamic analysis", "VM run: 50 AI requests caught by the stand-in AI service"),
         ("4", "Detections", "Real ransomware in the VM: detected 5.1 s into the attack, 4 files lost, 507 encrypted"),
         ("5", "Report", "Export the PDF report")]
for i, (k, h, d) in enumerate(steps):
    y = 1.85 + i * 0.95
    r = rect(s, 0.6, y, 0.6, 0.6, fill=RED if i in (2, 3) else INK, shape=MSO_SHAPE.OVAL)
    label_in(r, [[(k, {"bold": True, "color": WHITE, "size": 16})]])
    text(s, 1.45, y + 0.02, 3.0, 0.5, h, size=17, bold=True, color=INK)
    text(s, 4.3, y + 0.05, 8.3, 0.6, d, size=15)
rect(s, 0.6, 6.4, 12.1, 0.5, fill=TINT)
text(s, 0.85, 6.43, 11.6, 0.44, "A VM run takes about 3 to 4 minutes: we show a recorded run, with a backup video ready.",
     size=13, color=SLATE, anchor=MSO_ANCHOR.MIDDLE)
footer(s)
notes(s, "Now a short live demonstration. I will upload PromptLock, show the agent working, the verdict, "
         "the recorded VM run with the AI requests, and the Detections page for a real ransomware run. "
         "If anything fails, we have a backup video.")

# ---------------------------------------------------------------- 14 limitations
s = slide_base()
title(s, "Limitations and future work", "Honest scope")
rect(s, 0.6, 1.85, 6.0, 4.75, fill=REDTINT)
text(s, 0.9, 2.05, 5.5, 4.4, [[("Limitations", {"bold": True, "color": RED, "size": 18})],
     "No network in the VM: malware that needs its server may wait or stop",
     "VMware can be recognised; about half of the 43 VM runs ended within 9 s",
     "Some ransomware needs the attacker's password (Qilin, The Gentlemen): static detection only",
     "For 7 of 55 real samples the event log could not be collected; the verdict rests on static evidence",
     "ML: 50.4% on the challenge set; signed malware 66%",
     "Very slow encryption and plain deletion are not detected; no user login",
     "Families: only 2 independently labelled samples"], size=13)
rect(s, 6.9, 1.85, 5.8, 4.75, fill=TINT)
text(s, 7.2, 2.05, 5.3, 4.4, [[("Future work", {"bold": True, "color": INK, "size": 18})],
     "Simulated internet (INetSim) and a VM that is harder to recognise",
     "Live event streaming from the VM over an isolated network, with a token per sensor and TLS",
     "Linux and Android analysis pipelines",
     "A live view of each VM run",
     "Connect the Wazuh export (built, with rules) to a running Wazuh server",
     "User login and roles; train on the full dataset"], size=14)
footer(s)
notes(s, "We state our limits openly. The VM has no network, some ransomware needs an attacker "
         "password, and some malware recognises the virtual machine; about half of the 43 VM runs ended "
         "within nine seconds, so the verdict then rests on the static evidence. Future work adds a simulated "
         "internet, live streaming from the VM, stronger sensor authentication and more file types.")

# ---------------------------------------------------------------- 15 close
s = slide_base(dark=True)
text(s, 0.6, 1.6, 12, 1.0, "MalSight investigates, runs safely, detects and explains", size=36,
     color=WHITE, bold=True)
for i, (v, l) in enumerate([("53 / 55", "real malware flagged"), ("43", "real samples run in the VM"),
                            ("0.997", "ML ROC AUC"), ("0 / 40", "false alarms, simulated work")]):
    stat(s, 0.6 + i * 3.1, 3.0, 2.9, v, l, color=AMBER, vsize=44, dark=True)
text(s, 0.6, 5.6, 12, 0.8, "Thank you. Questions?", size=30, color=WHITE, bold=True)
notes(s, "To conclude: MalSight investigates a file like an analyst, runs it safely in an isolated VM, "
         "detects ransomware and AI-driven malware by behaviour, and explains every step. "
         "Thank you. I am happy to take your questions.")


# ==================================================================== animation
# python-pptx writes no animations, so the transition and the click-by-click
# builds are added as PresentationML: <p:transition> and <p:timing>.
from lxml import etree

PNS = "http://schemas.openxmlformats.org/presentationml/2006/main"
EMU_IN = 914400


def _box(sh):
    x, y = sh.left / EMU_IN, sh.top / EMU_IN
    return x, y, sh.width / EMU_IN, sh.height / EMU_IN


def _is_line(sh):
    return sh.element.tag.endswith("cxnSp")


def _candidates(slide):
    out = []
    for sh in slide.shapes:
        if sh.name in ("Title", "Kicker", "Footer", "Slide number"):
            continue
        x, y, w, h = _box(sh)
        if y < 1.6 or y > 6.95:
            continue
        out.append(sh)
    return out


def _nearest(v, centers):
    return min(range(len(centers)), key=lambda i: abs(centers[i] - v))


def groups_for(slide, mode):
    shapes = _candidates(slide)
    ovals = [sh for sh in shapes if sh.element.tag.endswith("}sp")
             and sh.element.find(".//{http://schemas.openxmlformats.org/drawingml/2006/main}prstGeom") is not None
             and sh.element.find(".//{http://schemas.openxmlformats.org/drawingml/2006/main}prstGeom").get("prst") == "ellipse"]
    buckets = {}
    last = []

    def add(key, sh):
        buckets.setdefault(key, []).append(sh)

    if mode == "timeline":
        centers = sorted(_box(o)[0] + _box(o)[2] / 2 for o in ovals)
        for sh in shapes:
            x, y, w, h = _box(sh)
            if _is_line(sh) and w > 5:
                continue                                  # the axis stays visible
            if y >= 5.9:
                last.append(sh)
            else:
                add(_nearest(x + w / 2, centers), sh)
    elif mode == "flowchart":                             # intake, agent loop, VM and verdict
        for sh in shapes:
            x, y, w, h = _box(sh)
            ref = x + w - 0.05 if _is_line(sh) else x + 0.1
            add(sum(ref >= c for c in (3.5, 8.8)), sh)
    elif mode == "bands":                                 # architecture: main row, evidence, Mode B
        for sh in shapes:
            x, y, w, h = _box(sh)
            if y >= 6.4:
                last.append(sh)
                continue
            ref = y + h - 0.05 if _is_line(sh) else y + 0.05
            add(sum(ref >= c for c in (3.3, 5.2)), sh)
    elif mode == "columns":                               # architecture (old)
        for sh in shapes:
            x, y, w, h = _box(sh)
            if y >= 5.85:
                last.append(sh)
                continue
            ref = x + w - 0.05 if _is_line(sh) else x + 0.1
            add(sum(ref >= c for c in (3.3, 6.6, 9.9)), sh)
    elif mode == "flow":                                  # boxes in a row, then the rest
        row = [sh for sh in shapes if _box(sh)[1] < 3.0]
        boxes = sorted((_box(sh)[0] + _box(sh)[2] / 2 for sh in row if not _is_line(sh) and _box(sh)[2] > 1.5))
        for sh in shapes:
            x, y, w, h = _box(sh)
            if y >= 3.0:
                last.append(sh)
            else:
                add(_nearest(x + w + 0.6 if _is_line(sh) else x + w / 2, boxes), sh)
    elif mode == "rows":                                  # numbered steps down the left
        ys = sorted(_box(o)[1] for o in ovals)
        for sh in shapes:
            x, y, w, h = _box(sh)
            if x >= 6.0 or y >= 6.1:
                last.append(sh)
            else:
                add(_nearest(y, ys), sh)
    elif mode == "cards":                                 # each shape joins the card that contains it
        cards = sorted((_box(sh) for sh in shapes if not _is_line(sh) and _box(sh)[2] > 3 and _box(sh)[3] > 1.5),
                       key=lambda c: (round(c[1], 1), c[0]))
        for sh in shapes:
            x, y, w, h = _box(sh)
            cx, cy = x + w / 2, y + h / 2
            hit = [i for i, (bx, by, bw, bh) in enumerate(cards) if bx <= cx <= bx + bw and by <= cy <= by + bh]
            if hit:
                add(hit[0], sh)
            else:
                last.append(sh)
    out = [buckets[k] for k in sorted(buckets)]
    if last:
        out.append(last)
    return out


def _el(tag, **attrs):
    e = etree.Element("{%s}%s" % (PNS, tag))
    for k, v in attrs.items():
        e.set(k, str(v))
    return e


def _sub(parent, tag, **attrs):
    e = _el(tag, **attrs)
    parent.append(e)
    return e


MC = "http://schemas.openxmlformats.org/markup-compatibility/2006"
P159 = "http://schemas.microsoft.com/office/powerpoint/2015/09/main"
P14 = "http://schemas.microsoft.com/office/powerpoint/2010/main"


def add_transition(slide):
    """Morph (PowerPoint 2019 / 365), with a fade for programs without Morph."""
    sld = slide.element
    for old in list(sld):
        if old.tag in ("{%s}transition" % PNS, "{%s}AlternateContent" % MC):
            sld.remove(old)
    alt = etree.Element("{%s}AlternateContent" % MC, nsmap={"mc": MC})
    choice = etree.SubElement(alt, "{%s}Choice" % MC, nsmap={"p159": P159, "p14": P14})
    choice.set("Requires", "p159")
    tr = etree.SubElement(choice, "{%s}transition" % PNS)
    tr.set("spd", "slow")
    tr.set("{%s}dur" % P14, "1200")
    etree.SubElement(tr, "{%s}morph" % P159).set("option", "byObject")
    fb = etree.SubElement(alt, "{%s}Fallback" % MC)
    tr2 = etree.SubElement(fb, "{%s}transition" % PNS)
    tr2.set("spd", "slow")
    etree.SubElement(tr2, "{%s}fade" % PNS)
    sld.insert(list(sld).index(sld.find("{%s}clrMapOvr" % PNS)) + 1, alt)
    # "!!" names tell Morph that these are the same object on every slide.
    for sh in slide.shapes:
        if sh.name in ("Title", "Kicker", "Footer", "Slide number"):
            sh.name = "!!" + sh.name


def add_builds(slide, groups):
    ids = iter(range(3, 100000))
    sld = slide.element
    timing = _el("timing")
    root = _sub(_sub(_sub(timing, "tnLst"), "par"), "cTn", id=1, dur="indefinite", restart="never", nodeType="tmRoot")
    seq = _sub(_sub(root, "childTnLst"), "seq", concurrent=1, nextAc="seek")
    main = _sub(seq, "cTn", id=2, dur="indefinite", nodeType="mainSeq")
    clicks = _sub(main, "childTnLst")
    builds = []
    for group in groups:
        outer = _sub(_sub(clicks, "par"), "cTn", id=next(ids), fill="hold")
        _sub(_sub(outer, "stCondLst"), "cond", delay="indefinite")
        inner = _sub(_sub(_sub(outer, "childTnLst"), "par"), "cTn", id=next(ids), fill="hold")
        _sub(_sub(inner, "stCondLst"), "cond", delay=0)
        effects = _sub(inner, "childTnLst")
        for k, sh in enumerate(group):
            ctn = _sub(_sub(effects, "par"), "cTn", id=next(ids), presetID=10, presetClass="entr", presetSubtype=0,
                       fill="hold", nodeType="clickEffect" if k == 0 else "withEffect")
            if sh.element.tag.endswith("}sp"):
                ctn.set("grpId", "0")
                builds.append(sh.shape_id)
            _sub(_sub(ctn, "stCondLst"), "cond", delay=0)
            beh = _sub(ctn, "childTnLst")
            st = _sub(beh, "set")
            cb = _sub(st, "cBhvr")
            c1 = _sub(cb, "cTn", id=next(ids), dur=1, fill="hold")
            _sub(_sub(c1, "stCondLst"), "cond", delay=0)
            _sub(_sub(cb, "tgtEl"), "spTgt", spid=sh.shape_id)
            _sub(_sub(cb, "attrNameLst"), "attrName").text = "style.visibility"
            _sub(_sub(st, "to"), "strVal", val="visible")
            fx = _sub(beh, "animEffect", transition="in", filter="fade")
            cb2 = _sub(fx, "cBhvr")
            _sub(cb2, "cTn", id=next(ids), dur=500)
            _sub(_sub(cb2, "tgtEl"), "spTgt", spid=sh.shape_id)
    prev = _sub(_sub(seq, "prevCondLst"), "cond", evt="onPrev", delay=0)
    _sub(_sub(prev, "tgtEl"), "sldTgt")
    nxt = _sub(_sub(seq, "nextCondLst"), "cond", evt="onNext", delay=0)
    _sub(_sub(nxt, "tgtEl"), "sldTgt")
    if builds:
        bl = _sub(timing, "bldLst")
        for spid in builds:
            _sub(bl, "bldP", spid=spid, grpId=0, animBg=1)
    for old in sld.findall("{%s}timing" % PNS):
        sld.remove(old)
    tr = sld.find("{%s}AlternateContent" % MC)
    if tr is None:
        tr = sld.find("{%s}transition" % PNS)
    sld.insert(list(sld).index(tr) + 1 if tr is not None else len(sld), timing)


MODES = [("Architecture:", "bands"), ("The agent decides", "rows"),
         ("Dynamic analysis runs files", "flow"), ("Mode B:", "flow"), ("Live demonstration", "rows")]
BUILD_LOG = []
for sl in prs.slides:
    ttl = next((sh.text_frame.text for sh in sl.shapes if sh.name == "Title"), "")
    mode = next((m for prefix, m in MODES if ttl.startswith(prefix)), None)
    groups = groups_for(sl, mode) if mode else None
    add_transition(sl)
    if groups:
        add_builds(sl, groups)
        BUILD_LOG.append((ttl[:40], [len(x) for x in groups]))
for row in BUILD_LOG:
    print("builds:", row)

prs.save(OUT)
print("saved", OUT)
