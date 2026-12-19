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
     "Static analysis, ML classification and an isolated VM sandbox, with our own ransomware, "
     "file-integrity and AI-malware detection engines", size=18, color=MUTED)
text(s, 0.6, 6.2, 11.5, 0.6,
     [[("BS Cyber Security  ·  Final Year Project II  ·  Defence, December 2026", {})]],
     size=14, color=MUTED)
notes(s, "Good morning. I am presenting MalSight, our final year project. "
         "MalSight analyses suspicious files and explains its verdict step by step. "
         "(Add your names, supervisor and co-supervisor to this slide.)")

# ---------------------------------------------------------------- agenda
s = slide_base()
title(s, "Agenda", "Today")
items = ["History, the problem and our solution", "Architecture and the agent", "Static analysis and machine learning",
         "Dynamic analysis in the isolated VM", "Ransomware, file integrity and AI-malware engines",
         "The platform: dashboard and investigations", "Security, testing and results",
         "Live demonstration", "Limitations, future work and questions"]
for i, it in enumerate(items):
    x = 0.6 + (i % 3) * 4.1
    y = 1.85 + (i // 3) * 1.6
    rect(s, x, y, 3.8, 1.3, fill=TINT)
    text(s, x + 0.3, y + 0.22, 0.9, 0.8, "%02d" % (i + 1), size=30, bold=True, color=RED if i in (3, 4) else INK)
    text(s, x + 1.25, y + 0.25, 2.4, 0.9, it, size=15, color=INK, bold=True, anchor=MSO_ANCHOR.MIDDLE)
footer(s)
notes(s, "This is the plan for the next twenty minutes. The red items are the core of our FYP-II work: "
         "the sandbox and our own detection engines. I will finish with a short live demonstration.")

# ---------------------------------------------------------------- history: ransomware
s = slide_base()
title(s, "Ransomware: from a floppy disk to a global industry", "History")
timeline(s, [
    ("1989", "AIDS Trojan", "Floppy disks; hid files, demanded \u0024189 by post", False),
    ("2013", "CryptoLocker", "Strong RSA encryption, Bitcoin payment", False),
    ("2017", "WannaCry", "Self-spreading worm: 200,000+ computers in 150 countries", True),
    ("2019", "Maze", "Double extortion: steal data, then encrypt", False),
    ("2021", "Colonial Pipeline", "US fuel pipeline shut down by DarkSide", True),
    ("2026", "Qilin era", "146 groups; rented ransomware; anti-sandbox tricks", True)])
rect(s, 0.6, 6.05, 12.1, 0.7, fill=TINT)
text(s, 0.85, 6.12, 11.6, 0.55, [[("The pattern: ", {"bold": True, "color": INK}),
     ("each generation encrypts faster and hides better, so detection must look at behaviour, not only at known signatures.", {})]],
     size=14, anchor=MSO_ANCHOR.MIDDLE)
footer(s)
notes(s, "Ransomware is older than most people think. The first one, the AIDS Trojan in 1989, came on floppy "
         "disks. CryptoLocker in 2013 brought strong encryption and Bitcoin payment. WannaCry in 2017 spread "
         "by itself to over 200,000 computers. Maze added data theft, and Colonial Pipeline in 2021 showed "
         "that ransomware can stop a country's fuel supply. Today it is an industry of more than 140 groups.")

# ---------------------------------------------------------------- history: FIM
s = slide_base()
title(s, "File integrity monitoring: knowing when a file changes", "History")
timeline(s, [
    ("1992", "Tripwire", "Gene Kim and Eugene Spafford (Purdue): hash every file, compare later", False),
    ("2000s", "OSSEC, AIDE", "Open-source host monitoring with integrity checks", False),
    ("2004", "PCI DSS", "Card-payment standard requires file integrity monitoring", False),
    ("2015", "Wazuh, SIEM", "Integrity events stream into security monitoring platforms", False),
    ("Today", "Canary files", "Decoy files that only ransomware would touch: near-certain alarms", True)])
rect(s, 0.6, 6.05, 12.1, 0.7, fill=TINT)
text(s, 0.85, 6.12, 11.6, 0.55, [[("The gap: ", {"bold": True, "color": INK}),
     ("classic integrity monitoring says a file changed, not that it was encrypted. We add entropy, file headers, decoys and speed.", {})]],
     size=14, anchor=MSO_ANCHOR.MIDDLE)
footer(s)
notes(s, "File integrity monitoring started with Tripwire in 1992: take a fingerprint of every file and "
         "check it later. Standards like PCI DSS made it a requirement. But classic tools only say that "
         "a file changed. They cannot tell a saved Word document from an encrypted one. That is the "
         "gap our ransomware engine fills.")

# ---------------------------------------------------------------- history: AI malware
s = slide_base()
title(s, "AI-driven malware: code that asks a language model what to do", "History")
timeline(s, [
    ("2018", "DeepLocker", "IBM research: malware hidden by an AI model until it recognises its target", False),
    ("2023", "BlackMamba", "Proof of concept: a keylogger that asks ChatGPT for new code each time it runs", False),
    ("2025", "LAMEHUG", "First in the wild (CERT-UA, APT28): asks an open AI model for its commands", True),
    ("2025", "PromptLock", "First AI ransomware (ESET): asks gpt-oss:20b for Lua attack scripts", True),
    ("2025", "PROMPTFLUX", "Google: malware that asks Gemini to rewrite its own code", True)])
rect(s, 0.6, 6.05, 12.1, 0.7, fill=TINT)
text(s, 0.85, 6.12, 11.6, 0.55, [[("The problem for defenders: ", {"bold": True, "color": INK}),
     ("the harmful code is not in the file. It arrives at run time from an AI service, so signatures see only a question.", {})]],
     size=14, anchor=MSO_ANCHOR.MIDDLE)
footer(s)
notes(s, "AI-driven malware is very new. It began as research, like DeepLocker and BlackMamba. In 2025 it "
         "appeared for real: LAMEHUG, attributed to APT28, and PromptLock, the first AI ransomware, which "
         "we analysed ourselves. The dangerous code is not inside the file; it comes from the AI service "
         "while the malware runs. So a scanner sees only a prompt.")

# ---------------------------------------------------------------- 2 problem
n += 2
s = slide_base()
title(s, "Malware changes fast; analysts need explanations, not scores", "The problem")
stat(s, 0.6, 2.0, 3.6, "146", "active ransomware groups by June 2026")
stat(s, 4.6, 2.0, 3.6, "1 / week", "new ransomware group entering the market (61 in 12 months)")
stat(s, 8.6, 2.0, 4.1, "2025", "first AI-powered ransomware (PromptLock) asks a language model for its attack code")
rect(s, 0.6, 4.4, 12.1, 2.1, fill=TINT)
text(s, 0.9, 4.6, 11.5, 1.8, [
    [("Existing tools give separate signals. ", {"bold": True, "color": INK}),
     ("An antivirus score, a sandbox log or a YARA hit does not say why a file is dangerous, "
      "what it will do to a machine, or how sure we are.", {})],
    [("Our goal: ", {"bold": True, "color": INK}),
     ("one platform that investigates a file like an analyst would, runs it safely, detects "
      "ransomware and AI-driven malware by behaviour, and explains every step.", {})]],
    size=17)
footer(s)
notes(s, "Ransomware is the main threat today. Reports count 146 active groups in 2026 and about "
         "one new group every week. In 2025 the first AI-powered ransomware appeared. Tools give "
         "separate signals; an analyst still has to put them together. MalSight does that and "
         "explains it. Sources: Black Kite and Check Point 2026 ransomware reports, ESET on PromptLock.")

# ---------------------------------------------------------------- 3 objectives
s = slide_base()
title(s, "Our solution: MalSight, with our own detection engines", "The solution")
cards = [
    ("Agentic static analysis", "An agent picks from 14 tools until evidence suffices", INK),
    ("ML classification", "EMBER2024 XGBoost, explained with SHAP", INK),
    ("Ransomware engine", "Entropy, lost headers, mass changes, notes, decoys", RED),
    ("File integrity monitoring", "Signed baseline, live watcher, ATT&CK mapping", RED),
    ("AI-malware analysis", "Finds AI prompts; imitates the AI service in the VM", RED),
    ("Isolated VM sandbox", "Runs programs and DLLs in a VM with no network", INK),
]
for i, (h, d, c) in enumerate(cards):
    x = 0.6 + (i % 3) * 4.1
    y = 1.85 + (i // 3) * 2.4
    rect(s, x, y, 3.8, 2.2, fill=TINT)
    rect(s, x + 0.3, y + 0.3, 0.42, 0.42, fill=c, shape=MSO_SHAPE.OVAL)
    text(s, x + 0.3, y + 0.9, 3.25, 0.4, h, size=17, color=INK, bold=True)
    text(s, x + 0.3, y + 1.35, 3.25, 0.8, d, size=13, color=SLATE)
text(s, 0.6, 6.55, 12, 0.4, [[("Red: ", {"bold": True, "color": RED}),
                               ("engines added in FYP-II after supervisor feedback, our own research and code.", {})]],
     size=13, color=SLATE)
footer(s)
notes(s, "After FYP-I, our supervisor asked for real scope beyond integrating tools. So we built our "
         "own engines: ransomware behaviour detection, file integrity monitoring and AI-malware "
         "analysis, shown in red. External tools are still used, but only as evidence sources.")

# ---------------------------------------------------------------- evolution
s = slide_base()
title(s, "From FYP-I to FYP-II: from integrating tools to our own engines", "Supervisor feedback")
rect(s, 0.6, 1.85, 5.6, 4.7, fill=TINT)
text(s, 0.9, 2.05, 5.1, 4.4, [[("FYP-I", {"bold": True, "color": INK, "size": 20})],
     "Static tools combined by an orchestrator agent", "ML classifier (EMBER 2018 features) with SHAP",
     "Behaviour only projected from static findings; nothing executed",
     [("Feedback: ", {"bold": True, "color": RED}), ("\u201cit only integrates tools\u201d", {"italic": True})]], size=15)
arrow(s, 6.35, 4.2, 6.95, 4.2, color=RED)
rect(s, 7.1, 1.85, 5.6, 4.7, fill=REDTINT)
text(s, 7.4, 2.05, 5.1, 4.4, [[("FYP-II", {"bold": True, "color": RED, "size": 20})],
     "Our own ransomware behaviour engine with 15 rules and a risk score",
     "File integrity monitoring with a signed baseline, and live monitoring (Mode B)",
     "AI-malware analysis: AI-service finder and a stand-in AI inside the VM",
     "Real execution in our own isolated VMware sandbox (programs, DLLs, .cpl)",
     "EMBER2024 model: 352,464 files, tuned XGBoost"], size=15)
footer(s)
notes(s, "In FYP-I MalSight combined existing tools. Our supervisor said that was only integration. "
         "In FYP-II we built our own detection engines and a real sandbox, so external tools are now "
         "only evidence sources for our own analysis.")

# ---------------------------------------------------------------- 4 architecture
s = slide_base()
title(s, "Architecture: one agent, three ways of seeing a file", "System design")
layers = [  # (x, y, w, h, title, sub, fill, textcolor)
    (0.6, 1.75, 2.3, 1.0, "Web dashboard", "FastAPI · CLI · REST API", TINT, INK),
    (0.6, 3.15, 2.3, 1.0, "Intake", "hashes · AES-256-GCM vault · router", TINT, INK),
    (0.6, 4.55, 2.3, 1.0, "Evidence store", "PostgreSQL / SQLite · audit log", TINT, INK),
    (3.5, 3.0, 2.6, 1.3, "Orchestrator agent", "collect → assess → choose → escalate", AMBER, INK),
    (6.8, 1.75, 2.7, 1.0, "Static tools (14)", "YARA · capa · FLOSS · LIEF · AI-service …", TINT, INK),
    (6.8, 3.15, 2.7, 1.0, "ML classifier", "EMBER2024 XGBoost · SHAP", TINT, INK),
    (6.8, 4.55, 2.7, 1.0, "Isolated Windows VM", "Sysmon · ETW collector · stand-in AI", RED, WHITE),
    (10.1, 1.75, 2.6, 1.0, "Correlation", "verdict · ATT&CK · family", TINT, INK),
    (10.1, 3.15, 2.6, 1.0, "Detection engines", "ransomware · FIM · AI-malware", REDTINT, INK),
    (10.1, 4.55, 2.6, 1.0, "Reports", "PDF · HTML · JSON · narrative", TINT, INK),
]
for x, y, w, h, t, sub, f, tc in layers:
    r = rect(s, x, y, w, h, fill=f)
    label_in(r, [[(t, {"bold": True, "size": 15, "color": tc})], [(sub, {"size": 11, "color": tc})]])
arrow(s, 1.75, 2.75, 1.75, 3.15)
arrow(s, 2.9, 3.65, 3.5, 3.65)
arrow(s, 1.75, 4.15, 1.75, 4.55)
arrow(s, 6.1, 3.3, 6.8, 2.25)
arrow(s, 6.1, 3.65, 6.8, 3.65)
arrow(s, 6.1, 4.0, 6.8, 5.05)
arrow(s, 9.5, 2.25, 10.1, 2.25)
arrow(s, 9.5, 5.05, 10.1, 3.65)
arrow(s, 11.4, 2.75, 11.4, 3.15)
arrow(s, 11.4, 4.15, 11.4, 4.55)
rect(s, 0.6, 5.95, 12.1, 0.8, fill=TINT)
text(s, 0.85, 6.1, 11.6, 0.55, [[("Mode B, monitoring: ", {"bold": True, "color": INK}),
     ("a sensor on a watched machine streams file changes; an alert hands the dropped file to the same agent. "
      "The monitor detects, the agent explains.", {})]], size=14, anchor=MSO_ANCHOR.MIDDLE)
footer(s)
notes(s, "A file enters through the dashboard, is hashed and sealed in an encrypted vault, and the "
         "router picks a pipeline. The orchestrator agent then decides what to run: static tools, "
         "the ML model and, if approved, the isolated VM. Results flow into correlation and our "
         "detection engines, and into reports. Mode B monitors a live machine and hands suspicious "
         "files to the same agent.")

# ---------------------------------------------------------------- control flow
s = slide_base()
title(s, "Control flow: how one file is analysed", "Flowchart")


def node(x, y, w, h, label, kind="process", fill=TINT, tc=INK, size=14):
    shp = {"start": MSO_SHAPE.FLOWCHART_TERMINATOR, "decision": MSO_SHAPE.FLOWCHART_DECISION,
           "process": MSO_SHAPE.ROUNDED_RECTANGLE}[kind]
    r = rect(s, x, y, w, h, fill=fill, shape=shp)
    label_in(r, [[(label, {"bold": True, "size": size, "color": tc})]])
    if kind == "decision":
        r.text_frame.margin_left = r.text_frame.margin_right = 0
    return r


def seg(x1, y1, x2, y2, head=False):
    c = s.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1), Inches(x2), Inches(y2))
    c.line.color.rgb = MUTED
    c.line.width = Pt(1.75)
    if head:
        from lxml import etree as _et
        _et.SubElement(c.line._get_or_add_ln(),
                       "{http://schemas.openxmlformats.org/drawingml/2006/main}tailEnd").set("type", "triangle")


def tag(x, y, word):
    text(s, x, y, 0.6, 0.3, word, size=12, bold=True, color=RED if word == "No" else TEAL)


# column A: intake
node(0.6, 1.8, 2.6, 0.7, "Upload file", "start", fill=INK, tc=WHITE)
seg(1.9, 2.5, 1.9, 2.85, True)
node(0.6, 2.85, 2.6, 0.7, "Hash, seal in vault")
seg(1.9, 3.55, 1.9, 3.9, True)
node(0.6, 3.9, 2.6, 0.7, "Route by file type")
seg(1.9, 4.6, 1.9, 4.95, True)
node(0.6, 4.95, 2.6, 1.0, "Supported?", "decision", fill=AMBER)
seg(1.9, 5.95, 1.9, 6.15, True)
tag(2.0, 5.9, "No")
node(0.6, 6.15, 2.6, 0.55, "Reject with reason", size=13)
# A -> B
seg(3.2, 5.45, 3.55, 5.45)
seg(3.55, 5.45, 3.55, 2.15)
seg(3.55, 2.15, 3.9, 2.15, True)
tag(3.15, 5.05, "Yes")
# column B: the agent loop
node(3.9, 1.8, 2.4, 0.7, "Run next tools")
seg(5.1, 2.5, 5.1, 2.9, True)
node(3.9, 2.9, 2.4, 0.7, "Assess evidence")
seg(5.1, 3.6, 5.1, 4.0, True)
node(3.9, 4.0, 2.4, 1.0, "Sufficient?", "decision", fill=AMBER)
seg(6.3, 4.5, 6.7, 4.5, True)
tag(6.3, 4.1, "No")
node(6.7, 4.1, 1.8, 0.8, "Choose tools for the gaps", size=13)
seg(7.6, 4.1, 7.6, 2.15)
seg(7.6, 2.15, 6.3, 2.15, True)
seg(5.1, 5.0, 5.1, 5.4, True)
tag(5.2, 4.98, "Yes")
node(3.9, 5.4, 2.4, 0.7, "ML score + SHAP")
# B -> C
seg(6.3, 5.75, 8.85, 5.75)
seg(8.85, 5.75, 8.85, 2.3)
seg(8.85, 2.3, 9.2, 2.3, True)
# column C: dynamic and verdict
node(9.2, 1.8, 3.0, 1.0, "VM run approved?", "decision", fill=AMBER)
seg(10.7, 2.8, 10.7, 3.15, True)
tag(10.8, 2.78, "Yes")
node(9.2, 3.15, 3.0, 0.75, "Run in isolated VM", fill=RED, tc=WHITE)
seg(10.7, 3.9, 10.7, 4.25, True)
node(9.2, 4.25, 3.0, 0.75, "Correlate: verdict, ATT&CK")
seg(10.7, 5.0, 10.7, 5.35, True)
node(9.2, 5.35, 3.0, 0.75, "Report + narrative", "start", fill=INK, tc=WHITE)
seg(12.2, 2.3, 12.6, 2.3)
seg(12.6, 2.3, 12.6, 4.62)
seg(12.6, 4.62, 12.2, 4.62, True)
tag(12.25, 1.92, "No")
footer(s)
notes(s, "This flowchart shows how one file moves through MalSight. First the file is hashed, sealed and "
         "routed; unsupported files are rejected with a reason. Then the agent loop: it runs tools, "
         "assesses the evidence, and if it is not sufficient it chooses tools for the gaps and runs again. "
         "When the evidence is sufficient, the ML model scores the file. If the analyst approved a VM run, "
         "the file runs in the isolated VM. Finally everything is correlated into a verdict and a report.")

# ---------------------------------------------------------------- file types
s = slide_base()
title(s, "What MalSight can analyse", "Supported files")
rows = [("File type", "Extensions", "Static", "Runs in VM"),
        ("Windows programs", ".exe  .scr", "Yes", "Yes"),
        ("DLLs and controls", ".dll  .ocx", "Yes", "Yes, through rundll32"),
        ("Control Panel files", ".cpl", "Yes", "Yes, Control Panel loader"),
        ("Drivers", ".sys", "Yes", "No (needs the kernel)"),
        ("Office documents", ".doc .docm .docx .xls .xlsm .ppt .rtf ...", "Yes (macros)", "No"),
        ("PDF", ".pdf", "Yes", "No"),
        ("Scripts", ".ps1 .js .vbs .hta .bat .wsf .py ...", "Yes (decoded)", "No"),
        ("Malware archives", ".zip (password infected)", "Opened in memory", "Each program inside")]
tbl = s.shapes.add_table(len(rows), 4, Inches(0.6), Inches(1.85), Inches(12.1), Inches(4.6)).table
for j, wdt in enumerate((2.7, 4.6, 2.1, 2.7)):
    tbl.columns[j].width = Inches(wdt)
for i, row in enumerate(rows):
    for j, val in enumerate(row):
        cell = tbl.cell(i, j)
        cell.fill.solid()
        cell.fill.fore_color.rgb = INK if i == 0 else (TINT if i % 2 else WHITE)
        tf = cell.text_frame
        tf.text = val
        r = tf.paragraphs[0].runs[0]
        r.font.name = FONT
        r.font.size = Pt(17)
        r.font.bold = i == 0 or j == 0
        r.font.color.rgb = WHITE if i == 0 else (TEAL if j == 3 and val.startswith("Yes") else INK)
text(s, 0.6, 6.55, 12, 0.4, "Not supported: Linux ELF, Android APK and macOS programs (future work).", size=13, color=MUTED)
footer(s)
notes(s, "MalSight analyses Windows programs, DLLs, Office documents, PDFs and scripts statically. "
         "Windows programs, DLLs and Control Panel files can also run in the isolated VM. "
         "Encrypted malware archives are opened in memory, never unzipped on disk.")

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
picture(s, SHOTS / "trace_crop.png", 6.2, 1.85, w=6.5)
text(s, 6.2, 3.55, 6.5, 0.6, "Live trace of PromptLock's investigation: 20 steps, decision path and timing",
     size=12, color=MUTED)
footer(s)
notes(s, "This is what makes MalSight agentic. It does not run every tool blindly. After each round "
         "it scores whether the evidence is enough. If not, it names the gaps and chooses the next "
         "tools. Every decision is shown live with the reason and the exact command.")

# ---------------------------------------------------------------- static tools
s = slide_base()
title(s, "14 static tools, each with a fallback parser", "Evidence sources")
tools = [("Reputation", "known-good hash lists"), ("Detect It Easy", "packer and compiler"), ("LIEF", "PE structure"),
         ("pefile", "PE cross-check"), ("YARA / YARA-X", "signatures, own rules"), ("FLOSS", "hidden strings"),
         ("capa", "capabilities to ATT&CK"), ("UPX unpacker", "static unpacking"), ("Ghidra", "functions, call graph"),
         ("TLSH / ssdeep", "similar samples"), ("oletools", "Office macros"), ("PDF analyser", "scripts, launch actions"),
         ("Script analyser", "decodes PowerShell, JS, VBS"), ("AI-service finder", "AI endpoints and prompts")]
for i, (h, d) in enumerate(tools):
    x = 0.6 + (i % 5) * 2.45
    y = 1.85 + (i // 5) * 1.5
    own = h in ("AI-service finder", "Script analyser", "PDF analyser", "Reputation")
    rect(s, x, y, 2.25, 1.25, fill=REDTINT if own else TINT)
    text(s, x + 0.2, y + 0.2, 1.9, 0.4, h, size=15, bold=True, color=RED if own else INK)
    text(s, x + 0.2, y + 0.62, 1.9, 0.55, d, size=12)
text(s, 0.6, 6.45, 12.1, 0.5, [[("Red: ", {"bold": True, "color": RED}),
     ("written by us. A missing native tool falls back to an internal parser.", {})]],
     size=13)
footer(s)
notes(s, "These are the fourteen static tools the agent can choose from. Four of them are our own. "
         "If a native tool is missing, an internal parser takes over, and the report says which one "
         "produced each finding.")

# ---------------------------------------------------------------- 6 ML
s = slide_base()
title(s, "Machine learning trained on EMBER2024, tested honestly", "Classification")
stat(s, 0.6, 1.95, 3.8, "0.997", "ROC AUC on later test weeks (tuned XGBoost)")
stat(s, 4.75, 1.95, 3.8, "94.4%", "malware caught at 1% false alarms (actual 0.84%)")
stat(s, 8.9, 1.95, 3.8, "352,464", "Windows PE files learned (Win32, Win64, .NET)")
rect(s, 0.6, 4.05, 6.0, 2.55, fill=TINT)
text(s, 0.9, 4.25, 5.5, 2.3, [[("How we kept it honest", {"bold": True, "color": INK, "size": 17})],
     "Split by time, never shuffled", "Threshold from validation, not test",
     "Test set used once", "Each score explained with SHAP"], size=14)
rect(s, 6.9, 4.05, 5.8, 2.55, fill=REDTINT)
text(s, 7.2, 4.25, 5.3, 2.3, [[("Known limitation, reported", {"bold": True, "color": RED, "size": 17})],
     "Small unsigned programs score high (0.94-0.96)",
     "Likely bias: EMBER2024's clean files are mostly signed software",
     "Evidence outweighs the model when they disagree"], size=14)
footer(s)
notes(s, "We trained five model types on EMBER2024 with a time-based split. The tuned XGBoost reaches "
         "0.997 ROC AUC and catches 94.4 percent of malware at one percent false alarms. We report a "
         "limitation openly: small unsigned programs score high, likely because of dataset bias.")

# ---------------------------------------------------------------- ML comparison
s = slide_base()
title(s, "Five models compared on the same time-split data", "Model selection")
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
    ("ROC AUC: ", "logistic 0.983, neural 0.990, forest 0.993, LightGBM 0.997, XGBoost 0.997"),
    ("Tuning: ", "4 settings compared on validation only; depth 8, rate 0.05, 2,967 trees"),
    ("Challenge set: ", "50.4% of evasive Windows programs caught (PE files only)"),
    ("Deployed: ", "tuned XGBoost, threshold 0.8616 from validation")], size=14)
footer(s)
notes(s, "We compared five model types on the same data split by time. XGBoost catches the most "
         "malware at one percent false alarms, 94.4 percent after tuning. The threshold comes from "
         "validation weeks only, and the test set was used once.")

# ---------------------------------------------------------------- 7 dynamic
s = slide_base()
title(s, "Dynamic analysis runs files only in an isolated Windows VM", "Sandbox")
flow = ["Isolation check", "Restore clean snapshot", "Copy file in, start monitors", "Run 60 s", "Collect logs", "Restore snapshot"]
for i, f in enumerate(flow):
    x = 0.6 + i * 2.07
    r = rect(s, x, 1.9, 1.85, 0.95, fill=RED if i == 3 else TINT)
    label_in(r, [[(f, {"bold": True, "size": 13, "color": WHITE if i == 3 else INK})]])
    if i < len(flow) - 1:
        arrow(s, x + 1.85, 2.37, x + 2.07, 2.37)
bullets(s, 0.6, 3.3, 5.6, 3.4, [
    ("No network: ", "the VM has no network adapter at all"),
    ("Checked every run: ", "no shared folders, clipboard or drag-and-drop"),
    ("Approval: ", "the analyst's tick or button is recorded in the audit log"),
    ("Programs, DLLs and .cpl files: ", "DLLs load through Windows' own rundll32"),
    ("Watched by: ", "Sysmon, our ETW file collector, file-integrity lab with decoys, stand-in AI service")], size=14)
picture(s, SHOTS / "dynamic.png", 6.6, 3.3, w=6.1)
footer(s)
notes(s, "Dynamic analysis never runs on our host. The VM is checked for isolation before every run, "
         "restored to a clean snapshot before and after, and has no network adapter. The analyst "
         "approves each run. We watch the file with Sysmon, our own collector and a file lab.")

# ---------------------------------------------------------------- 8 ransomware
s = slide_base()
title(s, "Ransomware detection: a weighted score, never a single signal", "Our engine")
bullets(s, 0.6, 1.85, 6.0, 3.6, [
    ("Mass change: ", "one process modifies or renames many files fast"),
    ("Encryption: ", "entropy jumps above 7.5 bits/byte and the file header is lost"),
    ("Intermittent encryption: ", "header lost and entropy up by 1.5 bits (LockFile style)"),
    ("Same new extension, same note ", "in many folders"),
    ("Decoy (canary) file touched: ", "near certain"),
    ("Recovery inhibition (T1490): ", "vssadmin, wmic shadowcopy, bcdedit, wbadmin")], size=14)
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
stat(s, 6.9, 4.75, 2.8, "40 / 40", "simulated attacks detected", color=TEAL, vsize=36)
stat(s, 9.9, 4.75, 2.8, "0.29-1.09 s", "median time to detect", color=TEAL, vsize=36)
footer(s)
notes(s, "No single signal decides, because zip files and Word documents also have high entropy. "
         "An entropy-only detector raised 30 false alarms in 40 benign runs; our weighted engine "
         "raised none, and detected all 40 simulated attacks within about one second.")

# ---------------------------------------------------------------- 9 AI malware
s = slide_base()
title(s, "AI-driven malware: we imitate the AI service inside the sandbox", "LLM-enabled malware")
bullets(s, 0.6, 1.85, 5.7, 2.6, [
    ("Static: ", "finds AI endpoints, models and prompts"),
    ("Dynamic: ", "stand-in AI server inside the VM"),
    ("Safe: ", "harmless replies, every request recorded"),
    ("Linked: ", "replies traced to processes and files")], size=14)
rect(s, 0.6, 4.6, 5.7, 1.95, fill=REDTINT)
text(s, 0.9, 4.75, 5.2, 1.7, [[("Real sample: PromptLock", {"bold": True, "color": RED, "size": 17})],
     "Static verdict: malicious, 83/100",
     "50 requests for Lua attack scripts, all answered harmlessly; no files encrypted"], size=13)
picture(s, SHOTS / "promptlock_ai_crop.png", 6.7, 1.85, w=6.0)
footer(s)
notes(s, "New malware such as PromptLock carries a question instead of a payload: it asks a language "
         "model to write its attack code. MalSight finds this statically, and in the VM it runs a "
         "stand-in AI service at the exact address the malware uses. PromptLock sent 50 requests; "
         "we recorded all of them and gave it nothing harmful.")

# ---------------------------------------------------------------- 10 investigation UI
s = slide_base()
title(s, "One page per investigation: verdict, evidence and reasoning", "For the analyst")
picture(s, SHOTS / "promptlock.png", 0.6, 1.8, w=7.4)
bullets(s, 8.4, 1.85, 4.3, 4.8, [
    ("Verdict and score ", "with the decisive finding"),
    ("Tabs: ", "narrative, evidence, ATT&CK, indicators, ML, observed behaviour, agent trace, tooling"),
    ("VirusTotal comparison: ", "hash only, on request, never changes our verdict"),
    ("Reports: ", "PDF, HTML and JSON")], size=14)
footer(s)
notes(s, "Everything about a file is on one page: the verdict, the decisive finding, the file map, "
         "and tabs for evidence, ATT&CK techniques, the ML explanation, the VM behaviour and the "
         "agent's trace. We can compare with VirusTotal using only the hash.")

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
    ("Tamper-proof: ", "baseline signed with an HMAC key from the vault"),
    ("Watched: ", "documents, Startup folders, scheduled tasks, drivers, hosts file, web root"),
    ("Mapped to ATT&CK: ", "T1547 persistence, T1053 tasks, T1565, T1486, T1490")], size=14)
stat(s, 7.4, 3.95, 2.6, "40 / 40", "attacks detected (5 repeats)", color=TEAL, vsize=36)
stat(s, 10.2, 3.95, 2.5, "0 / 40", "false alarms on benign workloads", color=TEAL, vsize=36)
footer(s)
notes(s, "In monitoring mode a small sensor watches folders on a live machine. Our ransomware engine "
         "scores what it reports, raises an alert with time to detect and files lost, and hands "
         "the dropped program to the agent. The monitor detects, the agent explains.")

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

# ---------------------------------------------------------------- 13 testing
s = slide_base()
title(s, "Testing and results", "Evaluation")
stat(s, 0.6, 1.9, 2.9, "561", "automated tests pass (CI on every push)", color=INK)
stat(s, 3.7, 1.9, 2.9, "195 / 195", "static acceptance corpus correct", color=INK)
stat(s, 6.8, 1.9, 2.9, "21 / 21", "AI-malware runs in the VM correct", color=INK)
stat(s, 9.9, 1.9, 2.9, "12 / 12", "scheduled-task persistence runs correct", color=INK)
rect(s, 0.6, 4.1, 12.1, 2.5, fill=TINT)
text(s, 0.9, 4.3, 11.5, 2.2, [[("Real-world malware set", {"bold": True, "color": INK, "size": 17})],
     "About 60 samples from MalwareBazaar: ransomware (Chaos, Babuk, Akira, LockBit, DragonForce, Qilin, ...), "
     "RATs, stealers, macro documents, scripts and clean programs as false-alarm checks.",
     "Recorded per sample: static verdict and score, family, ATT&CK techniques, VirusTotal comparison, "
     "and from the VM: files encrypted, ransom notes, recovery-inhibition commands, AI requests."], size=14)
footer(s)
notes(s, "Every push runs 561 automated tests. The static acceptance corpus is 195 out of 195 correct. "
         "Our harmless AI-malware and persistence programs were classified correctly in every VM run. "
         "We then tested about 60 real samples; here I present those results. "
         "(Replace this text with your real-sample numbers after the batch run.)")

# ---------------------------------------------------------------- demo
s = slide_base()
title(s, "Live demonstration", "Demo")
steps = [("1", "Static analysis", "Upload PromptLock's encrypted zip; watch the agent choose tools live"),
         ("2", "Verdict", "Malicious 83/100, decisive finding, ATT&CK, SHAP explanation"),
         ("3", "Dynamic analysis", "VM run: 50 AI requests caught by the stand-in AI service"),
         ("4", "Ransomware", "Harmless simulator under the Monitor: alert within about a second"),
         ("5", "Report", "Export the PDF report")]
for i, (k, h, d) in enumerate(steps):
    y = 1.85 + i * 0.95
    r = rect(s, 0.6, y, 0.6, 0.6, fill=RED if i in (2, 3) else INK, shape=MSO_SHAPE.OVAL)
    label_in(r, [[(k, {"bold": True, "color": WHITE, "size": 16})]])
    text(s, 1.45, y + 0.02, 3.0, 0.5, h, size=17, bold=True, color=INK)
    text(s, 4.3, y + 0.05, 8.3, 0.6, d, size=15)
rect(s, 0.6, 6.25, 12.1, 0.55, fill=TINT)
text(s, 0.85, 6.3, 11.6, 0.45, "A VM run takes about 3 to 4 minutes: we show a recorded run, with a backup video ready.",
     size=13, color=SLATE, anchor=MSO_ANCHOR.MIDDLE)
footer(s)
notes(s, "Now a short live demonstration. I will upload PromptLock, show the agent working, the verdict, "
         "the recorded VM run with the AI requests, and a ransomware alert from our harmless simulator. "
         "If anything fails, we have a backup video.")

# ---------------------------------------------------------------- 14 limitations
s = slide_base()
title(s, "Limitations and future work", "Honest scope")
rect(s, 0.6, 1.85, 6.0, 4.75, fill=REDTINT)
text(s, 0.9, 2.05, 5.5, 4.4, [[("Limitations", {"bold": True, "color": RED, "size": 18})],
     "No network in the VM: malware that needs its server may wait or stop",
     "Some ransomware needs the attacker's password (Qilin, The Gentlemen): static detection only",
     "Anti-VM checks and long sleeps can hide behaviour in a 60-second run",
     "ML scores small unsigned programs high (dataset bias)"], size=14)
rect(s, 6.9, 1.85, 5.8, 4.75, fill=TINT)
text(s, 7.2, 2.05, 5.3, 4.4, [[("Future work", {"bold": True, "color": INK, "size": 18})],
     "Simulated internet (INetSim) for network behaviour",
     "Fileless malware engine (PowerShell 4104, WMI, LOLBins) and memory forensics with Volatility 3",
     "Linux and Android analysis pipelines",
     "SIEM forwarding (Wazuh) and a live view of each VM run"], size=14)
footer(s)
notes(s, "We state our limits openly. The VM has no network, some ransomware needs an attacker "
         "password, and some malware detects virtual machines. Future work adds a simulated "
         "internet, a fileless malware engine, memory forensics and more file types.")

# ---------------------------------------------------------------- 15 close
s = slide_base(dark=True)
text(s, 0.6, 1.6, 12, 1.0, "MalSight investigates, runs safely, detects and explains", size=36,
     color=WHITE, bold=True)
for i, (v, l) in enumerate([("14", "static tools chosen by an agent"), ("3", "own detection engines"),
                            ("0.997", "ML ROC AUC"), ("0 / 40", "ransomware false alarms")]):
    stat(s, 0.6 + i * 3.1, 3.0, 2.9, v, l, color=AMBER, vsize=44, dark=True)
text(s, 0.6, 5.6, 12, 0.8, "Thank you. Questions?", size=30, color=WHITE, bold=True)
notes(s, "To conclude: MalSight investigates a file like an analyst, runs it safely in an isolated VM, "
         "detects ransomware and AI-driven malware with our own engines, and explains every step. "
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
    elif mode == "columns":                               # architecture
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


MODES = [("Control flow:", "flowchart"), ("Ransomware: from a floppy", "timeline"), ("File integrity monitoring: knowing", "timeline"),
         ("AI-driven malware: code that", "timeline"), ("Our solution:", "cards"),
         ("Architecture:", "columns"), ("The agent decides", "rows"),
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
