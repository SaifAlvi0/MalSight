"""Render every report diagram from its source and regenerate its draw.io file.

    PLANTUML_JAR=~/tools/plantuml-1.2026.10.jar python docs/report-builder/render_diagrams.py
    python docs/report-builder/render_diagrams.py class erd      # only these

For each diagrams/<name>.puml (or architecture.dot) this writes <name>.png for
the report and drawio/<name>.drawio (through svg2drawio.py) from the same
source, so the figure and the editable file always match. It also prints the
printed size of the diagram's text at the width the report uses, so a figure
that would be hard to read on paper is noticed (aim for 7 pt or more).
Needs Java, PlantUML 1.2026.10 and Graphviz (dot).
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
DIAG = HERE / "diagrams"
sys.path.insert(0, str(HERE))
import svg2drawio  # noqa: E402

JAR = os.environ.get("PLANTUML_JAR", str(Path.home() / "tools" / "plantuml-1.2026.10.jar"))
PAGE_W, PAGE_H = 6.5, 8.4          # usable portrait area for a figure, inches


def report_widths():
    """Width (inches) each figure is placed at in the chapters."""
    widths = {}
    for f in HERE.glob("ch*.py"):
        for m in re.finditer(r'D \+ "/(\w+)\.png",\s*"[^"]*",\s*([\d.]+)', f.read_text(encoding="utf-8")):
            widths[m.group(1)] = float(m.group(2))
    return widths


def render(name):
    env = dict(os.environ, PLANTUML_LIMIT_SIZE="8192")
    with tempfile.TemporaryDirectory() as tmp:
        if name == "architecture":
            src = DIAG / "architecture.dot"
            svg = Path(tmp) / "architecture.svg"
            subprocess.run(["dot", "-Tpng", "-o", str(DIAG / "architecture.png"), str(src)], check=True)
            subprocess.run(["dot", "-Tsvg", "-Gdpi=72", "-o", str(svg), str(src)], check=True)
            font, unit = 10.0, 72.0 / 170       # Graphviz: points, drawn at dpi 170
        else:
            src = DIAG / (name + ".puml")
            for fmt in ("png", "svg"):
                subprocess.run(["java", "-jar", JAR, "-t" + fmt, "-o", tmp, str(src)], check=True,
                               env=env, cwd=DIAG, stdout=subprocess.DEVNULL)
            (Path(tmp) / (name + ".png")).replace(DIAG / (name + ".png"))
            svg = Path(tmp) / (name + ".svg")
            text = (DIAG / "common.iuml").read_text(encoding="utf-8") + src.read_text(encoding="utf-8")
            sizes = re.findall(r"defaultFontSize\s+(\d+)", text)
            dpi = float(re.findall(r"skinparam dpi\s+(\d+)", text)[-1])
            font, unit = float(sizes[-1]), 96.0 / dpi   # PlantUML draws at dpi/96 scale
        (DIAG / "drawio").mkdir(exist_ok=True)
        svg2drawio.convert(str(svg), str(DIAG / "drawio" / (name + ".drawio")), name)
    from PIL import Image
    px, py = Image.open(DIAG / (name + ".png")).size
    return px, py, font, unit


def main(names):
    widths = report_widths()
    sources = sorted(p.stem for p in DIAG.glob("*.puml") if p.stem != "architecture") + ["architecture"]
    for name in names or sources:
        px, py, font, unit = render(name)
        w = widths.get(name, PAGE_W)
        h = w * py / px
        pt = font * (w * 72) / (px * unit)
        warn = "" if pt >= 7 and w <= PAGE_W and h <= PAGE_H else "  <-- check"
        print("{0:13s} {1:5d} x {2:5d} px  placed {3:.2f} x {4:.2f} in  text {5:.1f} pt{6}".format(
            name, px, py, w, h, pt, warn))


if __name__ == "__main__":
    main(sys.argv[1:])
