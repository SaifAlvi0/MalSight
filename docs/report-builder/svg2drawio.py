"""Convert a PlantUML / Graphviz SVG into an editable draw.io (.drawio) file.

Every box becomes a draw.io shape, every text a text cell inside the box it sits
in (so it moves with the box), and every line an edge. Edges whose ends touch a
box are connected to that box, so moving a box drags its arrows along.
"""
import math
import re
import sys
import xml.etree.ElementTree as ET
from html import escape
from pathlib import Path

SVG = "{http://www.w3.org/2000/svg}"


def num(v, d=0.0):
    try:
        return float(str(v).replace("px", ""))
    except (TypeError, ValueError):
        return d


def color(v):
    if not v or v == "none" or v == "transparent":
        return "none"
    v = v.strip()
    if re.fullmatch(r"#[0-9A-Fa-f]{3}", v):
        v = "#" + "".join(c * 2 for c in v[1:])
    if re.fullmatch(r"#[0-9A-Fa-f]{6}", v):
        return v.upper()
    named = {"black": "#000000", "white": "#FFFFFF", "red": "#FF0000", "gray": "#808080",
             "grey": "#808080", "blue": "#0000FF", "green": "#008000", "lightgrey": "#D3D3D3"}
    return named.get(v.lower(), "#000000")


def style_attrs(el):
    s = dict(el.attrib)
    for part in (el.get("style") or "").split(";"):
        if ":" in part:
            k, v = part.split(":", 1)
            s[k.strip()] = v.strip()
    return s


def parse_transform(t):
    dx = dy = 0.0
    sx = sy = 1.0
    for kind, args in re.findall(r"(translate|scale)\s*\(([^)]*)\)", t or ""):
        vals = [float(x) for x in re.split(r"[ ,]+", args.strip()) if x]
        if kind == "translate":
            dx += vals[0] * sx
            dy += (vals[1] if len(vals) > 1 else 0) * sy
        else:
            sx *= vals[0]
            sy *= vals[1] if len(vals) > 1 else vals[0]
    return dx, dy, sx, sy


def path_points(d):
    """Absolute points along an SVG path (M, L, C, Q, H, V, Z; upper and lower case)."""
    toks = re.findall(r"[MLCQHVZAmlcqhvza]|-?\d*\.?\d+(?:e-?\d+)?", d or "")
    pts, i, cmd, cur, start, closed = [], 0, None, (0.0, 0.0), (0.0, 0.0), False
    def take(n):
        nonlocal i
        vals = [float(t) for t in toks[i:i + n]]
        i += n
        return vals
    while i < len(toks):
        t = toks[i]
        if re.fullmatch(r"[A-Za-z]", t):
            cmd = t
            i += 1
            if cmd in "Zz":
                closed = True
                cur = start
                pts.append(cur)
            continue
        rel = cmd.islower()
        c = cmd.upper()
        ox, oy = cur if rel else (0.0, 0.0)
        if c in "ML":
            x, y = take(2)
            cur = (ox + x, oy + y)
            if c == "M":
                start = cur
                cmd = "l" if rel else "L"
            pts.append(cur)
        elif c == "H":
            (x,) = take(1)
            cur = ((ox if rel else 0) + x, cur[1])
            pts.append(cur)
        elif c == "V":
            (y,) = take(1)
            cur = (cur[0], (oy if rel else 0) + y)
            pts.append(cur)
        elif c == "C":
            v = take(6)
            p1, p2, p3 = (ox + v[0], oy + v[1]), (ox + v[2], oy + v[3]), (ox + v[4], oy + v[5])
            p0 = cur
            for k in (0.5, 1.0):     # a mid point keeps the curve's shape
                u = 1 - k
                pts.append((u**3 * p0[0] + 3 * u * u * k * p1[0] + 3 * u * k * k * p2[0] + k**3 * p3[0],
                            u**3 * p0[1] + 3 * u * u * k * p1[1] + 3 * u * k * k * p2[1] + k**3 * p3[1]))
            cur = p3
        elif c == "Q":
            v = take(4)
            cur = (ox + v[2], oy + v[3])
            pts.append(cur)
        elif c == "A":
            v = take(7)
            cur = (ox + v[5], oy + v[6])
            pts.append(cur)
        else:
            i += 1
    return pts, closed


class Converter:
    def __init__(self):
        self.shapes, self.texts, self.lines, self.heads = [], [], [], []

    def walk(self, el, tf=(0.0, 0.0, 1.0, 1.0)):
        dx, dy, sx, sy = tf
        if el.get("transform"):
            tdx, tdy, tsx, tsy = parse_transform(el.get("transform"))
            dx, dy, sx, sy = dx + tdx * sx, dy + tdy * sy, sx * tsx, sy * tsy
        tf = (dx, dy, sx, sy)
        P = lambda x, y: (dx + x * sx, dy + y * sy)
        tag = el.tag.replace(SVG, "")
        st = style_attrs(el)
        if tag in ("defs", "title", "clipPath", "marker"):
            return
        if tag == "rect":
            x, y = P(num(st.get("x")), num(st.get("y")))
            w, h = num(st.get("width")) * sx, num(st.get("height")) * sy
            if w > 1 and h > 1:
                self.shapes.append(dict(kind="rect", x=x, y=y, w=w, h=h, st=st,
                                        rounded=num(st.get("rx")) > 0))
        elif tag in ("ellipse", "circle"):
            cx, cy = P(num(st.get("cx")), num(st.get("cy")))
            rx = num(st.get("rx", st.get("r"))) * sx
            ry = num(st.get("ry", st.get("r"))) * sy
            self.shapes.append(dict(kind="ellipse", x=cx - rx, y=cy - ry, w=2 * rx, h=2 * ry, st=st))
        elif tag in ("polygon", "polyline", "path", "line"):
            if tag == "line":
                pts = [P(num(st.get("x1")), num(st.get("y1"))), P(num(st.get("x2")), num(st.get("y2")))]
                closed = False
            elif tag == "path":
                raw, closed = path_points(st.get("d"))
                pts = [P(*p) for p in raw]
            else:
                nums = [float(n) for n in re.findall(r"-?\d*\.?\d+", st.get("points", ""))]
                pts = [P(nums[k], nums[k + 1]) for k in range(0, len(nums) - 1, 2)]
                closed = tag == "polygon"
            if len(pts) < 2:
                return
            if not closed and len(pts) > 3 and math.hypot(pts[0][0] - pts[-1][0], pts[0][1] - pts[-1][1]) < 0.6:
                closed = True
            xs, ys = [p[0] for p in pts], [p[1] for p in pts]
            w, h = max(xs) - min(xs), max(ys) - min(ys)
            filled = color(st.get("fill")) != "none"
            corners = len(set((round(p[0]), round(p[1])) for p in pts))
            # an arrowhead: small, or a UML inheritance triangle (larger, three corners)
            if closed and ((w * h < 420 and max(w, h) < 30) or (corners == 3 and max(w, h) < 45)):
                self.heads.append(dict(pts=pts, st=st, cx=sum(xs) / len(xs), cy=sum(ys) / len(ys)))
            elif closed and (filled or w * h > 400):
                axis = len(set(round(p[0]) for p in pts)) <= 2 and len(set(round(p[1]) for p in pts)) <= 2
                # a rounded box: every point lies on (or just inside) the bounding box's border
                border = all(min(p[0] - min(xs), max(xs) - p[0], p[1] - min(ys), max(ys) - p[1]) <= 8
                             for p in pts) and w > 20 and h > 12
                self.shapes.append(dict(kind="rect" if (axis or border) else "poly", x=min(xs), y=min(ys),
                                        w=w, h=h, st=st, pts=pts, rounded=border and not axis))
            else:
                self.lines.append(dict(pts=pts, st=st))
        elif tag == "text":
            text = "".join(el.itertext())
            if text.strip():
                x, y = P(num(st.get("x")), num(st.get("y")))
                size = num(st.get("font-size"), 12) * abs(sy)
                width = num(st.get("textLength")) * abs(sx) or len(text) * size * 0.58
                anchor = st.get("text-anchor", "start")
                if anchor == "middle":
                    x -= width / 2
                elif anchor == "end":
                    x -= width
                self.texts.append(dict(x=x, y=y - size * 0.95, w=width + 2, h=size * 1.25, text=text,
                                       size=size, st=st))
            return
        for child in el:
            self.walk(child, tf)

    # ------------------------------------------------------------------
    def build(self, name):
        cells, nid = [], [2]

        def new_id():
            nid[0] += 1
            return "c{0}".format(nid[0])

        # Parents: the smallest shape that contains the thing.
        shapes = sorted(self.shapes, key=lambda s: s["w"] * s["h"], reverse=True)
        for s in shapes:
            s["id"] = new_id()
            s["parent"] = None
            for o in shapes:
                if o is s or o["w"] * o["h"] <= s["w"] * s["h"]:
                    continue
                if (o["x"] - 0.5 <= s["x"] and o["y"] - 0.5 <= s["y"] and
                        s["x"] + s["w"] <= o["x"] + o["w"] + 0.5 and s["y"] + s["h"] <= o["y"] + o["h"] + 0.5):
                    if s["parent"] is None or o["w"] * o["h"] < s["parent"]["w"] * s["parent"]["h"]:
                        s["parent"] = o

        def container(x, y, w, h):
            best = None
            for o in shapes:
                if o["x"] - 1 <= x and o["y"] - 1 <= y and x + w <= o["x"] + o["w"] + 2 and y + h <= o["y"] + o["h"] + 2:
                    if best is None or o["w"] * o["h"] < best["w"] * best["h"]:
                        best = o
            return best

        def origin(p):
            return (p["x"], p["y"]) if p else (0.0, 0.0)

        def base_style(st):
            fill = color(st.get("fill"))
            stroke = color(st.get("stroke")) if st.get("stroke") else "none"
            parts = ["fillColor=" + fill, "strokeColor=" + stroke,
                     "strokeWidth={0:g}".format(max(num(st.get("stroke-width"), 1), 0.5))]
            if st.get("stroke-dasharray") and st.get("stroke-dasharray") != "none":
                parts.append("dashed=1")
            return parts

        for s in shapes:
            px, py = origin(s["parent"])
            kind = {"rect": "rounded=1;arcSize=8" if s.get("rounded") else "rounded=0",
                    "ellipse": "ellipse", "poly": "shape=hexagon;perimeter=hexagonPerimeter2;size=0"}[s["kind"]]
            if s["kind"] == "poly":
                kind = self.poly_style(s)
            style = ";".join([kind, "whiteSpace=wrap;html=1"] + base_style(s["st"])) + ";"
            cells.append('<mxCell id="{0}" value="" style="{1}" vertex="1" parent="{2}">'
                         '<mxGeometry x="{3:.1f}" y="{4:.1f}" width="{5:.1f}" height="{6:.1f}" as="geometry"/></mxCell>'
                         .format(s["id"], escape(style), s["parent"]["id"] if s["parent"] else "1",
                                 s["x"] - px, s["y"] - py, s["w"], s["h"]))

        for t in self.texts:
            p = container(t["x"], t["y"], t["w"], t["h"])
            px, py = origin(p)
            st = t["st"]
            fs = ["fontSize={0:.0f}".format(max(t["size"], 6)),
                  "fontColor=" + (color(st.get("fill")) if st.get("fill") else "#000000")]
            bold = st.get("font-weight") in ("bold", "700", "bolder")
            italic = st.get("font-style") == "italic"
            fs.append("fontStyle={0}".format((1 if bold else 0) + (2 if italic else 0)))
            if st.get("font-family"):
                fs.append("fontFamily=" + st.get("font-family").split(",")[0].strip("'\" "))
            style = "text;html=1;align=left;verticalAlign=top;spacing=0;spacingTop=-1;resizable=1;" \
                    "autosize=0;whiteSpace=nowrap;" + ";".join(fs) + ";"
            cells.append('<mxCell id="{0}" value="{1}" style="{2}" vertex="1" parent="{3}">'
                         '<mxGeometry x="{4:.1f}" y="{5:.1f}" width="{6:.1f}" height="{7:.1f}" as="geometry"/></mxCell>'
                         .format(new_id(), escape(escape(t["text"])), escape(style), p["id"] if p else "1",
                                 t["x"] - px, t["y"] - py, t["w"], t["h"]))

        def touching(pt):
            """The smallest shape whose border the point lies on (within 6 px)."""
            best = None
            x, y = pt
            for o in shapes:
                if o["w"] * o["h"] < 120:
                    continue
                inside = o["x"] - 6 <= x <= o["x"] + o["w"] + 6 and o["y"] - 6 <= y <= o["y"] + o["h"] + 6
                if not inside:
                    continue
                d = min(abs(x - o["x"]), abs(x - o["x"] - o["w"]), abs(y - o["y"]), abs(y - o["y"] - o["h"]))
                if o["kind"] == "ellipse":
                    cx, cy, rx, ry = o["x"] + o["w"] / 2, o["y"] + o["h"] / 2, o["w"] / 2, o["h"] / 2
                    r = math.hypot((x - cx) / max(rx, 1), (y - cy) / max(ry, 1))
                    d = abs(r - 1) * min(rx, ry)
                if d <= 6 and (best is None or o["w"] * o["h"] < best["w"] * best["h"]):
                    best = o
            return best

        def near_head(pt):
            for hd in self.heads:
                if math.hypot(hd["cx"] - pt[0], hd["cy"] - pt[1]) < 24:
                    return hd
            return None

        used_heads = set()
        for ln in self.lines:
            pts = ln["pts"]
            a, b = pts[0], pts[-1]
            # a line inside one box (a class compartment separator) belongs to that box
            box = container(min(a[0], b[0]), min(a[1], b[1]), abs(a[0] - b[0]), abs(a[1] - b[1]))
            src, dst = touching(a), touching(b)
            ha, hb = near_head(a), near_head(b)
            for hd in (ha, hb):
                if hd:
                    used_heads.add(id(hd))
            parts = ["endArrow=" + ("block;endFill=" + ("1" if color(hb["st"].get("fill")) != "none" else "0")
                                     if hb else "none"),
                     "startArrow=" + ("block;startFill=" + ("1" if color(ha["st"].get("fill")) != "none" else "0")
                                       if ha else "none"),
                     "html=1;rounded=0;edgeStyle=none;curved=" + ("1" if len(pts) > 3 else "0")]
            stroke = color(ln["st"].get("stroke")) if ln["st"].get("stroke") else "#000000"
            parts += ["strokeColor=" + stroke, "strokeWidth={0:g}".format(max(num(ln["st"].get("stroke-width"), 1), 0.5))]
            if ln["st"].get("stroke-dasharray") and ln["st"].get("stroke-dasharray") != "none":
                parts.append("dashed=1")
            separator = box is not None and src is None and dst is None and len(pts) == 2 and \
                (abs(a[0] - b[0]) < 0.5 or abs(a[1] - b[1]) < 0.5) and box["w"] * box["h"] > 0
            parent = box if separator else None
            px, py = origin(parent)
            attrs = ""
            if src is not None and not separator:
                attrs += ' source="{0}"'.format(src["id"])
            if dst is not None and not separator and dst is not src:
                attrs += ' target="{0}"'.format(dst["id"])
            mids = "".join('<mxPoint x="{0:.1f}" y="{1:.1f}"/>'.format(p[0] - px, p[1] - py) for p in pts[1:-1])
            geo = ('<mxGeometry relative="1" as="geometry"><mxPoint x="{0:.1f}" y="{1:.1f}" as="sourcePoint"/>'
                   '<mxPoint x="{2:.1f}" y="{3:.1f}" as="targetPoint"/>{4}</mxGeometry>').format(
                a[0] - px, a[1] - py, b[0] - px, b[1] - py,
                '<Array as="points">{0}</Array>'.format(mids) if mids else "")
            cells.append('<mxCell id="{0}" value="" style="{1}" edge="1" parent="{2}"{3}>{4}</mxCell>'
                         .format(new_id(), escape(";".join(parts) + ";"), parent["id"] if parent else "1", attrs, geo))

        # arrowheads that belong to no line (a diamond, a lone marker) stay as shapes
        for hd in self.heads:
            if id(hd) in used_heads:
                continue
            xs, ys = [p[0] for p in hd["pts"]], [p[1] for p in hd["pts"]]
            style = "shape=rhombus;html=1;" + ";".join(base_style(hd["st"])) + ";"
            cells.append('<mxCell id="{0}" value="" style="{1}" vertex="1" parent="1">'
                         '<mxGeometry x="{2:.1f}" y="{3:.1f}" width="{4:.1f}" height="{5:.1f}" as="geometry"/></mxCell>'
                         .format(new_id(), escape(style), min(xs), min(ys), max(max(xs) - min(xs), 2),
                                 max(max(ys) - min(ys), 2)))

        return ('<mxfile host="MalSight" type="device"><diagram id="{0}" name="{0}">'
                '<mxGraphModel dx="1200" dy="800" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" '
                'arrows="1" fold="1" page="0" pageScale="1" math="0" shadow="0"><root>'
                '<mxCell id="0"/><mxCell id="1" parent="0"/>{1}</root></mxGraphModel></diagram></mxfile>\n'
                ).format(escape(name), "".join(cells))

    @staticmethod
    def poly_style(s):
        n = len(set((round(p[0]), round(p[1])) for p in s["pts"]))
        if n == 4:
            return "rhombus"
        if n == 6:
            return "shape=hexagon;perimeter=hexagonPerimeter2;size=0.15"
        if n == 3:
            return "triangle"
        # folded note, tabbed package, cylinder outline...: a rectangle keeps the space
        return "rounded=0"


def convert(svg_path, out_path, name):
    root = ET.parse(svg_path).getroot()
    c = Converter()
    c.walk(root)
    Path(out_path).write_text(c.build(name), encoding="utf-8")
    return len(c.shapes), len(c.texts), len(c.lines)


if __name__ == "__main__":
    print(convert(sys.argv[1], sys.argv[2], sys.argv[3]))
