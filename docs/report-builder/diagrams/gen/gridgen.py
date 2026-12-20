"""Write a neato graph with nodes on a fixed grid (portrait layouts)."""
import sys
def table(name, mods, bold_border=False):
    rows = "<BR ALIGN=\"LEFT\"/>".join(m.replace("&", "&amp;") for m in mods)
    return ('<<TABLE BORDER="{b}" COLOR="#555555" CELLBORDER="0" CELLSPACING="0" CELLPADDING="5" STYLE="ROUNDED" BGCOLOR="#F7F7F5">'
            '<TR><TD ALIGN="LEFT"><B>{n}</B></TD></TR><TR><TD ALIGN="LEFT">{r}<BR ALIGN="LEFT"/></TD></TR></TABLE>>').format(
                b=2 if bold_border else 1, n=name.replace("&","&amp;"), r=rows)
def graph(nodes, edges, dx=2.7, dy=1.45, extra=""):
    out = ['digraph G {', '  layout=neato; inputscale=72; splines=true; overlap=false; dpi=170; sep="+6";',
           '  node [shape=plain, fontname="DejaVu Sans", fontsize=12];',
           '  edge [color="#333333", fontname="DejaVu Sans", fontsize=11, arrowsize=0.8, penwidth=1.1];', extra]
    for k, (col, row, label) in nodes.items():
        out.append('  {0} [pos="{1:.2f},{2:.2f}!", label={3}];'.format(k, col * dx, -row * dy, label))
    out += ["  " + e + ";" for e in edges]
    out.append("}")
    return "\n".join(out)
