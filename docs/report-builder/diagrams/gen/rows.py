"""dot graph with nodes in fixed rows (rank=same) and fixed order inside each row."""
def graph(rows, nodes, edges, ranksep=0.55, nodesep=0.6, extra=""):
    out = ['digraph G {', '  rankdir=TB; newrank=true; dpi=170; ranksep={0}; nodesep={1};'.format(ranksep, nodesep),
           '  node [fontname="DejaVu Sans", fontsize=12];',
           '  edge [color="#333333", fontname="DejaVu Sans", fontsize=10, arrowsize=0.8, penwidth=1.1];', extra]
    for k, attrs in nodes.items():
        out.append('  {0} [{1}];'.format(k, attrs))
    for i, row in enumerate(rows):
        out.append('  {rank=same; ' + "; ".join(row) + '}')
        for a, b in zip(row, row[1:]):
            out.append('  {0} -> {1} [style=invis, weight=10];'.format(a, b))
    for a, b in zip(rows, rows[1:]):   # keep columns aligned
        out.append('  {0} -> {1} [style=invis, weight=5];'.format(a[0], b[0]))
    out += ["  " + e + ";" for e in edges]
    out.append("}")
    return "\n".join(out)
