import sys; sys.path.insert(0, __import__("os").path.dirname(__file__))
from gridgen import table as T, graph
box = lambda t: '"{0}", shape=box3d, style=filled, fillcolor="#F7F7F5"'.format(t)
cyl = lambda t: '"{0}", shape=cylinder, style=filled, fillcolor="#F7F7F5"'.format(t)
nodes = {
 "web":   (1, 0, T("malsight.web", ["FastAPI app", "monitor_routes"])),
 "ing":   (0, 1, T("malsight.ingest", ["pipeline, magic,", "archive"])),
 "agent": (1, 1, T("malsight.agent", ["runner", "orchestrator"], True)),
 "mon":   (2, 1, T("malsight.monitor", ["service, sensor,", "fim, ransomware,", "relay"])),
 "router":(0, 2, T("malsight.router", ["analysis_router"])),
 "ml":    (1, 2.15, T("malsight.features / ml", ["EMBER2024 engine,", "classifier, SHAP"])),
 "assess":(2, 2.15, T("malsight.assessment", ["evaluator"])),
 "tools": (0, 3, T("malsight.tools", ["14 static tools"])),
 "intel": (1, 3.2, T("malsight.intel", ["correlation, ATT&CK,", "IOCs, Sigma"])),
 "rep":   (2, 3.2, T("malsight.reporting", ["builder, renderers"])),
 "core":  (0, 4, T("malsight.core", ["vault (SC-1)", "exec_guard (SC-2)", "paths (SC-3)"])),
 "dyn":   (1, 4.3, T("malsight.dynamic", ["sandbox, vmware,", "guest_fim, llm_lab"])),
 "DB":    (2, 4.3, cyl("PostgreSQL\\nor SQLite")),
 "Native":(0, 5.3, box("Native tools\\n(capa, FLOSS, DIE,\\nGhidra, UPX)")),
 "beh":   (1, 5.4, T("malsight.behaviour", ["telemetry, rules,", "scoring"])),
 "llm":   (2, 5.4, T("malsight.llm_engine", ["extractor, emulator,", "evidence, case"])),
 "VM":    (1, 6.4, box("VMware VM\\n(ETW collector, no network)")),
}
nodes = {k: (c, r, (l if l.startswith("<") else l)) for k, (c, r, l) in nodes.items()}
edges = ['web -> agent', 'web -> ing', 'web -> mon',
 'mon -> agent [xlabel="hand-off"]', 'agent -> mon [style=dashed, label="relay"]',
 'ing -> router [style=invis]', 'agent -> router', 'agent -> ml', 'agent -> assess', 'agent -> tools',
 'agent -> intel', 'agent -> dyn', 'ing -> core', 'tools -> core', 'core -> Native [label="SC-2 only"]',
 'intel -> rep', 'rep -> DB', 'dyn -> beh', 'dyn -> llm', 'dyn -> VM']
src = graph(nodes, edges, dx=2.45, dy=1.35)
# labels for non-table nodes
import re
src = re.sub(r'label=("[^"]*"[^\]]*)\]', r'label=\1]', src)
open(sys.argv[1], "w").write(src)
