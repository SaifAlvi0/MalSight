import sys; sys.path.insert(0, __import__("os").path.dirname(__file__))
from rows import graph
ext = lambda t: 'label="{0}", shape=box, width=1.5'.format(t)
proc = lambda t: 'label="{0}", shape=ellipse, style=filled, fillcolor="#F7F7F5", color="#555555"'.format(t)
store = lambda t: 'label="{0}", shape=box, style=filled, fillcolor="#F7F7F5", color="#555555"'.format(t)
nodes = {
 "A": ext("SOC analyst"), "M": ext("Monitoring sensor"),
 "P1": proc("1.0\\nIngest and\\nencrypt"), "D4": store("D4   Audit log"), "P7": proc("7.0\\nMonitor and\\nalert"),
 "P2": proc("2.0\\nRoute"), "D1": store("D1   Quarantine vault"), "D5": store("D5   Events and alerts"),
 "P3": proc("3.0\\nAgentic static\\nanalysis"), "P4": proc("4.0\\nDynamic analysis\\nand engines"), "V": ext("Analysis VM"),
 "P5": proc("5.0\\nClassify and\\nexplain"), "D2": store("D2   Evidence store"), "P8": proc("8.0\\nReport and\\npresent"),
 "D3": store("D3   Models"), "P6": proc("6.0\\nCorrelate and\\nnarrate"),
 "A2": ext("SOC analyst"),
 "G0": 'style=invis, label="", width=1.5',
}
rows = [["A", "M"], ["P1", "D4", "P7"], ["P2", "D1", "D5"], ["P3", "P4", "V"], ["P5", "D2", "P8"], ["D3", "P6", "A2"]]
E = lambda a, b, l="", x="": '{0} -> {1} [label=" {2}"{3}]'.format(a, b, l, x)
edges = [E("A","P1","file or zip", ", weight=100"), E("P1","D1","encrypted bytes"), 
 E("P1","D4","upload", ", constraint=false"), E("P1","P2","file type"), E("P2","P3","tool plan"), E("D1","P3","bytes in memory"),
 E("P3","D2","evidence"), E("P3","P4","approved run", ", constraint=false"), E("D1","P4","sample"), E("P4","V","sample", ", constraint=false"),
 E("V","P4","Sysmon, ETW", ", constraint=false"), E("P4","D2","behaviour"),
 E("P4","P7","VM relay", ", style=dashed, constraint=false"), E("P3","P5","features"), E("D3","P5","model", ", constraint=false"), E("P5","D2","score, SHAP", ", constraint=false"),
 E("D2","P6","evidence"), E("P6","D2","verdict", ", constraint=false"), E("M","P7","file events", ", weight=100"),
 E("P7","D5","events, alerts"), E("P7","D4","alerts", ", constraint=false"), E("P7:n","P1:n","dropped file (hand-off)", ", constraint=false"),
 E("D2","P8","investigation", ", constraint=false"), E("D5","P8","alerts"), E("P8","A2","pages, reports"), E("P8","D4","exports", ", constraint=false")]
open(sys.argv[1], "w").write(graph(rows, nodes, edges))
