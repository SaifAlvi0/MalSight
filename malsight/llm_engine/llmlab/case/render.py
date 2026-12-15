"""HTML rendering for the 1.6b console and case reports (sub-phase 1.6b).

Rules:
  * Every value from a sample, a case file or a form goes through esc().
    Helpers that take HTML take already-escaped strings, and their callers escape.
  * No JavaScript. Search, sort, tabs, noise toggles and review forms are plain
    links, GET forms, <details> and <progress>. Every page reads without JavaScript.
  * Standard library only. This module does not import llmlab, so the backend
    passes plain data in.
  * Colour language: green = observed or verified, amber = correlated or warning,
    red = failed, blue = static hint. Status is always shown as text too.
"""
import html
import json
from urllib.parse import quote

VIEWS = (
    ("timeline", "Timeline"), ("findings", "Findings"), ("evidence", "Evidence"),
    ("network", "Network"), ("static", "Static"), ("integrity", "Integrity"),
    ("reviews", "Review log"), ("export", "Export"), ("help", "Help"),
)
COLUMNS = (
    ("case", "Case"), ("sample", "Sample"), (None, "SHA-256"), ("verdict", "Verdict"),
    ("findings", "Findings"), ("progress", "Review"), ("integrity", "Integrity"), ("created", "Created (UTC)"),
)
BASIS_ORDER = ("observed", "correlated", "static-hint")
BASIS_KIND = {"observed": "c-ok", "correlated": "c-warn", "static-hint": "c-hint"}
BASIS_TEXT = {
    "observed": "Observed: the lab recorded this happening.",
    "correlated": "Correlated: two recorded events line up in time or process. That is not proof of cause.",
    "static-hint": "Static hint: found in the file. It may be dead code or never run.",
}
LANES = (("sysmon", "Sysmon (Windows host)"), ("recorder", "Recorder (prompts)"),
         ("emulator", "Emulator (responses)"), ("other", "Other"))

CSS = """
:root{color-scheme:light;--bg:#f4f6f9;--card:#fff;--ink:#1c2431;--mut:#4d586a;--line:#d9dfe8;--th:#edf1f6;
--ok:#16703e;--okbg:#e3f4e9;--okl:#b2dcc1;--bad:#a52a1f;--badbg:#fbe8e6;--badl:#efbcb6;
--warn:#744c00;--warnbg:#fff2d2;--warnl:#ebcb89;--hint:#1d4bb0;--hintbg:#e6edfb;--hintl:#b9cbef;
--pur:#53309a;--purbg:#f0e9fb;--purl:#d6c5f2;--code:#0e141d;--codeink:#d6e0f1;--focus:#0a55c9;--top:#17202e}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#11151c;--card:#1a2130;--ink:#e5eaf2;--mut:#b3bdcd;
--line:#2f3b50;--th:#202a3b;--ok:#86d9a4;--okbg:#15301f;--okl:#2b5a3d;--bad:#ff9d92;--badbg:#3a1b19;--badl:#6e302a;
--warn:#f3c76f;--warnbg:#382d12;--warnl:#6b5524;--hint:#a6c3ff;--hintbg:#18284a;--hintl:#34518a;
--pur:#cbb6f7;--purbg:#291f41;--purl:#4d3b7a;--code:#070a0f;--codeink:#cfdaef;--focus:#9ac0ff;--top:#0a0e15}}
*{box-sizing:border-box}
html{scroll-padding-top:4rem}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
a{color:var(--hint)}
a:focus-visible,button:focus-visible,summary:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible{outline:3px solid var(--focus);outline-offset:2px}
.skip{position:absolute;left:-9999px}.skip:focus{left:8px;top:8px;background:var(--card);padding:6px 10px;z-index:9}
.top{background:var(--top);color:#fff;padding:12px 24px;display:flex;flex-wrap:wrap;gap:6px 20px;align-items:center}
.top .brand{color:#fff;font-weight:700;letter-spacing:.3px;text-decoration:none}
.top nav a{color:#cbd8f2}.top .tag{color:#9fb0cc;font-size:13px}
.wrap{max-width:1180px;margin:0 auto;padding:20px 18px 64px}
h1{font-size:24px;margin:6px 0 4px;line-height:1.25}h2{font-size:18px;margin:28px 0 10px}h3{font-size:15px;margin:14px 0 6px}
.sub{color:var(--mut);font-size:13px;word-break:break-word}
.muted{color:var(--mut)}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin:12px 0}
.banner{border-radius:10px;padding:12px 16px;margin:14px 0;font-weight:600;border:1px solid}
.banner small{display:block;font-weight:400;margin-top:3px}
.b-ok{background:var(--okbg);color:var(--ok);border-color:var(--okl)}
.b-fail{background:var(--badbg);color:var(--bad);border-color:var(--badl)}
.b-warn{background:var(--warnbg);color:var(--warn);border-color:var(--warnl)}
.b-hint{background:var(--hintbg);color:var(--hint);border-color:var(--hintl)}
.note{background:var(--hintbg);border:1px solid var(--hintl);border-radius:10px;padding:10px 14px;margin:12px 0;font-size:14px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin:14px 0}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px;border-top:4px solid var(--hint)}
.kpi.k-ok{border-top-color:var(--ok)}.kpi.k-bad{border-top-color:var(--bad)}.kpi.k-warn{border-top-color:#b07d12}
.kpi .n{font-size:26px;font-weight:700;line-height:1.1}.kpi .l{color:var(--mut);font-size:13px}
.flow{display:flex;gap:8px;align-items:stretch;flex-wrap:wrap;margin:14px 0}
.step{flex:1;min-width:170px;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 14px;border-top:4px solid var(--bad)}
.step.s-ok{border-top-color:var(--ok)}
.step .n{font-size:24px;font-weight:700}.step .l{color:var(--mut);font-size:13px}
.arrow{align-self:center;font-size:20px;color:var(--mut);padding:0 2px}
.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px}
.two h3{margin-top:0}
.scroll{overflow-x:auto;border-radius:10px;margin:8px 0}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);font-size:14px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:var(--th);font-size:12px;text-transform:uppercase;letter-spacing:.4px;color:var(--mut)}
th a{color:inherit}
tr:last-child td{border-bottom:0}
caption{text-align:left;font-weight:600;padding:6px 2px;caption-side:top}
code,.mono,pre{font-family:ui-monospace,"SFMono-Regular",Consolas,monospace;font-size:12.5px}
code,.mono{word-break:break-all}
.hash{word-break:break-all;background:var(--th);border-radius:4px;padding:1px 4px}
.chip{display:inline-block;padding:1px 9px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid var(--line);background:var(--th);color:var(--ink);white-space:nowrap;margin:1px 2px 1px 0}
.c-ok{background:var(--okbg);color:var(--ok);border-color:var(--okl)}
.c-fail{background:var(--badbg);color:var(--bad);border-color:var(--badl)}
.c-warn{background:var(--warnbg);color:var(--warn);border-color:var(--warnl)}
.c-hint{background:var(--hintbg);color:var(--hint);border-color:var(--hintl)}
.c-pur{background:var(--purbg);color:var(--pur);border-color:var(--purl)}
progress{width:100%;height:12px;accent-color:var(--ok)}
.tabs{position:sticky;top:0;z-index:5;background:var(--bg);border-bottom:1px solid var(--line);display:flex;gap:4px;overflow-x:auto;padding:6px 0;margin-top:8px}
.tabs a{padding:6px 11px;border-radius:8px;text-decoration:none;color:var(--ink);white-space:nowrap;border:1px solid transparent}
.tabs a[aria-current="page"]{background:var(--card);border-color:var(--line);font-weight:700;color:var(--hint)}
.tabs a:hover{border-color:var(--line)}
.casehead{display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px 16px;align-items:flex-end}
.casehead .links a{margin-left:12px}
.kv{display:grid;grid-template-columns:minmax(120px,max-content) 1fr;gap:6px 14px;font-size:14px;margin:8px 0}
.kv dt{color:var(--mut)}.kv dd{margin:0;word-break:break-word}
.lanes{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:12px}
.lane{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 12px;border-top:4px solid var(--mut)}
.lane.l-sysmon{border-top-color:var(--hint)}.lane.l-recorder{border-top-color:var(--pur)}.lane.l-emulator{border-top-color:var(--ok)}
.lane ol{list-style:none;padding:0;margin:0}
.lane li{border-bottom:1px dashed var(--line);padding:6px 0;font-size:13px;word-break:break-word}
.lane li.noise{opacity:.7}
.chain{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:10px 0}
.node{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:8px 10px;min-width:200px;flex:1;font-size:13px;word-break:break-all}
.node.bad{border:2px solid var(--bad);background:var(--badbg)}
.node.ok{border-top:4px solid var(--ok)}
.node .k{color:var(--mut);font-size:12px}
pre{background:var(--code);color:var(--codeink);padding:12px;border-radius:8px;overflow:auto;white-space:pre-wrap;word-break:break-all}
.rv{margin-top:6px}.rv summary{cursor:pointer;color:var(--hint)}
.rvform{display:grid;gap:6px;margin-top:8px;max-width:420px}
.rvform label{display:grid;gap:3px;font-size:13px;color:var(--mut)}
.rvform input,.rvform select,.rvform textarea,.filters input{font:inherit;color:var(--ink);background:var(--card);padding:6px 8px;border:1px solid var(--line);border-radius:6px}
button,.btn{font:inherit;background:var(--hint);color:var(--card);border:0;border-radius:7px;padding:7px 14px;cursor:pointer;text-decoration:none;display:inline-block}
.filters{display:flex;flex-wrap:wrap;gap:8px;align-items:end;margin:12px 0}
.filters label{display:grid;gap:3px;font-size:13px;color:var(--mut)}
.filters input{min-width:240px}
.empty{color:var(--mut);padding:14px;border:1px dashed var(--line);border-radius:10px;margin:8px 0}
ul.plain{margin:6px 0;padding-left:20px}
.fcard{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin:10px 0}
.fcard h3{margin:0 0 4px}
ul.ev{list-style:none;padding:0;margin:6px 0}ul.ev li{margin:5px 0}
@media (max-width:640px){.wrap{padding:14px 10px 40px}h1{font-size:21px}.kv{grid-template-columns:1fr}.node{min-width:0}}
@media print{
:root{--bg:#fff;--card:#fff;--ink:#000;--mut:#333;--line:#999}
body{background:#fff;color:#000}
.top,.tabs,.skip,form,details>summary,.noprint{display:none!important}
.card,.fcard,table,.node,.lane,.banner,.note{break-inside:avoid;border-color:#999}
a{color:#000;text-decoration:none}
.chip,.hash{border-color:#666;background:#fff;color:#000}
}
"""


def esc(x) -> str:
    return html.escape("" if x is None else str(x), quote=True)


def _s(x) -> str:
    """Printable text for any value found in a case file. Dicts and lists become compact JSON."""
    if isinstance(x, (dict, list)):
        return json.dumps(x, ensure_ascii=False, sort_keys=True)
    return "" if x is None else str(x)


def _items(lst) -> list:
    return [x for x in (lst or []) if isinstance(x, dict)]


def _list(lst) -> list:
    return [_s(x) for x in (lst or [])]


def chip(text, kind="") -> str:
    return f'<span class="chip {esc(kind)}">{esc(text)}</span>'


def banner_html(kind, inner_html, role="") -> str:
    """inner_html must already be escaped by the caller."""
    r = f' role="{esc(role)}"' if role else ""
    return f'<div class="banner {esc(kind)}"{r}>{inner_html}</div>'


def empty_html(text) -> str:
    return f'<div class="empty">{esc(text)}</div>'


def kpi_html(label, value, kind="") -> str:
    return (f'<div class="kpi {esc(kind)}"><div class="n">{esc(value)}</div>'
            f'<div class="l">{esc(label)}</div></div>')


def kv_html(pairs) -> str:
    """pairs of (label, value, monospace_bool). Values are escaped here."""
    out = []
    for label, value, mono in pairs:
        cls = ' class="mono"' if mono else ""
        out.append(f"<dt>{esc(label)}</dt><dd{cls}>{esc(_s(value) or '—')}</dd>")
    return '<dl class="kv">' + "".join(out) + "</dl>"


def table_html(caption, headers, rows) -> str:
    """Cells in rows are HTML; the caller escapes every value it puts in a cell."""
    head = "".join(f'<th scope="col">{esc(h)}</th>' for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return (f'<div class="scroll"><table><caption>{esc(caption)}</caption>'
            f'<thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>')


def progress_html(p) -> str:
    pct = int(p.get("pct", 0))
    return (f'<div class="card"><div class="sub">Review progress</div>'
            f'<progress max="100" value="{pct}" aria-label="Percent of findings reviewed">{pct}%</progress>'
            f'<div>{esc(p.get("reviewed", 0))} of {esc(p.get("total", 0))} findings reviewed · '
            f'{esc(p.get("unverified", 0))} unverified</div></div>')


def page(title, body, nav=True, nonce="") -> str:
    top = ""
    if nav:
        top = ('<header class="top"><a class="brand" href="/">MalSight AI lab</a>'
               '<nav aria-label="Main"><a href="/">Cases</a></nav>'
               '<span class="tag">local analysis console · no network needed</span></header>')
    nonce_attr = f' nonce="{esc(nonce)}"' if nonce else ""
    return ('<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
            '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
            f"<title>{esc(title)}</title>\n<style{nonce_attr}>{CSS}</style>\n</head>\n<body>\n"
            '<a class="skip" href="#main">Skip to content</a>\n'
            f"{top}\n<main id=\"main\" class=\"wrap\" tabindex=\"-1\">\n{body}\n</main>\n</body>\n</html>\n")


def case_shell(cid, active, inner, created="", analyst="") -> str:
    c = esc(cid)
    tabs = ['<a href="/case/' + c + '"' + (' aria-current="page"' if active == "summary" else "")
            + ">Summary</a>"]
    for key, label in VIEWS:
        cur = ' aria-current="page"' if key == active else ""
        tabs.append(f'<a href="/case/{c}/{key}"{cur}>{esc(label)}</a>')
    meta = " · ".join(x for x in [f"Created {created}" if created else "",
                                  f"analyst {analyst}" if analyst else ""] if x)
    header = (f'<div class="casehead"><div><h1>Case {c}</h1><div class="sub">{esc(meta)}</div></div>'
              f'<div class="links"><a href="/case/{c}/report">Printable report</a>'
              f'<a href="/case/{c}/integrity">Verify integrity</a>'
              f'<a href="/case/{c}/export">Export</a></div></div>')
    nav = '<nav class="tabs" aria-label="Case sections">' + "".join(tabs) + "</nav>"
    return header + nav + inner


# ---------------------------------------------------------------- shared pieces

def _verdict_cls(level) -> str:
    return {"OK": "b-ok", "FAIL": "b-fail"}.get(str(level or "").upper(), "b-warn")


def _verdict_banner(dyn) -> str:
    v = dyn.get("verdict") or {}
    if not v:
        return banner_html("b-warn", "No dynamic run was attached to this case.")
    inner = (esc(_s(v.get("level"))) + ": " + esc(_s(v.get("text")))
             + "<small>Dynamic verdict from the lab run. It describes what was observed, "
               "not whether the sample is malicious.</small>")
    return banner_html(_verdict_cls(v.get("level")), inner)


def _emulator_note(sources) -> str:
    names = sorted(str(k) for k in (sources or {}))
    if not any(n.startswith("emulator") for n in names):
        return ""
    return ('<div class="note"><b>Read this first.</b> Every “AI response” in this case was served by '
            "the lab emulator (" + esc(", ".join(names)) + "), not by a real provider. "
            "Findings stay <b>unverified</b> until an analyst approves them.</div>")


def _flow(prompts, responses, links) -> str:
    def step(n, label):
        return (f'<div class="step {"s-ok" if n > 0 else ""}"><div class="n">{esc(n)}</div>'
                f'<div class="l">{esc(label)}</div></div>')
    return ('<div class="flow" role="group" aria-label="Prompt to response to action">'
            + step(prompts, "prompt(s) captured")
            + '<div class="arrow" aria-hidden="true">→</div>'
            + step(responses, "response(s) served by the emulator")
            + '<div class="arrow" aria-hidden="true">→</div>'
            + step(links, "response → action link(s)") + "</div>")


def _counts(case):
    ev = case.get("evidence") or {}
    counts = ev.get("counts") or {}
    dyn = case.get("dynamic") or {}
    return counts.get("prompt", 0), counts.get("response", 0), len(dyn.get("links") or [])


def _latest(reviews, fid):
    items = (reviews or {}).get(fid) if isinstance(reviews, dict) else None
    if isinstance(items, list) and items and isinstance(items[-1], dict):
        return items[-1]
    return None


def _decision_chip(rv) -> str:
    if not rv:
        return chip("unverified", "c-warn")
    kind = "c-ok" if rv.get("decision") == "approved" else "c-fail"
    return chip(_s(rv.get("decision")), kind)


def review_form_html(cid, fid, token) -> str:
    """Save-review form. Field names and the hidden token input are what the POST route reads."""
    return ('<details class="rv"><summary>Review this finding</summary>'
            f'<form class="rvform" method="post" action="/case/{esc(cid)}/review">'
            f'<input type="hidden" name="token" value="{esc(token)}">'
            f'<input type="hidden" name="finding_id" value="{esc(fid)}">'
            '<label>Decision<select name="decision">'
            '<option value="approved">Approve</option><option value="rejected">Reject</option></select></label>'
            '<label>Analyst name<input name="analyst" maxlength="64" required autocomplete="name"></label>'
            '<label>Note (optional)<textarea name="note" maxlength="500" rows="2"></textarea></label>'
            '<button type="submit">Save review</button></form></details>')


def _review_cell(cid, fid, reviews, token) -> str:
    rv = _latest(reviews, fid)
    out = _decision_chip(rv)
    if rv:
        out += f'<div class="sub">by {esc(_s(rv.get("analyst")))}</div>'
    if token and cid:
        out += review_form_html(cid, fid, token)
    return out


def _findings_table(case, reviews, token, cid) -> str:
    rows = []
    for f in _items(case.get("findings")):
        fid = _s(f.get("id"))
        basis = _s(f.get("basis"))
        detail = "".join(f"<li>{esc(d)}</li>" for d in _list(f.get("detail"))[:8])
        detail_html = f'<ul class="plain sub">{detail}</ul>' if detail else ""
        rows.append([
            f'<span class="mono">{esc(fid)}</span>',
            chip(basis, BASIS_KIND.get(basis, "")),
            f"<b>{esc(_s(f.get('title')))}</b><div>{esc(_s(f.get('statement')))}</div>{detail_html}",
            _review_cell(cid, fid, reviews, token),
        ])
    if not rows:
        return empty_html("No findings were generated for this case.")
    return table_html("Findings and review status", ["ID", "Basis", "Finding", "Review"], rows)


def _diagnostics_table(diags) -> str:
    rows = []
    for d in _items(diags):
        lvl = _s(d.get("level")).lower()
        kind = {"ok": "c-ok", "fail": "c-fail"}.get(lvl, "c-warn")
        rows.append([chip(lvl.upper() or "?", kind), esc(_s(d.get("check"))), esc(_s(d.get("text")))])
    if not rows:
        return empty_html("No diagnostics were recorded for this run.")
    return table_html("Diagnostics", ["Result", "Check", "Explanation"], rows)


def _events_table(events) -> str:
    rows = []
    for e in _items(events):
        rows.append([f'<span class="mono">{esc(_s(e.get("time")))}</span>', esc(_s(e.get("source"))),
                     chip(_s(e.get("kind"))), f'<span class="mono">{esc(_s(e.get("detail")))}</span>'])
    if not rows:
        return empty_html("No timeline events could be read. The raw timeline text is shown below.")
    return table_html("Timeline (UTC, lab clock)", ["Time", "Source", "Event", "Detail"], rows)


def _links_table(links) -> str:
    rows = []
    for l in _items(links):
        strength = _s(l.get("strength"))
        kind = "c-ok" if strength.upper() == "STRONG" else "c-warn"
        rows.append([f'<span class="mono">#{esc(_s(l.get("response_ref")))}</span>',
                     esc(_s(l.get("response_source"))), f'<span class="mono">{esc(_s(l.get("action")))}</span>',
                     esc(_s(l.get("delta"))), esc(_s(l.get("relation"))), chip(strength, kind),
                     esc(_s(l.get("note")))])
    if not rows:
        return empty_html("No response was linked to a later action.")
    return (table_html("Response to action links", ["Response", "Source", "Action", "Delay", "Relation",
                                                    "Strength", "Note"], rows)
            + '<p class="sub">Links are inferred from time and process lineage. They show correlation, '
              "not proof of causality.</p>")


def _evidence_block(ev, cid) -> str:
    problems = _list(ev.get("verify_at_export"))
    ok = not problems
    inner = ("Evidence chain " + ("verified at export" if ok else "FAILED verification at export")
             + "<small>" + esc(_s(ev.get("entries", 0))) + ' entries · head <code class="hash">'
             + esc(_s(ev.get("head_hash"))) + "</code></small>")
    out = banner_html("b-ok" if ok else "b-fail", inner)
    if problems:
        out += "<pre>" + esc("\n".join(problems)) + "</pre>"
    counts = ev.get("counts") or {}
    rows = [[esc(t), esc(n)] for t, n in sorted(counts.items())]
    if rows:
        out += table_html("Evidence entries by type", ["Type", "Entries"], rows)
    excluded = _items(ev.get("excluded_blobs"))
    if excluded:
        rows = [[esc(_s(x.get("type"))), f'<code class="hash">{esc(_s(x.get("sha256")))}</code>',
                 esc(_s(x.get("reason")))] for x in excluded]
        out += table_html("Artifacts withheld from this export", ["Type", "SHA-256", "Reason"], rows)
    if cid:
        out += f'<p><a href="/case/{esc(cid)}/integrity">Run the full integrity check →</a></p>'
    return out


def _limitations(case) -> str:
    items = "".join(f"<li>{esc(_s(x))}</li>" for x in _list(case.get("limitations")))
    return f'<div class="card"><ul class="plain">{items}</ul></div>' if items else ""


def _sample_pairs(sample, dyn):
    fmt = _s(sample.get("format"))
    size = _s(sample.get("size"))
    return [("Sample", sample.get("filename"), False), ("SHA-256", sample.get("sha256"), True),
            ("Format · size", (fmt or "—") + " · " + (size or "—") + " bytes", False),
            ("Clock offset", dyn.get("clocks") or "not recorded", False)]


# ---------------------------------------------------------------- overview (dashboard)

def _sort_th(key, label, sort, desc, q) -> str:
    if key is None:
        return f'<th scope="col">{esc(label)}</th>'
    if key == sort:
        aria = "descending" if desc else "ascending"
        nxt = "asc" if desc else "desc"
        mark = " ↓" if desc else " ↑"
    else:
        aria, nxt, mark = "none", "desc", ""
    href = f"/?q={quote(q or '')}&amp;sort={esc(key)}&amp;dir={nxt}"
    return f'<th scope="col" aria-sort="{aria}"><a href="{href}">{esc(label)}{mark}</a></th>'


def overview_body(rows, kpis, errors, q, sort, desc) -> str:
    cur = "desc" if desc else "asc"
    parts = ["<h1>Cases</h1>",
             '<p class="sub">Every case folder under data/cases. Everything is read locally. Nothing is sent anywhere.</p>']
    for e in errors:
        parts.append(banner_html("b-warn", esc(e)))
    parts.append('<div class="kpis">'
                 + kpi_html("Cases", kpis.get("cases", 0))
                 + kpi_html("Findings", kpis.get("findings", 0))
                 + kpi_html("Unverified findings", kpis.get("unverified", 0),
                            "k-warn" if kpis.get("unverified") else "k-ok")
                 + kpi_html("Failed integrity", kpis.get("failed_integrity", 0),
                            "k-bad" if kpis.get("failed_integrity") else "k-ok")
                 + "</div>")
    clear = (f' <a href="/?sort={esc(sort)}&amp;dir={cur}">Clear search</a>') if q else ""
    parts.append('<form class="filters" role="search" method="get" action="/">'
                 '<label>Search cases<input type="search" name="q" value="' + esc(q) + '" '
                 'placeholder="case, file name, hash or verdict"></label>'
                 '<input type="hidden" name="sort" value="' + esc(sort) + '">'
                 '<input type="hidden" name="dir" value="' + cur + '">'
                 '<button type="submit">Search</button>' + clear + "</form>")
    if not rows:
        if kpis.get("cases", 0):
            parts.append(empty_html("No case matches this search."))
        else:
            parts.append(empty_html("No cases yet. Build one with python -m llmlab.case.build, "
                                    "then reload this page."))
        return "".join(parts)
    heads = "".join(_sort_th(k, lab, sort, desc, q) for k, lab in COLUMNS)
    body = []
    for r in rows:
        vcls = {"OK": "c-ok", "FAIL": "c-fail"}.get(r["verdict_level"], "c-warn")
        icls = "c-ok" if r["integrity"] == "PASS" else "c-fail"
        p = r["progress"]
        body.append(
            f'<tr><td><a href="/case/{esc(r["case_id"])}"><b>{esc(r["case_id"])}</b></a></td>'
            f'<td>{esc(r["sample"])}</td>'
            f'<td><code class="hash" title="{esc(r["sha"])}">{esc(r["sha_short"])}</code></td>'
            f'<td>{chip(r["verdict_level"], vcls)}<div class="sub">{esc(r["verdict_text"])}</div></td>'
            f'<td>{esc(r["findings"])}</td>'
            f'<td><progress max="100" value="{esc(p["pct"])}">{esc(p["pct"])}%</progress>'
            f'<div class="sub">{esc(p["reviewed"])} of {esc(p["total"])} reviewed</div></td>'
            f'<td>{chip(r["integrity"], icls)}</td>'
            f'<td class="mono">{esc(r["created"])}</td></tr>')
    return "".join(parts) + (
        '<div class="scroll"><table><caption>Cases</caption><thead><tr>' + heads
        + "</tr></thead><tbody>" + "".join(body) + "</tbody></table></div>")


# ---------------------------------------------------------------- case summary

def summary_body(case, reviews, progress, compat, token, cid) -> str:
    dyn = case.get("dynamic") or {}
    ev = case.get("evidence") or {}
    sample = case.get("sample") or {}
    prompts, responses, links = _counts(case)
    parts = []
    for n in compat:
        parts.append(banner_html("b-hint", esc(n), role="status"))
    parts.append(_verdict_banner(dyn))
    parts.append(_emulator_note(ev.get("response_sources")))
    parts.append('<div class="kpis">'
                 + kpi_html("Findings", progress["total"])
                 + kpi_html("Unverified", progress["unverified"], "k-warn" if progress["unverified"] else "k-ok")
                 + kpi_html("Reviewed", progress["reviewed"], "k-ok")
                 + kpi_html("Evidence entries", ev.get("entries", 0))
                 + kpi_html("Withheld artifacts", len(_items(ev.get("excluded_blobs"))))
                 + "</div>")
    parts.append("<h2>Prompt → response → action</h2>" + _flow(prompts, responses, links))
    means = []
    if prompts:
        means.append("The sample sent request(s) to the lab endpoint, and the lab recorded them as evidence.")
    else:
        means.append("No prompt was captured, so the evidence has no AI request from the sample.")
    means.append("Each response was served by the lab, so it shows how the sample reacted to a scripted answer.")
    if links:
        means.append("At least one action happened close in time, and in the same process, after a response.")
    else:
        means.append("No action was linked to a response by time and process.")
    not_means = ["It does not prove the sample is malicious. It is not an antivirus result.",
                 "It does not show what a real AI provider would have answered.",
                 "Time and process links show correlation, not cause.",
                 "A silent sample is not a harmless one. It may detect the lab or wait for a trigger."]
    parts.append('<div class="two"><div class="card"><h3>What this means</h3><ul class="plain">'
                 + "".join(f"<li>{esc(x)}</li>" for x in means)
                 + '</ul></div><div class="card"><h3>What this does not mean</h3><ul class="plain">'
                 + "".join(f"<li>{esc(x)}</li>" for x in not_means) + "</ul></div></div>")
    parts.append("<h2>Key facts</h2>" + kv_html(_sample_pairs(sample, dyn))
                 + '<p class="sub">Clock offset is how far the Windows clock was from the lab clock. '
                   "The uncertainty is the error bar of that measurement. Timeline times are on the lab clock.</p>")
    parts.append("<h2>Findings at a glance</h2>" + progress_html(progress)
                 + _findings_table(case, reviews, token, cid))
    parts.append("<h2>Diagnostics</h2>" + _diagnostics_table(dyn.get("diagnostics")))
    parts.append("<h2>Evidence integrity</h2>" + _evidence_block(ev, cid))
    parts.append("<h2>Method and limitations</h2>" + _limitations(case))
    return "".join(parts)


# ---------------------------------------------------------------- timeline

def _tl_href(cid, noise, scope) -> str:
    return "/case/" + esc(cid) + "/timeline?noise=" + noise + "&amp;scope=" + scope


def _event_li(e) -> str:
    noise = _s(e.get("noise"))
    kind = _s(e.get("kind"))
    det = _s(e.get("detail"))
    cls = ' class="noise"' if noise else ""
    kind_cls = "c-pur" if kind in ("prompt", "response") else ""
    tag = chip("noise", "c-warn") if noise else ""
    return (f'<li{cls} title="{esc(det)}"><span class="mono">{esc(_s(e.get("time")))}</span> '
            f"{chip(kind, kind_cls)}{tag}<div>{esc(det)}</div></li>")


def timeline_body(cid, events, hidden, show_noise, scope, focused, clocks, omitted, raw="") -> str:
    noise_now = "show" if show_noise else "hide"
    parts = []
    if hidden and not show_noise:
        parts.append(banner_html(
            "b-hint",
            esc(f"{hidden} noise event(s) hidden: svchost DNS lookups on port 53 (system resolver traffic). ")
            + f'<a href="{_tl_href(cid, "show", scope)}">Show the {esc(hidden)} hidden event(s)</a>',
            role="status"))
    elif show_noise:
        parts.append(banner_html(
            "b-hint",
            'Noise events are shown. <a href="' + _tl_href(cid, "hide", scope) + '">Hide noise events</a>',
            role="status"))
    if scope == "focus":
        note = "" if focused else "No prompt or response was found, so all events are shown. "
        parts.append('<p class="sub">' + esc(note)
                     + "Showing the window of ±10 seconds around the first prompt or response. "
                     + '<a href="' + _tl_href(cid, noise_now, "all") + '">Show the full timeline</a></p>')
    else:
        parts.append('<p class="sub">Showing the full timeline. '
                     + '<a href="' + _tl_href(cid, noise_now, "focus") + '">Focus on the prompt and response</a></p>')
    parts.append('<div class="card"><b>Clock offset.</b> ' + esc(clocks or "not recorded")
                 + ". Event times are on the lab (reference) clock. The uncertainty is the error bar of "
                   "the offset measurement, so read close-in-time links with that error bar in mind.</div>")
    if omitted:
        parts.append(f'<p class="sub">{esc(omitted)}</p>')
    lanes = {k: [] for k, _ in LANES}
    for e in _items(events):
        src = _s(e.get("source"))
        key = "emulator" if src.startswith("emulator") else (src if src in lanes else "other")
        lanes[key].append(e)
    parts.append('<h2>Swim lanes</h2><div class="lanes">')
    for key, label in LANES:
        items = lanes[key]
        lis = "".join(_event_li(e) for e in items) or '<li class="muted">No events in this lane.</li>'
        parts.append(f'<section class="lane l-{key}" aria-label="{esc(label)}">'
                     f"<h3>{esc(label)} <span class=\"muted\">({len(items)})</span></h3><ol>{lis}</ol></section>")
    parts.append("</div>")
    if raw:
        parts.append('<details class="rv"><summary>Raw timeline text (verbatim, secrets redacted)</summary>'
                     f"<pre>{esc(raw)}</pre></details>")
    return "".join(parts)


# ---------------------------------------------------------------- findings

def _finding_card(cid, f, token) -> str:
    fid = _s(f.get("id"))
    basis = _s(f.get("basis"))
    evs = _items(f.get("evidence"))[:50]
    ev_html = "".join(f'<li>{chip(_s(e.get("type")))} <code class="hash">{esc(_s(e.get("sha256")))}</code></li>'
                      for e in evs) or '<li class="muted">No evidence attached.</li>'
    detail = "".join(f"<li>{esc(d)}</li>" for d in _list(f.get("detail"))[:12])
    detail_html = f'<ul class="plain">{detail}</ul>' if detail else ""
    rv = f.get("review") if isinstance(f.get("review"), dict) else None
    rv_line = _decision_chip(rv)
    if rv:
        rv_line += (f' <span class="sub">by {esc(_s(rv.get("analyst")))} at {esc(_s(rv.get("time")))}</span>'
                    + (f'<div class="sub">Note: {esc(_s(rv.get("note")))}</div>' if rv.get("note") else ""))
    hist = _items(f.get("history"))
    hist_html = ""
    if len(hist) > 1:
        hist_html = ('<div class="sub">Review history (oldest first)</div><ol class="plain sub">'
                     + "".join(f"<li>{esc(_s(h.get('decision')))} by {esc(_s(h.get('analyst')))} "
                               f"at {esc(_s(h.get('time')))}</li>" for h in hist) + "</ol>")
    form = review_form_html(cid, fid, token) if (token and cid) else ""
    return (f'<article class="fcard"><h3>{esc(fid)} · {esc(_s(f.get("title")))}</h3>'
            f"<p>{chip(basis, BASIS_KIND.get(basis, ''))} {esc(_s(f.get('statement')))}</p>"
            f"{detail_html}"
            f'<div class="sub">Evidence (full SHA-256, copy-friendly)</div><ul class="ev">{ev_html}</ul>'
            f"<div><b>Review:</b> {rv_line}</div>{hist_html}{form}</article>")


def findings_body(cid, groups, progress, token) -> str:
    parts = [progress_html(progress)]
    keys = list(BASIS_ORDER) + [k for k in groups if k not in BASIS_ORDER]
    for basis in keys:
        items = groups.get(basis) or []
        parts.append(f'<h2 id="basis-{esc(basis)}">{esc(basis)} <span class="muted">({len(items)})</span></h2>'
                     f'<p class="sub">{esc(BASIS_TEXT.get(basis, ""))}</p>')
        if not items:
            parts.append(empty_html("None in this case."))
        for f in items:
            parts.append(_finding_card(cid, f, token))
    return "".join(parts)


# ---------------------------------------------------------------- evidence explorer

STATUS_KIND = {"reviewed": "c-ok", "unverified": "c-warn", "not linked": ""}


def evidence_list_body(cid, rows) -> str:
    if not rows:
        return empty_html("No evidence entries were recorded for this case.")
    by_type = {}
    for r in rows:
        by_type[r["type"]] = by_type.get(r["type"], 0) + 1
    summary = " ".join(chip(f"{t}: {n}") for t, n in sorted(by_type.items()))
    body = []
    for r in rows:
        eid = _s(r["id"])
        body.append([
            esc(r["n"]),
            f'<a href="/case/{esc(cid)}/evidence/{esc(quote(eid))}">{esc(eid)}</a>',
            esc(r["type"]), esc(r["source"]), f'<span class="mono">{esc(r["time"])}</span>',
            f'<code class="hash">{esc(r["sha256"])}</code>',
            chip(r["status"], STATUS_KIND.get(r["status"], "")),
        ])
    return ("<p>" + summary + "</p>"
            + table_html("Evidence entries", ["#", "Entry", "Type", "Source", "Time (UTC)", "SHA-256", "Review"], body))


def _node(label, eid, prev_hash, entry_hash, cls="") -> str:
    return (f'<div class="node {esc(cls)}"><div class="k">{esc(label)} · {esc(_s(eid))}</div>'
            f'<div class="k">prev_hash</div><code class="hash">{esc(_s(prev_hash))}</code>'
            f'<div class="k">entry_hash</div><code class="hash">{esc(_s(entry_hash))}</code></div>')


def evidence_detail_body(cid, d) -> str:
    row = d.get("row") or {}
    entry = d.get("entry") or {}
    blob = d.get("blob") or {}
    prev = d.get("prev")
    nxt = d.get("next")
    parts = [f'<p><a href="/case/{esc(cid)}/evidence">← All evidence</a></p>',
             f"<h1>Evidence {esc(_s(row.get('id')))}</h1>",
             kv_html([("Type", row.get("type"), False), ("Source", row.get("source"), False),
                      ("Time (UTC)", row.get("time"), False), ("SHA-256", row.get("sha256"), True),
                      ("Log position", f"{d.get('position') or '?'} of {d.get('total', 0)}", False),
                      ("Metadata", _s(entry.get("meta")) or "—", True)])]
    nodes = []
    if prev:
        nodes.append(_node("Previous entry", prev.get("id"), prev.get("prev_hash"), prev.get("entry_hash"), "ok"))
    nodes.append(_node("This entry", entry.get("id"), entry.get("prev_hash"), entry.get("entry_hash"), "ok"))
    if nxt:
        nodes.append(_node("Next entry", nxt.get("id"), nxt.get("prev_hash"), nxt.get("entry_hash"), "ok"))
    parts.append("<h2>Position in the hash chain</h2>"
                 '<p class="sub">Each entry stores the hash of the entry before it in prev_hash. '
                 "Changing any entry breaks the link at the next one.</p>"
                 '<div class="chain" aria-label="Position in the hash chain">'
                 + '<div class="arrow" aria-hidden="true">→</div>'.join(nodes) + "</div>")
    excluded = d.get("excluded")
    if excluded:
        parts.append(banner_html("b-hint", esc("Withheld from this export: " + _s(excluded.get("reason")))))
    parts.append("<h2>Blob preview</h2>")
    kind = _s(blob.get("kind"))
    if kind == "text":
        parts.append('<p class="sub">Text preview. HTML is escaped and the preview is size-capped.</p>'
                     f"<pre>{esc(blob.get('preview'))}</pre>")
    elif kind == "hex":
        parts.append('<p class="sub">Binary blob. Hex preview of the first bytes.</p>'
                     f"<pre>{esc(blob.get('preview'))}</pre>")
    else:
        parts.append(empty_html("No blob file is stored for this entry."))
    if blob.get("truncated"):
        parts.append(f'<p class="sub">Showing only the first part of {esc(blob.get("size", 0))} bytes. '
                     "The full blob stays in the evidence folder.</p>")
    return "".join(parts)


# ---------------------------------------------------------------- network

def network_body(cid, net, show_noise, scope="focus") -> str:
    hidden = net.get("hidden_dns", 0)
    parts = []
    base = "/case/" + esc(cid) + "/network?noise="
    if hidden and not show_noise:
        parts.append(banner_html("b-hint",
                                 esc(f"{hidden} svchost DNS event(s) hidden. ")
                                 + f'<a href="{base}show">Show the {esc(hidden)} hidden event(s)</a>', role="status"))
    elif show_noise:
        parts.append(banner_html("b-hint", f'Noise events are shown. <a href="{base}hide">Hide noise events</a>',
                                 role="status"))
    dns_rows = []
    for e in _items(net.get("dns")):
        tag = chip("noise", "c-warn") if e.get("noise") else ""
        dns_rows.append([f'<span class="mono">{esc(_s(e.get("time")))}</span>', esc(_s(e.get("source"))),
                         chip(_s(e.get("kind"))), f'<span class="mono">{esc(_s(e.get("detail")))}</span>', tag])
    parts.append("<h2>DNS lookups and connections</h2>")
    parts.append(table_html("DNS and connection events", ["Time (UTC)", "Source", "Event", "Detail", "Tag"],
                            dns_rows) if dns_rows else empty_html("No DNS or connection events to show."))
    parts.append("<h2>Redirected hosts</h2>")
    redirected = [h for h in _list(net.get("redirected")) if h]
    parts.append('<ul class="plain">' + "".join(f"<li><code>{esc(h)}</code></li>" for h in redirected) + "</ul>"
                 if redirected else empty_html("No hosts were redirected to the lab."))
    parts.append("<h2>Endpoints the sample references</h2>")
    endpoints = [e for e in _list(net.get("endpoints")) if e]
    parts.append('<ul class="plain">' + "".join(f"<li><code>{esc(e)}</code></li>" for e in endpoints) + "</ul>"
                 if endpoints else empty_html("No endpoint paths were found in the sample."))
    parts.append("<h2>Unmatched endpoints</h2>")
    unmatched = [u for u in _list(net.get("unmatched")) if u]
    parts.append('<ul class="plain">' + "".join(f"<li>{esc(u)}</li>" for u in unmatched) + "</ul>"
                 if unmatched else empty_html("The sample did not call any endpoint the emulator lacks."))
    parts.append("<h2>TLS and connection notes</h2>")
    tls_rows = [[chip(_s(d.get("level")).upper(), {"ok": "c-ok", "fail": "c-fail"}.get(_s(d.get("level")), "c-warn")),
                 esc(_s(d.get("check"))), esc(_s(d.get("text")))] for d in _items(net.get("tls"))]
    parts.append(table_html("TLS and connection notes", ["Result", "Check", "Explanation"], tls_rows)
                 if tls_rows else empty_html("No TLS or connection notes were recorded."))
    return "".join(parts)


# ---------------------------------------------------------------- static analysis

def static_body(cid, case) -> str:
    st = case.get("static")
    if not st:
        return empty_html("No static report is attached to this case.")
    parts = []
    hosts = _items(st.get("hostnames"))
    parts.append("<h2>Hostnames</h2>")
    if hosts:
        rows = []
        for h in hosts:
            conf = _s(h.get("confidence"))
            ckind = {"high": "c-ok", "medium": "c-warn"}.get(conf, "")
            rows.append([f'<code>{esc(_s(h.get("value")))}</code>', chip(conf, ckind),
                         esc(_s(h.get("provider")) or "—"), esc(", ".join(_list(h.get("sources"))))])
        parts.append(table_html("Hostnames found in the sample", ["Hostname", "Confidence", "Provider", "Found in"], rows))
    else:
        parts.append(empty_html("No hostnames were found."))
    prompts = _items(st.get("prompt_candidates"))
    parts.append("<h2>Prompt-like strings</h2>")
    if prompts:
        items = "".join(f"<li><code>{esc(_s(p.get('text')))}</code>"
                        f'<div class="sub">{esc(_s(p.get("reason")))} · SHA-256 '
                        f'<code class="hash">{esc(_s(p.get("sha256")))}</code></div></li>' for p in prompts[:10])
        parts.append(f'<ul class="plain">{items}</ul>')
    else:
        parts.append(empty_html("No prompt-like strings were found."))
    keys = _items(st.get("key_patterns"))
    parts.append("<h2>API-key-shaped strings (redacted)</h2>")
    if keys:
        rows = [[esc(_s(k.get("kind"))), f'<code>{esc(_s(k.get("redacted")))}</code>', esc(_s(k.get("length"))),
                 f'<code class="hash">{esc(_s(k.get("sha256")))}</code>'] for k in keys]
        parts.append(table_html("Redacted keys", ["Kind", "Prefix", "Length", "SHA-256 of the full value"], rows)
                     + '<p class="sub">Only a 6-character prefix and a hash are kept. A key-shaped string alone '
                       "does not prove the key is valid or used.</p>")
    else:
        parts.append(empty_html("No key-shaped strings were found."))
    meta = [("Provider hints", ", ".join(_list([p.get("provider") for p in _items(st.get("providers"))]))),
            ("YARA rules matched", ", ".join(_list(st.get("yara")))),
            ("Endpoint paths", ", ".join(_list(st.get("endpoint_paths")))),
            ("Model names", ", ".join(_list(st.get("model_hints")))),
            ("IP addresses", ", ".join(_list(st.get("ips")))),
            ("Pinning hints", ", ".join(_list(st.get("pinning_hints")))),
            ("URLs", ", ".join(_list(st.get("urls"))))]
    parts.append("<h2>Indicators</h2>" + kv_html([(k, v or "none", False) for k, v in meta]))
    for w in _list(st.get("warnings")):
        parts.append(banner_html("b-warn", esc(w)))
    return "".join(parts)


# ---------------------------------------------------------------- printable report (no JavaScript, no forms)

def report_body(case, reviews) -> str:
    dyn = case.get("dynamic") or {}
    ev = case.get("evidence") or {}
    sample = case.get("sample") or {}
    prompts, responses, links = _counts(case)
    created = _s(case.get("created_utc"))
    analyst = _s(case.get("analyst"))
    parts = [f"<h1>Case {esc(_s(case.get('case_id')))}</h1>",
             '<div class="sub">Created ' + esc(created) + " · builder "
             + esc(_s(case.get("builder_version"))) + (" · analyst " + esc(analyst) if analyst else "") + "</div>",
             _verdict_banner(dyn), _emulator_note(ev.get("response_sources")),
             kv_html(_sample_pairs(sample, dyn)),
             _flow(prompts, responses, links),
             "<h2>Findings</h2>", _findings_table(case, reviews, None, None),
             "<h2>Timeline</h2>", _events_table(dyn.get("events")),
             "<h2>Response → action links</h2>", _links_table(dyn.get("links")),
             "<h2>Diagnostics</h2>", _diagnostics_table(dyn.get("diagnostics")),
             "<h2>Evidence integrity</h2>", _evidence_block(ev, None),
             "<h2>Method and limitations</h2>", _limitations(case)]
    raw = _s(dyn.get("raw"))
    if raw:
        parts.append('<h2>Raw timeline text</h2><pre>' + esc(raw) + "</pre>")
    red = case.get("redaction") or {}
    parts.append('<div class="sub">Redaction: keys are stored as prefix + hash only. '
                 + esc(_s(red.get("scanned_files", 0))) + " generated file(s) were scanned and "
                 + esc(_s(red.get("key_hits", 0))) + " key-shaped value(s) were found. The sample file itself is "
                 + ("included" if red.get("sample_blob_included") else "not included") + " in this export.</div>")
    return "".join(parts)


def render_report_page(case, reviews=None) -> str:
    """Standalone report. Used by llmlab.case.build (signature unchanged from 1.6)."""
    return page(f"MalSight AI lab case {_s(case.get('case_id'))}", report_body(case, reviews or {}), nav=False)
