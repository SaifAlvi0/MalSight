"""Reads the human-readable timeline.txt written by sub-phase 1.5.

timeline.txt is the one format every 1.5 run produces, so the case export
parses it instead of depending on internal JSON field names. Anything that
does not parse is kept in "raw" and shown verbatim; nothing is guessed.
"""
import re

EVENT_RE = re.compile(r"^(\d{4}-\d\d-\d\dT[\d:.]+Z)\s+(\S+)\s+(\S+)\s+(.*)$")
VERDICT_RE = re.compile(r"^VERDICT\s+\[(\w+)\]\s*(.*)$")
DIAG_RE = re.compile(r"^\[\s*(ok|fail|warn)\s*\]\s+(\S+)\s+(.*)$", re.I)
LINK_RE = re.compile(
    r"^response\s+#(\w+)\s+\[([^\]]*)\]\s+\S+\s+(.+?)\s+([+-]?\d+(?:\.\d+)?s)"
    r"\s+(\S+)\s+(\S+)\s*(?:\((.*)\))?\s*$"
)
HEADING_RE = re.compile(r"^[\u2014\u2013-]{1,2}\s*(.+?)\s*[\u2014\u2013-]{0,2}\s*$")
HASH_IN_TEXT = re.compile(r"\(#([0-9a-f]{6,64})\)\s*$")


def parse_timeline_text(text: str) -> dict:
    out = {"verdict": None, "clocks": "", "events": [], "links": [],
           "diagnostics": [], "omitted": "", "raw": text}
    section = None
    for line in text.splitlines():
        s = line.rstrip()
        if not s.strip():
            continue
        m = VERDICT_RE.match(s)
        if m:
            out["verdict"] = {"level": m.group(1).upper(), "text": m.group(2).strip()}
            continue
        if s.startswith("clocks:"):
            out["clocks"] = s[len("clocks:"):].strip()
            continue
        if s.startswith("(") and "omitted" in s:
            out["omitted"] = s.strip("() ")
            continue
        if not EVENT_RE.match(s) and not s.startswith("[") and not s.startswith("response"):
            h = HEADING_RE.match(s)
            if h and not s.startswith("written") and "evidence:" not in s:
                low = h.group(1).lower()
                if "timeline" in low:
                    section = "events"
                elif "link" in low or "response" in low:
                    section = "links"
                elif "diagnos" in low:
                    section = "diagnostics"
                continue
        if section == "events":
            m = EVENT_RE.match(s)
            if m:
                detail = m.group(4).strip()
                ref = ""
                hm = HASH_IN_TEXT.search(detail)
                if hm:
                    ref = hm.group(1)
                out["events"].append({"time": m.group(1), "source": m.group(2),
                                      "kind": m.group(3), "detail": detail, "ref": ref})
        elif section == "links":
            if s.strip() == "(none)":
                continue
            m = LINK_RE.match(s.strip())
            if m:
                out["links"].append({
                    "response_ref": m.group(1), "response_source": m.group(2),
                    "action": m.group(3).strip(), "delta": m.group(4),
                    "relation": m.group(5), "strength": m.group(6),
                    "note": (m.group(7) or "").strip(), "line": s.strip()})
            elif s.strip().startswith("response"):
                out["links"].append({"response_ref": "", "response_source": "",
                                     "action": s.strip(), "delta": "", "relation": "",
                                     "strength": "", "note": "", "line": s.strip()})
        elif section == "diagnostics":
            m = DIAG_RE.match(s.strip())
            if m:
                out["diagnostics"].append({"level": m.group(1).lower(),
                                           "check": m.group(2), "text": m.group(3).strip()})
    return out
