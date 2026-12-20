"""
MalSight :: presentation helpers for the web interface and reports.

Pure functions that shape stored results for display: durations a person can
read, the agent's steps grouped into the stages of its decision path, the
narrative split into findings, and the one finding that decided a case.
Nothing here changes or scores data.
"""
from __future__ import annotations

import re

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}


# --------------------------------------------------------------------------
def duration(ms) -> str:
    """820 -> '820 ms', 31981 -> '32.0 s', 1024000 -> '17 min 4 s'."""
    try:
        value = float(ms or 0)
    except (TypeError, ValueError):
        return "-"
    if value < 1000:
        return "{0:.0f} ms".format(value)
    if value < 60000:
        return "{0:.1f} s".format(value / 1000)
    minutes, seconds = divmod(int(round(value / 1000)), 60)
    return "{0} min {1} s".format(minutes, seconds)


_COUNTED = re.compile(r"\b(\d[\d,]*)((?: [\w&-]+){0,3}? )([A-Za-z]+)\(s\)")
# Bytes that were never text, from damaged files.
_UNREADABLE = re.compile("[^ -~]*\ufffd[^ ]*(?:[ ,.]*[^ -~]*\ufffd[^ ]*)*")
# Older YARA findings ran the rule description into the match count.
_RUN_ON = re.compile(r"([\w)])\s+Matched(?= \d+ string pattern)")
_SHOUTED = re.compile(r"\b(MALICIOUS|SUSPICIOUS|PROJECTION, NOT OBSERVATION|PROJECTION|OBSERVED|CONTAIN FIRST|BEFORE|NOT)\b")


# VMware's own words when the Sysmon log export is missing after a run; the
# sample ran, but its log could not be copied out (often deleted by the sample).
_LOG_GONE = re.compile(r"vmrun copyFileFromGuestToHost failed \(\d+\): Error: A file was not found")
_LOG_GONE_PLAIN = ("the sample ran, but its Windows event log could not be collected "
                   "afterwards (the log file was gone; the sample may have deleted it)")


def tidy(text: str) -> str:
    """'3 ATT&CK technique(s)' -> '3 ATT&CK techniques', and no shouting."""
    def counted(match):
        number, middle, noun = match.groups()
        return number + middle + noun + ("" if number == "1" else "s")

    def quiet(match):
        word = match.group(1).lower()
        at_start = match.start() == 0 or match.string[:match.start()].rstrip()[-1:] in (".", "-")
        return word.capitalize() if at_start else word

    text = _UNREADABLE.sub("(unreadable)", str(text or ""))
    text = _LOG_GONE.sub(_LOG_GONE_PLAIN, text)
    text = _RUN_ON.sub(r"\1. Matched", text)
    return _SHOUTED.sub(quiet, _COUNTED.sub(counted, text))


# --------------------------------------------------------------------------
_ITEM = re.compile(r"^(?:(\d+)\.|-)\s+(?:\[(CRITICAL|HIGH|MEDIUM|LOW|INFORMATIONAL|BLOCKING)\]\s*)?(.*)$")
_ORIGIN = re.compile(r"\s*\(weight ([\d.]+), from ([\w.-]+)\)\s*$")
_TECHNIQUE = re.compile(r"\s*\[(T\d{4}(?:\.\d{3})?)\]\s*$")
_SUB = re.compile(r"^\s{2,}(Why it matters|Suggested):\s*(.*)$")


def insight_blocks(body: str) -> list:
    """A narrative body as paragraphs and lists of findings.

    Text that follows no recognised form (an AI-written body) comes back as
    plain paragraphs, unchanged.
    """
    blocks: list = []
    for line in str(body or "").splitlines():
        if not line.strip():
            continue
        sub = _SUB.match(line)
        if sub and blocks and blocks[-1]["type"] == "list":
            blocks[-1]["items"][-1]["notes"].append((sub.group(1), tidy(sub.group(2))))
            continue
        item = _ITEM.match(line.strip())
        if not item:
            blocks.append({"type": "text", "text": tidy(line.strip())})
            continue
        text, weight, source, technique = item.group(3), None, None, None
        origin = _ORIGIN.search(text)
        if origin:
            weight, source = origin.group(1), origin.group(2)
            text = text[: origin.start()]
        mapped = _TECHNIQUE.search(text)
        if mapped:
            technique = mapped.group(1)
            text = text[: mapped.start()]
        if not blocks or blocks[-1]["type"] != "list":
            blocks.append({"type": "list", "ordered": bool(item.group(1)), "items": []})
        blocks[-1]["items"].append({
            "severity": (item.group(2) or "").lower(), "text": tidy(text.strip()),
            "technique": technique, "weight": weight, "source": source, "notes": []})
    return blocks


# --------------------------------------------------------------------------
_NAMESPACE = re.compile(r" \[[a-z0-9-]+(?:/[a-z0-9-]+)+\]")


def decisive_finding(evidence: list, verdict: str) -> dict | None:
    """The single finding that weighed most toward a flagged verdict."""
    if verdict not in ("malicious", "suspicious"):
        return None
    supporting = [e for e in evidence if e.direction == "supporting" and (e.weight or 0) > 0]
    if not supporting:
        return None
    top = max(supporting, key=lambda e: (_SEVERITY_RANK.get(e.severity, 0),
                                         (e.weight or 0) * (e.confidence or 0)))
    text = tidy((top.description or str(top.value or "")).strip())
    # capa's rule namespace and the payload marker are for tools, not readers.
    text = _NAMESPACE.sub("", text)
    unpacked = text.startswith("[Unpacked payload]")
    text = text.removeprefix("[Unpacked payload]").strip().removeprefix("capa:").strip()
    text = ("In the unpacked payload: " + text) if unpacked else text[:1].upper() + text[1:]
    lead = re.match(r"^(.{20,}?[.])(?=\s+[A-Z])", text, re.DOTALL)
    head = lead.group(1) if lead else text
    return {"lead": head.rstrip("."), "rest": text[len(head):].strip(),
            "source": top.source_tool, "technique": top.attack_technique,
            "severity": top.severity}


def featured_run(runs: list):
    """The most serious of some recent runs: worst verdict, then highest
    score, then newest."""
    rank = {"malicious": 3, "suspicious": 2, "unknown": 1}
    done = [r for r in runs if r.status == "completed"]
    return max(done, key=lambda r: (rank.get(r.verdict, 0), r.threat_score or 0, r.id), default=None)


# --------------------------------------------------------------------------
_STAGE_OF_PHASE = {
    "prepare": "sealed", "route": "sealed", "collect": "baseline", "assess": "assessed",
    "escalate": "escalated", "dynamic": "behaviour", "classify": "weighed",
    "explain": "weighed", "correlate": "weighed", "investigate": "weighed",
    "conclude": "verdict",
}
_STAGE_TITLE = {
    "sealed": "Sealed and routed", "baseline": "Baseline tools",
    "assessed": "Evidence assessed", "escalated": "More tools chosen",
    "behaviour": "Behaviour", "weighed": "Weighed", "verdict": "Verdict",
}
_STEP_NAME = {
    "prepare": "Identified", "route": "Routed", "assess": "Assessed", "classify": "Classified",
    "explain": "Explained", "correlate": "Correlated", "investigate": "Narrative written",
    "conclude": "Verdict reached",
}
_ASSESS_OUTCOME = {
    "conclude": "enough to decide", "run_tools": "more evidence needed",
    "request_dynamic": "behaviour needed", "stop": "no tools left to try",
    "conclude_on_budget": "step limit reached",
}


def decision_stages(run) -> list:
    """The run's recorded steps, grouped into consecutive stages."""
    stages: list = []
    for step in sorted(run.steps, key=lambda s: s.step_index):
        kind = _STAGE_OF_PHASE.get(step.phase, "weighed")
        if not stages or stages[-1]["kind"] != kind:
            stages.append({"kind": kind, "title": _STAGE_TITLE[kind], "steps": [],
                           "ms": 0, "note": "", "sufficiency": None})
        stage = stages[-1]
        delta = step.state_delta if isinstance(step.state_delta, dict) else {}
        is_tool = step.phase in ("collect", "escalate")
        stage["steps"].append({
            "name": (step.target or step.action) if is_tool or step.phase == "dynamic"
            else _STEP_NAME.get(step.phase, step.action),
            "ms": step.duration_ms or 0, "failed": step.status == "failed",
            "tool": is_tool, "findings": delta.get("evidence_added"),
            "index": step.step_index, "phase": step.phase})
        stage["ms"] += step.duration_ms or 0
        if step.phase == "assess":
            if delta.get("sufficiency") is not None:
                stage["sufficiency"] = float(delta["sufficiency"])
            stage["note"] = _ASSESS_OUTCOME.get(step.decision or "", step.decision or "")
        elif step.phase == "route":
            stage["note"] = step.target or ""
        elif step.phase == "dynamic":
            stage["title"] = "Behaviour projected" if delta.get("simulated", True) \
                else "Behaviour observed"
    return stages


def stage_of(phase: str) -> str:
    return _STAGE_OF_PHASE.get(phase, "weighed")


# --------------------------------------------------------------------------
_STEP_TITLE = {
    "identify_and_parse": "Identify the file", "select_pipeline": "Choose the pipeline",
    "reject": "Reject the file", "evaluate_sufficiency": "Assess the evidence",
    "choose_tools": "Choose the next tools", "escalate_to_dynamic": "Escalate to dynamic analysis",
    "stop_on_budget": "Stop: step limit reached", "stop_no_options": "Stop: no tools left",
}


def step_title(step) -> str:
    """'run_tool' + 'capa' -> 'Run capa'; other actions get a plain name."""
    if step.action == "run_tool":
        return "Run {0}".format(step.target)
    return _STEP_TITLE.get(step.action, step.action.replace("_", " ").capitalize())


# What each evidence source is used for, in the analyst's words. The live panel
# leads with this; the source's own name stays beside it and in the full trace.
_ACTIVITY = {
    "reputation": "Checking the file's hash against known-good and known-bad lists",
    "die": "Identifying the compiler, packer and file type",
    "lief": "Reading the program's structure",
    "pefile": "Reading the headers, sections and imported functions",
    "yara": "Searching for known malware patterns and families",
    "floss": "Recovering hidden and obfuscated text",
    "capa": "Working out what the code can do, mapped to ATT&CK",
    "unpack": "Unpacking compressed code",
    "ghidra": "Disassembling the code",
    "similarity": "Comparing with files seen before",
    "oletools": "Looking for macros and embedded objects",
    "pdf": "Looking for scripts and actions inside the PDF",
    "script": "Decoding the script layer by layer",
    "ai_service": "Looking for AI services and code-writing prompts",
}


def step_activity(step) -> str:
    """What MalSight is doing in this step, in plain words, without leading
    with the evidence source's name ('capa' -> 'Working out what ...')."""
    if step.action == "run_tool":
        return _ACTIVITY.get(step.target, "Collecting evidence")
    return step_title(step)


def command_of(execution) -> dict:
    """The command a tool execution ran: the program's own name plus its
    arguments, and the full line with paths for a tooltip."""
    program = str(execution.binary_path or execution.tool_name)
    argv = [str(a) for a in (execution.argv or [])]
    name = re.split(r"[\\/]", program)[-1]
    return {"short": " ".join([name] + argv), "full": " ".join([program] + argv)}
