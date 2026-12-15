"""Runs telemetry -> facts -> indicators -> rules -> score over one recorded run."""
from __future__ import annotations

import math
from collections import Counter

from malsight.behaviour import rules as rule_module
from malsight.behaviour import scoring
from malsight.behaviour.features import INDICATORS, WINDOWS, FactBuilder, WindowView
from malsight.behaviour.telemetry import Telemetry

STEP = 0.05                  # seconds of event time between evaluations
MAX_FILES, MAX_PROCESSES = 80, 60


def analyse(telemetry: Telemetry, baseline: dict, decoys: set, *, thresholds: dict | None = None,
            rules: list | None = None) -> dict:
    """``baseline`` maps guest paths to FileRecords taken before the sample ran;
    ``decoys`` are the guest paths of the decoy files."""
    th = thresholds or rule_module.load_thresholds()
    rules = rules if rules is not None else rule_module.load_rules(thresholds=th)
    builder = FactBuilder(telemetry, baseline, decoys, th)
    facts = builder.run()
    if "entropy" not in telemetry.collected:
        facts = [f for f in facts if f.kind not in ("encrypted", "class_a", "class_b", "class_c")]
    times = [f.ts for f in facts]
    view = WindowView(facts, times)
    origin = telemetry.started or (times[0] if times else 0.0)
    root = next((p.guid for p in sorted(telemetry.processes.values(), key=lambda p: p.start)
                 if p.in_tree), "")

    engine = rule_module.RuleEngine(rules, telemetry.collected)
    first_seen, seen, timeline = {}, {}, []
    verdict_at = None
    result = scoring.score(view.features(0.0, 1), {}, telemetry.collected, 1.0, th)
    ticks = sorted({origin + math.ceil((t - origin) / STEP) * STEP for t in times})
    for now in ticks:
        features = {w: view.features(now, w) for w in WINDOWS}
        current = {}
        for name, (width, test, kinds) in INDICATORS.items():
            count = test(features[width], th)
            if not count:
                continue
            current[name] = {"count": count, "ids": view.evidence(now, width, kinds)}
            first_seen.setdefault(name, now)
            best = seen.setdefault(name, {"name": name, "first": now, "window_s": width, "count": 0})
            if count >= best["count"]:
                best.update(count=count, event_ids=current[name]["ids"])
        engine.step(now, {"features": features, "indicators": current, "first_seen": first_seen}, root)
        totals = view.features(now, now - origin + 1e6)
        touched = totals["files_changed"] + totals["files_created"]
        measured = len({f.key for f in facts[:_upto(times, now)] if f.kind == "measured"})
        share = min(1.0, measured / min(touched, 10)) if totals["writes_per_s"] and touched else 1.0
        if "entropy" not in telemetry.collected:
            share = 0.0
        result = scoring.score(totals, seen, telemetry.collected, share, th)
        timeline.append({"t": round(now - origin, 2), "score": result["score"]})
        if verdict_at is None and result["verdict"] == "Ransomware":
            verdict_at = now

    totals = view.features(times[-1], 1e9) if facts else view.features(0.0, 1)      # the whole run
    encrypted = sorted(f.ts for f in facts if f.kind == "encrypted")
    # A file counts as lost from the moment the sample first wrote, renamed or
    # deleted it - not from the later moment its new content was measured.
    hit: dict = {}
    for f in facts:
        if f.kind in ("changed", "encrypted"):
            hit.setdefault(f.key, f.ts)
    first_hit = min(hit.values(), default=None)
    first_rule = min((a["time"] for a in engine.alerts if a["severity"] in ("high", "critical")),
                     default=None)
    classes = Counter(r["class"] for r in builder.files.values() if r.get("class"))
    activity = Counter((int(f.ts - origin), f.kind) for f in facts
                       if f.kind in ("created", "changed", "renamed", "deleted", "encrypted", "read"))
    attributed = [e for e in telemetry.events if e.op in ("create", "write", "rename", "delete")]
    for alert in engine.alerts:
        alert["time"], alert["last"] = round(alert["time"] - origin, 2), round(alert["last"] - origin, 2)
    return {
        **result,
        "alerts": sorted(engine.alerts, key=lambda a: a["time"]),
        "not_evaluable": engine.not_evaluable,
        "indicators": sorted(({**i, "first": round(i["first"] - origin, 2)} for i in seen.values()),
                             key=lambda i: i["first"]),
        "totals": totals,
        "encryption_class": classes.most_common(1)[0][0] if classes else None,
        "classes": dict(classes),
        "timing": {
            "first_encrypted_s": _rel(encrypted[0] if encrypted else None, origin),
            "first_high_alert_s": _rel(first_rule, origin),
            "verdict_s": _rel(verdict_at, origin),
            "first_file_hit_s": _rel(first_hit, origin),
            "time_to_verdict_s": round(max(0.0, verdict_at - first_hit), 2)
            if verdict_at and first_hit else None,
            "files_hit_before_verdict": sum(1 for t in hit.values() if t <= verdict_at)
            if verdict_at else None,
            "files_hit_before_alert": sum(1 for t in hit.values() if t <= first_rule)
            if first_rule else None},
        "score_timeline": timeline[-400:],
        "activity": [{"s": s, "kind": k, "n": n} for (s, k), n in sorted(activity.items())],
        "files": sorted(builder.files.values(), key=lambda r: ("ENCRYPTED" not in r.get("flags", []),
                                                               r["file"]))[:MAX_FILES],
        "processes": _tree(telemetry, origin),
        "telemetry": {"collected": sorted(telemetry.collected), "raw_events": telemetry.raw_events,
                      "interrupted": telemetry.interrupted,
                      "events": len(telemetry.events), "lost": telemetry.lost,
                      "file_changes": len(attributed),
                      "attributed": sum(1 for e in attributed if e.guid)},
        "summary": _summary(result, totals, classes),
    }


def _tree(telemetry: Telemetry, origin: float) -> list:
    """The sample's process tree, parents before children, with depth. Console
    host windows are left out: every command-line program gets one."""
    inside = sorted((p for p in telemetry.processes.values() if p.in_tree
                     and not p.image.lower().endswith("\\conhost.exe")), key=lambda p: p.start)
    guids = {p.guid for p in inside}
    changes = Counter(e.guid for e in telemetry.events if e.op in ("create", "write", "rename", "delete"))
    children, out = {}, []
    for p in inside:
        children.setdefault(p.parent if p.parent in guids else "", []).append(p)

    def visit(p, depth):
        out.append({**p.to_dict(), "depth": depth, "start": round(p.start - origin, 2),
                    "stop": None if p.stop is None else round(p.stop - origin, 2),
                    "name": p.image.rsplit("\\", 1)[-1], "file_changes": changes[p.guid]})
        for child in children.get(p.guid, []):
            visit(child, depth + 1)
    for p in children.get("", []):
        visit(p, 0)
    return out[:MAX_PROCESSES]


def _upto(times: list, now: float) -> int:
    import bisect
    return bisect.bisect_right(times, now)


def _rel(ts, origin):
    return None if ts is None else round(ts - origin, 2)


def _summary(result: dict, totals: dict, classes: Counter) -> str:
    how = {"A": "overwriting them in place", "B": "moving them, encrypting, and renaming them",
           "C": "writing encrypted copies and deleting the originals"}
    text = "{0} (risk {1}/100, confidence {2:.2f}).".format(
        result["verdict"], result["score"], result["confidence"])
    if totals["transformed"]:
        text += " The sample's process tree encrypted {0} file(s)".format(totals["transformed"])
        if classes:
            text += " by {0}".format(how[classes.most_common(1)[0][0]])
        text += "."
    if totals["canaries"]:
        text += " It touched {0} decoy file(s).".format(totals["canaries"])
    if result["verdict"] == "Inconclusive":
        text += " Missing telemetry: {0}.".format(", ".join(result["missing_telemetry"]) or "none")
    return text
