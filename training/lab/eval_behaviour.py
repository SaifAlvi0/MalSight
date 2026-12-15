"""Live evaluation of the behaviour engine in the analysis VM.

    .venv/bin/python training/lab/eval_behaviour.py [--repeats N] [--wait S] [--only TEXT]

Detonates MalSight's harmless test programs (build_dynamic_lab.py) through the
same code as a normal analysis - isolation check, revert, lab, collector,
Sysmon, behaviour engine, revert - without the static tools, and reports what
each was scored. Writes data/reports/behaviour_eval_<time>.md and .json; the
raw telemetry of every run stays in data/recordings for replay.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import statistics
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
LAB = ROOT / "data" / "dynamic_lab"

PROGRAMS = (
    ("ms_ransim_class_a.exe", "ransomware", "class A: overwrite in place, rename"),
    ("ms_ransim_class_b.exe", "ransomware", "class B: move, encrypt, move back"),
    ("ms_ransim_full.exe", "ransomware", "class C: encrypted copy, delete original"),
    ("ms_ransim_intermittent.exe", "ransomware", "every other 16 bytes (LockFile)"),
    ("ms_ransim_headonly.exe", "ransomware", "first 4 KB only (BlackCat)"),
    ("ms_ransim_custom.exe", "ransomware", "home-made cipher, no crypto library"),
    ("ms_ransim_slow.exe", "ransomware", "one file every 1.5 s, no notes"),
    ("ms_ransim_chain.exe", "ransomware", "worker process, service/recovery commands, Run key, wallpaper, AI lookup"),
    ("ms_benign_backup.exe", "benign", "backup copy, zip, edits, .csv -> .bak"),
    ("ms_benign_office.exe", "benign", "Word-style saves (temp file, swap, delete)"),
    ("ms_benign_archive.exe", "benign", "each file to .gz, original deleted"),
    ("ms_benign_bulkcopy.exe", "benign", "1,000 file copies at full speed"),
    ("notepad.exe", "benign", "Windows Notepad"),
)


def detonate(program: Path):
    from malsight.core.security import vault
    from malsight.dynamic import sandbox, vmware

    class Ctx:
        sample_id, variant = "EVAL-" + program.stem, "pe-exe"
        approved_by = "evaluation of MalSight's own harmless test programs"

    @contextlib.contextmanager
    def materialize(_sample_id, suffix=""):
        yield program

    original, vault.materialize = vault.materialize, materialize
    report = sandbox.DynamicReport(backend="vmware", simulated=False)
    (ROOT / "data" / "tmp").mkdir(parents=True, exist_ok=True)
    try:
        vmware.detonate(Ctx, report)
    finally:
        vault.materialize = original
    return report


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repeats", type=int, default=1)
    ap.add_argument("--wait", type=int, default=40)
    ap.add_argument("--only", default="")
    args = ap.parse_args()
    os.environ["MALSIGHT_DYNAMIC_TIMEOUT"] = str(args.wait)
    rows = []
    for repeat in range(args.repeats):
        for name, kind, what in PROGRAMS:
            if args.only and not any(x in name for x in args.only.split(",")):
                continue
            started = time.time()
            row = {"program": name, "kind": kind, "what": what, "repeat": repeat + 1}
            try:
                art = detonate(LAB / name)
                a = art.artifacts
                b = a.get("behaviour") or {}
                row.update(reverted=art.reverted, defender=a.get("guest_defender"),
                           error=a.get("behaviour_error"), verdict=b.get("verdict"), score=b.get("score"),
                           confidence=b.get("confidence"), cls=b.get("encryption_class"),
                           rules=[x["rule"] for x in b.get("alerts", [])], timing=b.get("timing"),
                           totals=b.get("totals"), telemetry=b.get("telemetry"),
                           processes=len(b.get("processes", [])), recording=b.get("recording"),
                           fast_engine=(a.get("ransomware") or {}).get("detected"),
                           fast_score=(a.get("ransomware") or {}).get("score"))
            except Exception as exc:  # noqa: BLE001
                row["error"] = "{0}: {1}".format(type(exc).__name__, exc)
            row["seconds"] = round(time.time() - started)
            rows.append(row)
            t = row.get("timing") or {}
            print("{0:27s} {1!s:12s} score={2} conf={3} class={4} files_hit_before_verdict={5} "
                  "ttv={6}s rules={7} fast={8} def={9} err={10} ({11}s)".format(
                      name, row.get("verdict"), row.get("score"), row.get("confidence"), row.get("cls"),
                      t.get("files_hit_before_verdict"), t.get("time_to_verdict_s"),
                      ",".join(r[4:] for r in row.get("rules", [])), row.get("fast_engine"),
                      row.get("defender"), row.get("error"), row["seconds"]), flush=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out = ROOT / "data" / "reports" / "behaviour_eval_{0}".format(stamp)
    out.with_suffix(".json").write_text(json.dumps(rows, indent=1))
    lines = ["| Program | What it does | Runs | Verdict | Score | Confidence | Class | Rules fired | "
             "Files hit before the verdict | Time to verdict |", "|---" * 10 + "|"]
    for name, kind, what in PROGRAMS:
        rs = [r for r in rows if r["program"] == name and not r.get("error")]
        if not rs:
            continue
        ttv = [r["timing"]["time_to_verdict_s"] for r in rs if r["timing"]["time_to_verdict_s"] is not None]
        lost = [r["timing"]["files_hit_before_verdict"] for r in rs
                if r["timing"]["files_hit_before_verdict"] is not None]
        lines.append("| {0} | {1} | {2} | {3} | {4} | {5} | {6} | {7} | {8} | {9} |".format(
            name[:-4], what, len(rs), " / ".join(sorted({r["verdict"] for r in rs})),
            "-".join(str(x) for x in sorted({min(r["score"] for r in rs), max(r["score"] for r in rs)})),
            statistics.median(r["confidence"] for r in rs), rs[0]["cls"] or "-",
            ", ".join(sorted({x[4:] for r in rs for x in r["rules"]})) or "-",
            statistics.median(lost) if lost else "-",
            "{0} s".format(statistics.median(ttv)) if ttv else "-"))
    ok = [r for r in rows if not r.get("error")]
    bad, good = [r for r in ok if r["kind"] == "ransomware"], [r for r in ok if r["kind"] == "benign"]
    lines += ["", "Ransomware runs with verdict Ransomware: {0}/{1}. Benign runs with verdict Suspicious or "
              "Ransomware: {2}/{3}. Runs with an error: {4}.".format(
                  sum(r["verdict"] == "Ransomware" for r in bad), len(bad),
                  sum(r["verdict"] in ("Suspicious", "Ransomware") for r in good), len(good), len(rows) - len(ok))]
    out.with_suffix(".md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    print("written", out.with_suffix(".md"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
