"""Evaluate ransomware + FIM detection in the analysis VM with live detonations.

    .venv/bin/python training/lab/eval_dynamic_lab.py [--repeats N] [--wait SECONDS]

Each program is analysed by MalSight end to end (static analysis, the agent,
live detonation in the VMware VM with the lab seeded and scanned, revert), in
a throwaway database. Build the programs first with build_dynamic_lab.py.
Writes data/reports/dynamic_lab_eval_<time>.md and .json.

Every detonation runs with a recorded approval naming the program; the
programs are MalSight's own harmless simulators (see tests/dynamic_lab).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "data" / "dynamic_lab"
NOTEPAD = ROOT / "data" / "dynamic_lab" / "notepad.exe"

PROGRAMS = (
    ("ms_ransim_full.exe", "ransomware", "whole-file AES-256 encryption, .msenc, notes, T1490 command"),
    ("ms_ransim_intermittent.exe", "ransomware", "every other 16-byte block (LockFile)"),
    ("ms_ransim_headonly.exe", "ransomware", "first 4 KB only (BlackCat head-only)"),
    ("ms_benign_backup.exe", "benign", "backup copy, zip, note edits, .csv -> .csv.bak, delete"),
    ("notepad.exe", "benign", "Windows Notepad (opens, does nothing to files)"),
)


def run_one(program: Path, wait: int) -> dict:
    workdir = Path(tempfile.mkdtemp(prefix="malsight_dyn_eval_"))
    env = dict(os.environ, MALSIGHT_DATABASE_URL="sqlite:///{0}/eval.db".format(workdir),
               MALSIGHT_DYNAMIC_BACKEND="vmware", MALSIGHT_DYNAMIC_TIMEOUT=str(wait))
    started = time.time()
    proc = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "analyze", str(program), "--report", "json",
         "--approve", "Evaluation of MalSight's harmless test program {0} in the isolated "
                      "VM (reverted after the run)".format(program.name)],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=1800)
    shutil.rmtree(workdir, ignore_errors=True)
    match = re.findall(r"report: (\S+\.json)", proc.stdout + proc.stderr)
    row = {"program": program.name, "seconds": round(time.time() - started),
           "exit": proc.returncode}
    if not match:
        row["error"] = (proc.stdout + proc.stderr)[-800:]
        return row
    report = json.loads(Path(match[-1]).read_text())
    run, dyn = report.get("run", {}), report.get("dynamic") or {}
    art = dyn.get("artifacts") or {}
    rw, fim = art.get("ransomware") or {}, art.get("fim") or {}
    row.update({
        "report": match[-1], "verdict": run.get("verdict"),
        "threat_score": run.get("threat_score"), "family": run.get("malware_family"),
        "detonated": bool(run.get("dynamic_performed")), "reverted": dyn.get("reverted"),
        "fim_error": art.get("fim_error"), "boot_retries": art.get("boot_retries", 0),
        "detected": rw.get("detected"), "score": rw.get("score"),
        "peak_score": rw.get("peak_score"), "time_to_detect_s": rw.get("time_to_detect_s"),
        "files_lost_before_alert": rw.get("files_lost_before_alert"),
        "alert_after_start_s": rw.get("alert_after_start_s"),
        "signals": sorted((rw.get("signals") or {}).keys()),
        "entropy_only_would_flag": rw.get("entropy_only_would_flag"),
        "encrypted": fim.get("encrypted"), "created": fim.get("created"),
        "modified": fim.get("modified"), "renamed": fim.get("renamed"),
        "deleted": fim.get("deleted"), "decoys_touched": len(fim.get("decoys_touched") or []),
        "entropy": "{0} -> {1}".format(fim.get("entropy_before_mean"), fim.get("entropy_after_mean"))
        if fim.get("entropy_before_mean") is not None else "",
        "change_span_s": fim.get("change_span_s"),
    })
    return row


def markdown(rows: list, kinds: dict, wait: int) -> str:
    lines = ["# Ransomware + FIM detection in the analysis VM (live detonations)", "",
             "Generated {0}. Windows 10 VM (VMware Workstation 17.6.4 on Ubuntu), Sysmon 15, "
             "lab of 55 office files + 3 decoys seeded before each run, sample observed for {1} s, "
             "VM reverted after every run.".format(
                 datetime.now(timezone.utc).isoformat(timespec="seconds"), wait), "",
             "| Program | Kind | Detonated | Ransomware alert | Score | Time to detect | Files lost | "
             "Encrypted / renamed / created / modified / deleted | Decoys | Entropy (encrypted) | "
             "Entropy-only flags | Verdict | Reverted |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        if r.get("error"):
            lines.append("| {0} | {1} | error | | | | | | | | | | |".format(r["program"],
                                                                           kinds[r["program"]]))
            continue
        lines.append("| {program} | {kind} | {det} | {alert} | {score} | {ttd} | {lost} | "
                     "{enc} / {ren} / {cre} / {mod} / {dele} | {decoys} | {ent} | {eo} | "
                     "{verdict} ({ts:.1f}) | {rev} |".format(
                         program=r["program"], kind=kinds[r["program"]],
                         det="yes" if r["detonated"] else "no",
                         alert="**yes**" if r["detected"] else "no",
                         score=r["score"], ttd="{0} s".format(r["time_to_detect_s"])
                         if r["time_to_detect_s"] is not None else "-",
                         lost=r["files_lost_before_alert"] if r["files_lost_before_alert"]
                         is not None else "-",
                         enc=r["encrypted"], ren=r["renamed"], cre=r["created"],
                         mod=r["modified"], dele=r["deleted"], decoys=r["decoys_touched"],
                         ent=r["entropy"] or "-", eo=r["entropy_only_would_flag"],
                         verdict=r["verdict"], ts=r["threat_score"] or 0.0,
                         rev="yes" if r["reverted"] else "**no**"))
    ransom = [r for r in rows if kinds[r["program"]] == "ransomware" and not r.get("error")]
    benign = [r for r in rows if kinds[r["program"]] == "benign" and not r.get("error")]
    lines += ["", "Ransomware runs detected: {0}/{1}. Benign runs with a ransomware alert: "
              "{2}/{3}.".format(sum(1 for r in ransom if r["detected"]), len(ransom),
                                sum(1 for r in benign if r["detected"]), len(benign)),
              "", "Time to detect: from the first suspicious change (file modification time or "
              "the sample's T1490 command line, guest clock) to the change that took the "
              "weighted score over 0.60. Files lost: files already encrypted at that moment."]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repeats", type=int, default=1)
    ap.add_argument("--wait", type=int, default=60, help="seconds the sample runs")
    ap.add_argument("--only", default="", help="programs whose name contains this")
    args = ap.parse_args()
    kinds = {name: kind for name, kind, _ in PROGRAMS}
    rows = []
    for _ in range(args.repeats):
        for name, kind, what in PROGRAMS:
            if args.only and args.only not in name:
                continue
            program = LAB / name
            if not program.is_file():
                print("missing", program, "- run build_dynamic_lab.py first")
                continue
            row = run_one(program, args.wait)
            row["kind"], row["what"] = kind, what
            rows.append(row)
            print("{0:28s} detonated={1} alert={2} score={3} ttd={4} lost={5} verdict={6} "
                  "({7} s)".format(name, row.get("detonated"), row.get("detected"),
                                   row.get("score"), row.get("time_to_detect_s"),
                                   row.get("files_lost_before_alert"), row.get("verdict"),
                                   row.get("seconds")), flush=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out = ROOT / "data" / "reports"
    out.mkdir(parents=True, exist_ok=True)
    (out / "dynamic_lab_eval_{0}.json".format(stamp)).write_text(json.dumps(rows, indent=2))
    (out / "dynamic_lab_eval_{0}.md".format(stamp)).write_text(markdown(rows, kinds, args.wait))
    print("written", out / "dynamic_lab_eval_{0}.md".format(stamp))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
