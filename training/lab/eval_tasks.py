"""Live test of the scheduled-task check in the analysis VM.

    .venv/bin/python training/lab/eval_tasks.py [--repeats N] [--wait S]

Runs MalSight's harmless task programs (tests/dynamic_lab/ms_task.cs) and a
program that touches no task through the normal detonation, and reports how the
changes of scheduled tasks were judged. Writes data/reports/task_eval_<time>.json.
"""
import argparse
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).parent))
LAB = ROOT / "data" / "dynamic_lab"
# program, needs the existing task, must raise a finding about a "MalSightLab" task
PROGRAMS = (("ms_task_new.exe", False, True), ("ms_task_command.exe", True, True),
            ("ms_task_date.exe", True, False), ("ms_benign_bulkcopy.exe", False, False))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repeats", type=int, default=1)
    ap.add_argument("--wait", type=int, default=30)
    ap.add_argument("--only", default="")
    args = ap.parse_args()
    os.environ["MALSIGHT_DYNAMIC_TIMEOUT"] = str(args.wait)
    from eval_behaviour import detonate
    from malsight.dynamic import vmware

    prepare, rows = vmware._guest_fim_prepare, []
    for repeat in range(args.repeats):
        for name, existing, expected in PROGRAMS:
            if args.only not in name:
                continue

            def seeded(vm, workdir, report, name=name, existing=existing):
                if existing:                    # the task exists before the baseline
                    guest = vmware.GUEST_DIR + "\\setup_task.exe"
                    vm.copy_in(str(LAB / name), guest)
                    vm.run(guest, "setup", wait=False)
                    time.sleep(5)
                return prepare(vm, workdir, report)

            vmware._guest_fim_prepare = seeded
            started = time.time()
            row = {"program": name, "repeat": repeat + 1, "expected_finding": expected}
            try:
                report = detonate(LAB / name)
                tasks = [{"target": e["target"], "action": e["detail"]["action"], "severity": e["severity"],
                          **e["detail"]["task"]} for e in report.events if (e.get("detail") or {}).get("task")]
                own = [t for t in tasks if "MalSightLab" in t["target"]]
                row.update(tasks=tasks, reverted=report.reverted, fim_error=report.artifacts.get("fim_error"),
                           correct=any(t["severity"] == "high" for t in own) == expected
                           and (bool(own) or not (existing or expected))
                           and not [t for t in tasks if t not in own and t["severity"] == "high"])
            except Exception as exc:  # noqa: BLE001
                row.update(error="{0}: {1}".format(type(exc).__name__, exc), correct=False, tasks=[])
            rows.append(row)
            print("{0:24s} correct={1} reverted={2} err={3} ({4:.0f}s)".format(
                name, row["correct"], row.get("reverted"), row.get("error") or row.get("fim_error"),
                time.time() - started), flush=True)
            for t in row["tasks"]:
                print("     {severity:13s} {action:9s} {target}\n        runs: {command}\n        {why}".format(**t), flush=True)
    vmware._guest_fim_prepare = prepare
    out = ROOT / "data" / "reports" / "task_eval_{0}.json".format(datetime.now().strftime("%Y%m%d-%H%M%S"))
    out.write_text(json.dumps(rows, indent=1))
    print("{0} of {1} correct; written {2}".format(sum(r["correct"] for r in rows), len(rows), out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
