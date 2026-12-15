"""Live test of LLM-malware analysis in the analysis VM, with harmless programs.

    .venv/bin/python training/lab/eval_llm.py [--repeats N] [--wait S] [--only TEXT]

Runs the AI test programs (build_dynamic_lab.py, tests/dynamic_lab/ms_llm.cs)
through MalSight's normal detonation: isolation check, revert, stand-in AI
service in the guest, sample, analysis, revert. Writes
data/reports/llm_eval_<time>.json and .md.
"""
import argparse
import contextlib
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
LAB = ROOT / "data" / "dynamic_lab"
# program, what it does, prompts expected, does it run the reply, does it save the reply
PROGRAMS = (
    ("ms_llm_openai.exe", "asks OpenAI over HTTPS, runs the reply", 1, True, False),
    ("ms_llm_ip.exe", "fixed address and port, like PromptLock, runs the reply", 1, True, False),
    ("ms_llm_ollama.exe", "asks a local Ollama, saves the reply", 1, False, True),
    ("ms_benign_chat.exe", "benign: asks a question, prints the answer", 1, False, False),
)


def detonate(program: Path):
    from malsight.core.security import vault
    from malsight.dynamic import llm_lab, sandbox, vmware
    from malsight.tools.strings_extract import harvest
    from malsight.tools.ai_service_tool import extract

    data = program.read_bytes()
    strings = [s.value for s in harvest(data).static]
    static = {"ai_service": True, **extract(data, program.name, strings)}

    class Ctx:
        sample_id, variant = "EVAL-" + program.stem, "pe-exe"
        approved_by = "evaluation of MalSight's own harmless AI test programs"
        ai_endpoints = llm_lab.endpoints(strings, static)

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
    ap.add_argument("--wait", type=int, default=30)
    ap.add_argument("--only", default="")
    args = ap.parse_args()
    os.environ["MALSIGHT_DYNAMIC_TIMEOUT"] = str(args.wait)
    rows = []
    for repeat in range(args.repeats):
        for name, what, prompts, runs, saves in PROGRAMS:
            if args.only and args.only not in name:
                continue
            started = time.time()
            row = {"program": name, "what": what, "repeat": repeat + 1}
            try:
                report = detonate(LAB / name)
                llm = report.artifacts.get("llm") or {}
                strong = [x["kind"] for x in llm.get("links", []) if x["strength"] == "strong"]
                row.update(llm=llm, reverted=report.reverted,
                           behaviour=(report.artifacts.get("behaviour") or {}).get("verdict"),
                           correct=(llm.get("prompt_count") == prompts
                                    and bool(llm.get("executed_reply")) == runs
                                    and ("file-create" in strong) == saves and bool(llm.get("integrity_ok"))))
            except Exception as exc:  # noqa: BLE001
                row.update(error="{0}: {1}".format(type(exc).__name__, exc), correct=False)
            row["seconds"] = round(time.time() - started)
            rows.append(row)
            llm = row.get("llm") or {}
            print("{0:22s} correct={1} prompts={2} executed={3} links={4} chain={5} reverted={6} behaviour={7} "
                  "err={8} ({9}s)".format(name, row["correct"], llm.get("prompt_count"), llm.get("executed_reply"),
                                          [(x["kind"], x["strength"], x["seconds"]) for x in llm.get("links", [])],
                                          llm.get("integrity_ok"), row.get("reverted"), row.get("behaviour"),
                                          row.get("error") or llm.get("error"), row["seconds"]), flush=True)
    out = ROOT / "data" / "reports" / "llm_eval_{0}".format(datetime.now().strftime("%Y%m%d-%H%M%S"))
    out.with_suffix(".json").write_text(json.dumps(rows, indent=1))
    lines = ["| Program | What it does | Runs | Correct |", "|---|---|---|---|"]
    for name, what, *_ in PROGRAMS:
        rs = [r for r in rows if r["program"] == name]
        if rs:
            lines.append("| {0} | {1} | {2} | {3} |".format(name[:-4], what, len(rs), sum(r["correct"] for r in rs)))
    out.with_suffix(".md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines), "\nwritten", out.with_suffix(".json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
