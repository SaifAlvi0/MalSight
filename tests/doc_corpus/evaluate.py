"""
MalSight :: Office-document acceptance test.

Submits every document of the Office test set through MalSight's normal path
(ingest -> vault -> orchestrator -> tools -> correlation) and checks what
MalSight recorded against what each document is known to contain. The
oletools files are documented in oletools' own test suite; the crafted ones
are described in build.py. Expected results are written from those
descriptions, not from MalSight's output.

    python tests/doc_corpus/evaluate.py inbox/office-testset.zip
    docker compose run --rm app python tests/doc_corpus/evaluate.py /data/inbox/office-testset.zip

A Markdown scorecard and a JSON record are written to data/reports/.
"""
from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import io
import json
import platform
import sys
import time
import traceback
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

# The PE harness's submit() and Outcome are reused, so both corpora go
# through exactly the same ingest and analysis path.
_spec = importlib.util.spec_from_file_location(
    "static_evaluate", ROOT / "tests" / "static_corpus" / "evaluate.py")
pe_harness = importlib.util.module_from_spec(_spec)
sys.modules["static_evaluate"] = pe_harness      # dataclasses resolve through sys.modules
_spec.loader.exec_module(pe_harness)
Outcome = pe_harness.Outcome

FLAGGED = ("malicious", "suspicious")
CLEAN = ("benign",)
# Evidence that must never appear on a clean control.
ALARMS = ("office.vba_macros", "office.xlm_macros", "office.autoexec", "office.macro_execute",
          "office.network", "office.obfuscation", "office.autoexec_execute",
          "office.vba_stomping", "office.dde", "office.dde_command", "office.remote_template",
          "office.external_object", "office.embedded_executable", "office.rtf_exploit")

# --------------------------------------------------------------------------
#   keys      evidence keys the oletools tool must record
#   attack    ATT&CK techniques that must be mapped (prefix match)
#   iocs      (type, substring) pairs that must be extracted as actionable
#   verdict   allowed verdicts;  max_score  upper bound for clean controls
#   format    file format the identification step must report
# --------------------------------------------------------------------------
EXPECTED = {
    # ---- clean controls -------------------------------------------------
    "c_clean.docx": dict(what="Clean Word document (crafted)", format="ooxml",
                         verdict=CLEAN, max_score=25, clean=True),
    "o_clean.docx": dict(what="Clean Word document (oletools msodde control)", format="ooxml",
                         verdict=CLEAN, max_score=25, clean=True),
    "o_clean.doc": dict(what="Clean Word 97 document (oletools msodde control)", format="ole2",
                        verdict=CLEAN, max_score=25, clean=True),
    "o_embedded_simple.docx": dict(
        what="Embeds a plain .txt package - not dangerous", format="ooxml",
        keys=["office.embedded_object"], verdict=CLEAN, max_score=25, clean=True),
    "o_rtf_object.rtf": dict(
        what="RTF with one non-OLE embedded object (rtfobj parser regression file)",
        format="rtf", keys=["office.rtf_object"], verdict=CLEAN, max_score=25, clean=True),
    # ---- macros ---------------------------------------------------------
    "o_vba_macros.ppt": dict(
        what="PowerPoint with a VBA macro bound to a click action", format="ole2",
        keys=["office.vba_macros", "office.autoexec"], attack=["T1059.005", "T1204.002"],
        verdict=FLAGGED),
    "o_xlm_macros.xls": dict(
        what="Excel 97 workbook with an Excel 4.0 macro sheet and Auto_Open", format="ole2",
        keys=["office.xlm_macros", "office.autoexec"], attack=["T1059", "T1204.002"],
        verdict=FLAGGED),
    "o_xlm_macros.xlsm": dict(
        what="OOXML workbook with an Excel 4.0 macro sheet and Auto_Open", format="ooxml",
        keys=["office.xlm_macros", "office.autoexec"], attack=["T1059", "T1204.002"],
        verdict=FLAGGED),
    "o_encrypted_autostart.xlsm": dict(
        what="Auto-running VBA, encrypted with Excel's default password VelvetSweatshop",
        format="ole2", keys=["office.encrypted", "office.vba_macros", "office.autoexec"],
        attack=["T1027", "T1204.002"], verdict=FLAGGED, decrypted="VelvetSweatshop"),
    "o_encrypted_unknown.docx": dict(
        what="Encrypted with a password MalSight does not know", format="ole2",
        keys=["office.encrypted"], verdict=("unknown", "suspicious")),
    # ---- DDE ------------------------------------------------------------
    "c_dde_command.docx": dict(
        what="DDEAUTO field launching cmd.exe (command only echoes text)", format="ooxml",
        keys=["office.dde_command"], attack=["T1559.002"], verdict=("malicious",)),
    "o_dde.docx": dict(
        what="DDE and DDEAUTO fields running cmd.exe /k calc.exe", format="ooxml",
        keys=["office.dde_command"], attack=["T1559.002"], verdict=("malicious",)),
    "o_dde.xlsx": dict(
        what="Excel DDE formula: cmd /c calc.exe", format="ooxml",
        keys=["office.dde_command"], attack=["T1559.002"], verdict=("malicious",)),
    # ---- external content and embedded objects --------------------------
    "c_remote_template.docx": dict(
        what="Remote template injection to an .example host (crafted)", format="ooxml",
        keys=["office.remote_template"], attack=["T1221"],
        iocs=[("url", "templates.malsight-test.example/invoice.dotm")], verdict=FLAGGED),
    "o_external_link.docx": dict(
        what="OLE object linked to a document on an external URL", format="ooxml",
        keys=["office.external_object"], attack=["T1204.002"], verdict=FLAGGED),
    "o_embedded_calc.doc": dict(
        what="Embedded package object carrying calc.exe", format="ole2",
        keys=["office.embedded_executable"], attack=["T1027.009"], verdict=FLAGGED),
    "o_embedded_lnk.doc": dict(
        what="Embedded package object carrying a .lnk shortcut", format="ole2",
        keys=["office.embedded_executable"], attack=["T1027.009"], verdict=FLAGGED),
    # ---- robustness (generated in main) ---------------------------------
    "r_truncated.docx": dict(what="A .docx cut off half way", robust=True),
    "r_plain_zip.docx": dict(what="An ordinary zip renamed to .docx", reject=True),
    "r_text_as_doc.doc": dict(what="Plain text renamed to .doc", reject=True),
}


def _robustness(members: dict) -> dict:
    clean = members.get("c_clean.docx", b"")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("readme.txt", "Just a zip archive, no Office parts." * 20)
    return {
        "r_truncated.docx": clean[: max(64, len(clean) // 2)],
        "r_plain_zip.docx": buffer.getvalue(),
        "r_text_as_doc.doc": b"Dear colleague, please find the minutes attached.\r\n" * 40,
    }


def evaluate(name: str, spec: dict, sample_id: str, run_id: str, outcome: Outcome,
             tool: str = "oletools", alarms: tuple = ALARMS) -> None:
    from malsight.db import repository as repo
    from malsight.db.base import SessionLocal

    session = SessionLocal()
    try:
        run = repo.get_run_full(session, run_id)
        sample = repo.get_sample(session, sample_id)
        outcome.sample_id = sample_id
        outcome.verdict, outcome.score = run.verdict, round(run.threat_score, 1)
        outcome.family = run.malware_family or ""

        outcome.add("analysis completed", run.status == "completed" and not run.error,
                    run.error.splitlines()[0][:120] if run.error else run.status)
        if spec.get("robust"):
            return
        if "format" in spec:
            outcome.add("identified as " + spec["format"], sample.file_format == spec["format"],
                        "{0} ({1})".format(sample.file_format, sample.magic_signature))

        tools = {t.tool_name: t for t in run.tool_executions}
        ole = tools.get(tool)
        outcome.add(tool + " ran natively", bool(ole) and ole.status == "completed"
                    and ole.implementation in pe_harness.NATIVE,
                    "{0}/{1}".format(ole.implementation, ole.status) if ole else "not run")
        outcome.add("PE-only tools skipped",
                    not {"lief", "pefile", "capa", "floss", "ghidra", "unpack"} & set(tools),
                    ", ".join(sorted(tools)))

        keys = {e.key for e in run.evidence if e.source_tool == tool}
        for wanted in spec.get("keys", []):
            outcome.add("evidence " + wanted, wanted in keys)
        if spec.get("clean"):
            raised = sorted(keys & set(alarms))
            outcome.add("no alarming evidence", not raised, ", ".join(raised) or "none")
        if "decrypted" in spec:
            got = (ole.summary or {}).get("decrypted_with") if ole else None
            outcome.add("decrypted with " + spec["decrypted"], got == spec["decrypted"], str(got))

        mapped = {m.full_id for m in run.attack_mappings}
        for technique in spec.get("attack", []):
            hit = sorted(t for t in mapped if t == technique or t.startswith(technique + "."))
            outcome.add("ATT&CK " + technique, bool(hit), ", ".join(hit))

        actionable = [(i.ioc_type, i.value) for i in run.iocs if not i.is_benign_known]
        for kind, needle in spec.get("iocs", []):
            hit = [v for t, v in actionable if t == kind and needle.lower() in v.lower()]
            outcome.add("IOC {0}: {1}".format(kind, needle), bool(hit), hit[0] if hit else "")

        if "verdict" in spec:
            outcome.add("verdict " + "/".join(spec["verdict"]), run.verdict in spec["verdict"],
                        "{0} ({1})".format(run.verdict, outcome.score))
        if "max_score" in spec:
            outcome.add("score < {0}".format(spec["max_score"]),
                        run.threat_score < spec["max_score"], str(outcome.score))
    finally:
        session.close()


def run_corpus(members: list, expected: dict | None = None, tool: str = "oletools",
               alarms: tuple = ALARMS) -> list:
    from malsight.core.exceptions import MalSightError

    expected = EXPECTED if expected is None else expected
    outcomes = []
    for name, blob in members:
        spec = expected.get(name)
        if spec is None:
            continue
        outcome = Outcome(file=name, what=spec["what"])
        started = time.perf_counter()
        print("  ..  {0:<28} {1}".format(name, spec["what"]), flush=True)
        try:
            sample_id, run_id = pe_harness.submit(name, blob)
        except MalSightError as exc:
            outcome.note = "rejected: {0}".format(exc)
            outcome.add("handled cleanly (typed rejection)", True, type(exc).__name__)
            if not (spec.get("reject") or spec.get("robust")):
                outcome.add("analysed rather than rejected", False, str(exc)[:120])
        except Exception:  # noqa: BLE001 - an unhandled error is the failure
            outcome.note = "crash"
            outcome.add("handled cleanly (no crash)", False,
                        traceback.format_exc().splitlines()[-1][:160])
        else:
            if spec.get("reject"):
                outcome.add("rejected as not a real document", False, "it was analysed instead")
            evaluate(name, spec, sample_id, run_id, outcome, tool, alarms)
        outcome.seconds = round(time.perf_counter() - started, 1)
        passed = sum(c.passed for c in outcome.checks)
        print("  {0}  {1:<28} {2}/{3} checks  {4} {5}  {6}s".format(
            "ok" if passed == len(outcome.checks) else "!!", name, passed, len(outcome.checks),
            outcome.verdict or "-", outcome.score if outcome.sample_id else "",
            outcome.seconds), flush=True)
        outcomes.append(outcome)
    return outcomes


def write_report(outcomes: list, environment: str, title: str = "Office documents",
                 prefix: str = "office_acceptance") -> Path:
    from malsight.config import settings

    checks = [c for o in outcomes for c in o.checks]
    passed = sum(c.passed for c in checks)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    out_dir = settings.DATA_DIR / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    lines = [
        "# MalSight {0} - acceptance scorecard".format(title), "",
        "Environment: {0}  |  {1}".format(environment,
                                          dt.datetime.now().isoformat(timespec="seconds")), "",
        "**{0} of {1} checks passed ({2:.1f}%)** across {3} files.".format(
            passed, len(checks), 100.0 * passed / max(1, len(checks)), len(outcomes)), "",
        "| File | Content | Verdict | Score | Checks | Time |", "|---|---|---|---|---|---|",
    ]
    for o in outcomes:
        ok = sum(c.passed for c in o.checks)
        lines.append("| {0} | {1} | {2} | {3} | {4}/{5} | {6}s |".format(
            o.file, o.what, o.verdict or ("rejected" if o.note.startswith("rejected") else "-"),
            o.score if o.sample_id else "-", ok, len(o.checks), o.seconds))
    lines += ["", "## Every check", ""]
    for o in outcomes:
        lines.append("### {0}".format(o.file))
        if o.note:
            lines.append("_{0}_".format(o.note))
        for c in o.checks:
            lines.append("- {0} {1}{2}".format("PASS" if c.passed else "**FAIL**", c.name,
                                               " - " + c.detail if c.detail else ""))
        lines.append("")
    report = out_dir / "{0}_{1}.md".format(prefix, stamp)
    report.write_text("\n".join(lines), encoding="utf-8")
    (out_dir / "{0}_{1}.json".format(prefix, stamp)).write_text(json.dumps(
        [{**o.__dict__, "checks": [c.__dict__ for c in o.checks]} for o in outcomes],
        indent=2, default=str), encoding="utf-8")
    return report


def main(argv=None, *, expected: dict | None = None, robustness=None, tool: str = "oletools",
         alarms: tuple = ALARMS, title: str = "Office documents",
         prefix: str = "office_acceptance", description: str | None = None) -> int:
    expected = EXPECTED if expected is None else expected
    robustness = robustness or _robustness
    parser = argparse.ArgumentParser(description=description or __doc__.split("\n\n")[1])
    parser.add_argument("archive", help="encrypted zip built by the corpus's build.py")
    parser.add_argument("--password", default="infected")
    parser.add_argument("--only", nargs="*", help="evaluate just these file names")
    args = parser.parse_args(argv)

    import logging

    logging.disable(logging.WARNING)
    from malsight.db.base import init_db
    from malsight.ingest.archive import extract_members

    init_db()
    members = {m.name.rsplit("/", 1)[-1]: m.data
               for m in extract_members(Path(args.archive).read_bytes(), args.password)}
    members.update(robustness(members))
    ordered = [(n, members[n]) for n in expected if n in members]
    if args.only:
        ordered = [m for m in ordered if m[0] in set(args.only)]

    outcomes = run_corpus(ordered, expected, tool, alarms)
    environment = "Docker" if Path("/.dockerenv").exists() else platform.platform()
    report = write_report(outcomes, environment, title, prefix)
    checks = [c for o in outcomes for c in o.checks]
    passed = sum(c.passed for c in checks)
    print("\n{0}/{1} checks passed ({2:.1f}%)  ->  {3}".format(
        passed, len(checks), 100.0 * passed / max(1, len(checks)), report))
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
