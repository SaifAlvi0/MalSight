"""
MalSight :: static-analysis acceptance test.

Submits every file of the static test corpus through MalSight's normal path
(ingest -> vault -> orchestrator -> tools -> correlation), then checks what
MalSight recorded against what each program is known to contain. The corpus
sources are in ``src/``; each file's header says what it does and why it is
inert. Expected results below are written from the source code, not from
MalSight's output.

The corpus is read from an encrypted zip, so the same command works inside
Docker and on a Windows host without loose executables on disk:

    python tests/static_corpus/evaluate.py inbox/static-testset.zip
    docker compose run --rm app python tests/static_corpus/evaluate.py /data/inbox/static-testset.zip

A Markdown scorecard and a JSON record are written to data/reports/.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

MALICIOUS = ("malicious", "suspicious")

# --------------------------------------------------------------------------
# Expected results, from the source code of each corpus program.
#   capa      every listed capa rule must be reported (alternatives with "|")
#   attack    every listed ATT&CK technique must be mapped (prefix match)
#   iocs      (type, substring) pairs that must be extracted as actionable
#   family    substring of the malware family MalSight should name
#   floss     minimum stack / decoded strings FLOSS must recover
#   packer    substring DIE must report
#   verdict   allowed verdicts
# --------------------------------------------------------------------------
EXPECTED = {
    "t_keylog.exe": dict(
        what="Keylogger: GetAsyncKeyState polling and a WH_KEYBOARD_LL hook",
        capa=["log keystrokes via polling", "log keystrokes via application hook"],
        attack=["T1056.001"], family="Keylogger", verdict=MALICIOUS),
    "t_inject.exe": dict(
        what="Process injection: VirtualAllocEx, WriteProcessMemory, CreateRemoteThread",
        # capa reports remote writes through "inject thread"; its "write process
        # memory" rule is a library rule (lib: true), hidden from capa's own report.
        capa=["inject thread", "spawn thread to RWX shellcode", "enumerate processes"],
        attack=["T1055"], family="injector", verdict=MALICIOUS),
    "t_persist.exe": dict(
        what="Persistence: Run key, Windows service, scheduled task, self-copy",
        capa=["persist via Run registry key", "create service", "schedule task via schtasks"],
        attack=["T1547.001", "T1543.003", "T1053.005"], verdict=MALICIOUS),
    "t_ransom.exe": dict(
        what="Ransomware-style: recursive file walk, AES encryption, shadow-copy deletion",
        capa=["encrypt data using AES via WinAPI|encrypt or decrypt via WinCrypt",
              "delete volume shadow copies", "enumerate files recursively"],
        attack=["T1490"], family="Ransomware",
        iocs=[("email", "recover@malsight-test.example")], verdict=("malicious",)),
    "t_net.exe": dict(
        what="Downloader / C2: WinINet beacon, URLDownloadToFile, raw TCP socket",
        capa=["download URL", "connect to URL", "connect TCP socket"],
        attack=["T1105"],
        iocs=[("url", "update.malsight-c2.example/gate.php"),
              ("domain", "update.malsight-c2.example"),
              ("user_agent", "MalSightTest")],
        verdict=MALICIOUS),
    "t_evasion.exe": dict(
        what="Anti-analysis: debugger checks, timing, CPUID, VM artefact strings",
        capa=["check for debugger via API", "reference anti-VM strings targeting VirtualBox"],
        attack=["T1497"], verdict=MALICIOUS),
    "t_strings.exe": dict(
        what="Obfuscated strings: stack-built command line, XOR-encoded URL/mutex/key",
        floss=dict(stack=2, decoded=3),
        iocs=[("domain", "decoded.malsight-c2.example"),
              ("mutex", "MalSightTestMutex")],
        verdict=MALICIOUS),
    "t_net_upx.exe": dict(
        what="The downloader packed with UPX",
        # "download URL" can only come from the payload: the stub has no such code.
        packer="UPX", capa=["packed with UPX", "download URL"],
        attack=["T1027.002", "T1105"], verdict=MALICIOUS),
    "t_net_variant.exe": dict(
        what="The downloader with 2 KiB appended (a modified copy)",
        capa=["download URL"], attack=["T1105"], verdict=MALICIOUS),
    "t_benign.exe": dict(
        what="Ordinary word-count utility (negative control)",
        verdict=("benign",), max_score=40),
    "k_notepad.exe": dict(
        what="Windows notepad.exe, signed by Microsoft (known-good reference)",
        verdict=("benign",), max_score=20),
    # Robustness: analysed or rejected, but never a crash or a stuck run.
    "r_truncated.exe": dict(what="PE cut off after 1 KiB", robust=True),
    "r_badsections.exe": dict(what="PE with its section table overwritten", robust=True),
    "r_text.exe": dict(what="Plain text with an .exe name", robust=True, reject=True),
    "r_empty.exe": dict(what="Zero-byte file", robust=True, reject=True),
    "r_mz_junk.exe": dict(what="'MZ' followed by junk", robust=True),
}

NATIVE = ("native", "library")


@dataclass
class Check:
    name: str
    passed: bool
    detail: str = ""


@dataclass
class Outcome:
    file: str
    what: str
    sample_id: str = ""
    verdict: str = ""
    score: float = 0.0
    family: str = ""
    seconds: float = 0.0
    note: str = ""
    checks: list = field(default_factory=list)

    def add(self, name: str, passed: bool, detail: str = "") -> None:
        self.checks.append(Check(name, bool(passed), detail))


# --------------------------------------------------------------------------
def submit(name: str, blob: bytes):
    """Ingest and analyse one file the way the CLI does. Returns (sample_id,
    run_id) or raises what MalSight raised."""
    from malsight.agent.runner import analyze_now
    from malsight.db.base import SessionLocal
    from malsight.ingest.pipeline import ingest_sample

    session = SessionLocal()
    try:
        result = ingest_sample(session, filename=name, data=blob,
                               submitted_by="acceptance", channel="cli")
        session.commit()
        sample_id = result.sample.sample_id
    finally:
        session.close()
    run = analyze_now(sample_id)
    return sample_id, run.run_id


def evaluate(name: str, spec: dict, sample_id: str, run_id: str, outcome: Outcome) -> None:
    from malsight.db import repository as repo
    from malsight.db.base import SessionLocal

    session = SessionLocal()
    try:
        run = repo.get_run_full(session, run_id)
        outcome.sample_id = sample_id
        outcome.verdict, outcome.score = run.verdict, round(run.threat_score, 1)
        outcome.family = run.malware_family or ""

        outcome.add("analysis completed", run.status == "completed" and not run.error,
                    run.error.splitlines()[0][:120] if run.error else run.status)
        if spec.get("robust"):
            return

        degraded = ["{0}={1}/{2}".format(t.tool_name, t.implementation, t.status)
                    for t in run.tool_executions
                    if t.implementation not in NATIVE or t.status != "completed"]
        outcome.add("all static tools ran natively", not degraded,
                    "; ".join(degraded) or "{0} tools".format(len(run.tool_executions)))

        capa_rules = {e.value for e in run.evidence if e.source_tool == "capa"}
        for wanted in spec.get("capa", []):
            options = wanted.split("|")
            outcome.add("capa: " + wanted, any(o in capa_rules for o in options))

        mapped = {m.full_id for m in run.attack_mappings}
        for technique in spec.get("attack", []):
            hit = sorted(t for t in mapped if t == technique or t.startswith(technique + "."))
            outcome.add("ATT&CK " + technique, bool(hit), ", ".join(hit))

        actionable = [(i.ioc_type, i.value) for i in run.iocs if not i.is_benign_known]
        for kind, needle in spec.get("iocs", []):
            hit = [v for t, v in actionable if t == kind and needle.lower() in v.lower()]
            outcome.add("IOC {0}: {1}".format(kind, needle), bool(hit), hit[0] if hit else "")

        if "floss" in spec:
            floss = next((t for t in run.tool_executions if t.tool_name == "floss"), None)
            summary = (floss.summary or {}) if floss else {}
            for kind, minimum in spec["floss"].items():
                got = int(summary.get("{0}_count".format(kind), 0))
                outcome.add("FLOSS {0} strings >= {1}".format(kind, minimum), got >= minimum,
                            "found {0}".format(got))

        if "packer" in spec:
            die = [e.value for e in run.evidence if e.source_tool == "die"]
            hit = [v for v in die if spec["packer"].lower() in (v or "").lower()]
            outcome.add("DIE packer " + spec["packer"], bool(hit), hit[0] if hit else "; ".join(die))

        if "family" in spec:
            outcome.add("family: " + spec["family"],
                        spec["family"].lower() in outcome.family.lower(), outcome.family or "none")

        outcome.add("verdict " + "/".join(spec["verdict"]), run.verdict in spec["verdict"],
                    "{0} ({1})".format(run.verdict, outcome.score))
        if "max_score" in spec:
            outcome.add("score < {0}".format(spec["max_score"]),
                        run.threat_score < spec["max_score"], str(outcome.score))
    finally:
        session.close()


def run_corpus(members: list) -> list:
    from malsight.core.exceptions import MalSightError

    outcomes = []
    for name, blob in members:
        spec = EXPECTED.get(name)
        if spec is None:
            continue
        outcome = Outcome(file=name, what=spec["what"])
        started = time.perf_counter()
        print("  ..  {0:<20} {1}".format(name, spec["what"]), flush=True)
        try:
            sample_id, run_id = submit(name, blob)
        except MalSightError as exc:
            # A clean, typed rejection: what the robustness inputs should get.
            outcome.note = "rejected: {0}".format(exc)
            outcome.add("handled cleanly (typed rejection)", True, type(exc).__name__)
            if not spec.get("reject"):
                outcome.add("analysed rather than rejected", False, str(exc)[:120])
        except Exception as exc:  # noqa: BLE001 - an unhandled error is the failure
            outcome.note = "crash: {0}".format(exc)
            outcome.add("handled cleanly (no crash)", False,
                        traceback.format_exc().splitlines()[-1][:160])
        else:
            if spec.get("reject"):
                outcome.add("rejected as unsupported", False, "it was analysed instead")
            evaluate(name, spec, sample_id, run_id, outcome)
        outcome.seconds = round(time.perf_counter() - started, 1)
        passed = sum(c.passed for c in outcome.checks)
        print("  {0}  {1:<20} {2}/{3} checks  {4} {5}  {6}s".format(
            "ok" if passed == len(outcome.checks) else "!!", name, passed, len(outcome.checks),
            outcome.verdict or "-", outcome.score if outcome.sample_id else "",
            outcome.seconds), flush=True)
        outcomes.append(outcome)
    return outcomes


# --------------------------------------------------------------------------
# Per-tool verification
#
# The agent runs Ghidra and similarity only when the first sweep leaves gaps,
# so the end-to-end run does not exercise every tool on every file. Here each
# tool is run directly, exactly as the orchestrator builds its context, on a
# file whose correct answer is known.
# --------------------------------------------------------------------------
def _run_tool(tool_name: str, name: str, submitted: dict):
    from malsight.db import repository as repo
    from malsight.db.base import SessionLocal
    from malsight.ingest.magic import identify
    from malsight.router import analysis_router
    from malsight.tools import base as tool_base
    from malsight.tools.pe_structure import parse_pe

    sample_id, blob = submitted[name]
    session = SessionLocal()
    try:
        sample = repo.get_sample(session, sample_id)
        identification = identify(blob, ".exe")
        ctx = tool_base.ToolContext(
            sample_id=sample_id, data=blob, identification=identification,
            variant=analysis_router.route(identification).variant,
            session=session, sample_pk=sample.id,
            hashes={"sha256": sample.sha256, "tlsh": sample.tlsh, "ssdeep": sample.ssdeep,
                    "tlsh_impl": sample.tlsh_impl, "ssdeep_impl": sample.ssdeep_impl})
        ctx.cache["pe_structure"] = parse_pe(blob)
        return tool_base.get_tool(tool_name).run(ctx)
    finally:
        session.close()


def _strings(result, key: str) -> list:
    for item in result.evidence:
        if item.get("key") == key:
            return [s.get("value", "") for s in (item.get("context") or {}).get("strings", [])]
    return []


def _yara_rules(result) -> set:
    summary = result.summary or {}
    return {m.get("rule") for m in (summary.get("matches") or []) +
            (summary.get("corroborating_matches") or [])}


def _imports(result) -> set:
    structure = (result.summary or {}).get("structure") or {}
    return {f for lib in structure.get("imports", []) for f in lib.get("functions", [])}


# (tool, file, what is checked, predicate on (result, submitted) -> (passed, detail))
TOOL_CHECKS = [
    ("reputation", "k_notepad.exe", "recognises Microsoft's notepad.exe as known-good",
     lambda r, s: (bool(r.summary.get("known_good")), str(r.summary.get("match") or "")[:80])),
    ("reputation", "t_inject.exe", "does not vouch for an unknown file",
     lambda r, s: (not r.summary.get("known_good") and not r.summary.get("publisher_match"), "")),
    ("die", "t_net_upx.exe", "names the UPX packer",
     lambda r, s: ("UPX" in json.dumps(r.summary), json.dumps(r.summary.get("detections"))[:120])),
    ("die", "k_notepad.exe", "names the Microsoft toolchain",
     lambda r, s: ("Microsoft" in json.dumps(r.summary) or "MSVC" in json.dumps(r.summary),
                   json.dumps(r.summary.get("detections"))[:120])),
    ("lief", "t_inject.exe", "reads the injection imports",
     lambda r, s: ({"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"} <= _imports(r),
                   "{0} imports".format(len(_imports(r))))),
    ("lief", "k_notepad.exe", "parses a 64-bit Microsoft binary",
     lambda r, s: (r.summary.get("structure", {}).get("bitness") == 64 and len(_imports(r)) > 50,
                   "{0} imports".format(len(_imports(r))))),
    ("pefile", "t_inject.exe", "agrees with LIEF and finds the checksum valid",
     lambda r, s: (not r.summary.get("cross_validation", {}).get("discrepancies")
                   and r.summary.get("consistency", {}).get("checksum_stored")
                   == r.summary.get("consistency", {}).get("checksum_computed"),
                   "{0} checks".format(r.summary.get("consistency", {}).get("checks_run")))),
    ("pefile", "r_badsections.exe", "flags the corrupted section table",
     lambda r, s: (bool(r.summary.get("consistency", {}).get("findings")
                        or r.summary.get("cross_validation", {}).get("discrepancies")
                        or r.summary.get("cross_validation", {}).get("warnings")),
                   "{0} findings".format(r.summary.get("consistency", {}).get("finding_count")))),
    ("yara", "t_ransom.exe", "fires the ransomware rules",
     lambda r, s: (any("Ransomware" in (x or "") for x in _yara_rules(r)), ", ".join(sorted(_yara_rules(r))))),
    ("yara", "t_persist.exe", "fires the Run-key persistence rule",
     lambda r, s: ("MalSight_Persistence_RunKey" in _yara_rules(r), ", ".join(sorted(_yara_rules(r))))),
    ("yara", "t_evasion.exe", "fires the anti-VM rule",
     lambda r, s: ("MalSight_AntiVM" in _yara_rules(r), ", ".join(sorted(_yara_rules(r))))),
    ("yara", "t_benign.exe", "stays silent on the harmless control",
     lambda r, s: (not (r.summary.get("matches") or []), ", ".join(sorted(_yara_rules(r))) or "no match")),
    ("floss", "t_strings.exe", "recovers the stack-built command line",
     lambda r, s: ("cmd.exe /c whoami /all" in _strings(r, "strings.stack_constructed"),
                   "; ".join(_strings(r, "strings.stack_constructed"))[:120])),
    ("floss", "t_strings.exe", "decodes the XOR-encoded URL, mutex and key",
     lambda r, s: ({"http://decoded.malsight-c2.example/beacon", "Global\\MalSightTestMutex",
                    "Software\\MalSightTest\\Config"} <= set(_strings(r, "strings.xor_encoded")),
                   "{0} decoded".format(len(_strings(r, "strings.xor_encoded"))))),
    ("capa", "t_keylog.exe", "finds both keylogging techniques",
     lambda r, s: ({"log keystrokes via polling", "log keystrokes via application hook"}
                   <= {c["name"] for c in r.summary.get("capabilities", [])}, "")),
    ("capa", "t_inject.exe", "finds thread injection",
     lambda r, s: ("inject thread" in {c["name"] for c in r.summary.get("capabilities", [])}, "")),
    ("similarity", "t_net_variant.exe", "ties the modified copy to the original downloader",
     lambda r, s: (s["t_net.exe"][0] in {m.get("matched_sample_id")
                                        for m in r.summary.get("matches", [])},
                   ", ".join("{0} {1} {2:.0f}".format(m.get("matched_filename"), m.get("method"),
                                                      m.get("score", 0))
                             for m in r.summary.get("matches", [])[:4]))),
    ("unpack", "t_net_upx.exe", "unpacks UPX statically and finds the downloader inside",
     lambda r, s: (bool(r.summary.get("unpacked")) and any(
         e.get("source_tool") == "capa" and e.get("value") == "download URL" for e in r.evidence),
                   "{0} -> {1} bytes".format(len(s["t_net_upx.exe"][1]),
                                             r.summary.get("payload_size")))),
    ("unpack", "t_net.exe", "leaves an unpacked file alone",
     lambda r, s: (r.summary.get("packed") is False and not r.evidence, "")),
    ("ghidra", "t_inject.exe", "recovers functions and the call graph",
     lambda r, s: (r.summary.get("metrics", {}).get("function_count", 0) >= 20
                   and r.summary.get("metrics", {}).get("call_edges", 0) >= 10,
                   "{0} functions, {1} call edges".format(
                       r.summary.get("metrics", {}).get("function_count"),
                       r.summary.get("metrics", {}).get("call_edges")))),
    ("ghidra", "k_notepad.exe", "analyses a real Microsoft program",
     lambda r, s: (r.summary.get("metrics", {}).get("function_count", 0) >= 100,
                   "{0} functions".format(r.summary.get("metrics", {}).get("function_count")))),
]


def run_tool_checks(outcomes: list, members: dict, *, partial: bool = False) -> list:
    submitted = {o.file: (o.sample_id, members[o.file]) for o in outcomes if o.sample_id}
    results = []
    for tool, name, what, predicate in TOOL_CHECKS:
        if partial and name not in members:
            continue                       # --only: not part of this run
        if partial and tool == "similarity" and "t_net.exe" not in members:
            continue
        outcome = Outcome(file="{0}: {1}".format(tool, name), what=what)
        started = time.perf_counter()
        if name not in submitted:
            outcome.add("file available", False, "{0} was not submitted".format(name))
        else:
            try:
                result = _run_tool(tool, name, submitted)
                outcome.add("runs natively", result.implementation in NATIVE
                            and result.status == "completed",
                            "{0}/{1}{2}".format(result.implementation, result.status,
                                                " " + result.error if result.error else ""))
                passed, detail = predicate(result, submitted)
                outcome.add(what, passed, detail)
            except Exception:  # noqa: BLE001
                outcome.add(what, False, traceback.format_exc().splitlines()[-1][:160])
        outcome.seconds = round(time.perf_counter() - started, 1)
        ok = all(c.passed for c in outcome.checks)
        print("  {0}  {1:<32} {2}  {3}s".format("ok" if ok else "!!", outcome.file, what,
                                                outcome.seconds), flush=True)
        results.append(outcome)
    return results


# --------------------------------------------------------------------------
def write_report(outcomes: list, environment: str) -> Path:
    from malsight.config import settings

    checks = [c for o in outcomes for c in o.checks]
    passed = sum(c.passed for c in checks)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    out_dir = settings.DATA_DIR / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)

    lines = [
        "# MalSight static analysis - acceptance scorecard",
        "",
        "Environment: {0}  |  {1}".format(environment, dt.datetime.now().isoformat(timespec="seconds")),
        "",
        "**{0} of {1} checks passed ({2:.1f}%)** across {3} files.".format(
            passed, len(checks), 100.0 * passed / max(1, len(checks)), len(outcomes)),
        "",
        "| File | Purpose | Verdict | Score | Family | Checks | Time |",
        "|---|---|---|---|---|---|---|",
    ]
    for o in outcomes:
        ok = sum(c.passed for c in o.checks)
        lines.append("| {0} | {1} | {2} | {3} | {4} | {5}/{6} | {7}s |".format(
            o.file, o.what, o.verdict or ("rejected" if o.note.startswith("rejected") else "-"),
            o.score if o.sample_id else "-", o.family or "-", ok, len(o.checks), o.seconds))
    lines += ["", "## Every check", ""]
    for o in outcomes:
        lines.append("### {0}".format(o.file))
        if o.note:
            lines.append("_{0}_".format(o.note))
        for c in o.checks:
            lines.append("- {0} {1}{2}".format("PASS" if c.passed else "**FAIL**", c.name,
                                               " - " + c.detail if c.detail else ""))
        lines.append("")

    report = out_dir / "static_acceptance_{0}.md".format(stamp)
    report.write_text("\n".join(lines), encoding="utf-8")
    (out_dir / "static_acceptance_{0}.json".format(stamp)).write_text(json.dumps(
        [{**o.__dict__, "checks": [c.__dict__ for c in o.checks]} for o in outcomes],
        indent=2, default=str), encoding="utf-8")
    return report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[1])
    parser.add_argument("archive", help="encrypted zip of the corpus (tests/static_corpus/build.sh)")
    parser.add_argument("--password", default="infected")
    parser.add_argument("--only", nargs="*", help="evaluate just these file names")
    args = parser.parse_args(argv)

    import logging
    import platform

    logging.disable(logging.WARNING)
    from malsight.db.base import init_db
    from malsight.ingest.archive import extract_members

    init_db()
    members = [(m.name.rsplit("/", 1)[-1], m.data)
               for m in extract_members(Path(args.archive).read_bytes(), args.password)]
    if args.only:
        members = [m for m in members if m[0] in set(args.only)]
    # The empty file cannot travel inside the zip as a meaningful member on
    # every zip tool, so it is always added here.
    if not args.only or "r_empty.exe" in args.only:
        members = [m for m in members if m[0] != "r_empty.exe"] + [("r_empty.exe", b"")]

    outcomes = run_corpus(members)
    print("\n  Per-tool verification", flush=True)
    outcomes += run_tool_checks(outcomes, dict(members), partial=bool(args.only))
    environment = "Docker" if Path("/.dockerenv").exists() else platform.platform()
    report = write_report(outcomes, environment)
    checks = [c for o in outcomes for c in o.checks]
    passed = sum(c.passed for c in checks)
    print("\n{0}/{1} checks passed ({2:.1f}%)  ->  {3}".format(
        passed, len(checks), 100.0 * passed / max(1, len(checks)), report))
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
