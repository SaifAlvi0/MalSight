#!/usr/bin/env python3
"""
MalSight :: Agentic Malware Analysis Architecture - entry point.

    python main.py                       start the web dashboard + API
    python main.py serve --port 8080     start on a different port
    python main.py init-db               create the schema and exit
    python main.py init-db --drop        recreate the schema (destroys data)
    python main.py analyze <file>...     analyse files from the command line
    python main.py fixtures              generate the inert test fixtures
    python main.py train                 train the bootstrap model
    python main.py status                show tooling / model / config state
    python main.py report <run-id> --format pdf

  Behaviour monitoring (FIM + ransomware engine)
    python main.py sensor ~/Documents    watch folders, stream to the server
    python main.py monitor-lab ~/lab     create a lab of dummy documents
    python main.py ransim ~/lab          harmless ransomware simulator (--restore undoes it)
    python main.py benign ~/lab zip      benign workload, for false alarms
    python main.py monitor-eval          detection / false alarms / time to detect
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

# Make the package importable when run from a checkout.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from malsight.config import settings  # noqa: E402
from malsight.core.logging_conf import configure_logging, get_logger  # noqa: E402

log = get_logger("malsight.main")

BANNER = r"""
  __  __       _ ____  _       _     _
 |  \/  | __ _| / ___|(_) __ _| |__ | |_
 | |\/| |/ _` | \___ \| |/ _` | '_ \| __|
 | |  | | (_| | |___) | | (_| | | | | |_
 |_|  |_|\__,_|_|____/|_|\__, |_| |_|\__|
                         |___/
 {tagline}  v{version}
"""


# ==========================================================================
def cmd_serve(args) -> int:
    import uvicorn

    host = args.host or settings.HOST
    port = args.port or settings.PORT

    print(BANNER.format(tagline=settings.APP_TAGLINE, version=settings.VERSION))
    print("  Dashboard   http://{0}:{1}".format(host, port))
    print("  API docs    http://{0}:{1}/api/docs".format(host, port))
    print("  Database    {0}".format("SQLite" if settings.is_sqlite else "PostgreSQL"))
    print("  Quarantine  {0}".format(settings.QUARANTINE_DIR))
    print("  Defang      {0}".format(settings.DEFANG_METHOD))
    print()

    if settings.is_production and not settings.SECRET_KEY:
        log.warning("Running in production without MALSIGHT_SECRET_KEY set")

    uvicorn.run(
        "malsight.web.app:app",
        host=host, port=port, reload=args.reload,
        log_level="info" if not settings.DEBUG else "debug",
    )
    return 0


def cmd_init_db(args) -> int:
    from malsight.db.base import init_db

    if args.drop:
        answer = input("This DESTROYS all analysis data. Type 'yes' to continue: ")
        if answer.strip().lower() != "yes":
            print("Aborted.")
            return 1
    init_db(drop=args.drop)
    print("Schema ready at {0}".format(
        settings.DATABASE_URL if not settings.is_sqlite else settings.DATA_DIR / "malsight.db"))
    return 0


def cmd_analyze(args) -> int:
    from malsight.db.base import init_db
    from malsight.ingest.archive import DEFAULT_PASSWORD, extract_members, is_archive

    init_db()
    paths = []
    for pattern in args.paths:
        path = Path(pattern)
        paths.extend(sorted(path.parent.glob(path.name)) if "*" in pattern else [path])

    exit_code = 0
    for path in paths:
        if not path.is_file():
            print("  skip  {0}  (not a file)".format(path))
            exit_code = 1
            continue

        # Encrypted malware archives are opened in memory; members go straight
        # into the vault without ever being written out as executables.
        try:
            if is_archive(path.name):
                members = [(m.name, m.data) for m in extract_members(
                    path.read_bytes(), args.zip_password or DEFAULT_PASSWORD)]
                print("  zip   {0}: {1} member(s)".format(path.name, len(members)))
            else:
                members = [(path.name, path.read_bytes())]
        except Exception as exc:  # noqa: BLE001
            print("  FAIL  {0}: {1}".format(path.name, exc))
            exit_code = 1
            continue

        for name, blob in members:
            exit_code |= _analyze_one(args, name, blob)
    return exit_code


def _analyze_one(args, name: str, blob: bytes) -> int:
    from malsight.agent.runner import analyze_now
    from malsight.db.base import SessionLocal
    from malsight.ingest.pipeline import ingest_sample

    session = SessionLocal()
    try:
        result = ingest_sample(
            session, filename=name, data=blob,
            submitted_by="cli", channel="cli",
        )
        session.commit()
        sample_id = result.sample.sample_id
        duplicate = result.is_duplicate
        for warning in result.warnings:
            print("  note  {0}".format(warning))
    except Exception as exc:  # noqa: BLE001
        print("  FAIL  {0}: {1}".format(name, exc))
        return 1
    finally:
        session.close()

    if duplicate and not args.force:
        print("  dup   {0} -> {1} (use --force to re-analyse)".format(name, sample_id))
        return 0

    exit_code = 0
    run = analyze_now(sample_id, approved_by=args.approve)
    print("  {0}  {1:<26} {2:<10} score {3:>5.1f}  {4:<13} {5}".format(
        sample_id, name[:26], run.verdict, run.threat_score,
        run.severity, run.malware_family or ""))
    if run.error:
        print("        error: {0}".format(run.error.splitlines()[0][:150]))
        exit_code = 1

    if args.report:
        from malsight.reporting import service as report_service

        session = SessionLocal()
        try:
            report = report_service.generate(session, run.run_id, args.report,
                                             actor="cli")
            print("        report: {0}".format(report.path))
        finally:
            session.close()
    return exit_code


def cmd_fixtures(args) -> int:
    from tests.make_fixtures import main as make

    return make(args.outdir)


def cmd_train(args) -> int:
    from malsight.config import settings
    from malsight.ml.classifier import MalSightClassifier, sklearn_available

    if not sklearn_available():
        print("scikit-learn is not installed. Run: pip install -r requirements.txt")
        return 1

    # Bootstrap trains the full-schema model; a dataset adapter sets its
    # own subset schema when it trains.
    classifier = MalSightClassifier(settings.ML_MODEL_NAME, "v1")

    if args.dataset == "bootstrap":
        metrics = classifier.train_bootstrap(samples=args.samples)
        caveat = ("These figures describe how well the model learned the SYNTHETIC\n"
                  "archetypes, NOT real-world detection performance.")
    else:
        if not args.data_path:
            print("--data-path is required for --dataset {0}".format(args.dataset))
            print("Download EMBER from https://github.com/elastic/ember and point")
            print("--data-path at the extracted directory.")
            return 1
        try:
            metrics = classifier.train_from_dataset(
                args.dataset, args.data_path, limit=args.limit)
        except (FileNotFoundError, ValueError) as exc:
            print("Failed: {0}".format(exc))
            return 1
        caveat = (
            "Trained on the corpus at --data-path. These figures are only as\n"
            "meaningful as that data: against the real EMBER corpus they are a\n"
            "result worth reporting; against the format fixture in\n"
            "tests/make_ember_fixture.py they describe the fixture generator.\n"
            "\nSet MALSIGHT_ML_TRAINED_SCHEMA={0} to use this model in preference\n"
            "to the bootstrap one.".format(classifier.trained_schema))

    print("Trained {0} ({1})  schema {2}".format(
        classifier.model_name, metrics["backend"], classifier.trained_schema))
    for key in ("accuracy", "precision", "recall", "f1", "roc_auc", "brier"):
        if key in metrics:
            print("  {0:<10} {1}".format(key, metrics[key]))
    if metrics.get("labelled"):
        print("  {0:<10} {1:,} ({2:,} malicious / {3:,} benign)".format(
            "samples", metrics["labelled"], metrics["malicious"], metrics["benign"]))
    print("\nModel     {0}".format(classifier.model_path))
    print("Card      {0}".format(classifier.card_path))
    print("\n" + caveat)
    return 0


def cmd_vm_check(args) -> int:
    from malsight.config import settings
    from malsight.dynamic.vmware import host_vmnet_adapters, inspect_vmx

    vmx = args.vmx or settings.VMWARE_VMX_PATH
    if not vmx:
        print("Pass --vmx or set MALSIGHT_VMX_PATH.")
        return 1
    report = inspect_vmx(vmx, host_adapters=host_vmnet_adapters())
    print("VM        {0}".format(vmx))
    for adapter in report.adapters:
        print("adapter   {adapter}: {type} {vnet}".format(**adapter))
    print("verdict   {0}".format("SAFE TO DETONATE IN" if report.ok
                                 else "NOT ISOLATED - detonation will be refused"))
    for problem in report.problems:
        print("  problem  {0}".format(problem))
    for warning in report.warnings:
        print("  warning  {0}".format(warning))
    return 0 if report.ok else 2


def cmd_vm_harden(args) -> int:
    import datetime as dt
    import shutil

    from malsight.dynamic.vmware import plan_hardening

    vmx = Path(args.vmx)
    new_text, changes = plan_hardening(vmx)
    if not changes:
        print("Nothing to change - the .vmx already passes the isolation preflight.")
        return 0
    print("Planned changes to {0}:".format(vmx))
    for change in changes:
        print("  - {0}".format(change))
    if not args.apply:
        print("\nNothing was written. Power the VM off, then re-run with --apply.")
        return 0
    if (vmx.with_suffix(".vmx.lck")).exists() or any(vmx.parent.glob("*.vmx.lck")):
        print("The VM appears to be running (lock folder present). Power it off first.")
        return 1
    backup = vmx.with_name("{0}.malsight-backup-{1}".format(
        vmx.name, dt.datetime.now().strftime("%Y%m%d-%H%M%S")))
    shutil.copy2(vmx, backup)
    vmx.write_text(new_text, encoding="utf-8")
    print("\nApplied. Backup of the original: {0}".format(backup))
    return 0


def cmd_reputation_build(args) -> int:
    import os
    import platform

    from malsight.intel.reputation import (
        DEFAULT_SIGNERS,
        build_known_good,
        build_publishers,
        reputation_dir,
    )

    if os.name != "nt":
        print("reputation-build verifies signatures with Windows' own verifier and must")
        print("run on the Windows host. Copy the resulting .tsv into rules/reputation/;")
        print("the Docker container reads that folder read-only.")
        return 1
    if args.publishers:
        directory = args.dir if args.dir != r"C:\Windows\System32" else r"C:\Program Files"
        output = Path(args.output) if args.output else \
            reputation_dir() / "publishers-{0}.tsv".format(platform.node().lower() or "host")
        print("Validating publisher signatures under {0} (this can take a while) ...".format(
            directory))
        outcome = build_publishers(directory, output, recurse=True)
        print("  trusted publisher certificates : {0}".format(outcome["publishers"]))
        print("  signed files examined          : {0}".format(outcome["files"]))
        print("  list                           : {0}".format(outcome["output"]))
        return 0
    output = Path(args.output) if args.output else \
        reputation_dir() / "windows-{0}.tsv".format(platform.node().lower() or "host")
    signers = tuple(args.signer) if args.signer else DEFAULT_SIGNERS
    print("Verifying signatures under {0} (this takes a few minutes) ...".format(args.dir))
    outcome = build_known_good(args.dir, output, recurse=args.recurse, signers=signers)
    print("  known-good entries         : {0} ({1} new since the last build)".format(
        outcome["written"], outcome["added"]))
    print("  valid but other signer     : {0} (not included)".format(outcome["rejected_signer"]))
    print("  list                       : {0}".format(outcome["output"]))
    return 0


def cmd_datasets(args) -> int:
    from malsight.ml.datasets import ADAPTERS, available

    print("Available training datasets:\n")
    for name in available():
        meta = ADAPTERS[name].describe()
        print("  {0}".format(name))
        print("    source   : {0}".format(meta["url"]))
        print("    schema   : {0}  ({1} of {2} v1 features)".format(
            meta["schema_version"], meta["feature_count"],
            meta["feature_count"] + meta["missing_count"]))
        print("    excluded : {0} tool-derived features with no equivalent".format(
            meta["missing_count"]))
        print("    {0}\n".format(meta["note"]))
    print("Usage:")
    print("  python main.py train --dataset ember --data-path <dir> [--limit N]")
    return 0


def cmd_status(args) -> int:
    from malsight.core.exec_guard import tool_inventory
    from malsight.db.base import healthcheck
    from malsight.dynamic.sandbox import backend_status
    from malsight.ml.classifier import get_classifier, sklearn_available
    from malsight.reporting.renderers import available_formats
    from malsight.tools.base import tool_catalog

    print(BANNER.format(tagline=settings.APP_TAGLINE, version=settings.VERSION))

    print("CONFIGURATION")
    for key, value in settings.describe().items():
        print("  {0:<26} {1}".format(key, value))

    print("\nDATABASE")
    for key, value in healthcheck().items():
        print("  {0:<26} {1}".format(key, value))

    print("\nSTATIC TOOLS")
    for tool in tool_catalog():
        marker = "native " if tool["implementation"] in ("native", "library") else "fallback"
        print("  {0:<14} {1:<9} {2}".format(tool["name"], marker, tool["description"][:56]))

    print("\nNATIVE BINARIES AND LIBRARIES")
    for entry in tool_inventory():
        state = entry["path"] if entry["available"] else entry["reason"]
        label = ("library" if entry.get("source") == "library"
                 else "found" if entry["available"] else "absent")
        print("  {0:<18} {1:<9} {2}".format(entry["name"], label, str(state)[:70]))

    print("\nDYNAMIC BACKENDS")
    for backend in backend_status():
        print("  {0:<12} {1:<14} {2}".format(
            backend["name"] + ("*" if backend["active"] else ""),
            "ready" if backend["available"] else "unconfigured",
            backend["reason"] or ("never executes the sample" if backend["simulated"]
                                  else "executes the sample")))

    from malsight.intel.reputation import store as reputation_store

    rep = reputation_store.describe()
    print("\nREPUTATION")
    print("  known-good hashes          {0}".format(rep["entries"]))
    print("  lists                      {0}".format(", ".join(rep["lists"]) or
                                                     "none - run: python main.py reputation-build"))

    print("\nMACHINE LEARNING")
    classifier = get_classifier()
    print("  {0:<26} {1}".format("scikit-learn", sklearn_available()))
    print("  {0:<26} {1}".format("model trained", classifier.is_trained()))
    card = classifier.model_card()
    if card.get("metrics"):
        print("  {0:<26} {1}".format("training source", card.get("training_source")))
        for key in ("accuracy", "f1", "roc_auc", "brier"):
            print("  {0:<26} {1}".format(key, card["metrics"].get(key)))

    print("\nREPORTING")
    print("  {0:<26} {1}".format("formats", ", ".join(available_formats())))
    return 0


def cmd_wazuh_export(args) -> int:
    from sqlalchemy import select

    from malsight.db.base import SessionLocal
    from malsight.db.models import AnalysisRun
    from malsight.integrations import wazuh

    if args.test:
        written = wazuh.write([wazuh._event(
            "verdict", None, file="wazuh-connection-test.exe", verdict="suspicious", severity="low",
            threat_score=0, summary="Connection test, not a real sample")])
    else:
        written = 0
        with SessionLocal() as session:
            for run_id in session.scalars(select(AnalysisRun.run_id).order_by(AnalysisRun.id)):
                written += wazuh.write(wazuh.run_events(session, run_id))
    print("{0} event(s) written to {1}".format(written, settings.WAZUH_LOG))
    if not settings.WAZUH_EXPORT:
        print("New analyses are not exported yet: set MALSIGHT_WAZUH_EXPORT=1 in .env and restart.")
    return 0


def cmd_report(args) -> int:
    from malsight.db.base import SessionLocal
    from malsight.reporting import service as report_service

    session = SessionLocal()
    try:
        report = report_service.generate(session, args.run_id, args.format, actor="cli")
        print("{0}  {1:,} bytes".format(report.path, report.size))
        return 0
    except Exception as exc:  # noqa: BLE001
        print("Failed: {0}".format(exc))
        return 1
    finally:
        session.close()


def cmd_reclassify(args) -> int:
    """Re-run the classification engine on stored runs from their saved
    evidence. Re-runs no tool and opens no sample; the verdict is unchanged."""
    from sqlalchemy import select

    from malsight.db import repository as repo
    from malsight.db.base import SessionLocal, init_db
    from malsight.db.models import AnalysisRun
    from malsight.intel.classifier import classify

    init_db()                       # adds the malware_classifications table if missing
    session = SessionLocal()
    try:
        query = select(AnalysisRun).where(AnalysisRun.status == "completed")
        if args.run_id:
            query = query.where(AnalysisRun.run_id.in_(args.run_id))
        runs = session.scalars(query.order_by(AnalysisRun.id)).all()
        changed = 0
        for run in runs:
            prediction = run.classifications[0] if run.classifications else None
            result = classify(run.evidence, verdict=run.verdict, classification=prediction,
                              sha256=run.sample.sha256, file_type=run.sample.file_format).to_dict()
            label = result["display_label"]
            if label != run.malware_family:
                changed += 1
                print("{0}  {1!r:40} -> {2!r}".format(run.run_id, run.malware_family, label))
            if not args.dry_run:
                repo.save_malware_classification(session, run, result)
                run.malware_family = label
        if args.dry_run:
            session.rollback()
        else:
            session.commit()
        print("{0} run(s) classified, {1} label(s) changed{2}".format(
            len(runs), changed, " (dry run: nothing saved)" if args.dry_run else ""))
        return 0
    finally:
        session.close()


# ==========================================================================
# Behaviour monitoring (FIM + ransomware engine)
# ==========================================================================
def cmd_sensor(args) -> int:
    import os
    import signal
    import time as _time

    from malsight.monitor.fim import BaselineError, BaselineTampered
    from malsight.monitor.sensor import HttpSink, Sensor, sensor_key

    token = os.environ.get("MALSIGHT_SENSOR_TOKEN") or settings.SENSOR_TOKEN
    if not token:
        print("MALSIGHT_SENSOR_TOKEN is not set (it must match the server's).")
        return 2
    sink = HttpSink(args.server, token)
    try:
        sensor = Sensor(args.paths, sink, key=sensor_key(token),
                        state_dir=Path(args.state_dir) if args.state_dir else None,
                        decoys=0 if args.no_decoys else 2, rescan_seconds=args.rescan,
                        web_roots=tuple(args.web_root or ()), handoff=not args.no_handoff)
        sensor.prepare(rebaseline=args.rebaseline)
    except BaselineTampered as exc:
        print("BASELINE TAMPERED: {0}".format(exc))
        print("The signed baseline was modified. Investigate, then rebuild it deliberately "
              "with --rebaseline (the server will record the replacement).")
        return 3
    except BaselineError as exc:
        print("Baseline error: {0}".format(exc))
        return 2
    try:
        sensor.start()
    except RuntimeError as exc:
        print(exc)
        return 2
    print("Sensor {0} watching {1} -> {2}  (Ctrl+C to stop)".format(
        sensor.sensor_id, ", ".join(str(r) for r in sensor.roots), args.server))
    stop = {"now": False}
    signal.signal(signal.SIGTERM, lambda *_: stop.update(now=True))
    try:
        while not stop["now"]:
            _time.sleep(1)
    except KeyboardInterrupt:
        pass
    sensor.stop()
    print("Sensor stopped: {0}".format(sensor.stats))
    return 0


def cmd_monitor_lab(args) -> int:
    from malsight.monitor import simulator

    try:
        info = simulator.create_lab(Path(args.path), files=args.files)
    except simulator.LabError as exc:
        print(exc)
        return 2
    print("Lab ready: {0} ({1} files in {2})".format(info["lab"], info["files"],
                                                     ", ".join(info["folders"])))
    return 0


def cmd_ransim(args) -> int:
    from malsight.monitor import simulator

    try:
        if args.restore:
            simulator.restore(Path(args.path))
        else:
            simulator.ransim(Path(args.path), rate=args.rate, mode=args.mode,
                             extension="" if args.no_rename else args.extension,
                             notes=not args.no_notes, inhibit=args.inhibit, payload=args.payload,
                             skip_decoys=args.skip_decoys, limit=args.limit)
    except simulator.LabError as exc:
        print(exc)
        return 2
    return 0


def cmd_benign(args) -> int:
    from malsight.monitor import simulator

    try:
        simulator.benign(Path(args.path), args.workload, rate=args.rate)
    except simulator.LabError as exc:
        print(exc)
        return 2
    return 0


def cmd_monitor_eval(args) -> int:
    from malsight.monitor.evaluate import evaluate

    report = evaluate(repeats=args.repeats, files=args.files, only=args.only or "",
                      out_dir=Path(args.out) if args.out else settings.REPORT_DIR)
    s = report["summary"]
    print()
    print("Detection   MalSight {0[hits]}/{0[runs]}   entropy-only {1[hits]}/{1[runs]}".format(
        s["detection_rate"], s["entropy_only_detection_rate"]))
    print("False alarm MalSight {0[hits]}/{0[runs]}   entropy-only {1[hits]}/{1[runs]}".format(
        s["false_alarm_rate"], s["entropy_only_false_alarm_rate"]))
    for path in report.get("files", []):
        print("Written:", path)
    return 0


# ==========================================================================
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="malsight",
        description="{0} - {1}".format(settings.APP_NAME, settings.APP_TAGLINE),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    sub = parser.add_subparsers(dest="command")

    serve = sub.add_parser("serve", help="start the web dashboard and API")
    serve.add_argument("--host", default=None)
    serve.add_argument("--port", type=int, default=None)
    serve.add_argument("--reload", action="store_true", help="auto-reload on edits")
    serve.set_defaults(func=cmd_serve)

    initdb = sub.add_parser("init-db", help="create the database schema")
    initdb.add_argument("--drop", action="store_true", help="drop existing tables first")
    initdb.set_defaults(func=cmd_init_db)

    analyze = sub.add_parser("analyze", help="analyse one or more files")
    analyze.add_argument("paths", nargs="+")
    analyze.add_argument("--report", choices=["json", "html", "pdf"], default=None)
    analyze.add_argument("--force", action="store_true", help="re-analyse duplicates")
    analyze.add_argument("--zip-password", default=None,
                         help="password for .zip sample archives (default: infected)")
    analyze.add_argument("--approve", default=None,
                         help="approval note permitting live detonation")
    analyze.set_defaults(func=cmd_analyze)

    fixtures = sub.add_parser("fixtures", help="generate the inert test fixtures")
    fixtures.add_argument("outdir", nargs="?", default="samples")
    fixtures.set_defaults(func=cmd_fixtures)

    train = sub.add_parser("train", help="train the classifier")
    train.add_argument("--dataset", default="bootstrap",
                       help="bootstrap (synthetic) or a real corpus, e.g. ember")
    train.add_argument("--data-path", default=None,
                       help="directory holding the dataset's feature files")
    train.add_argument("--limit", type=int, default=None,
                       help="cap the number of records read")
    train.add_argument("--samples", type=int, default=3000,
                       help="synthetic corpus size (bootstrap only)")
    train.set_defaults(func=cmd_train)

    datasets = sub.add_parser("datasets", help="list available training datasets")
    datasets.set_defaults(func=cmd_datasets)

    status = sub.add_parser("status", help="show tooling and model state")
    status.set_defaults(func=cmd_status)

    vmcheck = sub.add_parser("vm-check",
                             help="read-only: is this VMware VM isolated enough to detonate in?")
    vmcheck.add_argument("--vmx", default=None, help="default: MALSIGHT_VMX_PATH")
    vmcheck.set_defaults(func=cmd_vm_check)

    vmharden = sub.add_parser("vm-harden",
                              help="show (or with --apply, make) the .vmx edits that isolate a VM")
    vmharden.add_argument("--vmx", required=True)
    vmharden.add_argument("--apply", action="store_true",
                          help="back up the .vmx and write the changes (VM must be off)")
    vmharden.set_defaults(func=cmd_vm_harden)

    rep = sub.add_parser(
        "reputation-build",
        help="Windows only: verify signatures in a folder and write a known-good list")
    rep.add_argument("--dir", default=r"C:\Windows\System32")
    rep.add_argument("--recurse", action="store_true")
    rep.add_argument("--output", default=None,
                     help="default: rules/reputation/windows-<host>.tsv")
    rep.add_argument("--signer", action="append", default=None,
                     help="allowed signer CN (repeatable); default: Microsoft")
    rep.add_argument("--publishers", action="store_true",
                     help="instead record trusted publisher certificates "
                          "(default dir: Program Files, recursive)")
    rep.set_defaults(func=cmd_reputation_build)

    report = sub.add_parser("report", help="render a report for a run")
    report.add_argument("run_id")
    report.add_argument("--format", choices=["json", "html", "pdf"], default="html")
    report.set_defaults(func=cmd_report)

    recl = sub.add_parser("reclassify", help="re-run the malware category/family engine on stored runs")
    recl.add_argument("run_id", nargs="*", help="run ids (default: every completed run)")
    recl.add_argument("--dry-run", action="store_true", help="show the changes without saving")
    recl.set_defaults(func=cmd_reclassify)

    wazuh = sub.add_parser("wazuh-export", help="write stored verdicts and detections for a Wazuh agent")
    wazuh.add_argument("--test", action="store_true", help="write one test event only")
    wazuh.set_defaults(func=cmd_wazuh_export)

    sensor = sub.add_parser("sensor", help="watch folders (FIM + ransomware) and stream to a MalSight server")
    sensor.add_argument("paths", nargs="+", help="folders to watch")
    sensor.add_argument("--server", default=os.environ.get("MALSIGHT_MONITOR_SERVER", "http://127.0.0.1:8000"))
    sensor.add_argument("--rebaseline", action="store_true",
                        help="rebuild and re-sign the baseline (the server records it)")
    sensor.add_argument("--no-decoys", action="store_true", help="do not plant decoy files")
    sensor.add_argument("--no-handoff", action="store_true",
                        help="do not upload dropped programs / scripts for analysis")
    sensor.add_argument("--rescan", type=float, default=300.0, help="full rescan interval, seconds")
    sensor.add_argument("--web-root", action="append", help="a folder served by a web server (T1505.003)")
    sensor.add_argument("--state-dir", default=None, help="where the signed baseline is kept")
    sensor.set_defaults(func=cmd_sensor)

    lab = sub.add_parser("monitor-lab", help="create a lab folder of realistic dummy documents")
    lab.add_argument("path")
    lab.add_argument("--files", type=int, default=120)
    lab.set_defaults(func=cmd_monitor_lab)

    ransim = sub.add_parser("ransim", help="HARMLESS ransomware simulator (lab folders only, reversible)")
    ransim.add_argument("path")
    ransim.add_argument("--restore", action="store_true", help="decrypt and undo a previous run")
    ransim.add_argument("--rate", type=float, default=20.0, help="files per second (0 = as fast as possible)")
    ransim.add_argument("--mode", choices=["full", "partial", "intermittent"], default="full")
    ransim.add_argument("--extension", default=".locked")
    ransim.add_argument("--no-rename", action="store_true", help="encrypt in place")
    ransim.add_argument("--no-notes", action="store_true")
    ransim.add_argument("--inhibit", action="store_true",
                        help="write (never run) a script with shadow-copy deletion commands")
    ransim.add_argument("--payload", action="store_true",
                        help="drop the inert samples/ransomware_sim.exe into the lab")
    ransim.add_argument("--skip-decoys", action="store_true")
    ransim.add_argument("--limit", type=int, default=0)
    ransim.set_defaults(func=cmd_ransim)

    benign = sub.add_parser("benign", help="benign workload in a lab (false-alarm testing)")
    benign.add_argument("path")
    benign.add_argument("workload", help="zip, gzip, office, photos, rename, delete, backup, install, cleanup")
    benign.add_argument("--rate", type=float, default=50.0)
    benign.set_defaults(func=cmd_benign)

    meval = sub.add_parser("monitor-eval", help="measure the ransomware engine (detection, false alarms, time to detect)")
    meval.add_argument("--repeats", type=int, default=3)
    meval.add_argument("--files", type=int, default=120)
    meval.add_argument("--only", default=None, help="run scenarios whose name contains this")
    meval.add_argument("--out", default=None, help="default: data/reports")
    meval.set_defaults(func=cmd_monitor_eval)

    return parser


def main(argv=None) -> int:
    configure_logging()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        # Bare `python main.py` starts the dashboard, which is what a demo wants.
        args = parser.parse_args(["serve"])
    return args.func(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nInterrupted.")
        sys.exit(130)
