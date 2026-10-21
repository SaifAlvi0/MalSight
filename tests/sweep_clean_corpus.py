"""
MalSight :: clean-corpus false-positive sweep.

Runs the full static pipeline over a directory of binaries that are known
benign by construction - a stock ``C:\\Windows\\System32`` is signed Microsoft
code - and reports how many MalSight wrongly flags.

Why this matters more than any accuracy figure
----------------------------------------------
A detector's accuracy on malware is cheap to inflate: flag everything and
recall hits 100%. What makes a platform usable in a SOC is the opposite
number. An analyst who sees ``kernel32.dll`` reported as a process injector
stops trusting the tool, permanently, and no amount of true positives buys
that trust back.

This harness measures that directly, with no dataset to download and no
labelling required: every file here is benign, so **every non-benign verdict
is a false positive**.

Results go to CSV so the distribution can go straight into an evaluation
chapter, and every flagged file is listed with the evidence that drove it.

    python tests/sweep_clean_corpus.py                      # System32
    python tests/sweep_clean_corpus.py <dir> --limit 300
    python tests/sweep_clean_corpus.py <dir> --workers 1    # serial, for debugging
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
import traceback
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

DEFAULT_DIR = r"C:\Windows\System32"
MAX_BYTES = 64 * 1024 * 1024          # skip the handful of enormous resource DLLs

_STATE: dict = {}


def _init_worker() -> None:
    """One-time per-process setup.

    The classifier bundle is a 300-tree forest; loading it per sample would
    dominate the runtime. Each worker loads it once and reuses it.
    """
    import logging

    logging.disable(logging.CRITICAL)

    from malsight.ml.classifier import get_classifier
    from malsight.tools import base as tool_base

    tool_base.all_tools()              # force tool registration once
    classifier = get_classifier()
    classifier.ensure_ready()
    _STATE["classifier"] = classifier


def analyse_one(path_str: str) -> dict:
    """Full static pipeline for one file. Never raises."""
    path = Path(path_str)
    started = time.perf_counter()
    row = {
        "path": str(path), "name": path.name, "size": 0, "status": "ok",
        "verdict": "", "threat_score": 0.0, "severity": "", "family": "",
        "model_probability": 0.0, "supporting_weight": 0.0,
        "contradictory_weight": 0.0, "sufficiency": 0.0, "evidence": 0,
        "techniques": 0, "iocs": 0, "api_provider": False,
        "top_finding": "", "duration_ms": 0, "error": "",
    }

    try:
        data = path.read_bytes()
        row["size"] = len(data)

        from malsight.assessment.evaluator import assess
        from malsight.core.hashing import compute_hashset
        from malsight.features.engineering import FeatureInput, build_features
        from malsight.ingest.magic import identify
        from malsight.intel import correlation
        from malsight.router import analysis_router
        from malsight.tools import base as tool_base
        from malsight.tools.api_intel import capability_api_names
        from malsight.tools.pe_structure import parse_pe

        identification = identify(data, path.suffix)
        if not identification.is_pe:
            row["status"] = "not-pe"
            return row

        decision = analysis_router.route(identification)
        hashes = compute_hashset(data)
        pe = parse_pe(data)
        row["api_provider"] = bool(capability_api_names(pe)[1]["is_api_provider"])

        ctx = tool_base.ToolContext(
            sample_id="MS-2026-SWEEP", data=data, identification=identification,
            variant=decision.variant,
            hashes={"tlsh": hashes.tlsh, "ssdeep": hashes.ssdeep,
                    "tlsh_impl": hashes.tlsh_impl,
                    "ssdeep_impl": hashes.ssdeep_impl},
        )
        ctx.cache["pe_structure"] = pe

        evidence, summaries, implementations = [], {}, {}
        for name in ("die", "lief", "pefile", "yara", "floss", "capa", "ghidra"):
            result = tool_base.get_tool(name).run(ctx)
            evidence.extend(result.evidence)
            summaries[name] = result.summary
            implementations[name] = result.implementation

        harvest = ctx.cache.get("string_harvest")
        strings = harvest.values if harvest else []

        features = build_features(FeatureInput(
            size=len(data), entropy=hashes.entropy,
            chi_square=hashes.extra.get("chi_square", 0.0), pe=pe,
            tool_summaries=summaries, tool_implementations=implementations,
            evidence_items=evidence, string_values=strings,
        ))
        prediction = _STATE["classifier"].predict(features.values)
        assessment = assess(evidence, variant=decision.variant,
                            tools_run=set(summaries))
        correlated = correlation.correlate(
            evidence_items=evidence, string_values=strings, dynamic_events=[],
            classification=prediction, assessment=assessment,
            native_ratio=features.groups["_coverage"]["native_ratio"],
        )

        row.update({
            "verdict": correlated.verdict,
            "threat_score": round(correlated.threat_score, 2),
            "severity": correlated.severity,
            "family": correlated.malware_family or "",
            "model_probability": round(prediction.calibrated_probability, 4),
            "supporting_weight": round(assessment.supporting_weight, 2),
            "contradictory_weight": round(assessment.contradictory_weight, 2),
            "sufficiency": round(assessment.sufficiency_score, 4),
            "evidence": len(evidence),
            "techniques": len(correlated.attack_mappings),
            "iocs": correlated.ioc_summary.get("actionable", 0),
        })
        if assessment.top_supporting:
            top = assessment.top_supporting[0]
            row["top_finding"] = "{0} ({1:.1f}, {2})".format(
                top.get("key", ""), top.get("effective_weight", 0.0),
                top.get("source_tool", ""))
    except Exception as exc:  # noqa: BLE001 - one bad file must not stop a 4k sweep
        row["status"] = "error"
        row["error"] = "{0}: {1}".format(type(exc).__name__, exc)[:300]
        row["verdict"] = ""
        if os.environ.get("MALSIGHT_SWEEP_TRACE"):
            traceback.print_exc()

    row["duration_ms"] = int((time.perf_counter() - started) * 1000)
    return row


def collect_files(directory: Path, limit: int | None) -> list:
    files = []
    for pattern in ("*.dll", "*.exe", "*.sys", "*.cpl", "*.scr"):
        for path in sorted(directory.glob(pattern)):
            try:
                if path.is_file() and 0 < path.stat().st_size <= MAX_BYTES:
                    files.append(path)
            except OSError:
                continue
    if limit:
        files = files[:limit]
    return files


def summarise(rows: list, elapsed: float) -> dict:
    analysed = [r for r in rows if r["status"] == "ok"]
    flagged = [r for r in analysed if r["verdict"] in ("malicious", "suspicious")]
    unknown = [r for r in analysed if r["verdict"] == "unknown"]
    errors = [r for r in rows if r["status"] == "error"]
    skipped = [r for r in rows if r["status"] == "not-pe"]

    scores = sorted(r["threat_score"] for r in analysed)

    def pct(p: float) -> float:
        if not scores:
            return 0.0
        return round(scores[min(len(scores) - 1, int(len(scores) * p))], 2)

    durations = sorted(r["duration_ms"] for r in analysed)

    def dpct(p: float) -> int:
        if not durations:
            return 0
        return durations[min(len(durations) - 1, int(len(durations) * p))]

    return {
        "files_seen": len(rows),
        "analysed": len(analysed),
        "skipped_not_pe": len(skipped),
        "errors": len(errors),
        # Every file here is benign, so any non-benign verdict is an FP.
        "false_positives": len(flagged),
        "fp_rate": round(len(flagged) / len(analysed), 5) if analysed else 0.0,
        "malicious": sum(1 for r in flagged if r["verdict"] == "malicious"),
        "suspicious": sum(1 for r in flagged if r["verdict"] == "suspicious"),
        "unknown": len(unknown),
        "api_providers": sum(1 for r in analysed if r["api_provider"]),
        "score_p50": pct(0.50), "score_p90": pct(0.90),
        "score_p99": pct(0.99), "score_max": scores[-1] if scores else 0.0,
        "duration_p50_ms": dpct(0.50), "duration_p90_ms": dpct(0.90),
        "duration_max_ms": durations[-1] if durations else 0,
        "wall_clock_s": round(elapsed, 1),
        "throughput_per_s": round(len(analysed) / elapsed, 2) if elapsed else 0.0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", default=DEFAULT_DIR)
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--workers", type=int,
                        default=max(1, min(4, (os.cpu_count() or 2) - 1)))
    parser.add_argument("--out", default="data/evaluation")
    args = parser.parse_args()

    directory = Path(args.directory)
    if not directory.is_dir():
        print("Not a directory: {0}".format(directory))
        return 1

    files = collect_files(directory, args.limit)
    if not files:
        print("No PE candidates found under {0}".format(directory))
        return 1

    outdir = Path(args.out)
    outdir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%dT%H%M%S")
    csv_path = outdir / "clean_sweep_{0}.csv".format(stamp)
    json_path = outdir / "clean_sweep_{0}.json".format(stamp)

    print("MalSight clean-corpus false-positive sweep")
    print("  corpus  : {0}".format(directory))
    print("  files   : {0:,}".format(len(files)))
    print("  workers : {0}".format(args.workers))
    print("  output  : {0}".format(csv_path))
    print("  Every file here is benign by construction, so any non-benign")
    print("  verdict is a false positive.")
    print("-" * 78, flush=True)

    rows: list = []
    started = time.perf_counter()

    if args.workers <= 1:
        _init_worker()
        for index, path in enumerate(files, start=1):
            rows.append(analyse_one(str(path)))
            if index % 50 == 0 or index == len(files):
                _progress(index, len(files), rows, started)
    else:
        with ProcessPoolExecutor(max_workers=args.workers,
                                 initializer=_init_worker) as pool:
            futures = {pool.submit(analyse_one, str(p)): p for p in files}
            for index, future in enumerate(as_completed(futures), start=1):
                try:
                    rows.append(future.result())
                except Exception as exc:  # noqa: BLE001
                    rows.append({"path": str(futures[future]),
                                 "name": futures[future].name, "size": 0,
                                 "status": "error", "verdict": "",
                                 "threat_score": 0.0, "severity": "", "family": "",
                                 "model_probability": 0.0,
                                 "supporting_weight": 0.0,
                                 "contradictory_weight": 0.0, "sufficiency": 0.0,
                                 "evidence": 0, "techniques": 0, "iocs": 0,
                                 "api_provider": False, "top_finding": "",
                                 "duration_ms": 0,
                                 "error": "worker: {0}".format(exc)[:300]})
                if index % 50 == 0 or index == len(files):
                    _progress(index, len(files), rows, started)

    elapsed = time.perf_counter() - started
    summary = summarise(rows, elapsed)

    rows.sort(key=lambda r: r["threat_score"], reverse=True)
    with open(csv_path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    flagged = [r for r in rows if r["verdict"] in ("malicious", "suspicious")]
    json_path.write_text(json.dumps(
        {"summary": summary, "corpus": str(directory),
         "false_positives": flagged[:200],
         "errors": [r for r in rows if r["status"] == "error"][:100]},
        indent=2), encoding="utf-8")

    print("\n" + "=" * 78)
    print("RESULT")
    print("=" * 78)
    for key in ("analysed", "skipped_not_pe", "errors", "api_providers"):
        print("  {0:<22} {1:,}".format(key, summary[key]))
    print()
    print("  FALSE POSITIVES        {0:,}  ({1:.3%} of analysed)".format(
        summary["false_positives"], summary["fp_rate"]))
    print("    malicious            {0:,}".format(summary["malicious"]))
    print("    suspicious           {0:,}".format(summary["suspicious"]))
    print("    unknown              {0:,}".format(summary["unknown"]))
    print()
    print("  threat score  p50 {0}  p90 {1}  p99 {2}  max {3}".format(
        summary["score_p50"], summary["score_p90"],
        summary["score_p99"], summary["score_max"]))
    print("  per-sample ms p50 {0}  p90 {1}  max {2}".format(
        summary["duration_p50_ms"], summary["duration_p90_ms"],
        summary["duration_max_ms"]))
    print("  wall clock {0}s   throughput {1}/s".format(
        summary["wall_clock_s"], summary["throughput_per_s"]))

    if flagged:
        print("\n  WORST OFFENDERS")
        for row in flagged[:25]:
            print("    {0:<34} {1:<11} {2:>6}  {3}".format(
                row["name"][:34], row["verdict"], row["threat_score"],
                row["top_finding"][:60]))

    print("\n  csv  {0}".format(csv_path))
    print("  json {0}".format(json_path))
    return 0


def _progress(index: int, total: int, rows: list, started: float) -> None:
    done = [r for r in rows if r["status"] == "ok"]
    flagged = sum(1 for r in done if r["verdict"] in ("malicious", "suspicious"))
    rate = index / max(time.perf_counter() - started, 0.001)
    remaining = (total - index) / rate if rate else 0
    print("  {0:>5}/{1} ({2:4.1f}%)  flagged={3:<4} {4:.1f}/s  eta {5:.0f}m".format(
        index, total, 100.0 * index / total, flagged, rate, remaining / 60),
        flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
