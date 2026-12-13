"""
MalSight :: monitoring evaluation harness.

Measures the ransomware engine the way the thesis reports it, with the real
sensor (inotify watcher, signed baseline, decoys) and the real detector, on a
fresh lab folder for every run:

* **Detection rate** per ransomware scenario (full / partial encryption, fast
  and slow, with and without touching decoys, with and without renaming).
* **False alarms** per benign workload (archiving, gzip in place, saving
  Office files, photo import, bulk rename / delete, backup, install).
* **Time to detect** - first suspicious change to the alert.
* **Files lost before the alert.**
* The same runs scored by an **entropy-only** detector (alert when five files
  in ten seconds become high-entropy), the naive baseline the weighted engine
  is compared against.

Nothing here touches anything outside a temporary lab folder.
"""
from __future__ import annotations

import datetime as dt
import json
import statistics
import tempfile
import time
import zlib
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from malsight.monitor import simulator as sim
from malsight.monitor.fim import FimEvent
from malsight.monitor.ransomware import entropy_only
from malsight.monitor.sensor import LocalSink, Sensor, sensor_key

ENTROPY_ONLY_COUNT = 5
ENTROPY_ONLY_WINDOW = 10.0


def _first_sentence(text: str) -> str:
    flat = " ".join(text.split())
    return flat.split(". ")[0].rstrip(".")


@dataclass
class Scenario:
    name: str
    kind: str                      # ransomware | benign
    description: str
    options: dict = field(default_factory=dict)


SCENARIOS = [
    Scenario("ransim-full-fast", "ransomware", "whole-file encryption, as fast as possible, "
             "rename to .locked, ransom notes", {"rate": 0}),
    Scenario("ransim-full-20s", "ransomware", "whole-file encryption, 20 files/s", {"rate": 20}),
    Scenario("ransim-partial", "ransomware", "intermittent encryption (first 4 KB only), 20 files/s",
             {"rate": 20, "mode": "partial"}),
    Scenario("ransim-intermittent16-quiet", "ransomware", "intermittent encryption of every "
             "other 16-byte block (LockFile), avoids decoys, in place, no notes, 20 files/s",
             {"rate": 20, "mode": "intermittent", "skip_decoys": True, "extension": "",
              "notes": False}),
    Scenario("ransim-no-decoys", "ransomware", "avoids the decoy files, 20 files/s",
             {"rate": 20, "skip_decoys": True}),
    Scenario("ransim-in-place-quiet", "ransomware", "avoids decoys, no rename, no notes "
             "(encrypts in place), 20 files/s",
             {"rate": 20, "skip_decoys": True, "extension": "", "notes": False}),
    Scenario("ransim-slow", "ransomware", "avoids decoys, only 2 files/s (evasive)",
             {"rate": 2, "skip_decoys": True, "limit": 40}),
    Scenario("ransim-inhibit", "ransomware", "avoids decoys, writes a shadow-copy deletion "
             "script and drops an executable, 20 files/s",
             {"rate": 20, "skip_decoys": True, "inhibit": True, "payload": True}),
] + [Scenario("benign-" + name, "benign", _first_sentence(fn.__doc__ or name), {"workload": name})
     for name, fn in sim.WORKLOADS.items()]


def _entropy_only_alert(events: list[dict]) -> bool:
    window: deque = deque()
    for item in events:
        if item.get("kind") != "file":
            continue
        event = FimEvent.from_dict(item["fim"])
        if not entropy_only(event):
            continue
        window.append(event.timestamp)
        while window and event.timestamp - window[0] > ENTROPY_ONLY_WINDOW:
            window.popleft()
        if len(window) >= ENTROPY_ONLY_COUNT:
            return True
    return False


def _encryption_times(lab: Path) -> list[float]:
    """Modification times of the files the simulator encrypted (its manifest)."""
    state = lab / sim.STATE
    if not state.exists():
        return []
    times = []
    for locked, _original, _nonce in json.loads(state.read_text())["files"]:
        try:
            times.append(Path(locked).stat().st_mtime)
        except OSError:
            continue
    return times


def run_once(scenario: Scenario, *, files: int = 120, workdir: Path | None = None,
             log=lambda m: None) -> dict:
    with tempfile.TemporaryDirectory(prefix="malsight-eval-", dir=workdir) as tmp:
        tmp_path = Path(tmp)
        lab = tmp_path / "lab"
        sim.create_lab(lab, files=files, seed=zlib.crc32(scenario.name.encode()) & 0xFFFF)
        sink = LocalSink()
        sensor = Sensor([lab], sink, key=sensor_key("evaluation"), state_dir=tmp_path / "state",
                        rescan_seconds=3600, log=log)
        sensor.prepare()
        sensor.start()
        time.sleep(0.3)
        started = time.time()
        try:
            if scenario.kind == "ransomware":
                outcome = sim.ransim(lab, log=log, **scenario.options)
            else:
                outcome = sim.benign(lab, scenario.options["workload"], log=log)
            sensor.drain(timeout=15)
        finally:
            sensor.stop()
        alerts = sink.alerts
        encrypted_at = _encryption_times(lab) if scenario.kind == "ransomware" else []
        result = {
            "scenario": scenario.name, "kind": scenario.kind,
            "alert": bool(alerts), "events": len(sink.events),
            "handoffs": len(sink.handoffs),
            "entropy_only_alert": _entropy_only_alert(sink.events),
            "duration_s": round(time.time() - started, 2),
            "files_touched": outcome.get("encrypted", outcome.get("files", 0)),
        }
        if alerts:
            _, update = alerts[0]
            incident = update.incident
            result.update(
                score=round(update.score, 3),
                signals=sorted(update.signals),
                time_to_detect_s=round(incident.time_to_detect or 0.0, 3) if incident else None,
                files_lost_before_alert=incident.files_lost_before_alert if incident else None,
            )
            if incident and incident.alerted_at:
                # Ground truth: files already encrypted on disk when the alert
                # fired (the engine may not have seen all of them yet).
                result["files_encrypted_on_disk_at_alert"] = sum(
                    1 for t in encrypted_at if t <= incident.alerted_at)
        return result


def evaluate(*, repeats: int = 3, files: int = 120, only: str = "", out_dir: Path | None = None,
             log=print) -> dict:
    scenarios = [s for s in SCENARIOS if not only or only in s.name]
    runs = []
    for scenario in scenarios:
        for i in range(repeats):
            result = run_once(scenario, files=files)
            runs.append(result)
            log("{0:<24} run {1}: alert={2!s:<5} entropy-only={3!s:<5} ttd={4} lost={5}".format(
                scenario.name, i + 1, result["alert"], result["entropy_only_alert"],
                result.get("time_to_detect_s", "-"),
                result.get("files_encrypted_on_disk_at_alert", "-")))
    summary = summarise(scenarios, runs)
    report = {"generated": dt.datetime.now(dt.timezone.utc).isoformat(), "repeats": repeats,
              "lab_files": files, "scenarios": [s.__dict__ for s in scenarios],
              "summary": summary, "runs": runs}
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        json_path = out_dir / "monitor_evaluation_{0}.json".format(stamp)
        md_path = out_dir / "monitor_evaluation_{0}.md".format(stamp)
        json_path.write_text(json.dumps(report, indent=2))
        md_path.write_text(markdown(report))
        report["files"] = [str(json_path), str(md_path)]
    return report


def summarise(scenarios: list[Scenario], runs: list[dict]) -> dict:
    rows = []
    for scenario in scenarios:
        mine = [r for r in runs if r["scenario"] == scenario.name]
        detected = [r for r in mine if r["alert"]]
        ttd = [r["time_to_detect_s"] for r in detected if r.get("time_to_detect_s") is not None]
        lost = [r["files_encrypted_on_disk_at_alert"] for r in detected
                if r.get("files_encrypted_on_disk_at_alert") is not None]
        rows.append({
            "scenario": scenario.name, "kind": scenario.kind, "description": scenario.description,
            "runs": len(mine), "alerts": len(detected),
            "entropy_only_alerts": sum(r["entropy_only_alert"] for r in mine),
            "median_ttd_s": round(statistics.median(ttd), 3) if ttd else None,
            "max_ttd_s": round(max(ttd), 3) if ttd else None,
            "median_files_lost": statistics.median(lost) if lost else None,
            "max_files_lost": max(lost) if lost else None,
            "files_touched": round(statistics.mean(r["files_touched"] for r in mine), 1) if mine else 0,
        })
    ransomware = [r for r in runs if r["kind"] == "ransomware"]
    benign = [r for r in runs if r["kind"] == "benign"]
    return {
        "rows": rows,
        "detection_rate": _rate(ransomware, "alert"),
        "false_alarm_rate": _rate(benign, "alert"),
        "entropy_only_detection_rate": _rate(ransomware, "entropy_only_alert"),
        "entropy_only_false_alarm_rate": _rate(benign, "entropy_only_alert"),
    }


def _rate(runs: list[dict], key: str) -> dict:
    hits = sum(1 for r in runs if r[key])
    return {"hits": hits, "runs": len(runs), "rate": round(hits / len(runs), 3) if runs else None}


def markdown(report: dict) -> str:
    s = report["summary"]

    def pct(block):
        return "{0}/{1} ({2:.0%})".format(block["hits"], block["runs"], block["rate"] or 0)

    lines = [
        "# MalSight ransomware engine - evaluation",
        "",
        "Generated {0}. Each scenario ran {1} time(s) on a fresh lab of {2} realistic "
        "files, watched by the real sensor (inotify, signed baseline, decoys).".format(
            report["generated"], report["repeats"], report["lab_files"]),
        "",
        "| | MalSight (weighted score) | Entropy only (5 files / 10 s) |",
        "|---|---|---|",
        "| Ransomware detected | {0} | {1} |".format(pct(s["detection_rate"]),
                                                    pct(s["entropy_only_detection_rate"])),
        "| False alarms on benign work | {0} | {1} |".format(pct(s["false_alarm_rate"]),
                                                             pct(s["entropy_only_false_alarm_rate"])),
        "",
        "| Scenario | What it does | Alerts | Entropy-only alerts | Median time to detect | "
        "Median / max files lost | Files touched |",
        "|---|---|---|---|---|---|---|",
    ]
    for row in s["rows"]:
        lines.append("| {0} | {1} | {2}/{3} | {4}/{3} | {5} | {6} | {7} |".format(
            row["scenario"], row["description"], row["alerts"], row["runs"],
            row["entropy_only_alerts"],
            "{0:.2f} s".format(row["median_ttd_s"]) if row["median_ttd_s"] is not None else "-",
            "{0} / {1}".format(row["median_files_lost"], row["max_files_lost"])
            if row["median_files_lost"] is not None else "-",
            row["files_touched"]))
    lines += ["", "Time to detect: from the moment the first suspicious file was written "
              "(its modification time) to the wall-clock moment the engine raised the alert; "
              "it includes the operating system, the watcher and the engine. Files lost: files "
              "the simulator had already encrypted on disk when the alert fired (ground truth "
              "from its manifest, not the engine's own count)."]
    return "\n".join(lines) + "\n"
