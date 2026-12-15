"""Risk score: capped categories, log-scaled volume, confidence, exact breakdown."""
from __future__ import annotations

import math

CATEGORIES = (
    ("file_impact", "File impact"), ("content", "Content transformation"),
    ("canary", "Decoy files"), ("recovery", "Recovery sabotage"),
    ("process", "Process context"), ("persistence", "Persistence and display"),
)


def _log(weight: float, n: float) -> float:
    return weight * math.log2(1 + n) if n else 0.0


def score(totals: dict, indicators: dict, collected: set, measured_share: float, th: dict) -> dict:
    """``totals`` are whole-run counts of unique items (files, commands ...),
    ``indicators`` every indicator seen so far. Volume is log-scaled, so the
    1,000th file adds far less than the 10th, and each category is capped, so
    no single noisy signal can reach the ransomware band alone."""
    lines = {
        "file_impact": [
            ("files changed", totals["files_changed"], _log(3, totals["files_changed"])),
            ("extensions changed", totals["ext_changes"], _log(2, totals["ext_changes"])),
            ("originals deleted", totals["class_c"], _log(1, totals["class_c"]))],
        "content": [
            ("files encrypted (format destroyed)", totals["transformed"], _log(5, totals["transformed"])),
            ("encryption pattern class A / B / C", totals["class_a"] + totals["class_b"] + totals["class_c"],
             5.0 if totals["class_a"] + totals["class_b"] + totals["class_c"] >= 5 else 0.0)],
        "canary": [("decoys touched", totals["canaries"],
                    15 + 5 * math.log2(totals["canaries"]) if totals["canaries"] else 0.0)],
        "recovery": [
            ("shadow copies / backups deleted", totals["shadow_commands"], 12.0 * bool(totals["shadow_commands"])),
            ("recovery disabled", totals["recovery_commands"], 8.0 * bool(totals["recovery_commands"])),
            ("services stopped", totals["service_stops"], 8.0 * ("SERVICE_STOP_BURST" in indicators))],
        "process": [
            ("trusted process changed files", totals["trusted_process"], 10.0 * bool(totals["trusted_process"])),
            ("language model contact", totals["llm_contacts"], 5.0 * bool(totals["llm_contacts"])),
            ("script written then run", totals["scripts_run"], 4.0 * bool(totals["scripts_run"])),
            ("crypto library with mass writes", totals["crypto_dlls"], 1.0 * ("CRYPTO_LIB_LOAD" in indicators))],
        "persistence": [
            ("ransom note in many folders", totals["note_dirs"], 6.0 * ("RANSOM_NOTE_SPREAD" in indicators)),
            ("starts at log-on (Run key)", totals["run_keys"], 4.0 * bool(totals["run_keys"])),
            ("wallpaper changed", totals["wallpaper"], 4.0 * bool(totals["wallpaper"]))],
    }
    rows = []
    content_proof = bool(totals["transformed"] or totals["canaries"])
    for key, label in CATEGORIES:
        cap = th["cap_" + key]
        if key == "file_impact" and not content_proof:
            # Backups and bulk renames change many files too: without proof
            # that content was destroyed, volume alone stays in the low band.
            cap = th["cap_ungated_file_impact"]
        raw = sum(points for _, _, points in lines[key])
        rows.append({"category": key, "label": label, "cap": cap, "raw": round(raw, 2),
                     "points": min(raw, cap),
                     "items": [{"what": w, "count": n, "points": round(p, 2)}
                               for w, n, p in lines[key] if p]})
    active = [r for r in rows if r["points"] > 0]
    if len(active) >= 3:
        rows.append({"category": "correlation", "label": "Correlation (3+ categories)",
                     "cap": th["correlation_bonus"], "raw": th["correlation_bonus"],
                     "points": float(th["correlation_bonus"]),
                     "items": [{"what": "categories with evidence", "count": len(active),
                                "points": th["correlation_bonus"]}]})
    total = sum(r["points"] for r in rows)
    value = round(100 * (1 - math.exp(-total / th["k"])))
    # Share the final 0-100 value over the rows so the table adds up exactly.
    exact = [(value * r["points"] / total if total else 0.0) for r in rows]
    shares = [math.floor(x) for x in exact]
    for i in sorted(range(len(rows)), key=lambda i: exact[i] - shares[i], reverse=True)[:value - sum(shares)]:
        shares[i] += 1
    for row, share in zip(rows, shares):
        row["points"], row["share"] = round(row["points"], 2), share

    weights = {"file": 0.30, "entropy": 0.30, "process": 0.15, "command_line": 0.15, "canary": 0.10}
    telemetry = sum(w for kind, w in weights.items() if kind in collected)
    agreement = min(1.0, len(active) / 3) if value >= th["verdict_suspicious"] else 1.0
    confidence = round(0.60 * telemetry + 0.25 * measured_share + 0.15 * agreement, 2)
    if confidence < th["min_confidence"]:
        verdict, severity = "Inconclusive", "info"
    elif value >= th["verdict_ransomware"]:
        verdict, severity = "Ransomware", "high"
    elif value >= th["verdict_suspicious"]:
        verdict, severity = "Suspicious", "medium"
    else:
        verdict, severity = "Benign", "low" if value >= 25 else "info"
    return {"score": value, "raw": round(total, 2), "verdict": verdict, "severity": severity,
            "confidence": confidence, "breakdown": [r for r in rows if r["points"] > 0],
            "missing_telemetry": sorted(set(weights) - collected)}
