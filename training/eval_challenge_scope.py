"""Score the EMBER2024 challenge set per file type and per family.

The challenge download mixes APK, ELF, PDF, Win32, Win64 and .NET files. A PE
model's headline must use the PE rows only; the other types are reported apart
as out of scope, never folded into one number. Nothing is retrained and the
threshold is the one already fixed on the validation weeks.

    python training/eval_challenge_scope.py ~/tables/pe ~/ember2024 \\
        data/models/ember2024/xgboost.joblib data/models/ember2024/results.json \\
        data/models/ember2024/challenge_scope.json

Row metadata comes from ``meta_challenge.json`` (written by
prepare_ember2024.py since Dec 2026); for older tables it is rebuilt from the
challenge files in the same order the tables were made, and the labels are
checked row by row.
"""
from __future__ import annotations

import argparse
import collections
import json
import re
from pathlib import Path

import numpy as np

PE_TYPES = ("Win32", "Win64", "Dot_Net")


def week_of(path: Path) -> int:
    found = re.search(r"(20\d\d)[-_]?(\d\d)[-_]?(\d\d)", path.name)
    return int("".join(found.groups())) if found else 0


def rebuild_meta(source: Path) -> list:
    every = sorted(source.rglob("*.jsonl"), key=lambda p: (week_of(p), p.name))
    rows = []
    for path in (p for p in every if "challenge" in p.name.lower()):
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                record = json.loads(line)
                if record.get("label") not in (0, 1):
                    continue
                rows.append({"sha256": record.get("sha256"), "file_type": record.get("file_type"),
                             "family": record.get("family"), "label": record["label"]})
    return rows


def summarise(scores, meta, threshold: float) -> dict:
    caught = scores >= threshold
    by_type = collections.defaultdict(lambda: [0, 0])
    by_family = collections.defaultdict(lambda: [0, 0, []])
    for row, hit, score in zip(meta, caught, scores):
        by_type[row["file_type"]][0] += 1
        by_type[row["file_type"]][1] += int(hit)
        if row["file_type"] in PE_TYPES:
            key = "{0}/{1}".format(row["file_type"], row.get("family") or "UNKNOWN")
            by_family[key][0] += 1
            by_family[key][1] += int(hit)
            by_family[key][2].append(float(score))
    pe = np.array([row["file_type"] in PE_TYPES for row in meta])
    return {
        "threshold": threshold,
        "all_types": {"total": len(meta), "caught": int(caught.sum()),
                      "rate": float(caught.mean()),
                      "note": "mixes non-PE files; not a valid PE-model metric"},
        "pe_only": {"total": int(pe.sum()), "caught": int(caught[pe].sum()),
                    "rate": float(caught[pe].mean()) if pe.any() else None},
        "by_type": {k: {"total": n, "caught": c, "rate": c / n,
                        "in_scope": k in PE_TYPES} for k, (n, c) in sorted(by_type.items())},
        "by_family": {k: {"total": n, "caught": c, "rate": c / n,
                          "median_score": float(np.median(s))}
                      for k, (n, c, s) in sorted(by_family.items(), key=lambda kv: -kv[1][0])
                      if n >= 10},
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("tables", type=Path)
    ap.add_argument("source", type=Path, help="EMBER2024 .jsonl folder (for old tables)")
    ap.add_argument("model", type=Path)
    ap.add_argument("results", type=Path)
    ap.add_argument("output", type=Path)
    args = ap.parse_args()

    import joblib
    X = np.load(args.tables / "X_challenge.npy", mmap_mode="r")
    y = np.load(args.tables / "y_challenge.npy")
    sidecar = args.tables / "meta_challenge.json"
    meta = json.loads(sidecar.read_text()) if sidecar.is_file() else rebuild_meta(args.source)
    if len(meta) != len(X):
        raise SystemExit(f"{len(meta)} metadata rows for {len(X)} table rows: tables do not match")
    if "label" in meta[0] and any(int(m["label"]) != int(v) for m, v in zip(meta, y)):
        raise SystemExit("labels differ between the metadata and the table: order mismatch")
    results = json.loads(args.results.read_text())
    threshold = float(results["results"]["xgboost"]["threshold_1pct"])
    scores = joblib.load(args.model).predict_proba(np.asarray(X))[:, 1]
    report = summarise(scores, meta, threshold)
    args.output.write_text(json.dumps(report, indent=1))
    print("all types {0}/{1} = {2:.2%} (mixed scope)".format(
        report["all_types"]["caught"], report["all_types"]["total"], report["all_types"]["rate"]))
    print("PE only   {0}/{1} = {2:.2%}".format(
        report["pe_only"]["caught"], report["pe_only"]["total"], report["pe_only"]["rate"]))
    for kind, row in report["by_type"].items():
        print("  {0:8s} {1:5d} {2:5d} {3:6.2%}{4}".format(
            kind, row["total"], row["caught"], row["rate"], "" if row["in_scope"] else "  (not PE)"))


if __name__ == "__main__":
    main()
