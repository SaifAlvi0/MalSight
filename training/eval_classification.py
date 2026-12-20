"""Evaluate the classification engine on the analyses stored in MalSight's database.

Read-only: recomputes the category/family from each run's STORED evidence
(no tool is re-run, no sample is opened) and compares it with independent
labels in training/classification_labels.tsv.

    python training/eval_classification.py [--db data/malsight.db] [--json out.json]

Reported, each with its sample count:
  * category / family precision and recall on independently labelled samples
  * agreement with family-specific signatures (NOT ground truth - circular,
    shown only to describe behaviour)
  * unknown-malware rate and category distribution over real samples
  * false positives on benign lab programs compiled by the project
Simulators (harmless ransomware/stealer/injector stand-ins) are excluded:
the evaluation uses real malware only.
"""
from __future__ import annotations

import argparse
import collections
import json
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from malsight.intel.classifier import classify  # noqa: E402

SIMULATORS = ("ms_ransim", "ms_llm", "injector_sim", "ransomware_sim", "stealer_sim",
              "packed_dropper", "malformed_truncated", "archived_tool", "ui_check", "ms_task")
BENIGN_CONTROLS = ("ms_benign_", "url.dll")


class _Prediction:
    def __init__(self, row):
        self.model_name, self.model_source = row["model_name"], row["model_source"]
        self.calibrated_probability, self.label = row["probability_malicious"], row["label"]


def load_labels(path: Path) -> dict:
    labels = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        sha, category, family, source = (line.split("\t") + ["", "", ""])[:4]
        labels[sha.strip().lower()] = {"category": category.strip(),
                                       "family": None if family.strip() in ("", "-") else family.strip(),
                                       "source": source.strip()}
    return labels


def latest_runs(db) -> list:
    return db.execute("""
        select a.id, a.run_id, a.verdict, s.sha256, s.original_filename, s.file_format
        from analysis_runs a join samples s on s.id = a.sample_pk
        where a.status = 'completed' and a.id = (select max(b.id) from analysis_runs b
              where b.sample_pk = s.id and b.status = 'completed')
        order by s.id""").fetchall()


def reclassify(db, run) -> dict:
    evidence = []
    for row in db.execute("select * from evidence where run_pk = ?", (run["id"],)):
        item = dict(row)
        item["context"] = json.loads(item["context"] or "{}")
        evidence.append(item)
    model = db.execute("select * from classifications where run_pk = ? order by id desc",
                       (run["id"],)).fetchone()
    return classify(evidence, verdict=run["verdict"], classification=_Prediction(model) if model else None,
                    sha256=run["sha256"], file_type=run["file_format"]).to_dict()


def prf(pairs: list) -> dict:
    """pairs: (true, predicted). Macro precision/recall over true classes;
    a prediction of None/unknown counts as a miss, never as a hit."""
    classes = sorted({t for t, _ in pairs})
    out = {}
    for c in classes:
        tp = sum(1 for t, p in pairs if t == c and p == c)
        fp = sum(1 for t, p in pairs if t != c and p == c)
        fn = sum(1 for t, p in pairs if t == c and p != c)
        out[c] = {"n": tp + fn, "precision": tp / (tp + fp) if tp + fp else None,
                  "recall": tp / (tp + fn) if tp + fn else None}
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--db", default=str(ROOT / "data" / "malsight.db"))
    parser.add_argument("--labels", default=str(ROOT / "training" / "classification_labels.tsv"))
    parser.add_argument("--json")
    args = parser.parse_args()
    db = sqlite3.connect("file:{0}?mode=ro".format(args.db), uri=True)
    db.row_factory = sqlite3.Row
    labels = load_labels(Path(args.labels))

    real, benign, rows = [], [], []
    for run in latest_runs(db):
        name = (run["original_filename"] or "").lower()
        if name.startswith(SIMULATORS):
            continue
        result = reclassify(db, run)
        row = {"run": run["run_id"], "sha256": run["sha256"], "file": name[:24],
               "verdict": run["verdict"], "category": result["category_id"],
               "category_confidence": result["category_confidence"],
               "family": result["family_id"] and result["malware_family"],
               "family_confidence": result["family_confidence"],
               "rules": [r["id"] for r in result["matched_rules"][:3]],
               "candidates": [c["family"] for c in result["family_candidates"]]}
        rows.append(row)
        (benign if name.startswith(BENIGN_CONTROLS) else real).append(row)

    report = {"samples": len(rows), "real_malware": len(real), "benign_controls": len(benign)}
    threat = [r for r in real if r["verdict"] in ("malicious", "suspicious")]
    report["real_judged_threat"] = len(threat)
    # No specific category = "Unknown malware" (malicious) or unclassified (suspicious).
    report["no_category"] = sum(1 for r in threat if r["category"] in (None, "unknown"))
    report["unknown_malware_rate"] = report["no_category"] / len(threat) if threat else None
    report["category_distribution"] = collections.Counter(r["category"] for r in threat)
    report["family_named"] = sum(1 for r in threat if r["family"])
    report["family_confidence"] = collections.Counter(r["family_confidence"] for r in threat)
    report["benign_false_positive_categories"] = [
        (r["file"], r["verdict"], r["category"]) for r in benign if r["category"]
        and r["category"] != "unknown"]
    report["benign_false_positive_families"] = [(r["file"], r["family"]) for r in benign if r["family"]]

    labelled = [(r, labels[r["sha256"]]) for r in real if r["sha256"] in labels]
    report["labelled_n"] = len(labelled)
    report["category_metrics"] = prf([(l["category"], r["category"]) for r, l in labelled])
    fam_pairs = [(l["family"], r["family"]) for r, l in labelled if l["family"]]
    report["family_correct"] = sum(1 for t, p in fam_pairs
                                   if p and t and (t.lower() in p.lower() or p.lower() in t.lower()))
    report["family_wrong"] = sum(1 for t, p in fam_pairs
                                 if p and not (t.lower() in p.lower() or p.lower() in t.lower()))
    report["family_unknown"] = sum(1 for _t, p in fam_pairs if not p)
    report["confusion"] = collections.Counter("{0} -> {1}".format(l["category"], r["category"])
                                              for r, l in labelled)
    # Circular reference: does the reported family agree with the family
    # signatures that matched? (Describes behaviour; NOT accuracy.)
    with_sig = [r for r in threat if r["candidates"]]
    report["signature_agreement"] = {
        "samples_with_family_signature": len(with_sig),
        "family_reported": sum(1 for r in with_sig if r["family"]),
        "withheld_as_unknown": sum(1 for r in with_sig if not r["family"])}

    print("Classification evaluation (stored evidence, read-only)")
    print("  samples {samples}: real malware {real_malware} ({real_judged_threat} judged a threat), "
          "benign controls {benign_controls}".format(**report))
    print("  no specific category (unknown malware or unclassified): {0} of {1} = {2:.0%}".format(
        report["no_category"], len(threat), report["unknown_malware_rate"] or 0))
    print("  categories:", dict(report["category_distribution"].most_common()))
    print("  family named for {0}; family confidence {1}".format(
        report["family_named"], dict(report["family_confidence"])))
    print("  signature agreement (circular, not accuracy):", report["signature_agreement"])
    print("  benign controls given a category:", report["benign_false_positive_categories"] or "none",
          "| given a family:", report["benign_false_positive_families"] or "none")
    print("  independently labelled: n = {0}".format(report["labelled_n"]))
    for cat, m in report["category_metrics"].items():
        print("    {0:22} n={1} precision={2} recall={3}".format(
            cat, m["n"], "-" if m["precision"] is None else "{0:.2f}".format(m["precision"]),
            "-" if m["recall"] is None else "{0:.2f}".format(m["recall"])))
    print("    family: correct {0}, wrong {1}, unknown {2}".format(
        report["family_correct"], report["family_wrong"], report["family_unknown"]))
    print("    confusion:", dict(report["confusion"]))
    print("\n  per sample:")
    for r in rows:
        print("   {0:24} {1:10} {2:20} {3:13} {4:24} {5:13} {6}".format(
            r["file"], r["verdict"], str(r["category"]), r["category_confidence"],
            str(r["family"] or "-"), r["family_confidence"], ",".join(r["rules"][:2])))
    if args.json:
        Path(args.json).write_text(json.dumps({"report": report, "rows": rows}, indent=1,
                                              default=dict), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
