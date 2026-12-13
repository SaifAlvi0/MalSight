"""Tune XGBoost on EMBER2024, choosing settings on validation data only.

    ~/mlenv/bin/python training/tune_xgboost.py ~/tables/pe ~/runs/pe ~/runs/pe_tuned

Same tables, same time split and same random order as train_compare.py, so the
comparison is fair:

1. The current model (``<baseline>/xgboost.joblib``) is scored on the
   validation weeks: its malware caught at 1% false alarms is the bar to beat.
2. Each candidate setting is trained on the learning weeks, with early stopping
   on the validation weeks, and scored there the same way.
3. Only the best candidate, and only if it beats the bar on validation, is
   scored on the test weeks - once. Nothing is chosen by looking at the test.

The winner is written as ``xgboost.joblib`` + ``results.json`` in the same
format as train_compare.py, so the app can load it unchanged. Copy it into the
app only if its test results are also better than the current model's.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
from train_compare import SEED, measure, score, threshold_for, time_split  # noqa: E402

CANDIDATES = {
    "deep10_lr05": dict(max_depth=10, learning_rate=0.05, colsample_bytree=0.6),
    "deep12_lr05": dict(max_depth=12, learning_rate=0.05, colsample_bytree=0.5),
    "leaves512_lr05": dict(max_depth=0, grow_policy="lossguide", max_leaves=512,
                           learning_rate=0.05, colsample_bytree=0.5),
    "deep8_lr05": dict(max_depth=8, learning_rate=0.05, colsample_bytree=0.5),
}


def caught_at(scores_benign, scores_malware, rate=0.01):
    cut = threshold_for(scores_benign, rate)
    return float((scores_malware >= cut).mean()), cut


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("tables", type=Path)
    ap.add_argument("baseline", type=Path, help="folder with the current xgboost.joblib")
    ap.add_argument("output", type=Path)
    ap.add_argument("--only", nargs="*", choices=list(CANDIDATES))
    ap.add_argument("--quick", action="store_true",
                    help="30,000 rows and 60 trees: checks the script, never a result")
    args = ap.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)

    from xgboost import XGBClassifier

    def load(name):
        return np.load(args.tables / f"{name}.npy")

    X, y, t = load("X_train"), load("y_train"), load("t_train")
    early, late = time_split(y, t)
    rng = np.random.default_rng(SEED)
    pick = np.flatnonzero(early)
    if args.quick:
        pick = rng.choice(pick, min(30_000, len(pick)), replace=False)
    pick = rng.permutation(pick)
    Xtr, ytr, Xva, yva = X[pick], y[pick], X[late], y[late]
    del X
    print(f"learn {len(ytr):,}  validate {len(yva):,} (newest weeks)  features {Xtr.shape[1]}",
          flush=True)

    # 1. The bar: the current model on the validation weeks.
    baseline = joblib.load(args.baseline / "xgboost.joblib")
    pva = score(baseline, Xva)
    bar, _ = caught_at(pva[yva == 0], pva[yva == 1])
    print(f"\ncurrent model on validation: {bar:.4f} malware caught at 1% false alarms\n",
          flush=True)

    tried = {"current": {"validation_caught_at_1pct": bar,
                         "params": {k: baseline.get_params()[k] for k in
                                    ("max_depth", "learning_rate", "colsample_bytree",
                                     "n_estimators")}}}
    best_name, best_model, best_value = None, None, bar
    for name in args.only or list(CANDIDATES):
        params = dict(n_estimators=60 if args.quick else 6000, subsample=0.9,
                      tree_method="hist", eval_metric="auc",
                      early_stopping_rounds=10 if args.quick else 100,
                      n_jobs=-1, random_state=SEED, **CANDIDATES[name])
        print(f"--- {name}: {CANDIDATES[name]}", flush=True)
        started = time.time()
        model = XGBClassifier(**params).fit(Xtr, ytr, eval_set=[(Xva, yva)],
                                            verbose=0 if args.quick else 200)
        p = score(model, Xva)
        value, _ = caught_at(p[yva == 0], p[yva == 1])
        minutes = round((time.time() - started) / 60, 1)
        tried[name] = {"validation_caught_at_1pct": value, "trees": int(model.best_iteration) + 1,
                       "minutes": minutes, "params": CANDIDATES[name]}
        joblib.dump(model, args.output / f"candidate_{name}.joblib", compress=3)
        mark = "  <- best so far" if value > best_value else ""
        print(f"{name}: validation {value:.4f} at 1% false alarms (current {bar:.4f}), "
              f"{tried[name]['trees']} trees, {minutes} min{mark}\n", flush=True)
        if value > best_value:
            best_name, best_model, best_value = name, model, value
        (args.output / "tuning.json").write_text(json.dumps(tried, indent=2), encoding="utf-8")

    if best_model is None:
        print("No setting beat the current model on validation. Keep the current model.")
        return 0

    # 3. The winner, scored on the test weeks once.
    print(f"winner on validation: {best_name}. Scoring the test weeks once ...", flush=True)
    del Xtr
    Xte, yte = load("X_test"), load("y_test")
    started = time.time()
    pva, pte = score(best_model, Xva), score(best_model, Xte)
    row = measure(yte, pte, pva[yva == 0])
    row["rows_learned"] = int(len(ytr))
    row["train_minutes"] = tried[best_name]["minutes"]
    if (args.tables / "X_challenge.npy").is_file():
        row["challenge_caught_at_1pct"] = float(
            (score(best_model, load("X_challenge")) >= row["threshold_1pct"]).mean())
    joblib.dump(best_model, args.output / "xgboost.joblib", compress=3)
    (args.output / "results.json").write_text(json.dumps(
        {"quick": args.quick, "rows": {"learn": int(len(ytr)), "validate": int(len(yva)),
                                       "test": int(len(yte))},
         "features": int(Xva.shape[1]), "tuned_setting": best_name, "tuning": tried,
         "results": {"xgboost": row}}, indent=2), encoding="utf-8")

    old = json.loads((args.baseline / "results.json").read_text())["results"]["xgboost"]
    print("\n                         current    tuned")
    for key in ("roc_auc", "recall_at_1pct", "real_false_alarms_1pct", "challenge_caught_at_1pct",
                "f1"):
        if key in row and key in old:
            print(f"  {key:<24} {old[key]:.4f}   {row[key]:.4f}")
    print(f"\nSaved in {args.output} ({round((time.time() - started) / 60, 1)} min to score)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
