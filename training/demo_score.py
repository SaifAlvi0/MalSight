"""Live demonstration: load a trained EMBER2024 model and score unseen test files.

    python training/demo_score.py ~/runs/pe ~/tables/pe [--model xgboost] [--n 5000]

Uses the 1% false-alarm threshold that was fixed on validation data during training,
so the numbers printed here are directly comparable with results.json.
"""
import argparse
import json
from pathlib import Path

import joblib
import numpy as np


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("run", type=Path, help="folder written by train_compare.py")
    ap.add_argument("tables", type=Path, help="folder written by prepare_ember2024.py")
    ap.add_argument("--model", default="xgboost")
    ap.add_argument("--n", type=int, default=5000, help="random test files to score")
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()

    result = json.loads((args.run / "results.json").read_text())["results"][args.model]
    model = joblib.load(args.run / "{0}.joblib".format(args.model))
    X = np.load(args.tables / "X_test.npy", mmap_mode="r")
    y = np.load(args.tables / "y_test.npy")
    idx = np.sort(np.random.default_rng(args.seed).choice(len(y), min(args.n, len(y)), replace=False))
    threshold = result["threshold_1pct"]
    p = model.predict_proba(np.asarray(X[idx]))[:, 1]
    flagged, truth = p >= threshold, y[idx]

    print("model      {0} ({1})".format(args.model, type(model).__name__))
    print("features   {0:,} per file (EMBER2024 feature version 3)".format(X.shape[1]))
    print("threshold  {0:.4f} (fixed on validation data for 1% false alarms)".format(threshold))
    print("scored     {0:,} random test files the model never saw ({1:,} malware, {2:,} benign)".format(
        len(idx), int(truth.sum()), int((truth == 0).sum())))
    print("caught     {0:.1%} of the malware".format(flagged[truth == 1].mean()))
    print("false      {0:.2%} of the benign files flagged".format(flagged[truth == 0].mean()))
    print("full test  {0:.1%} caught, {1:.2%} false alarms on all {2:,} test files (results.json)".format(
        result["recall_at_1pct"], result["real_false_alarms_1pct"], len(y)))
    challenge = args.tables / "X_challenge.npy"
    if challenge.is_file():
        c = model.predict_proba(np.asarray(np.load(challenge, mmap_mode="r")))[:, 1]
        print("challenge  {0:.1%} of {1:,} evasive malware files caught".format((c >= threshold).mean(), len(c)))


if __name__ == "__main__":
    main()
