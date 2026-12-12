"""Score real Windows PE files with a trained EMBER2024 model.

    ~/mlenv/bin/python training/ember2024_scan.py ~/runs/pe FILE [FILE ...] [--model xgboost]

The file is turned into the same 2,568-number EMBER2024 feature vector that the
training data used (thrember's PEFeatureExtractor, feature version 3), the model
saved by train_compare.py scores it, and the 1% false-alarm threshold fixed on
validation data decides. The file is only read as bytes: nothing is executed.
Run it on files inside Docker or on benign files only; never unpack live malware
on the host.
"""
import argparse
import hashlib
import json
import time
import warnings
from pathlib import Path

import joblib
import numpy as np

warnings.filterwarnings("ignore")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("run", type=Path, help="folder written by train_compare.py")
    ap.add_argument("files", nargs="+", type=Path)
    ap.add_argument("--model", default="xgboost")
    ap.add_argument("--json", action="store_true", help="print one JSON object per file")
    args = ap.parse_args()

    from thrember.features import PEFeatureExtractor

    result = json.loads((args.run / "results.json").read_text())["results"][args.model]
    threshold = result["threshold_1pct"]
    model = joblib.load(args.run / "{0}.joblib".format(args.model))
    extractor = PEFeatureExtractor()
    if not args.json:
        print("model {0} ({1}), threshold {2:.4f} (1% false alarms on validation data)".format(
            args.model, type(model).__name__, threshold))
        print("{0:<22} {1:>9} {2:>8} {3:>8}  {4}".format("file", "size", "score", "ms", "label"))

    failed = 0
    for path in args.files:
        data = path.read_bytes()
        started = time.perf_counter()
        # thrember builds a vector from any bytes (byte histograms, strings) even
        # when the file is not a PE at all, and the model then returns a score
        # that means nothing. A text file renamed to .exe scored 0.62 in testing.
        if data[:2] != b"MZ":
            failed += 1
            print("{0:<22} not scored: not a PE file (no MZ header)".format(path.name[:22]))
            continue
        try:
            vector = np.asarray([extractor.feature_vector(data)], dtype=np.float32)
        except Exception as exc:  # noqa: BLE001 - not a PE, or a broken one
            failed += 1
            print("{0:<22} not scored: {1}".format(path.name[:22], str(exc)[:80]))
            continue
        score = float(model.predict_proba(vector)[0][1])
        ms = (time.perf_counter() - started) * 1000
        label = "malicious" if score >= threshold else "benign"
        if args.json:
            print(json.dumps({"file": path.name, "sha256": hashlib.sha256(data).hexdigest(),
                              "size": len(data), "features": int(vector.shape[1]),
                              "score": round(score, 6), "threshold": threshold,
                              "label": label, "ms": round(ms, 1)}))
        else:
            print("{0:<22} {1:>9,} {2:>8.4f} {3:>8.0f}  {4}".format(
                path.name[:22], len(data), score, ms, label))
    return 1 if failed == len(args.files) else 0


if __name__ == "__main__":
    raise SystemExit(main())
