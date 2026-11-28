"""EMBER 2018 -> number tables, using the 51 features MalSight also computes.

    python training/prepare_ember2018.py data/datasets/ember2018 data/ml_lab/tables/ember2018
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from malsight.ml.datasets import ember  # noqa: E402


def build(source: Path, split: str) -> tuple:
    rows, labels, months = [], [], []
    for path in ember.find_feature_files(source, split):
        print("reading", path.name, flush=True)
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                record = json.loads(line)
                if record.get("label") not in (0, 1):      # -1 = unlabelled
                    continue
                rows.append(np.asarray(ember.record_to_vector(record), dtype=np.float32))
                labels.append(record["label"])
                year, month = record["appeared"].split("-")[:2]
                months.append(int(year) * 12 + int(month))
    return np.stack(rows), np.asarray(labels, np.int8), np.asarray(months, np.int32)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("source", type=Path)
    ap.add_argument("output", type=Path)
    args = ap.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    for split in ("train", "test"):
        X, y, t = build(args.source, split)
        np.save(args.output / f"X_{split}.npy", X)
        np.save(args.output / f"y_{split}.npy", y)
        np.save(args.output / f"t_{split}.npy", t)
        print(split, X.shape, "malicious:", int(y.sum()), "benign:", int((y == 0).sum()), flush=True)
    (args.output / "features.json").write_text(json.dumps(list(ember.EMBER_FEATURE_NAMES)), encoding="utf-8")


if __name__ == "__main__":
    main()
