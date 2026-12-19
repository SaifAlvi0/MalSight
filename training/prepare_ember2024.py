"""EMBER2024 -> number tables (feature version 3), keeping an even share of every
weekly file so the result fits in memory. Needs the `thrember` package.

    python training/prepare_ember2024.py data/datasets/ember2024 data/ml_lab/tables/dotnet --types Dot_Net
"""
from __future__ import annotations

import argparse
import json
import multiprocessing as mp
import re
import zlib
from pathlib import Path

import numpy as np

_EXTRACTOR = None


def _start() -> None:
    global _EXTRACTOR
    from thrember.features import PEFeatureExtractor
    _EXTRACTOR = PEFeatureExtractor()


def _vector(item):
    week, line = item
    record = json.loads(line)
    if record.get("label") not in (0, 1):
        return None
    about = {"sha256": record.get("sha256"), "file_type": record.get("file_type"),
             "family": record.get("family")}
    return (np.asarray(_EXTRACTOR.process_raw_features(record), dtype=np.float32),
            record["label"], week, about)


def select_groups(every: list, types: list, all_challenge: bool = False) -> dict:
    """Split the weekly files into train / test / challenge for the chosen types.

    The challenge download mixes every file type (APK, ELF, PDF, Win32, Win64,
    .NET) in one weekly file, so its rows are filtered by ``file_type`` later
    (``row_types``). Earlier versions kept every challenge row, which scored a
    PE model on APK, ELF and PDF files too (53.4% instead of 50.4% PE-only).
    """
    wanted = [p for p in every if any(kind.lower() in p.name.lower() for kind in types)]
    return {"train": [p for p in wanted if "train" in p.name.lower()],
            "test": [p for p in wanted if "test" in p.name.lower()],
            "challenge": [p for p in every if "challenge" in p.name.lower()],
            "row_types": None if all_challenge else {t.lower() for t in types}}


def row_wanted(line: str, row_types) -> bool:
    """Keep a challenge row only when its file type is one of the chosen types."""
    if row_types is None:
        return True
    found = re.search(r'"file_type":\s*"([^"]*)"', line)
    return bool(found) and found.group(1).lower() in row_types


def _keep(line: str, share: float) -> bool:
    """The same rows every time, so a run can be repeated."""
    return share >= 1 or zlib.crc32(line[:200].encode("utf-8", "replace")) / 2**32 < share


def week_of(path: Path) -> int:
    """The week a file covers, from the date in its name (20231001 style)."""
    found = re.search(r"(20\d\d)[-_]?(\d\d)[-_]?(\d\d)", path.name)
    return int("".join(found.groups())) if found else 0


def chosen(files: list, share: float):
    for path in files:
        week = week_of(path)
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                if line.strip() and _keep(line, share):
                    yield week, line


def count_lines(files: list) -> int:
    total = 0
    for path in files:
        with open(path, "rb") as handle:
            total += sum(1 for _ in handle)
    return total


def build(files: list, limit: int, pool, row_types=None) -> tuple:
    total = count_lines(files)
    share = min(1.0, limit / total) if limit else 1.0
    print(f"{len(files)} files, {total:,} rows, keeping {share:.0%}", flush=True)
    rows, labels, weeks, about = [], [], [], []
    lines = (item for item in chosen(files, share) if row_wanted(item[1], row_types))
    for made in pool.imap(_vector, lines, chunksize=32):
        if made is None:                         # unlabelled
            continue
        rows.append(made[0])
        labels.append(made[1])
        weeks.append(made[2])
        about.append(made[3])
        if len(rows) % 20000 == 0:
            print(f"  {len(rows):,}", flush=True)
    X = np.empty((len(rows), len(rows[0])), dtype=np.float32)
    while rows:                                  # release memory as we copy
        row = rows.pop()
        X[len(rows)] = row
    return X, np.asarray(labels, np.int8), np.asarray(weeks, np.int32), about


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("source", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--types", nargs="+", default=["Win32", "Win64", "Dot_Net"])
    ap.add_argument("--max-train", type=int, default=400_000)
    ap.add_argument("--max-test", type=int, default=150_000)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--all-challenge", action="store_true",
                    help="keep APK / ELF / PDF challenge rows too (the old behaviour)")
    args = ap.parse_args()

    every = sorted(args.source.rglob("*.jsonl"), key=lambda p: (week_of(p), p.name))
    if not every:
        raise SystemExit(f"No .jsonl files under {args.source}. Check the download step.")
    groups = select_groups(every, args.types, args.all_challenge)
    sample = [p.name for p in every[:5]]
    for name in ("train", "test"):
        if not groups[name]:
            raise SystemExit(f"No {name} files for {args.types}. First names found: {sample}")
    if not all(week_of(p) for p in groups["train"]):
        raise SystemExit(f"Cannot read the week from the file names: {sample}")

    args.output.mkdir(parents=True, exist_ok=True)
    with mp.Pool(args.workers, initializer=_start) as pool:
        for name, limit in (("train", args.max_train), ("test", args.max_test), ("challenge", 0)):
            if not groups[name]:
                continue
            X, y, t, about = build(groups[name], limit, pool,
                                   groups["row_types"] if name == "challenge" else None)
            np.save(args.output / f"X_{name}.npy", X)
            np.save(args.output / f"y_{name}.npy", y)
            np.save(args.output / f"t_{name}.npy", t)
            # Row metadata (hash, file type, family) for per-type / per-family
            # evaluation and for checking overlap between the splits.
            (args.output / f"meta_{name}.json").write_text(json.dumps(about))
            print(name, X.shape, "malicious:", int(y.sum()), "benign:", int((y == 0).sum()), flush=True)


if __name__ == "__main__":
    main()
