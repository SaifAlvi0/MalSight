"""The EMBER2024 challenge set mixes APK, ELF and PDF files with Windows
programs. A PE model must be scored on the PE rows only, and the other types
reported apart (audit 19 Dec 2026)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "training"))

import eval_challenge_scope  # noqa: E402
import prepare_ember2024  # noqa: E402


def _line(kind: str) -> str:
    return json.dumps({"sha256": "ab" * 32, "label": 1, "file_type": kind, "family": "x"})


def test_challenge_rows_follow_the_chosen_types():
    files = [Path(n) for n in ("2023-10-01_2023-10-07_Win32_train.jsonl",
                               "2023-10-01_2023-10-07_ELF_train.jsonl",
                               "2024-10-01_2024-10-07_Win32_test.jsonl",
                               "2023-10-01_2023-10-07_challenge_malicious.jsonl")]
    groups = prepare_ember2024.select_groups(files, ["Win32", "Win64", "Dot_Net"])
    assert [p.name for p in groups["train"]] == ["2023-10-01_2023-10-07_Win32_train.jsonl"]
    kept = [k for k in ("Win32", "Win64", "Dot_Net", "APK", "ELF", "PDF")
            if prepare_ember2024.row_wanted(_line(k), groups["row_types"])]
    assert kept == ["Win32", "Win64", "Dot_Net"]
    # the old behaviour is still available, but only when asked for
    everything = prepare_ember2024.select_groups(files, ["Win32"], all_challenge=True)
    assert prepare_ember2024.row_wanted(_line("PDF"), everything["row_types"])


def test_pe_headline_excludes_non_pe_rows():
    meta = ([{"file_type": "Win32", "family": "a"}] * 10 + [{"file_type": "PDF", "family": None}] * 10)
    scores = np.array([0.9] * 5 + [0.1] * 5 + [0.99] * 10)
    report = eval_challenge_scope.summarise(scores, meta, threshold=0.5)
    assert report["all_types"]["rate"] == 0.75          # inflated by the PDF rows
    assert report["pe_only"] == {"total": 10, "caught": 5, "rate": 0.5}
    assert report["by_type"]["PDF"]["in_scope"] is False
    assert "PDF/UNKNOWN" not in report["by_family"]


def test_model_card_reports_the_pe_only_figure(tmp_path):
    from malsight.ml.ember2024 import Ember2024Engine

    model = Ember2024Engine(folder=tmp_path)
    assert model._challenge_scope() is None
    (tmp_path / "challenge_scope.json").write_text(json.dumps(
        {"pe_only": {"total": 4868, "caught": 2453, "rate": 2453 / 4868}}))
    assert model._challenge_scope() == {"rate": 0.5039, "total": 4868}
