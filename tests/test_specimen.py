"""The specimen map, the featured case, the redesigned reports, and the file
path indicator that used to swallow a line break."""
from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

from malsight import presentation, specimen
from malsight.intel.ioc import extract_from_strings
from malsight.reporting import renderers


def test_random_bytes_read_as_concealed():
    spec = specimen.measure(os.urandom(200_000))
    assert spec["shares"]["c"] > 95
    assert len(spec["cells"]) == len(spec["levels"]) == specimen.MAX_CELLS


def test_text_and_padding_are_told_apart():
    spec = specimen.measure(b"readable text, plenty of it. " * 2000 + b"\x00" * 58_000)
    assert 45 < spec["shares"]["t"] < 55 and 45 < spec["shares"]["e"] < 55


@pytest.mark.parametrize("data", [b"", b"\x00", b"A", b"%PDF-1.4", os.urandom(300)])
def test_tiny_files_never_fail_and_never_claim_encryption(data):
    spec = specimen.measure(data)
    assert len(spec["cells"]) == len(data) and "c" not in spec["cells"]


def test_map_collapses_into_few_paths():
    spec = specimen.measure(os.urandom(5000) + b"text " * 1000)
    paths = specimen.svg_paths(spec)
    assert len(paths) <= 16
    assert sum(p["d"].count("M") for p in paths) == len(spec["cells"])


def test_missing_sample_gives_no_map():
    assert specimen.for_sample(SimpleNamespace(sha256="0" * 64, sample_id="MS-2026-ZZZZZ")) is None


def test_featured_case_prefers_the_verdict_over_the_score():
    def run(i, verdict, score, status="completed"):
        return SimpleNamespace(id=i, verdict=verdict, threat_score=score, status=status)

    runs = [run(1, "suspicious", 65), run(2, "malicious", 55), run(3, "malicious", 55),
            run(4, "malicious", 99, "failed"), run(5, "benign", 5)]
    assert presentation.featured_run(runs).id == 3
    assert presentation.featured_run([]) is None


def test_unreadable_bytes_are_named_not_printed():
    assert "\ufffd" not in presentation.tidy("section \ufffd\ufffd.\ufffd is odd")


def test_file_path_indicator_stops_at_the_line_end():
    found = {i.value for i in extract_from_strings(["C:\\MalSightTestDoesNotExist", "vssadmin.exe"])}
    assert not any("\n" in v or "vssadmin" in v and v.startswith("C:") for v in found)
    found = {i.value for i in extract_from_strings(["C:\\Users\\Public\\My Docs\\drop.exe"])}
    assert "C:\\Users\\Public\\My Docs\\drop.exe" in found


def _payload():
    finding = {"lead": "Deletes <b>shadow</b> copies", "rest": "More.", "source": "yara",
               "technique": "T1490", "severity": "critical"}
    stage = {"kind": "baseline", "title": "Baseline tools", "ms": 10, "note": "", "sufficiency": None,
             "steps": [{"name": "yara", "ms": 10, "failed": False, "tool": True, "findings": 1, "index": 1,
                        "phase": "collect"}]}
    return {
        "meta": {"generator": "MalSight 1", "generated_at": "2026-11-24T00:00:00", "feature_schema": "v1"},
        "verdict": {"verdict": "malicious", "confidence": .8, "threat_score": 55.0, "severity": "high",
                    "malware_family": None, "summary": "A summary."},
        "decisive_finding": finding, "decision_path": [stage, dict(stage, kind="verdict", title="Verdict")],
        "specimen": specimen.measure(os.urandom(3000) + b"text " * 900),
        "sample": {"sample_id": "MS-1", "filename": "<x>.exe", "size": 1, "file_format": "pe", "entropy": 5.0,
                   "hashes": {"sha256": "a" * 64}},
        "run": {"run_id": "RUN-1"}, "limitations": ["None."], "classification": None,
        "explainability": {"top_features": []}, "dynamic": None, "timeline": [],
        "evidence": {"supporting": [{"severity": "high", "key": "yara.x", "description": "d", "source_tool": "yara",
                                     "implementation": "library", "weight": 2.0}], "contradictory": [],
                     "supporting_count": 1, "contradictory_count": 0, "neutral_count": 0},
        "attack": {"technique_count": 0, "techniques": []}, "iocs": {"actionable_count": 0, "actionable": []},
        "insights": [{"kind": "correlation", "title": "T", "body": "1. [HIGH] Finding (weight 1.0, from yara)"}],
        "tooling": {"executions": [{"tool": "yara", "implementation": "library", "status": "completed",
                                    "evidence_count": 1, "duration_ms": 1500}]},
    }


def test_html_report_is_self_contained_and_escaped():
    html = renderers.render_html(_payload()).decode("utf-8")
    assert "&lt;x&gt;.exe" in html and "<b>shadow</b>" not in html
    assert "http://" not in html and "https://" not in html      # no external request
    assert "<svg" in html and "Decisive finding" in html and "1.5 s" in html


def test_pdf_report_renders():
    pytest.importorskip("reportlab")
    blob = renderers.render_pdf(_payload())
    assert blob.startswith(b"%PDF") and len(blob) > 3000
