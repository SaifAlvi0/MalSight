"""Web presentation helpers: readable durations, narrative parsing, the
decisive finding, and the agent's decision path."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from malsight import presentation as p


@pytest.mark.parametrize("ms, shown", [
    (0, "0 ms"), (None, "0 ms"), (820, "820 ms"), (31981, "32.0 s"),
    (1024000, "17 min 4 s"), (119999, "2 min 0 s"), ("x", "-")])
def test_duration(ms, shown):
    assert p.duration(ms) == shown


def test_tidy_counts_and_shouting():
    assert p.tidy("3 ATT&CK technique(s) were mapped across 1 tactic(s): Execution.") == \
        "3 ATT&CK techniques were mapped across 1 tactic: Execution."
    assert p.tidy("MS-1 is assessed as MALICIOUS (score 55).") == \
        "MS-1 is assessed as malicious (score 55)."
    assert p.tidy("CONTAIN FIRST. Isolate") == "Contain first. Isolate"


def test_insight_findings_are_parsed():
    blocks = p.insight_blocks(
        "2 supporting indicator(s) were recorded:\n"
        "1. [CRITICAL] Calls util.printf (CVE-2008-2992). [T1203] (weight 2.9, from pdf)\n"
        "2. [LOW] Plain finding (weight 0.4, from yara)")
    assert blocks[0] == {"type": "text", "text": "2 supporting indicators were recorded:"}
    first, second = blocks[1]["items"]
    assert first["severity"] == "critical" and first["technique"] == "T1203"
    assert first["source"] == "pdf" and first["weight"] == "2.9"
    assert first["text"] == "Calls util.printf (CVE-2008-2992)."
    assert second["technique"] is None and second["text"] == "Plain finding"


def test_insight_gap_notes_attach_to_their_item():
    blocks = p.insight_blocks("1. No import evidence [BLOCKING]\n"
                              "   Why it matters: a hole\n   Suggested: run lief")
    assert blocks[0]["items"][0]["notes"] == [("Why it matters", "a hole"),
                                              ("Suggested", "run lief")]


def test_free_text_is_left_alone():
    text = "The loader decrypts its payload [capa.encrypt] and injects it."
    assert p.insight_blocks(text) == [{"type": "text", "text": text}]


def _evidence(severity, weight, direction="supporting", text="A finding. More about it."):
    return SimpleNamespace(severity=severity, weight=weight, confidence=1.0, direction=direction,
                           description=text, value="", source_tool="capa", attack_technique=None)


def test_decisive_finding_only_for_flagged_verdicts():
    items = [_evidence("low", 9.0, text="Loud but low severity, very heavy. Extra."),
             _evidence("critical", 1.0, text="Deletes the volume shadow copies. Extra words."),
             _evidence("critical", 5.0, direction="contradictory")]
    found = p.decisive_finding(items, "malicious")
    assert found["lead"] == "Deletes the volume shadow copies" and found["rest"] == "Extra words."
    assert p.decisive_finding(items, "benign") is None
    assert p.decisive_finding([], "malicious") is None


def _step(i, phase, target=None, decision=None, ms=10, **delta):
    return SimpleNamespace(step_index=i, phase=phase, action="run", target=target, decision=decision,
                           duration_ms=ms, status="completed", state_delta=delta)


def test_decision_path_groups_consecutive_steps():
    run = SimpleNamespace(steps=[
        _step(0, "prepare"), _step(1, "route", "pdf"),
        _step(2, "collect", "yara", ms=1300), _step(3, "collect", "pdf"),
        _step(4, "assess", decision="run_tools", sufficiency=0.55),
        _step(5, "escalate", "similarity"),
        _step(6, "assess", decision="conclude", sufficiency=0.74),
        _step(7, "classify"), _step(8, "correlate"), _step(9, "conclude")])
    stages = p.decision_stages(run)
    assert [s["kind"] for s in stages] == ["sealed", "baseline", "assessed", "escalated",
                                           "assessed", "weighed", "verdict"]
    assert stages[0]["note"] == "pdf"
    assert [s["name"] for s in stages[1]["steps"]] == ["yara", "pdf"] and stages[1]["ms"] == 1310
    assert stages[4]["sufficiency"] == 0.74 and stages[4]["note"] == "enough to decide"


def test_decisive_finding_drops_tool_jargon():
    item = _evidence("high", 2.0, text="[Unpacked payload] capa: download and write a file "
                                       "[communication/c2/file-transfer] Matched at 1 location.")
    found = p.decisive_finding([item], "malicious")
    assert found["lead"].startswith("In the unpacked payload: download and write a file")
    assert "[" not in found["lead"]


def test_a_missing_vm_log_is_explained_in_plain_words():
    from malsight.presentation import tidy

    raw = "Dynamic analysis failed: vmrun copyFileFromGuestToHost failed (255): Error: A file was not found"
    text = tidy(raw)
    assert "copyFileFromGuestToHost" not in text
    assert text.startswith("Dynamic analysis failed: the sample ran")
    assert "event log could not be collected" in text
