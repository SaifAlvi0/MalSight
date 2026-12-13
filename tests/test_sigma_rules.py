"""MalSight's Sigma rules (rules/sigma) are valid and agree with its own engines."""
from __future__ import annotations

import uuid

import pytest

from malsight.dynamic import guest_fim
from malsight.intel import sigma
from malsight.monitor.ransomware import recovery_inhibition

RULES = sigma.load_rules()
BY_TECHNIQUE = {tag: r for r in RULES for tag in r.get("tags", [])}


def test_every_rule_is_well_formed():
    assert len(RULES) >= 3
    for rule in RULES:
        for key in ("title", "id", "status", "description", "logsource", "detection", "level",
                    "tags"):
            assert key in rule, (rule["_file"], key)
        uuid.UUID(rule["id"])
        assert "condition" in rule["detection"]
        assert any(t.startswith("attack.t") for t in rule["tags"]), rule["_file"]
        assert rule["level"] in ("informational", "low", "medium", "high", "critical")
    assert len({r["id"] for r in RULES}) == len(RULES)


@pytest.mark.parametrize("command", [
    "cmd.exe /c echo vssadmin delete shadows /all /quiet",
    "vssadmin.exe Delete Shadows /All /Quiet",
    "wmic shadowcopy delete",
    "bcdedit /set {default} recoveryenabled no",
    "wbadmin delete catalog -quiet",
    "powershell Get-WmiObject Win32_ShadowCopy | ForEach-Object { $_.Delete() }",
    "reagentc /disable",
])
def test_t1490_rule_and_engine_agree_on_attacks(command):
    rule = BY_TECHNIQUE["attack.t1490"]
    assert sigma.matches(rule, {"CommandLine": command})
    assert recovery_inhibition(command)


@pytest.mark.parametrize("command", [
    "vssadmin list shadows",
    "wbadmin start backup -backupTarget:E:",
    "bcdedit /enum",
    "cmd.exe /c dir C:\\Users",
])
def test_t1490_rule_and_engine_agree_on_benign_commands(command):
    rule = BY_TECHNIQUE["attack.t1490"]
    assert not sigma.matches(rule, {"CommandLine": command})
    assert not recovery_inhibition(command)


def test_decoy_rule_matches_every_seeded_decoy_and_nothing_else():
    rule = next(r for r in RULES if "decoy" in r["_file"])
    for decoy in guest_fim.DECOYS:
        path = "C:\\Users\\pc\\" + decoy.replace("/", "\\")
        assert sigma.matches(rule, {"TargetFilename": path + ".msenc"})
    for ordinary in guest_fim.lab_files():
        if ordinary in guest_fim.DECOYS:
            continue
        assert not sigma.matches(rule, {"TargetFilename": "C:\\Users\\pc\\"
                                        + ordinary.replace("/", "\\")}), ordinary


def test_note_rule_matches_the_simulator_note_not_lab_documents():
    rule = next(r for r in RULES if "ransom_note" in r["_file"])
    note = "C:\\Users\\pc\\Documents\\MalSightLab\\Finance\\README_MALSIGHT_RESTORE.txt"
    assert sigma.matches(rule, {"TargetFilename": note})
    assert not sigma.matches(rule, {"TargetFilename":
                                    "C:\\Users\\pc\\Documents\\MalSightLab\\HR\\hr_notes.txt"})
    assert not sigma.matches(rule, {"TargetFilename": "C:\\Windows\\Temp\\README.txt"})


def test_condition_logic():
    rule = {"detection": {"a": {"X|contains": "foo"}, "b": {"Y": "bar"},
                          "condition": "a and not b"}}
    assert sigma.matches(rule, {"X": "xfoox", "Y": "baz"})
    assert not sigma.matches(rule, {"X": "xfoox", "Y": "BAR"})
