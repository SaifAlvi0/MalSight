"""Static ransomware evidence from YARA: the PowerShell / WMI shadow-copy
deletion (T1490) and community rules written for a ransomware family (T1486).
Found by comparing MalSight with ANY.RUN on Akira (0c8d5f2b...)."""
from __future__ import annotations

from malsight.tools.yara_rules import rule_index
from malsight.tools.yara_tool import _evaluate_rule, _match_evidence

_RULE = "MalSight_Ransomware_ShadowDeletion"


def _builtin():
    return rule_index()[_RULE]


def test_powershell_shadow_copy_deletion_is_found():
    data = b"\x00junk Get-WmiObject Win32_Shadowcopy | Remove-WmiObject \x00more"
    assert _evaluate_rule(_builtin(), data) is not None


def test_utf16_form_is_found_too():
    text = "Get-WmiObject Win32_ShadowCopy | Remove-WmiObject"
    assert _evaluate_rule(_builtin(), text.encode("utf-16-le")) is not None


def test_one_wmi_word_alone_is_not_enough():
    assert _evaluate_rule(_builtin(), b"SELECT * FROM Win32_ShadowCopy") is None
    assert _evaluate_rule(_builtin(), b"Remove-WmiObject -Class Win32_Process") is None


def _community(rule, description):
    return _match_evidence(rule, {"description": description, "score": 75,
                                  "author": "test"},
                           ["$x1 @0x0: x"], None, "yara", "native",
                           namespace="community_yara-forge-core")


def test_a_ransomware_family_rule_maps_to_t1486():
    item = _community("DITEKSHEN_MALWARE_Win_Akira", "Detects Akira Ransomware Windows")
    assert item["attack_technique"] == "T1486"


def test_other_community_rules_map_nothing():
    stealer = _community("DITEKSHEN_MALWARE_Win_Umbralstealer", "Detects Umbral infostealer")
    assert stealer["attack_technique"] is None
    # Not a malware rule, even though it mentions ransomware.
    hunting = _community("SIGNATURE_BASE_HKTL_Ransom_Note_Tool", "Detects ransomware notes tool")
    assert hunting["attack_technique"] is None
