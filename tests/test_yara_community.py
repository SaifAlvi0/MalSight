"""Community YARA rules (YARA-Forge): weighted by score, family from the rule,
never mistaken for analyst rules, never corroboration on their own."""
from __future__ import annotations

from pathlib import Path

from malsight.tools.yara_tool import (
    _community_family,
    _community_weight,
    _match_evidence,
    _namespace_kind,
)


def test_namespace_kind():
    assert _namespace_kind(Path("rules/yara/yara-forge-core.yar")) == "community"
    assert _namespace_kind(Path("rules/yara/my_rules.yar")) == "user"


def test_weight_follows_the_rule_score():
    assert _community_weight({"score": 100}) == (3.0, "high")
    assert _community_weight({"score": 80}) == (2.4, "high")
    assert _community_weight({"score": 75}) == (1.8, "medium")
    assert _community_weight({"score": 65}) == (1.0, "low")
    assert _community_weight({"score": "n/a"}) == (1.8, "medium")


def test_family_from_malpedia_rules():
    assert _community_family("MALPEDIA_Win_Lumma_Auto", {}) == "Lumma"
    assert _community_family("OTHER_Rule", {"description": "Detects win.agent_tesla."}) == "Agent tesla"
    assert _community_family("SIGNATURE_BASE_Generic", {"description": "Generic loader"}) is None


def test_community_match_is_weighted_and_labelled():
    item = _match_evidence("MALPEDIA_Win_Lumma_Auto", {"score": 75, "author": "Felix Bilstein"},
                           ["$s1 @0x10: abc"], None, "yara", "library",
                           namespace="community_yara-forge-core")
    assert item["weight"] == 1.8 and item["severity"] == "medium"
    assert item["context"]["family"] == "Lumma"
    assert "YARA-Forge community rule" in item["description"]
    assert item["attack_technique"] is None          # cannot corroborate on its own
