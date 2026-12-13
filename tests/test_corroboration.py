"""Corroborated behaviour: what independent tools agree a sample does may not
be vetoed by the structural model, and generic runtime noise is not behaviour.

Regression for the static acceptance test (tests/static_corpus): a keylogger,
a persistence tool and an anti-analysis tool scored "benign" because the
EMBER model, which sees only how a file is built, vetoed two tools' agreement
on what its code does.
"""
from __future__ import annotations

from types import SimpleNamespace

from malsight.intel import correlation
from malsight.tools.floss_tool import FlossTool
from malsight.tools.base import StaticToolResult
from malsight.tools.strings_extract import ExtractedString, StringHarvest


def _ev(tool, technique, severity="high", weight=2.0, key=None):
    return {"source_tool": tool, "attack_technique": technique, "severity": severity,
            "weight": weight, "direction": "supporting", "key": key or "{0}.x".format(tool),
            "category": "capability", "confidence": 0.9, "context": {}}


def _correlate(evidence, model_probability=0.03):
    supporting = sum(e["weight"] for e in evidence if e["direction"] == "supporting")
    assessment = SimpleNamespace(supporting_weight=supporting, contradictory_weight=2.0,
                                 sufficiency_score=0.8, top_supporting=[])
    model = SimpleNamespace(calibrated_probability=model_probability, model_source="ember")
    return correlation.correlate(evidence_items=evidence, string_values=[], dynamic_events=[],
                                 classification=model, assessment=assessment, native_ratio=1.0)


def test_one_tool_alone_does_not_corroborate():
    found = correlation.corroborated_behaviour([_ev("capa", "T1056.001"),
                                                _ev("capa", "T1056.001")])
    assert found["techniques"] == {}


def test_two_independent_tools_corroborate_and_subtechniques_pool():
    found = correlation.corroborated_behaviour([_ev("capa", "T1056.001"),
                                                _ev("lief", "T1056", severity="medium")])
    assert found["techniques"] == {"T1056": ["capa", "pe-structure"]}
    assert found["high_impact"] == ["T1056"]


def test_lief_and_pefile_are_one_source():
    found = correlation.corroborated_behaviour([_ev("lief", "T1055"), _ev("pefile", "T1055")])
    assert found["techniques"] == {}


def test_generic_techniques_never_corroborate():
    found = correlation.corroborated_behaviour([_ev("capa", "T1027"), _ev("lief", "T1027"),
                                                _ev("capa", "T1622"), _ev("yara", "T1622")])
    assert found["techniques"] == {}


def test_model_cannot_veto_corroborated_behaviour():
    result = _correlate([_ev("capa", "T1547.001"), _ev("yara", "T1547.001")])
    assert result.verdict == "suspicious"
    assert result.threat_score >= 40


def test_two_behaviours_with_direct_harm_are_malicious():
    result = _correlate([_ev("capa", "T1486", "critical", 3.0), _ev("yara", "T1486", "critical", 3.0),
                         _ev("capa", "T1490"), _ev("floss", "T1490")])
    assert result.verdict == "malicious"
    assert result.threat_score >= 55


def test_uncorroborated_capability_stays_with_the_model():
    result = _correlate([_ev("capa", "T1547.001", weight=1.0)])
    assert result.verdict == "benign"


def test_known_good_reputation_still_wins():
    evidence = [_ev("capa", "T1543.003"), _ev("lief", "T1543.003"),
                {"source_tool": "reputation", "key": "reputation.known_good", "weight": 8.0,
                 "direction": "contradictory", "severity": "informational",
                 "attack_technique": None, "context": {"filename": "sc.exe", "signer": "Microsoft"}}]
    assert _correlate(evidence).verdict == "benign"


def _floss_evidence(stack=(), decoded=(), static=()):
    harvest = StringHarvest(
        static=[ExtractedString(v, 0, "ascii") for v in static],
        stack=[ExtractedString(v, 0, "stack") for v in stack],
        decoded=[ExtractedString(v, 0, "xor") for v in decoded])
    result = StaticToolResult(tool="floss")
    FlossTool()._emit_concealed(result, harvest, "native")
    return result.evidence


def test_hidden_url_and_command_are_reported_defanged():
    found = _floss_evidence(stack=["cmd.exe /c whoami /all"],
                            decoded=["http://decoded.malsight-c2.example/beacon"])
    assert len(found) == 1 and found[0]["severity"] == "critical"
    assert "decoded[.]malsight-c2[.]example" in found[0]["description"]
    assert "http://" not in found[0]["description"]


def test_indicator_also_in_plain_text_is_not_concealed():
    url = "http://update.malsight-c2.example/gate"
    assert _floss_evidence(decoded=[url], static=[url]) == []


def test_compiler_stack_noise_is_not_concealed():
    assert _floss_evidence(stack=["F0056514", "Lucida C"], decoded=["kpnJ"]) == []


def test_ransomware_observed_in_the_sandbox_is_decisive():
    """The running sample encrypted the seeded lab in the VM: malicious, whatever
    the structural model says."""
    observed = _ev("fim", "T1486", severity="critical", weight=3.0,
                   key="dynamic.ransomwarebehaviour")
    result = _correlate([observed], model_probability=0.03)
    assert result.verdict == "malicious"


def test_projected_ransomware_is_not_decisive():
    """A projection (nothing executed) carries no weight, so it can never decide."""
    projected = _ev("dynamic", "T1486", severity="informational", weight=0.0,
                    key="dynamic.ransomwarebehaviour")
    projected["direction"] = "neutral"
    result = _correlate([projected], model_probability=0.03)
    assert result.verdict != "malicious"
