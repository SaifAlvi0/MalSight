"""The ML score enters the verdict on the model's own scale: its decision
threshold (0.8616 for EMBER2024) maps to 0.5, so a score the model itself
calls benign is never counted as evidence of malice."""
from types import SimpleNamespace as NS

import pytest

from malsight.intel.correlation import determine_verdict, model_signal

T = 0.8616


def _signal(score, threshold=T):
    return model_signal(NS(calibrated_probability=score, decision_threshold=threshold))


def test_the_threshold_maps_to_the_middle():
    assert _signal(T) == pytest.approx(0.5)
    assert _signal(0.0) == 0.0 and _signal(1.0) == pytest.approx(1.0)


def test_a_score_the_model_calls_benign_stays_below_the_middle():
    assert _signal(0.70) < 0.5              # was read as "70% malicious"
    assert _signal(0.93) > 0.5


def test_the_ranking_is_kept():
    scores = [0.0, 0.1, 0.5, 0.8, T, 0.9, 0.99, 1.0]
    signals = [_signal(s) for s in scores]
    assert signals == sorted(signals)


def test_a_model_deciding_at_one_half_is_unchanged():
    assert _signal(0.37, threshold=0.5) == 0.37
    assert _signal(0.37, threshold=None) == 0.37
    assert model_signal(None) == 0.0


def test_a_below_threshold_score_no_longer_pushes_a_weak_case_to_suspicious():
    common = dict(evidence_score=0.42 * 30, model_source="ember2024", native_ratio=1.0,
                  assessment=NS(sufficiency_score=0.82, contradictory_weight=0, supporting_weight=0))
    raw = 0.53
    before = determine_verdict(model_probability=raw, threat_score=35.8, **common)[0]
    after = determine_verdict(model_probability=_signal(raw),
                              threat_score=35.8 - 25 * raw + 25 * _signal(raw), **common)[0]
    assert before == "suspicious" and after == "benign"
