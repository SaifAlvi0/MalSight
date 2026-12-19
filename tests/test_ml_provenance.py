"""Audit regressions: SHAP must explain the trees that predicted, and the
model's real input must be stored with a checksum."""
import math

import numpy as np
import pytest

xgboost = pytest.importorskip("xgboost")

from malsight.ml.classifier import ClassificationResult  # noqa: E402
from malsight.ml.ember2024 import EMBER2024_SCHEMA, Ember2024Engine, ember_input_provenance  # noqa: E402


def _early_stopped_engine():
    rng = np.random.default_rng(7)
    X = rng.normal(size=(400, 6)).astype(np.float32)
    y = (X[:, 0] + 0.5 * X[:, 1] + rng.normal(scale=0.8, size=400) > 0).astype(int)
    model = xgboost.XGBClassifier(n_estimators=300, max_depth=3, learning_rate=0.3,
                                  early_stopping_rounds=5, eval_metric="logloss")
    model.fit(X[:300], y[:300], eval_set=[(X[300:], y[300:])], verbose=False)
    assert model.best_iteration < 299          # early stopping really happened
    engine = Ember2024Engine.__new__(Ember2024Engine)
    engine.model = model
    engine.names = [("f%d" % i, "feature %d" % i, "general") for i in range(6)]
    return engine, X


def test_shap_explains_the_trees_that_predicted():
    engine, X = _early_stopped_engine()
    vector = X[:1]
    prob = float(engine.model.predict_proba(vector)[0][1])
    result = ClassificationResult(label="malicious" if prob >= 0.5 else "benign", probability=prob,
                                  calibrated_probability=prob, decision_threshold=0.5,
                                  confidence_band="high", model_name="t", model_version="1",
                                  model_source="test", calibration_method="none")
    explanation = engine.explain(vector, result, top_k=6)
    total = explanation.base_value + sum(e["shap_value"] for e in explanation.entries)
    # entries are rounded to 6 places and near-zero ones dropped
    assert 1 / (1 + math.exp(-total)) == pytest.approx(prob, abs=1e-4)
    assert explanation.units == "log-odds"


def test_model_input_provenance_is_deterministic():
    v = np.arange(2568, dtype=np.float32).reshape(1, -1)
    a, b = ember_input_provenance(v, "xgboost"), ember_input_provenance(v.copy(), "xgboost")
    assert a == b and a["dimensions"] == 2568 and len(a["sha256"]) == 64
    v[0, 5] += 1
    assert ember_input_provenance(v, "xgboost")["sha256"] != a["sha256"]
    assert len(EMBER2024_SCHEMA) <= 8                  # fits FeatureVector.schema_version


def test_large_files_skip_capas_failing_file_scope_mode(monkeypatch):
    """capa 9's pefile backend cannot run the standard rules; above the size
    limit MalSight must not attempt it and must say why it used its own rules."""
    from malsight.config import settings
    from malsight.tools import capa_tool
    from malsight.tools.base import ToolContext, ToolImplementation

    tool = capa_tool.CapaTool()
    monkeypatch.setattr(tool, "implementation", lambda: ToolImplementation.NATIVE)
    monkeypatch.setattr(settings, "CAPA_FULL_ANALYSIS_MAX_MB", 0)
    called = []
    monkeypatch.setattr(capa_tool, "run_tool", lambda *a, **k: called.append(a))
    from malsight.ingest.magic import FileIdentification
    data = b"MZ" + bytes(4096)
    ctx = ToolContext(sample_id="MS-TEST", data=data,
                      identification=FileIdentification(file_format="pe", is_pe=True))
    result = tool.analyze(ctx)
    assert called == []
    assert "NotImplementedError" in result.summary["native_skipped"]
    assert result.implementation == ToolImplementation.FALLBACK
