"""EMBER2024 engine: the app scores PE files with the model trained by
training/train_compare.py, using the same 2,568-feature extractor as the
training data, the threshold fixed on validation data, and real SHAP values.

The real model is not in git, so these tests train a tiny stand-in XGBoost on
random 2,568-wide rows and save it in the layout train_compare.py writes
(``xgboost.joblib`` + ``results.json``)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

np = pytest.importorskip("numpy")
xgboost = pytest.importorskip("xgboost")
pytest.importorskip("signify")
joblib = pytest.importorskip("joblib")

from malsight.config import settings  # noqa: E402
from malsight.ml import ember2024  # noqa: E402

FIXTURES = Path(__file__).resolve().parent.parent / "samples"
THRESHOLD = 0.8504


def _fixture(name: str) -> bytes:
    path = FIXTURES / name
    if not path.is_file():
        pytest.skip("fixtures not generated; run: python tests/make_fixtures.py")
    return path.read_bytes()


def _write_model(folder: Path, *, features: int = ember2024.FEATURE_DIM,
                 quick: bool = False) -> Path:
    rng = np.random.default_rng(7)
    X = rng.random((300, features), dtype=np.float32)
    y = (X[:, 1] > 0.5).astype(int)          # column 1 = whole-file entropy
    model = xgboost.XGBClassifier(n_estimators=8, max_depth=3, random_state=1)
    model.fit(X, y)
    folder.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, folder / "xgboost.joblib")
    (folder / "results.json").write_text(json.dumps({
        "quick": quick, "features": features,
        "rows": {"learn": 352464, "validate": 46604, "test": 150356},
        "results": {"xgboost": {"roc_auc": 0.9968, "brier": 0.0215,
                                "threshold_1pct": THRESHOLD, "recall_at_1pct": 0.9426,
                                "real_false_alarms_1pct": 0.0088,
                                "challenge_caught_at_1pct": 0.5405,
                                "rows_learned": 352464}},
    }))
    return folder


@pytest.fixture()
def model_dir(tmp_path, monkeypatch):
    folder = _write_model(tmp_path / "ember2024")
    monkeypatch.setattr(settings, "EMBER2024_DIR", str(folder))
    monkeypatch.setattr(settings, "ML_ENGINE", "auto")
    return folder


def test_every_one_of_the_2568_positions_has_a_unique_readable_name():
    names = ember2024._build_names(ember2024._extractor())
    assert len(names) == ember2024.FEATURE_DIM
    assert len({n for n, _, _ in names}) == ember2024.FEATURE_DIM
    assert all(len(n) <= 96 and label for n, label, _ in names)   # fits shap_values columns
    by_name = {n: i for i, (n, _, _) in enumerate(names)}
    # Spot checks against the extractor's documented layout.
    assert by_name["general.size"] == 0 and by_name["general.entropy"] == 1
    assert by_name["histogram.byte_00"] == 7
    assert names[-1][0] == "pefilewarnings.count"


def test_scores_a_pe_with_the_validation_threshold_and_explains_it(model_dir):
    engine = ember2024.Ember2024Engine(model_dir)
    result, vector = engine.predict(_fixture("benign_tool.exe"))
    assert vector.shape == (1, ember2024.FEATURE_DIM)
    assert result.model_source == "ember2024" and result.model_name == "xgboost-ember2024"
    assert result.decision_threshold == pytest.approx(THRESHOLD)
    expected = "malicious" if result.calibrated_probability >= THRESHOLD else "benign"
    assert result.label == expected
    assert result.training_metrics["training_rows"] == 352464
    assert result.training_metrics["threshold_rule"].startswith("1% false alarms")

    explanation = engine.explain(vector, result, top_k=5)
    assert explanation.engine == "shap-tree" and explanation.units == "log-odds"
    assert explanation.entries, "a scored file gets a feature-level explanation"
    # TreeSHAP is additive: base + all contributions = the model's margin.
    booster = engine.model.get_booster()
    contribs = booster.predict(xgboost.DMatrix(vector, feature_names=booster.feature_names),
                               pred_contribs=True)[0]
    margin = booster.predict(xgboost.DMatrix(vector, feature_names=booster.feature_names),
                             output_margin=True)[0]
    assert float(contribs.sum()) == pytest.approx(float(margin), abs=1e-4)
    top = explanation.entries[0]
    assert top["feature"] in {n for n, _, _ in engine.names} and top["explanation"]


def test_refuses_bytes_that_are_not_a_pe(model_dir):
    engine = ember2024.Ember2024Engine(model_dir)
    with pytest.raises(ember2024.NotAPEFile):
        engine.predict(b"this is a text file renamed to .exe\n" * 50)


@pytest.mark.parametrize("problem", ["quick", "wrong_width", "missing"])
def test_an_unusable_model_is_not_loaded(tmp_path, problem):
    folder = tmp_path / "m"
    if problem == "quick":
        _write_model(folder, quick=True)
    elif problem == "wrong_width":
        _write_model(folder, features=100)
    engine = ember2024.Ember2024Engine(folder)
    assert engine.load() is False and engine.error


def test_engine_selection(model_dir, monkeypatch):
    assert ember2024.active_engine() is not None
    monkeypatch.setattr(settings, "ML_ENGINE", "ember2018")
    assert ember2024.active_engine() is None
    monkeypatch.setattr(settings, "ML_ENGINE", "auto")
    monkeypatch.setattr(settings, "EMBER2024_DIR", str(model_dir.parent / "absent"))
    assert ember2024.active_engine() is None


def test_the_agent_classifies_a_pe_with_the_ember2024_model(model_dir):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from malsight.agent.orchestrator import OrchestratorAgent
    from malsight.db import repository as repo
    from malsight.db.models import Base, Sample

    data = _fixture("benign_tool.exe")
    engine = create_engine("sqlite://", poolclass=StaticPool,
                           connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory() as session:
        sample = Sample(sample_id="MS-2026-E24", original_filename="benign_tool.exe",
                        safe_filename="benign_tool.exe", extension=".exe", size=len(data),
                        md5=hashlib.md5(data).hexdigest(), sha1=hashlib.sha1(data).hexdigest(),
                        sha256=hashlib.sha256(data).hexdigest(),
                        vault_path="vault/MS-2026-E24", defang_method="aes")
        session.add(sample)
        session.flush()
        run = repo.create_run(session, sample, pipeline="pe")
        session.commit()
        OrchestratorAgent(session).run(sample, run, data)
        run = repo.get_run(session, run.run_id)
        classification = run.classifications[-1]
        assert classification.model_source == "ember2024"
        assert classification.decision_threshold == pytest.approx(THRESHOLD)
        assert classification.shap_values, "SHAP values are stored for the run page"
        step = next(s for s in run.steps if s.action == "classify")
        assert "2,568 features" in step.rationale and "1% false alarms" in step.rationale


def test_the_system_page_shows_the_ember2024_model_card(model_dir):
    from fastapi.testclient import TestClient

    from malsight.web.app import create_app

    response = TestClient(create_app()).get("/system", headers={"accept": "text/html"})
    assert response.status_code == 200
    page = response.text
    assert "xgboost-ember2024" in page and "2,568" in page
    assert "Malware caught at 1% false alarms" in page and "0.9426" in page
    assert "Challenge set caught" in page
