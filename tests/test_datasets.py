"""
MalSight :: dataset adapter tests.

The thing most worth testing here is **feature alignment**. A model trained on
a 51-feature subset that is handed the full 89-feature vector at inference will
not crash - it will quietly read the wrong columns and produce confident
nonsense. These tests pin the mapping.
"""
from __future__ import annotations


import pytest

from malsight.features.schema import FEATURE_NAMES
from malsight.ml.datasets import available, get_adapter
from malsight.ml.datasets import ember as ember_adapter

pytest.importorskip("sklearn")

FIXTURE_COUNT = 400


@pytest.fixture(scope="module")
def ember_fixture(tmp_path_factory):
    from tests.make_ember_fixture import main as make

    outdir = tmp_path_factory.mktemp("ember")
    make(str(outdir), count=FIXTURE_COUNT)
    return outdir


# ==========================================================================
class TestAdapterRegistry:
    def test_ember_is_registered(self):
        assert "ember" in available()
        assert get_adapter("ember") is ember_adapter

    def test_unknown_dataset_is_rejected(self):
        with pytest.raises(ValueError):
            get_adapter("definitely-not-a-dataset")


class TestFeatureSubset:
    def test_subset_is_a_strict_subset_of_the_v1_schema(self):
        """Every EMBER feature must exist in the live schema, or alignment
        silently drops columns."""
        for name in ember_adapter.EMBER_FEATURE_NAMES:
            assert name in FEATURE_NAMES, "{0} is not a v1 feature".format(name)

    def test_subset_and_missing_partition_the_schema(self):
        combined = set(ember_adapter.EMBER_FEATURE_NAMES) | set(
            ember_adapter.EMBER_MISSING_FEATURES)
        assert combined == set(FEATURE_NAMES)
        assert not (set(ember_adapter.EMBER_FEATURE_NAMES)
                    & set(ember_adapter.EMBER_MISSING_FEATURES))

    def test_tool_derived_features_are_excluded_not_zero_filled(self):
        """Zero-filling would train the model to ignore columns it later
        receives real values in."""
        missing = set(ember_adapter.EMBER_MISSING_FEATURES)
        for prefix in ("yara_", "capa_", "cfg_", "die_", "sim_"):
            assert any(n.startswith(prefix) for n in missing), \
                "{0}* should be excluded from the EMBER subset".format(prefix)

    def test_no_duplicates(self):
        names = list(ember_adapter.EMBER_FEATURE_NAMES)
        assert len(names) == len(set(names))

    def test_describe_reports_the_gap(self):
        meta = ember_adapter.describe()
        assert meta["feature_count"] == len(ember_adapter.EMBER_FEATURE_NAMES)
        assert meta["missing_count"] == len(ember_adapter.EMBER_MISSING_FEATURES)
        assert meta["feature_count"] + meta["missing_count"] == len(FEATURE_NAMES)


class TestRecordMapping:
    def test_vector_shape_and_order(self, ember_fixture):
        record, label = next(ember_adapter.iter_records(ember_fixture, limit=1))
        vector = ember_adapter.record_to_vector(record)
        assert len(vector) == len(ember_adapter.EMBER_FEATURE_NAMES)
        assert all(isinstance(v, float) for v in vector)

        mapping = ember_adapter.map_record(record)
        for index, name in enumerate(ember_adapter.EMBER_FEATURE_NAMES):
            assert vector[index] == pytest.approx(float(mapping.get(name, 0.0)))

    def test_empty_record_yields_zeros_not_an_exception(self):
        vector = ember_adapter.record_to_vector({})
        assert len(vector) == len(ember_adapter.EMBER_FEATURE_NAMES)

    @pytest.mark.parametrize("record", [
        {}, {"general": None}, {"header": {"coff": None, "optional": None}},
        {"section": {"sections": [None, "not-a-dict", {}]}},
        {"imports": {"a.dll": None}}, {"histogram": []},
        {"general": {"size": "not-a-number"}},
        {"header": {"coff": {"timestamp": "bad"}}},
    ])
    def test_malformed_records_never_raise(self, record):
        ember_adapter.record_to_vector(record)

    def test_import_derived_features_are_populated(self):
        record = {
            "general": {"size": 50000},
            "imports": {"KERNEL32.dll": ["VirtualAllocEx", "WriteProcessMemory",
                                         "CreateRemoteThread", "OpenProcess"]},
        }
        mapping = ember_adapter.map_record(record)
        assert mapping["api_process_injection"] > 0
        assert mapping["imp_chain_count"] >= 1
        assert mapping["imp_count_log"] > 0

    def test_entropy_comes_from_the_byte_histogram(self):
        flat = ember_adapter.map_record({"histogram": [100] * 256})
        spiked = ember_adapter.map_record({"histogram": [0] * 255 + [25600]})
        assert flat["file_entropy"] == pytest.approx(8.0, abs=0.01)
        assert spiked["file_entropy"] == pytest.approx(0.0, abs=0.01)


class TestLoading:
    def test_unlabelled_records_are_skipped(self, ember_fixture):
        rows, labels, stats = ember_adapter.load_dataset(ember_fixture)
        assert stats.unlabelled_skipped > 0
        assert set(labels) <= {0, 1}
        assert len(rows) == len(labels) == stats.labelled

    def test_limit_is_respected(self, ember_fixture):
        rows, labels, stats = ember_adapter.load_dataset(ember_fixture, limit=50)
        assert stats.records_read <= 50

    def test_missing_path_raises_a_useful_error(self, tmp_path):
        with pytest.raises(FileNotFoundError) as info:
            ember_adapter.load_dataset(tmp_path / "nope")
        assert "ember" in str(info.value).lower()


# ==========================================================================
class TestFeatureAlignment:
    """The failure this guards against is silent: wrong columns, no error."""

    @pytest.fixture(scope="class")
    @staticmethod
    def trained(tmp_path_factory):
        from tests.make_ember_fixture import main as make
        from malsight.config import settings
        from malsight.ml.classifier import MalSightClassifier

        outdir = tmp_path_factory.mktemp("ember_train")
        make(str(outdir), count=600)
        model_dir = tmp_path_factory.mktemp("models")
        original = settings.MODEL_DIR
        settings.MODEL_DIR = model_dir
        try:
            classifier = MalSightClassifier("randomforest")
            classifier.train_from_dataset("ember", outdir)
            yield classifier
        finally:
            settings.MODEL_DIR = original

    def test_model_records_its_subset_and_base_schema(self, trained):
        assert trained.trained_schema == "v1-ember"
        assert trained.bundle["base_schema"] == "v1"
        assert trained.bundle["feature_names"] == list(
            ember_adapter.EMBER_FEATURE_NAMES)

    def test_columns_map_to_the_exact_subset(self, trained):
        names = [FEATURE_NAMES[i] for i in trained._columns()]
        assert names == list(ember_adapter.EMBER_FEATURE_NAMES)

    def test_full_vector_is_projected_onto_the_right_columns(self, trained):
        # Each position carries its own index, so a misalignment is visible.
        full = [float(i) for i in range(len(FEATURE_NAMES))]
        aligned = trained._align(full)
        expected = [float(FEATURE_NAMES.index(n))
                    for n in ember_adapter.EMBER_FEATURE_NAMES]
        assert aligned == expected

    def test_predict_accepts_a_full_v1_vector(self, trained):
        result = trained.predict([0.5] * len(FEATURE_NAMES))
        assert result.label in ("malicious", "benign")
        assert 0.0 <= result.calibrated_probability <= 1.0
        assert result.model_source == "ember"

    def test_explanations_use_the_models_own_columns(self, trained):
        """A subset model must be explained over its own 51 columns. Passing the
        full 89-wide vector made every explainer fail on the EMBER model."""
        from malsight.ml.explain import explain

        full = [0.0] * len(FEATURE_NAMES)
        full[FEATURE_NAMES.index("imp_dll_count")] = 9.0
        result = trained.predict(full)
        explanation = explain(trained, full, result)
        assert explanation.engine in ("shap-tree", "tree-path", "occlusion")
        assert explanation.entries
        subset = set(ember_adapter.EMBER_FEATURE_NAMES)
        assert all(entry["feature"] in subset for entry in explanation.entries)

    def test_perfect_separability_is_flagged(self, trained):
        """A model reporting accuracy 1.0 must say so loudly, not quietly."""
        metrics = trained.bundle["metrics"]
        if metrics["accuracy"] >= 0.995 or metrics["brier"] <= 0.005:
            assert "separability_warning" in metrics


class TestTemporalSplit:
    """EMBER's test period is later than its training period. When both are
    present the model is evaluated on the later one, never a random shuffle."""

    def test_split_selection(self, tmp_path):
        (tmp_path / "train_features_0.jsonl").write_text("", encoding="utf-8")
        assert not ember_adapter.has_temporal_split(tmp_path)
        (tmp_path / "test_features.jsonl").write_text("", encoding="utf-8")
        assert ember_adapter.has_temporal_split(tmp_path)
        assert [p.name for p in ember_adapter.find_feature_files(tmp_path, "test")] == \
            ["test_features.jsonl"]

    def test_training_uses_the_later_period_as_holdout(self, tmp_path, monkeypatch):
        import shutil

        from malsight.config import settings
        from malsight.ml.classifier import MalSightClassifier
        from tests.make_ember_fixture import main as make

        make(str(tmp_path / "a"), count=300, seed=1)
        make(str(tmp_path / "b"), count=150, seed=2)
        data = tmp_path / "corpus"
        data.mkdir()
        shutil.copy(tmp_path / "a" / "train_features_fixture.jsonl",
                    data / "train_features_0.jsonl")
        shutil.copy(tmp_path / "b" / "train_features_fixture.jsonl",
                    data / "test_features.jsonl")
        monkeypatch.setattr(settings, "MODEL_DIR", tmp_path / "models")
        metrics = MalSightClassifier("randomforest").train_from_dataset("ember", data)
        assert metrics["evaluation"].startswith("temporal holdout")
        assert metrics["test_rows"] > 0
