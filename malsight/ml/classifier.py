"""
MalSight :: Component 8 - ML classification.

Two estimators, both from scikit-learn, selected by configuration:

* ``randomforest``  - RandomForestClassifier
* ``gradientboost`` - XGBoost when installed, otherwise sklearn's
  HistGradientBoostingClassifier (the API-compatible stand-in)

Both are wrapped in ``CalibratedClassifierCV``.  Calibration matters more than
raw accuracy here: an uncalibrated forest reports 0.95 for things that are
right 70% of the time, and a triage queue sorted by a miscalibrated score is
worse than no score at all.  The calibrated probability is what the UI shows
and what the agent's assessment layer consumes.

Degradation path
----------------
If scikit-learn is unavailable the component still answers, using a transparent
weighted-rule scorer over the same feature vector, reporting
``model_source="heuristic"``.  The pipeline never silently loses a stage; it
reports which engine produced the number.
"""
from __future__ import annotations

import datetime as dt
import json
import math
from dataclasses import dataclass, field
from pathlib import Path

from malsight.config import settings
from malsight.core.logging_conf import get_logger
from malsight.features.schema import FEATURE_NAMES, SCHEMA_VERSION
from malsight.ml.synthetic import archetype_catalog, generate_corpus

log = get_logger("malsight.ml")

try:  # pragma: no cover - optional dependency
    import joblib
    import numpy as np
    from sklearn.calibration import CalibratedClassifierCV
    from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
    from sklearn.metrics import (
        accuracy_score,
        brier_score_loss,
        f1_score,
        precision_score,
        recall_score,
        roc_auc_score,
    )
    from sklearn.model_selection import train_test_split

    _SKLEARN = True
except Exception:  # noqa: BLE001
    _SKLEARN = False
    np = None

try:  # pragma: no cover - optional dependency
    from xgboost import XGBClassifier

    _XGBOOST = True
except Exception:  # noqa: BLE001
    _XGBOOST = False

MODEL_VERSION = "1.0.0"


@dataclass
class ClassificationResult:
    label: str
    probability: float
    calibrated_probability: float
    decision_threshold: float
    confidence_band: str
    model_name: str
    model_version: str
    model_source: str                    # bootstrap | corpus | heuristic
    calibration_method: str
    training_metrics: dict = field(default_factory=dict)
    contributions: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "label": self.label,
            "probability": round(self.probability, 4),
            "calibrated_probability": round(self.calibrated_probability, 4),
            "decision_threshold": self.decision_threshold,
            "confidence_band": self.confidence_band,
            "model": self.model_name,
            "model_version": self.model_version,
            "model_source": self.model_source,
            "calibration_method": self.calibration_method,
            "training_metrics": self.training_metrics,
        }


def _confidence_band(probability: float, threshold: float) -> str:
    """How far the probability sits from the decision boundary.

    A sample at 0.52 and one at 0.99 are both "malicious"; only one of them
    should be auto-actioned, and the band is what tells the analyst which.
    """
    distance = abs(probability - threshold)
    if distance >= 0.35:
        return "very_high"
    if distance >= 0.22:
        return "high"
    if distance >= 0.12:
        return "moderate"
    if distance >= 0.05:
        return "low"
    return "borderline"


# ==========================================================================
# Model wrapper
# ==========================================================================
class MalSightClassifier:
    """Loads, trains and applies the Component 8 model."""

    def __init__(self, model_name: str | None = None,
                 trained_schema: str | None = None) -> None:
        if model_name is None and trained_schema is None:
            model_name, trained_schema = resolve_model_choice()
        self.model_name = (model_name or settings.ML_MODEL_NAME).lower()
        # Which feature subset this model was trained on. "v1" is the full
        # schema; a dataset adapter may train on a named subset of it.
        schema = trained_schema or settings.ML_TRAINED_SCHEMA
        self.trained_schema = "v1" if schema == "auto" else schema
        self.bundle: dict | None = None
        self._column_index: list | None = None

    # -- persistence -----------------------------------------------------
    @property
    def model_path(self) -> Path:
        return settings.MODEL_DIR / "malsight_{0}_{1}.joblib".format(
            self.model_name, self.trained_schema
        )

    @property
    def card_path(self) -> Path:
        return settings.MODEL_DIR / "malsight_{0}_{1}_card.json".format(
            self.model_name, self.trained_schema
        )

    # -- feature alignment -----------------------------------------------
    def _columns(self) -> list:
        """Positions in the full v1 vector that this model was trained on.

        A model trained on a dataset subset must be fed exactly the columns it
        saw, in the order it saw them. Slicing here - rather than hoping the
        caller passes the right shape - is what stops an EMBER-trained model
        being handed 89 features it does not understand.
        """
        if self._column_index is not None:
            return self._column_index
        trained = list((self.bundle or {}).get("feature_names") or FEATURE_NAMES)
        position = {name: index for index, name in enumerate(FEATURE_NAMES)}
        self._column_index = [position[name] for name in trained if name in position]
        return self._column_index

    def _align(self, values: list) -> list:
        """Project a full v1 vector onto this model's training columns."""
        columns = self._columns()
        if len(columns) == len(FEATURE_NAMES) and len(values) == len(FEATURE_NAMES):
            return values
        return [float(values[i]) if i < len(values) else 0.0 for i in columns]

    def is_trained(self) -> bool:
        return self.bundle is not None or self.model_path.is_file()

    def load(self) -> bool:
        if self.bundle is not None:
            return True
        if not _SKLEARN or not self.model_path.is_file():
            return False
        try:
            self.bundle = joblib.load(self.model_path)
        except Exception as exc:  # noqa: BLE001 - a stale pickle must not be fatal
            log.warning("Failed to load model bundle; will retrain",
                        extra={"path": str(self.model_path), "error": str(exc)})
            return False

        # The *base* schema is what matters for compatibility: it is the shape
        # of the vector MalSight computes. A model trained on a named subset of
        # that base is fine - we slice for it - but a model trained against a
        # different base schema entirely cannot be aligned.
        base = self.bundle.get("base_schema", self.bundle.get("schema_version"))
        if base != SCHEMA_VERSION:
            log.warning("Stored model was trained against a different base schema",
                        extra={"stored": base, "current": SCHEMA_VERSION})
            self.bundle = None
            return False
        self._column_index = None
        return True

    def ensure_ready(self) -> None:
        """Load, or bootstrap-train on first use."""
        if self.load():
            return
        if _SKLEARN:
            self.train_bootstrap()

    # -- training --------------------------------------------------------
    def _make_estimator(self):
        if self.model_name in ("gradientboost", "gradient_boosting", "xgboost"):
            if _XGBOOST:
                return XGBClassifier(
                    n_estimators=240, max_depth=6, learning_rate=0.08,
                    subsample=0.9, colsample_bytree=0.9, reg_lambda=1.0,
                    eval_metric="logloss", tree_method="hist", random_state=42,
                ), "xgboost"
            return HistGradientBoostingClassifier(
                max_iter=240, max_depth=6, learning_rate=0.08, random_state=42,
            ), "sklearn-histgb"
        return RandomForestClassifier(
            n_estimators=320, max_depth=14, min_samples_leaf=3,
            max_features="sqrt", class_weight="balanced_subsample",
            n_jobs=-1, random_state=42,
        ), "sklearn-randomforest"

    def train_bootstrap(self, samples: int = 3000) -> dict:
        """Train on the synthetic archetype corpus."""
        if not _SKLEARN:
            raise RuntimeError("scikit-learn is not installed")

        rows, labels, origins = generate_corpus(samples=samples)
        metrics = self._fit(rows, labels, source="bootstrap", origins=origins)
        log.info("Bootstrap model trained", extra={"model": self.model_name, **metrics})
        return metrics

    def retrain_from_corpus(self, session, *, min_samples: int = 40,
                            blend_bootstrap: bool = True) -> dict:
        """Retrain on analyst-labelled samples from the evidence store.

        Labels come from sample tags: a sample tagged ``confirmed-malicious``
        or ``confirmed-benign`` is ground truth supplied by a human.  Below
        ``min_samples`` labelled examples we refuse rather than produce a model
        that looks trained but is not.
        """
        if not _SKLEARN:
            raise RuntimeError("scikit-learn is not installed")

        from sqlalchemy import select

        from malsight.db.models import FeatureVector, Sample

        rows: list[list] = []
        labels: list[int] = []

        samples = session.scalars(select(Sample)).all()
        for sample in samples:
            tags = {str(t).lower() for t in (sample.tags or [])}
            if "confirmed-malicious" in tags:
                label = 1
            elif "confirmed-benign" in tags:
                label = 0
            else:
                continue
            run = sample.runs[0] if sample.runs else None
            if not run:
                continue
            vector = session.scalar(
                select(FeatureVector)
                .where(FeatureVector.run_pk == run.id,
                       FeatureVector.schema_version == SCHEMA_VERSION)
                .order_by(FeatureVector.id.desc())
                .limit(1)
            )
            if vector and vector.values and len(vector.values) == len(FEATURE_NAMES):
                rows.append([float(v) for v in vector.values])
                labels.append(label)

        labelled = len(rows)
        if labelled < min_samples:
            return {
                "status": "insufficient_data",
                "labelled_samples": labelled,
                "required": min_samples,
                "message": (
                    "Only {0} analyst-labelled sample(s) available; {1} are required "
                    "before retraining. Tag samples 'confirmed-malicious' or "
                    "'confirmed-benign' in the dashboard to build the corpus."
                ).format(labelled, min_samples),
            }

        origins = ["corpus"] * labelled
        if blend_bootstrap:
            # Keep a share of synthetic data so rare archetypes do not vanish
            # from the decision surface while the real corpus is still small.
            synthetic_rows, synthetic_labels, synthetic_origins = generate_corpus(
                samples=max(600, labelled * 4)
            )
            rows = rows + synthetic_rows
            labels = labels + synthetic_labels
            origins = origins + synthetic_origins

        metrics = self._fit(rows, labels, source="corpus", origins=origins)
        metrics["labelled_samples"] = labelled
        metrics["blended_bootstrap"] = blend_bootstrap
        metrics["status"] = "trained"
        log.info("Model retrained from corpus", extra=metrics)
        return metrics

    def train_from_dataset(self, dataset: str, path, *, limit: int | None = None) -> dict:
        """Train on an external corpus via a dataset adapter.

        The adapter decides which v1 features it can supply; that subset
        becomes part of the model's identity, so an EMBER model and a bootstrap
        model are stored separately and never confused for one another.
        """
        if not _SKLEARN:
            raise RuntimeError("scikit-learn is not installed")

        from malsight.ml.datasets import get_adapter

        adapter = get_adapter(dataset)
        holdout = None
        if getattr(adapter, "has_temporal_split", lambda p: False)(path):
            # Train on the corpus's own training period, evaluate on its later
            # test period. A random split of the union would leak future
            # samples into training and flatter the metrics.
            rows, labels, stats = adapter.load_dataset(path, limit=limit, split="train")
            test_limit = max(1, limit // 3) if limit else None
            test_rows, test_labels, _ = adapter.load_dataset(path, limit=test_limit,
                                                             split="test")
            if len(set(test_labels)) == 2:
                holdout = (test_rows, test_labels)
        else:
            rows, labels, stats = adapter.load_dataset(path, limit=limit)
        if len(set(labels)) < 2:
            raise ValueError(
                "Dataset yielded only one class ({0} rows). Check --data-path "
                "and --limit.".format(len(labels))
            )

        self.trained_schema = adapter.SCHEMA_VERSION
        self._column_index = None
        metrics = self._fit(
            rows, labels, source=dataset,
            origins=[dataset] * len(labels),
            feature_names=list(adapter.EMBER_FEATURE_NAMES)
            if hasattr(adapter, "EMBER_FEATURE_NAMES")
            else list(FEATURE_NAMES),
            dataset_meta={"dataset": adapter.describe(), "stats": stats.to_dict()},
            holdout=holdout,
        )
        metrics.update(stats.to_dict())
        log.info("Model trained from dataset", extra={"dataset": dataset, **metrics})
        return metrics

    def _fit(self, rows: list, labels: list, *, source: str, origins: list,
             feature_names: list | None = None,
             dataset_meta: dict | None = None,
             holdout: tuple | None = None) -> dict:
        feature_names = list(feature_names or FEATURE_NAMES)
        X = np.asarray(rows, dtype=float)
        y = np.asarray(labels, dtype=int)

        if holdout is not None:
            X_train, y_train = X, y
            X_test = np.asarray(holdout[0], dtype=float)
            y_test = np.asarray(holdout[1], dtype=int)
            evaluation = "temporal holdout (corpus test period)"
        else:
            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=0.25, random_state=42, stratify=y
            )
            evaluation = "random 25% split"

        estimator, backend = self._make_estimator()
        method = settings.ML_CALIBRATION if settings.ML_CALIBRATION in ("isotonic", "sigmoid") \
            else "isotonic"
        calibrated = CalibratedClassifierCV(estimator, method=method, cv=4)
        calibrated.fit(X_train, y_train)

        probabilities = calibrated.predict_proba(X_test)[:, 1]
        predictions = (probabilities >= settings.ML_DECISION_THRESHOLD).astype(int)

        metrics = {
            "backend": backend,
            "calibration": method,
            "training_rows": int(len(X_train)),
            "test_rows": int(len(X_test)),
            "accuracy": round(float(accuracy_score(y_test, predictions)), 4),
            "precision": round(float(precision_score(y_test, predictions, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, predictions, zero_division=0)), 4),
            "f1": round(float(f1_score(y_test, predictions, zero_division=0)), 4),
            "roc_auc": round(float(roc_auc_score(y_test, probabilities)), 4),
            "brier": round(float(brier_score_loss(y_test, probabilities)), 4),
            "positive_rate": round(float(y.mean()), 4),
            "source": source,
            "evaluation": evaluation,
        }

        # A near-perfect score on held-out data is almost never good news. It
        # means the classes are trivially separable - a synthetic generator, a
        # leaked label, or duplicate rows across the split - and the resulting
        # model will assert certainty on real input it has no basis for. Flag
        # it rather than letting the number be quoted approvingly.
        if metrics["accuracy"] >= 0.995 or metrics["brier"] <= 0.005:
            metrics["separability_warning"] = (
                "Held-out accuracy {0} / Brier {1} indicates trivially separable "
                "classes. Expect leakage, duplicated rows across the split, or a "
                "synthetic corpus - not genuine performance. Do not quote these "
                "figures as a detection rate."
            ).format(metrics["accuracy"], metrics["brier"])
            log.warning("Suspiciously perfect training metrics",
                        extra={"accuracy": metrics["accuracy"],
                               "brier": metrics["brier"], "source": source})

        # A separate uncalibrated fit gives us impurity-based importances and a
        # tree structure for the fallback explainer.
        raw_estimator, _ = self._make_estimator()
        raw_estimator.fit(X_train, y_train)

        self.bundle = {
            "model": calibrated,
            "raw_model": raw_estimator,
            "feature_names": feature_names,
            # The subset trained on, and the base schema it is a subset of.
            "schema_version": self.trained_schema,
            "base_schema": SCHEMA_VERSION,
            "dataset": dataset_meta or {},
            "model_name": self.model_name,
            "model_version": MODEL_VERSION,
            "source": source,
            "metrics": metrics,
            "trained_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "base_rate": float(y_train.mean()),
            # Per-feature medians act as the reference point the explainer
            # occludes toward, so "what if this feature were typical?" is a
            # question we can actually answer.
            "feature_medians": np.median(X_train, axis=0).tolist(),
            "expected_value": float(
                calibrated.predict_proba(
                    np.median(X_train, axis=0).reshape(1, -1)
                )[0][1]
            ),
        }

        self._column_index = None
        settings.MODEL_DIR.mkdir(parents=True, exist_ok=True)
        joblib.dump(self.bundle, self.model_path)
        self._write_model_card(metrics, source, origins)
        return metrics

    def _write_model_card(self, metrics: dict, source: str, origins: list) -> None:
        """A model card is not decoration here - it is the honest record of what
        the accuracy figures do and do not mean."""
        distribution: dict[str, int] = {}
        for origin in origins:
            distribution[origin] = distribution.get(origin, 0) + 1

        card = {
            "model_name": self.model_name,
            "model_version": MODEL_VERSION,
            "schema_version": SCHEMA_VERSION,
            "trained_at": self.bundle["trained_at"] if self.bundle else None,
            "training_source": source,
            "metrics": metrics,
            "training_distribution": distribution,
            "trained_schema": self.trained_schema,
            "feature_count": len(self.bundle["feature_names"]) if self.bundle else 0,
            "dataset": (self.bundle or {}).get("dataset", {}),
            "intended_use": (
                "Triage assistance for Windows PE samples. Produces a calibrated "
                "probability to help an analyst order a queue; it is not an "
                "authoritative verdict and must not be used to auto-block."
            ),
            "limitations": model_limitations(source),
            "archetypes": archetype_catalog() if source == "bootstrap" else None,
        }
        self.card_path.write_text(json.dumps(card, indent=2), encoding="utf-8")

    # -- inference -------------------------------------------------------
    def predict(self, values: list) -> ClassificationResult:
        self.ensure_ready()
        threshold = settings.ML_DECISION_THRESHOLD

        if not _SKLEARN or self.bundle is None:
            return _heuristic_predict(values, threshold)

        vector = np.asarray([self._align(values)], dtype=float)
        calibrated_probability = float(self.bundle["model"].predict_proba(vector)[0][1])
        raw = self.bundle.get("raw_model")
        try:
            probability = float(raw.predict_proba(vector)[0][1]) if raw is not None \
                else calibrated_probability
        except Exception:  # noqa: BLE001
            probability = calibrated_probability

        label = "malicious" if calibrated_probability >= threshold else "benign"
        return ClassificationResult(
            label=label,
            probability=probability,
            calibrated_probability=calibrated_probability,
            decision_threshold=threshold,
            confidence_band=_confidence_band(calibrated_probability, threshold),
            model_name=self.model_name,
            model_version=MODEL_VERSION,
            model_source=self.bundle.get("source", "bootstrap"),
            calibration_method=self.bundle.get("metrics", {}).get("calibration", "none"),
            training_metrics=self.bundle.get("metrics", {}),
        )

    def feature_importances(self) -> dict:
        if not self.load() or self.bundle is None:
            return {}
        raw = self.bundle.get("raw_model")
        importances = getattr(raw, "feature_importances_", None)
        if importances is None:
            return {}
        return {
            name: round(float(value), 6)
            for name, value in zip(self.bundle["feature_names"], importances)
        }

    def model_card(self) -> dict:
        if self.card_path.is_file():
            try:
                return json.loads(self.card_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                pass
        return {"status": "not_trained"}


# ==========================================================================
# Heuristic fallback
# ==========================================================================
# Weights chosen to mirror the archetype separations in the synthetic corpus,
# so the two engines broadly agree on obvious cases.
_HEURISTIC_WEIGHTS: dict[str, float] = {
    "api_process_injection": 0.9, "api_credential_access": 0.9,
    "api_keylogging": 0.8, "api_crypto": 0.5, "api_anti_analysis": 0.5,
    "api_persistence": 0.5, "api_defense_evasion": 0.5, "api_network": 0.25,
    "imp_chain_weight": 0.5, "yara_max_weight": 0.9, "yara_match_count": 0.4,
    "capa_capability_count": 0.25, "capa_injection": 1.4, "capa_impact": 1.8,
    "capa_collection": 1.0, "capa_anti_analysis": 0.8, "capa_persistence": 0.7,
    "capa_c2": 0.7, "sec_wx_count": 1.4, "sec_max_entropy": 0.45,
    "str_stack_count": 0.8, "str_xor_count": 0.9, "str_command_count": 0.9,
    "tls_callback_count": 0.9, "imp_absent": 1.6, "imp_minimal": 0.8,
    "cfg_indirect_call_ratio": 1.2, "cfg_sparse_code": 1.2,
    "pe_timestamp_suspicious": 0.6, "die_protector": 0.8, "die_packer": 0.5,
    "embedded_pe_count": 0.8, "overlay_entropy": 0.2, "sim_max_score": 1.0,
    # Counter-indicators.
    "signature_valid": -2.2, "has_signature": -0.8, "pe_has_rich_header": -0.5,
    "pe_has_aslr": -0.4, "pe_has_dep": -0.4, "sec_entry_in_first": -0.5,
    "imp_count_log": -0.5, "exp_count_log": -0.2,
}


def _heuristic_predict(values: list, threshold: float) -> ClassificationResult:
    mapping = dict(zip(FEATURE_NAMES, values))
    score = -2.4  # intercept: assume benign until evidence accumulates
    contributions = []
    for name, weight in _HEURISTIC_WEIGHTS.items():
        value = float(mapping.get(name, 0.0))
        if not value:
            continue
        contribution = weight * value
        score += contribution
        contributions.append({"feature": name, "value": value,
                              "contribution": round(contribution, 4)})

    probability = 1.0 / (1.0 + math.exp(-score / 3.0))
    contributions.sort(key=lambda c: abs(c["contribution"]), reverse=True)

    return ClassificationResult(
        label="malicious" if probability >= threshold else "benign",
        probability=probability,
        calibrated_probability=probability,
        decision_threshold=threshold,
        confidence_band=_confidence_band(probability, threshold),
        model_name="weighted-heuristic",
        model_version=MODEL_VERSION,
        model_source="heuristic",
        calibration_method="logistic-squash",
        training_metrics={
            "note": (
                "scikit-learn is not installed. A transparent weighted-rule scorer "
                "produced this probability. It has no training metrics because it "
                "was not trained - every weight is a stated prior, visible in "
                "malsight/ml/classifier.py."
            )
        },
        contributions=contributions[:12],
    )


# Process-wide singleton; loading a 300-tree forest per request would be wasteful.
_CLASSIFIER: MalSightClassifier | None = None


def model_limitations(source: str) -> str:
    """What a reader must know before quoting this model's numbers."""
    if source == "bootstrap":
        return ("Trained on a synthetic archetype corpus. Accuracy figures describe "
                "how well the model learned the generator's archetypes, NOT real-world "
                "detection performance. Retrain on analyst-labelled samples before "
                "reading any number here as a detection rate.")
    if source == "ember":
        return ("Trained on EMBER 2018's 600,000 labelled Windows PE samples and "
                "measured on its 200,000-sample test set from a later period, so these "
                "are genuine held-out figures. Limits: the corpus dates from 2018, so "
                "newer families and packers are absent; only the 51 features MalSight "
                "can also compute are used (EMBER's own baseline uses 2,381); and "
                "EMBER's benign set contains a higher share of DLLs than its malware "
                "set, which is why 'Is a DLL' ranks first - a dataset bias, not a "
                "property of malware. Treat the probability as one signal among the "
                "evidence, never as a verdict on its own.")
    return ("Trained on analyst-labelled samples from this deployment's evidence "
            "store, blended with the synthetic archetype corpus. Performance is "
            "specific to the samples this deployment has seen and will not "
            "generalise to unrelated malware families.")


# Real-corpus models in order of preference. XGBoost first: on EMBER's
# temporal test period it scored ROC AUC 0.981 vs 0.978 for the forest, at
# 4.9 MB against 636 MB.
_REAL_CORPUS_MODELS = (("xgboost", "v1-ember"), ("randomforest", "v1-ember"))


def resolve_model_choice() -> tuple:
    """``(model_name, trained_schema)`` to load, honouring explicit settings."""
    if settings.ML_TRAINED_SCHEMA != "auto":
        return settings.ML_MODEL_NAME.lower(), settings.ML_TRAINED_SCHEMA
    for name, schema in _REAL_CORPUS_MODELS:
        if (settings.MODEL_DIR / "malsight_{0}_{1}.joblib".format(name, schema)).is_file():
            return name, schema
    return settings.ML_MODEL_NAME.lower(), "v1"


def get_classifier() -> MalSightClassifier:
    global _CLASSIFIER
    name, schema = resolve_model_choice()
    if (_CLASSIFIER is None or _CLASSIFIER.model_name != name
            or _CLASSIFIER.trained_schema != schema):
        _CLASSIFIER = MalSightClassifier(name, schema)
    return _CLASSIFIER


def sklearn_available() -> bool:
    return _SKLEARN
