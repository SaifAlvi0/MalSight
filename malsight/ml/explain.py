"""
MalSight :: Component 9 - explainability.

Produces per-feature contributions for a single prediction, ranked by absolute
influence, so an analyst can see *why* the classifier said what it said.

Three engines, in order of preference, each labelled in the output so nobody
mistakes one for another:

``shap-tree``
    The reference implementation (``shap.TreeExplainer``), used when the
    ``shap`` package is installed.  Exact Shapley values for tree ensembles.

``tree-path``
    Exact additive path decomposition over a random forest, computed directly
    from each tree's node values.  At every split on the sample's decision path
    the change in the node's class proportion is attributed to the split
    feature.  The result satisfies the same additivity property SHAP does -
    ``base value + sum(contributions) == prediction`` - which is what makes a
    waterfall chart meaningful.  It is the Saabas method: a well-defined
    attribution, and the predecessor SHAP was designed to improve on, but not
    identical to Shapley values.

``occlusion``
    Model-agnostic: hold the sample fixed, move one feature to its training
    median, and measure how the model's probability responds.  Works for any
    estimator including calibrated wrappers and gradient boosting.

Whichever engine runs, the output is converted into plain-language statements
using the feature schema's labels and descriptions.
"""
from __future__ import annotations

from dataclasses import dataclass

from malsight.config import settings
from malsight.core.logging_conf import get_logger
from malsight.features.schema import FEATURE_NAMES, describe_feature
from malsight.ml.classifier import MalSightClassifier

log = get_logger("malsight.ml.explain")

try:  # pragma: no cover - optional dependency
    import numpy as np

    _NUMPY = True
except Exception:  # noqa: BLE001
    np = None
    _NUMPY = False

# The shap package is imported only when an explanation actually needs it.
# Importing it eagerly loaded its compiled helper (_cutils.pyd) in every
# MalSight process, which Windows Smart App Control blocks as unsigned code -
# one security notification per start. XGBoost models never need it: XGBoost
# ships the same exact TreeSHAP algorithm in its own booster.
_SHAP_MODULE = None


def _load_shap():
    global _SHAP_MODULE
    if _SHAP_MODULE is None:
        try:  # pragma: no cover - optional dependency
            import shap as module
            _SHAP_MODULE = module
        except Exception:  # noqa: BLE001
            _SHAP_MODULE = False
    return _SHAP_MODULE or None


@dataclass
class Explanation:
    engine: str
    base_value: float
    prediction: float
    entries: list
    # The space the contributions live in. This is not cosmetic: SHAP on a
    # gradient-boosted model returns margin (log-odds) contributions, so a
    # value of +2.4 is perfectly normal there while +2.4 would be impossible
    # for the random forest, whose TreeExplainer works in probability space.
    # Reporting a number without its unit invites exactly the wrong reading.
    units: str = "probability"

    @property
    def unit_note(self) -> str:
        if self.units == "log-odds":
            return ("Contributions are in log-odds (margin) space, as returned by "
                    "SHAP for gradient-boosted trees. Sign and relative magnitude "
                    "are directly comparable; the values are not probabilities.")
        return ("Contributions are in probability space: base value plus all "
                "contributions reconstructs the model's output.")

    def to_dict(self) -> dict:
        return {
            "engine": self.engine,
            "base_value": round(self.base_value, 5),
            "prediction": round(self.prediction, 5),
            "units": self.units,
            "unit_note": self.unit_note,
            "entries": self.entries,
        }


def explain(classifier: MalSightClassifier, values: list,
            result, *, top_k: int | None = None) -> Explanation:
    """Explain one prediction. Never raises - an unexplained verdict is still
    reported, with the reason the explainer could not run."""
    top_k = top_k or settings.SHAP_TOP_K

    # The heuristic scorer is already additive; its own contributions are the
    # most faithful explanation available and need no approximation.
    if result.model_source == "heuristic":
        entries = _format(result.contributions, values, key="contribution")
        return Explanation("rule-weights", -2.4, result.calibrated_probability,
                           entries[:top_k])

    if not classifier.load() or classifier.bundle is None or not _NUMPY:
        return Explanation("unavailable", 0.0, result.calibrated_probability, [])

    bundle = classifier.bundle
    raw = bundle.get("raw_model")
    # A model trained on a corpus subset (EMBER: 51 of the 89 features) sees
    # only its own columns. Explaining it against the full vector handed SHAP
    # the wrong shape and mislabelled every contribution, so explain exactly
    # the vector the model was given, under the names it was trained with.
    names = list(bundle.get("feature_names") or FEATURE_NAMES)
    aligned = classifier._align(list(values))

    for engine_name, engine in (
        ("shap-tree", _explain_xgboost_native),
        ("shap-tree", _explain_shap),
        ("tree-path", _explain_tree_path),
        ("occlusion", _explain_occlusion),
    ):
        try:
            explanation = engine(bundle, raw, aligned, result, names)
        except Exception as exc:  # noqa: BLE001 - try the next engine
            log.debug("Explainer failed, falling through",
                      extra={"engine": engine_name, "error": str(exc)})
            continue
        if explanation is not None:
            explanation.entries = explanation.entries[:top_k]
            return explanation

    return Explanation("unavailable", 0.0, result.calibrated_probability, [])


# --------------------------------------------------------------------------
def _explain_xgboost_native(bundle: dict, raw, values: list, result,
                            names: list) -> Explanation | None:
    """Exact TreeSHAP from XGBoost itself (``pred_contribs``): the same values
    shap.TreeExplainer returns for a booster, without loading the shap package."""
    if raw is None or not hasattr(raw, "get_booster"):
        return None
    import xgboost

    booster = raw.get_booster()
    matrix = xgboost.DMatrix(np.asarray([values], dtype=float),
                             feature_names=booster.feature_names)
    # Explain the trees that predict: stop at best_iteration if early stopping set one.
    try:
        best = raw.best_iteration
    except AttributeError:
        best = None
    rng = (0, int(best) + 1) if best is not None else (0, 0)
    contributions = np.asarray(booster.predict(matrix, pred_contribs=True, iteration_range=rng))[0]
    base = float(contributions[-1])
    rows = [
        {"feature": name, "value": float(values[index]),
         "contribution": float(contributions[index])}
        for index, name in enumerate(names)
        if abs(float(contributions[index])) > 1e-9
    ]
    rows.sort(key=lambda r: abs(r["contribution"]), reverse=True)
    return Explanation("shap-tree", base, result.calibrated_probability,
                       _format(rows, values, units="log-odds"), units="log-odds")


def _explain_shap(bundle: dict, raw, values: list, result,
                  names: list) -> Explanation | None:
    shap = _load_shap()
    if shap is None or raw is None:
        return None
    explainer = shap.TreeExplainer(raw)
    vector = np.asarray([values], dtype=float)
    shap_values = explainer.shap_values(vector)

    # Binary classifiers return either a list per class or a 3-D array.
    if isinstance(shap_values, list):
        contributions = np.asarray(shap_values[-1][0], dtype=float)
        base = float(np.asarray(explainer.expected_value).flatten()[-1])
    else:
        array = np.asarray(shap_values)
        contributions = array[0, :, -1] if array.ndim == 3 else array[0]
        base = float(np.asarray(explainer.expected_value).flatten()[-1])

    rows = [
        {"feature": name, "value": float(values[index]),
         "contribution": float(contributions[index])}
        for index, name in enumerate(names)
        if abs(float(contributions[index])) > 1e-9
    ]
    rows.sort(key=lambda r: abs(r["contribution"]), reverse=True)

    # Boosted trees emit margin contributions; forests emit probabilities.
    units = "log-odds" if _is_boosted(raw) else "probability"
    return Explanation("shap-tree", base, result.calibrated_probability,
                       _format(rows, values, units=units), units=units)


def _is_boosted(estimator) -> bool:
    name = type(estimator).__name__.lower()
    return "xgb" in name or "boosting" in name or "lgbm" in name


def _explain_tree_path(bundle: dict, raw, values: list, result,
                       names: list) -> Explanation | None:
    """Exact additive path decomposition over a forest."""
    estimators = getattr(raw, "estimators_", None)
    if not estimators or not hasattr(estimators[0], "tree_"):
        return None

    vector = np.asarray(values, dtype=float)
    totals = np.zeros(len(names), dtype=float)
    bias_total = 0.0
    counted = 0

    for estimator in estimators:
        tree = estimator.tree_
        node = 0
        # value[node] is [[n_class0, n_class1]] for a classifier; convert to
        # the positive-class proportion so contributions are in probability space.
        current = _positive_proportion(tree, node)
        bias_total += current
        counted += 1

        while tree.children_left[node] != -1:
            feature = tree.feature[node]
            threshold = tree.threshold[node]
            node = (tree.children_left[node]
                    if vector[feature] <= threshold
                    else tree.children_right[node])
            nxt = _positive_proportion(tree, node)
            totals[feature] += nxt - current
            current = nxt

    if not counted:
        return None

    totals /= counted
    base = bias_total / counted

    rows = [
        {"feature": name, "value": float(values[index]),
         "contribution": float(totals[index])}
        for index, name in enumerate(names)
        if abs(float(totals[index])) > 1e-9
    ]
    rows.sort(key=lambda r: abs(r["contribution"]), reverse=True)
    return Explanation("tree-path", base, result.calibrated_probability,
                       _format(rows, values))


def _positive_proportion(tree, node: int) -> float:
    counts = tree.value[node][0]
    total = float(counts.sum())
    return float(counts[-1] / total) if total else 0.0


def _explain_occlusion(bundle: dict, raw, values: list, result,
                       names: list) -> Explanation | None:
    """Move one feature at a time to its training median and measure the shift."""
    model = bundle.get("model")
    medians = bundle.get("feature_medians")
    if model is None or not medians:
        return None

    vector = np.asarray(values, dtype=float)
    baseline = float(bundle.get("expected_value", 0.5))
    prediction = float(model.predict_proba(vector.reshape(1, -1))[0][1])

    # Only probe features that actually differ from the reference; the rest
    # cannot contribute, and probing all ~95 would mean 95 model calls.
    candidates = [
        index for index in range(len(names))
        if abs(vector[index] - float(medians[index])) > 1e-9
    ]
    if not candidates:
        return Explanation("occlusion", baseline, prediction, [])

    batch = np.repeat(vector.reshape(1, -1), len(candidates), axis=0)
    for row, index in enumerate(candidates):
        batch[row, index] = float(medians[index])
    occluded = model.predict_proba(batch)[:, 1]

    rows = [
        {"feature": names[index], "value": float(values[index]),
         "contribution": float(prediction - occluded[row])}
        for row, index in enumerate(candidates)
        if abs(float(prediction - occluded[row])) > 1e-6
    ]
    rows.sort(key=lambda r: abs(r["contribution"]), reverse=True)
    return Explanation("occlusion", baseline, prediction, _format(rows, values))


# --------------------------------------------------------------------------
def _format(rows: list, values: list, *, key: str = "contribution",
            units: str = "probability") -> list:
    """Turn raw contributions into analyst-readable entries."""
    mapping = dict(zip(FEATURE_NAMES, values))
    # Strength wording has to be relative to this explanation, not to a fixed
    # cutoff: a 0.12 contribution is "strong" in probability space and
    # negligible in log-odds space. Scaling against the largest contribution
    # present keeps the language honest under either unit.
    peak = max((abs(float(r.get(key, 0.0))) for r in rows), default=0.0) or 1.0

    entries = []
    for row in rows:
        name = row["feature"]
        spec = describe_feature(name)
        contribution = float(row.get(key, 0.0))
        value = float(row.get("value", mapping.get(name, 0.0)))
        direction = "malicious" if contribution > 0 else "benign"

        entries.append({
            "feature": name,
            "label": spec.label,
            "group": spec.group,
            "value": round(value, 4),
            "shap_value": round(contribution, 6),
            "direction": direction,
            "units": units,
            "explanation": _phrase(spec, value, contribution, peak),
        })
    return entries


def _phrase(spec, value: float, contribution: float, peak: float = 1.0) -> str:
    """One sentence an analyst can read without knowing what a SHAP value is."""
    pushed = "toward malicious" if contribution > 0 else "toward benign"
    share = abs(contribution) / peak if peak else 0.0
    if share >= 0.6:
        strength = "strongly"
    elif share >= 0.25:
        strength = "moderately"
    else:
        strength = "slightly"

    if spec.high_means == "malicious":
        observed = "elevated" if value > 0 else "absent"
    elif spec.high_means == "benign":
        observed = "present" if value > 0 else "absent"
    else:
        observed = "measured at {0:g}".format(value)

    return "{0} is {1}, pushing the classification {2} {3}. {4}".format(
        spec.label, observed, strength, pushed, spec.description
    )


def global_importances(classifier: MalSightClassifier, top_k: int = 15) -> list:
    """Model-level feature importances for the model card page."""
    importances = classifier.feature_importances()
    if not importances:
        return []
    ordered = sorted(importances.items(), key=lambda kv: kv[1], reverse=True)[:top_k]
    return [
        {
            "feature": name,
            "label": describe_feature(name).label,
            "group": describe_feature(name).group,
            "importance": round(value, 6),
        }
        for name, value in ordered
    ]
