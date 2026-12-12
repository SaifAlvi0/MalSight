"""Live evidence of how MalSight's machine learning works, step by step.

Takes one analysis run from the database and replays the ML part of it in
front of the audience, with the deployed model:

  1. the feature vector the agent built from the static-analysis evidence;
  2. the trained model file being loaded (type, training data, test scores);
  3. the model scoring that vector *now*, compared with the stored result;
  4. the SHAP explanation: which features pushed the score up or down;
  5. a what-if test: change the strongest feature and score again, to show
     the probability really comes from the model and not from a fixed value;
  6. how the ML score was weighed against the other evidence in the verdict.

EMBER 2018 model: nothing is opened, it only reads the stored 51-feature vector.
EMBER2024 model (2,568 features from the raw bytes): the sample is unsealed from
the encrypted vault into memory inside the container, exactly as the agent does,
and never written to disk or executed.

Run it inside the app container (the model and database live there):

    docker exec -i malsight python - < training/ml_live.py            # latest run
    docker exec -i malsight python - RUN-7db0fe07243b < training/ml_live.py
"""
import sys
import time
import warnings

warnings.filterwarnings("ignore")

from malsight.db.base import SessionLocal  # noqa: E402
from malsight.db.models import AnalysisRun  # noqa: E402
from malsight.features.schema import describe_feature  # noqa: E402
from malsight.ml import explain as explain_module  # noqa: E402
from malsight.ml.classifier import get_classifier  # noqa: E402


def line(title):
    print("\n" + "=" * 72 + "\n" + title + "\n" + "=" * 72)


def pick_run(session, wanted):
    query = session.query(AnalysisRun).order_by(AnalysisRun.id.desc())
    for run in query:
        if wanted and run.run_id != wanted and str(run.id) != wanted:
            continue
        if run.feature_vectors and run.classifications:
            return run
    return None


def main():
    wanted = sys.argv[1] if len(sys.argv) > 1 else None
    session = SessionLocal()
    run = pick_run(session, wanted)
    if run is None:
        print("No analysed executable with an ML result found"
              + (" for " + wanted if wanted else "") + ". Submit a .exe first.")
        return 1

    stored = run.classifications[-1]
    if stored.model_source == "ember2024":
        return ember2024_demo(run, stored)
    vector = run.feature_vectors[-1]
    names, values = list(vector.feature_names), [float(v) for v in vector.values]

    line("STEP 1  The file becomes numbers (feature vector)")
    print("run        {0}   file {1}".format(run.run_id, run.sample.original_filename))
    print("schema     {0}: {1} features, {2} non-zero".format(
        vector.schema_version, len(values), sum(1 for v in values if v)))
    print("examples (built by the agent from pefile, LIEF, YARA, capa, FLOSS ...):")
    shown = 0
    for name, value in zip(names, values):
        if value and shown < 12:
            print("  {0:<44} {1:>12.4g}".format(describe_feature(name).label[:44], value))
            shown += 1

    line("STEP 2  Load the trained model from disk")
    clf = get_classifier()
    started = time.perf_counter()
    clf.load()
    bundle = clf.bundle or {}
    metrics = bundle.get("metrics", {})
    model = bundle.get("raw_model") or bundle.get("model")
    print("file       {0}".format(clf.model_path))
    print("model      {0} ({1}), calibration {2}".format(
        clf.model_name, type(model).__name__, metrics.get("calibration", "none")))
    print("trained on {0}: {1:,} files, tested on {2:,} later, unseen files".format(
        bundle.get("source", "?"), metrics.get("training_rows", 0) or 0,
        metrics.get("test_rows", 0) or 0))
    for key in ("roc_auc", "accuracy", "precision", "recall", "f1"):
        if key in metrics:
            print("  {0:<9} {1:.4f}".format(key, metrics[key]))
    print("model uses {0} of the {1} features".format(len(clf._columns()), len(values)))
    print("loaded in  {0:.0f} ms".format((time.perf_counter() - started) * 1000))

    line("STEP 3  The model scores this file now (live)")
    started = time.perf_counter()
    live = clf.predict(values)
    print("probability malicious  {0:.4f}   (threshold {1})".format(
        live.calibrated_probability, live.decision_threshold))
    print("ML label               {0}, confidence {1}".format(
        live.label, live.confidence_band.replace("_", " ")))
    print("scored in              {0:.1f} ms".format((time.perf_counter() - started) * 1000))
    print("stored at analysis     {0:.4f} -> {1}".format(
        stored.calibrated_probability,
        "same result" if abs(stored.calibrated_probability - live.calibrated_probability) < 1e-6
        else "different (model was retrained since)"))

    line("STEP 4  Why? SHAP explanation (+ pushes to malicious, - to benign)")
    explanation = explain_module.explain(clf, values, live, top_k=8)
    print("engine {0}, units {1}, base value {2:.3f}".format(
        explanation.engine, explanation.units, explanation.base_value))
    for entry in explanation.entries:
        bar = ("+" if entry["shap_value"] > 0 else "-") * min(
            30, max(1, int(abs(entry["shap_value"]) * 10)))
        print("  {0:<38} value {1:>9.4g}  {2:+8.3f} {3}".format(
            entry["label"][:38], entry["value"], entry["shap_value"], bar))

    line("STEP 5  What-if: change the strongest feature and score again")
    if explanation.entries:
        top = explanation.entries[0]
        index = names.index(top["feature"])
        changed = list(values)
        # A binary flag is switched; a count or size is set to zero.
        changed[index] = 1.0 - values[index] if values[index] in (0.0, 1.0) else 0.0
        again = clf.predict(changed)
        print("feature    {0}: {1:g} -> {2:g}".format(top["label"], values[index],
                                                       changed[index]))
        print("score      {0:.4f} -> {1:.4f}   ({2})".format(
            live.calibrated_probability, again.calibrated_probability,
            "the model reacts to the evidence" if abs(
                again.calibrated_probability - live.calibrated_probability) > 1e-4
            else "no change"))
    else:
        print("no explanation available for this model")

    line("STEP 6  ML is one piece of evidence, not the verdict")
    print("ML said            {0} ({1:.3f})".format(stored.label, stored.calibrated_probability))
    print("MalSight verdict   {0} (confidence {1:.2f}, threat score {2})".format(
        run.verdict, run.confidence, getattr(run, "threat_score", "-")))
    if stored.label != run.verdict:
        print("-> The correlation engine overruled the model using YARA, capa and")
        print("   ATT&CK evidence. This is why ML never decides alone.")
    else:
        print("-> The model agrees with the rule-based evidence.")
    return 0


def ember2024_demo(run, stored):
    import numpy as np

    from malsight.core.security import QuarantineVault
    from malsight.ml.ember2024 import get_engine

    engine = get_engine()
    line("STEP 1  The file becomes numbers (EMBER2024 feature vector)")
    print("run        {0}   file {1}".format(run.run_id, run.sample.original_filename))
    data = QuarantineVault().load(run.sample.sample_id)   # memory only (SC-1)
    started = time.perf_counter()
    if not engine.load():
        print("EMBER2024 model not loaded: " + engine.error)
        return 1
    vector = engine.vector(data)
    values = vector[0]
    print("read {0:,} bytes from the encrypted vault; {1:,} features, {2:,} non-zero, "
          "built in {3:.0f} ms".format(len(data), values.size, int(np.count_nonzero(values)),
                                       (time.perf_counter() - started) * 1000))
    print("same extractor code as the training data (thrember, feature version 3). Examples:")
    for name, label, group in [engine.names[i] for i in (0, 1)] + [
            n for n in engine.names if n[0] in ("imports.function_count",
                                                 "imports.library_count",
                                                 "section.count", "section.max_entropy",
                                                 "authenticode.certs", "strings.count")]:
        print("  {0:<44} {1:>14,.4g}".format(label[:44], values[engine.names.index(
            (name, label, group))]))

    line("STEP 2  Load the trained model from disk")
    metrics = engine.training_metrics()
    print("file       {0}".format(engine.model_path))
    print("model      {0} ({1}), trained by train_compare.py".format(
        engine.model_name, type(engine.model).__name__))
    print("trained on {0:,} EMBER2024 PE files; tested once on {1:,} files from later "
          "weeks".format(metrics["training_rows"], metrics["test_rows"]))
    for key in ("roc_auc", "accuracy", "precision", "recall", "f1", "recall_at_1pct",
                "false_alarms_at_1pct_on_test", "challenge_caught_at_1pct"):
        if metrics.get(key) is not None:
            print("  {0:<29} {1:.4f}".format(key, metrics[key]))
    print("threshold  {0:.4f} = 1% false alarms on the validation weeks".format(
        engine.threshold))

    line("STEP 3  The model scores this file now (live)")
    started = time.perf_counter()
    live, vector = engine.predict(data)
    print("score malicious        {0:.4f}   (threshold {1:.4f})".format(
        live.calibrated_probability, live.decision_threshold))
    print("ML label               {0}, confidence {1}".format(
        live.label, live.confidence_band.replace("_", " ")))
    print("scored in              {0:.0f} ms (features + model)".format(
        (time.perf_counter() - started) * 1000))
    print("stored at analysis     {0:.4f} -> {1}".format(
        stored.calibrated_probability,
        "same result" if abs(stored.calibrated_probability - live.calibrated_probability) < 1e-4
        else "different (model was replaced since)"))

    line("STEP 4  Why? SHAP explanation (+ pushes to malicious, - to benign)")
    explanation = engine.explain(vector, live, top_k=8)
    print("engine {0}, units {1}, base value {2:.3f}".format(
        explanation.engine, explanation.units, explanation.base_value))
    for entry in explanation.entries:
        bar = ("+" if entry["shap_value"] > 0 else "-") * min(
            30, max(1, int(abs(entry["shap_value"]) * 5)))
        print("  {0:<40} value {1:>11.4g}  {2:+7.3f} {3}".format(
            entry["label"][:40], entry["value"], entry["shap_value"], bar))

    line("STEP 5  What-if: change the strongest feature and score again")
    if explanation.entries:
        top = explanation.entries[0]
        index = [n[0] for n in engine.names].index(top["feature"])
        changed = vector.copy()
        old = float(changed[0, index])
        changed[0, index] = 1.0 - old if old in (0.0, 1.0) else 0.0
        again = float(engine.model.predict_proba(changed)[0][1])
        print("feature    {0}: {1:g} -> {2:g}".format(top["label"], old,
                                                       float(changed[0, index])))
        print("score      {0:.4f} -> {1:.4f}   ({2})".format(
            live.calibrated_probability, again,
            "the model reacts to the evidence"
            if abs(again - live.calibrated_probability) > 1e-4 else "no change"))
    else:
        print("no explanation available for this model")

    line("STEP 6  ML is one piece of evidence, not the verdict")
    print("ML said            {0} ({1:.3f})".format(stored.label, stored.calibrated_probability))
    print("MalSight verdict   {0} (confidence {1:.2f}, threat score {2})".format(
        run.verdict, run.confidence, getattr(run, "threat_score", "-")))
    if stored.label != run.verdict:
        print("-> The correlation engine weighed the model against YARA, capa and")
        print("   ATT&CK evidence and reached a different verdict. ML never decides alone.")
    else:
        print("-> The model agrees with the rule-based evidence.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
