"""
MalSight :: Component 8, EMBER2024 engine.

Scores a Windows PE file with a model the students trained on EMBER2024
(``training/train_compare.py``: 352,464 Win32 / Win64 / .NET files, weekly time
split, ROC AUC 0.9968 for XGBoost on the later test weeks; the deployed model is
the tuned one from ``training/tune_xgboost.py``, ROC AUC 0.9970).

How it differs from the EMBER 2018 model in ``classifier.py``
---------------------------------------------------------------
* The 2018 model sees the 51 features MalSight itself computes from its tools'
  findings. This model sees the 2,568 numbers EMBER2024 computes from the raw
  file bytes (feature version 3), built here by the *same* extractor code the
  training data was made with (vendored, see ``vendor/thrember``). A different
  extractor would give a different vector and a meaningless score.
* The decision threshold is the one fixed on the validation weeks so that at
  most 1% of benign files are flagged (``threshold_1pct`` in ``results.json``),
  never 0.5 and never chosen on the test data.
* The score is XGBoost's own log-loss output, not re-calibrated. On the test
  weeks its Brier score was 0.0215, so it reads as a probability; the label is
  still decided by the 1% threshold.

Model files (not in git, copied by the students):

    <MALSIGHT_DATA_DIR>/models/ember2024/xgboost.joblib
    <MALSIGHT_DATA_DIR>/models/ember2024/results.json

The file is only read as bytes; nothing is executed.
"""
from __future__ import annotations

import json
import threading
from pathlib import Path

from malsight.config import settings
from malsight.core.logging_conf import get_logger
from malsight.ml.classifier import ClassificationResult, _confidence_band

log = get_logger("malsight.ml.ember2024")

FEATURE_VERSION = 3
FEATURE_DIM = 2568
MODEL_SOURCE = "ember2024"

GROUP_LABELS = {
    "general": "General file information",
    "histogram": "Byte histogram",
    "byteentropy": "Byte / entropy histogram",
    "strings": "Strings",
    "header": "PE headers",
    "section": "Sections",
    "imports": "Imports",
    "exports": "Exports",
    "datadirectories": "Data directories",
    "richheader": "Rich header",
    "authenticode": "Authenticode signature",
    "pefilewarnings": "PE format warnings",
}


class NotAPEFile(ValueError):
    """The bytes do not start with an MZ header; the model must not score them."""


# ==========================================================================
# Feature names: one readable name per position of the 2,568 vector
# ==========================================================================
def _extractor():
    from malsight.ml.vendor.thrember.features import PEFeatureExtractor

    return PEFeatureExtractor()


def _build_names(extractor) -> list:
    """``[(name, label, group), ...]`` in vector order.

    Hashed blocks (imports, section names, exports, rich header) cannot be
    turned back into the strings that produced them, so they are named by
    bucket and say so rather than pretending to be a specific API.
    """
    names: list = []

    def add(group: str, key: str, label: str) -> None:
        names.append(("{0}.{1}".format(group, key), label, group))

    for feature in extractor.features:
        g = feature.name
        if g == "general":
            add(g, "size", "File size (bytes)")
            add(g, "entropy", "Whole-file entropy")
            add(g, "is_pe", "Parses as a PE file")
            for i in range(4):
                add(g, "start_byte_{0}".format(i), "File byte {0} value".format(i))
        elif g == "histogram":
            for i in range(256):
                add(g, "byte_{0:02x}".format(i), "Share of byte 0x{0:02X}".format(i))
        elif g == "byteentropy":
            for row in range(16):
                for col in range(16):
                    add(g, "h{0:02d}_b{1:x}".format(row, col),
                        "Bytes 0x{0:X}0-0x{0:X}F in windows of entropy {1:.1f}-{2:.1f}".format(
                            col, row / 2, (row + 1) / 2))
        elif g == "strings":
            add(g, "count", "Number of printable strings")
            add(g, "avg_length", "Average string length")
            add(g, "printables", "Printable characters in strings")
            for i in range(96):
                add(g, "char_{0:02x}".format(0x20 + i),
                    "Share of character {0!r} in strings".format(chr(0x20 + i)))
            add(g, "entropy", "Entropy of string characters")
            for key in sorted(feature.regex_idxs, key=feature.regex_idxs.get):
                safe = "".join(c if c.isalnum() else "_" for c in key)
                add(g, "has_" + safe, "Strings matching '{0}'".format(key))
        elif g == "header":
            for key in ("coff_timestamp", "coff_sections", "coff_symbols",
                        "coff_optional_header_size", "coff_symbol_table",
                        "machine", "subsystem", "image_version_major",
                        "image_version_minor", "linker_version_major",
                        "linker_version_minor", "os_version_major", "os_version_minor",
                        "subsystem_version_major", "subsystem_version_minor",
                        "size_of_code", "size_of_headers", "size_of_image",
                        "size_of_initialized_data", "size_of_uninitialized_data",
                        "stack_reserve", "stack_commit", "heap_reserve", "heap_commit",
                        "entry_point", "base_of_code", "image_base", "section_alignment",
                        "checksum", "rva_count"):
                add(g, key, "Header field " + key.replace("_", " "))
            for ch in feature._image_characteristics:
                add(g, "char_" + ch.lower(), "File characteristic " + ch)
            for ch in feature._dll_characteristics:
                add(g, "dll_" + ch.lower(), "DLL characteristic " + ch)
            for member in feature._dos_members:
                add(g, "dos_" + member, "DOS header " + member)
        elif g == "section":
            for key, label in (("count", "Number of sections"),
                               ("zero_size", "Sections with zero raw size"),
                               ("empty_name", "Sections with an empty name"),
                               ("rx", "Readable and executable sections"),
                               ("w", "Writable sections"),
                               ("max_entropy", "Highest section entropy"),
                               ("min_entropy", "Lowest section entropy"),
                               ("max_size_ratio", "Largest section size ratio"),
                               ("min_size_ratio", "Smallest section size ratio"),
                               ("max_vsize_ratio", "Largest virtual size ratio"),
                               ("min_vsize_ratio", "Smallest virtual size ratio")):
                add(g, key, label)
            for block, label, count in (("size", "Section name / size", 50),
                                        ("vsize", "Section name / virtual size", 50),
                                        ("entropy", "Section name / entropy", 50),
                                        ("props", "Section name / permission", 50),
                                        ("entry", "Entry-point section name", 10)):
                for i in range(count):
                    add(g, "{0}_hash_{1:02d}".format(block, i),
                        "{0} (hashed bucket {1})".format(label, i))
            add(g, "overlay_size", "Overlay size")
            add(g, "overlay_ratio", "Overlay share of the file")
            add(g, "overlay_entropy", "Overlay entropy")
        elif g == "imports":
            add(g, "function_count", "Number of imported functions")
            add(g, "library_count", "Number of imported DLLs")
            for i in range(256):
                add(g, "dll_hash_{0:03d}".format(i), "Imported DLL (hashed bucket {0})".format(i))
            for i in range(1024):
                add(g, "api_hash_{0:04d}".format(i),
                    "Imported function (hashed bucket {0})".format(i))
        elif g == "exports":
            add(g, "count", "Export block size")
            for i in range(128):
                add(g, "hash_{0:03d}".format(i), "Exported name (hashed bucket {0})".format(i))
        elif g == "datadirectories":
            order = ("EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC",
                     "DEBUG", "COPYRIGHT", "GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT",
                     "IAT", "DELAY_IMPORT", "COM_DESCRIPTOR", "RESERVED")
            for entry in order:
                add(g, entry.lower() + "_size", "{0} directory size".format(entry))
                add(g, entry.lower() + "_rva", "{0} directory address".format(entry))
            add(g, "has_relocs", "Has relocations")
            add(g, "has_dynamic_relocs", "Has dynamic relocations")
        elif g == "richheader":
            add(g, "pairs", "Rich header entries")
            for i in range(32):
                add(g, "hash_{0:02d}".format(i), "Rich header tool (hashed bucket {0})".format(i))
        elif g == "authenticode":
            for key, label in (("certs", "Authenticode signatures"),
                               ("self_signed", "Self-signed certificate in chain"),
                               ("empty_program_name", "Signature without program name"),
                               ("no_countersigner", "Signature without timestamp"),
                               ("parse_error", "Signature could not be parsed"),
                               ("chain_depth", "Certificate chain length"),
                               ("signing_time", "Latest signing time"),
                               ("signing_time_diff", "Signing time minus compile time")):
                add(g, key, label)
        elif g == "pefilewarnings":
            ordered = sorted(feature.warning_ids.items(), key=lambda kv: kv[1])
            by_id = {i: text for text, i in ordered}
            for i in range(feature.dim - 1):
                text = by_id.get(i, "unknown")
                add(g, "w{0:02d}".format(i), "pefile warning: " + text[:110])
            add(g, "count", "Number of pefile warnings")
        else:  # pragma: no cover - a future extractor version
            for i in range(feature.dim):
                add(g, "f{0}".format(i), "{0} feature {1}".format(g, i))
    return names


# ==========================================================================
# Engine
# ==========================================================================
class Ember2024Engine:
    """Loads one model trained by ``train_compare.py`` and scores raw PE bytes."""

    def __init__(self, folder: Path | None = None, model: str | None = None) -> None:
        self.folder = Path(folder) if folder else ember2024_dir()
        self.model_key = (model or settings.EMBER2024_MODEL).lower()
        self.model = None
        self.results: dict = {}
        self.metrics: dict = {}
        self.extractor = None
        self.names: list = []
        self.error = ""
        self._lock = threading.Lock()

    # -- files -----------------------------------------------------------
    @property
    def model_path(self) -> Path:
        return self.folder / "{0}.joblib".format(self.model_key)

    @property
    def results_path(self) -> Path:
        return self.folder / "results.json"

    def files_present(self) -> bool:
        return self.model_path.is_file() and self.results_path.is_file()

    @property
    def model_name(self) -> str:
        return "{0}-ember2024".format(self.model_key)

    @property
    def threshold(self) -> float:
        return float(self.metrics["threshold_1pct"])

    def load(self) -> bool:
        """True when the model, its threshold and the extractor are all usable."""
        if self.model is not None:
            return True
        with self._lock:
            if self.model is not None:
                return True
            if not self.files_present():
                self.error = "model files not found in {0}".format(self.folder)
                return False
            try:
                import joblib

                results = json.loads(self.results_path.read_text(encoding="utf-8"))
                metrics = (results.get("results") or {}).get(self.model_key)
                if not metrics or "threshold_1pct" not in metrics:
                    raise ValueError("results.json has no 1% threshold for "
                                     "'{0}'".format(self.model_key))
                if results.get("quick"):
                    # A --quick run is a smoke test, never a model to deploy.
                    raise ValueError("results.json is from a --quick run")
                extractor = _extractor()
                if extractor.dim != FEATURE_DIM:
                    raise ValueError("extractor gives {0} features, expected "
                                     "{1}".format(extractor.dim, FEATURE_DIM))
                model = joblib.load(self.model_path)
                expected = getattr(model, "n_features_in_", FEATURE_DIM)
                if int(expected) != FEATURE_DIM:
                    raise ValueError("model expects {0} features, the extractor gives "
                                     "{1}".format(expected, FEATURE_DIM))
            except Exception as exc:  # noqa: BLE001 - a broken model must not break analysis
                self.error = str(exc)
                log.warning("EMBER2024 model not loaded", extra={"error": self.error,
                                                                 "folder": str(self.folder)})
                return False
            self.results, self.metrics, self.extractor = results, metrics, extractor
            self.names = _build_names(extractor)
            self.model = model
            self.error = ""
            return True

    # -- inference -------------------------------------------------------
    def vector(self, data: bytes):
        import numpy as np

        # thrember builds a vector from any bytes (byte histograms, strings),
        # even for a text file; the model then returns a number that means
        # nothing. In testing a text file renamed to .exe scored 0.62.
        if data[:2] != b"MZ":
            raise NotAPEFile("not a PE file (no MZ header)")
        if not self.load():
            raise RuntimeError("EMBER2024 model unavailable: " + self.error)
        return np.asarray([self.extractor.feature_vector(data)], dtype=np.float32)

    def predict(self, data: bytes) -> tuple:
        """``(ClassificationResult, vector)`` for one file."""
        vector = self.vector(data)
        score = float(self.model.predict_proba(vector)[0][1])
        threshold = self.threshold
        return ClassificationResult(
            label="malicious" if score >= threshold else "benign",
            probability=score,
            calibrated_probability=score,
            decision_threshold=round(threshold, 6),
            confidence_band=_confidence_band(score, threshold),
            model_name=self.model_name,
            model_version="fv{0}".format(FEATURE_VERSION),
            model_source=MODEL_SOURCE,
            calibration_method="none",
            training_metrics=self.training_metrics(),
        ), vector

    def training_metrics(self) -> dict:
        m, rows = self.metrics, self.results.get("rows") or {}

        def r(key):
            value = m.get(key)
            return round(float(value), 4) if isinstance(value, (int, float)) else None

        return {
            "dataset": "EMBER2024 (Win32 + Win64 + .NET), feature version 3",
            "features": int(self.results.get("features") or FEATURE_DIM),
            "training_rows": int(m.get("rows_learned") or rows.get("learn") or 0),
            "validation_rows": int(rows.get("validate") or 0),
            "test_rows": int(rows.get("test") or 0),
            "evaluation": "weekly time split: trained on earlier weeks, tested once on later weeks",
            "roc_auc": r("roc_auc"), "pr_auc": r("pr_auc"), "accuracy": r("accuracy"),
            "precision": r("precision"), "recall": r("recall"), "f1": r("f1"),
            "brier": r("brier"),
            "threshold_rule": "1% false alarms on the validation weeks",
            "threshold_1pct": r("threshold_1pct"),
            "recall_at_1pct": r("recall_at_1pct"),
            "false_alarms_at_1pct_on_test": r("real_false_alarms_1pct"),
            # results.json's challenge figure mixes APK / ELF / PDF rows into a
            # PE model's score; the PE-only figure comes from
            # training/eval_challenge_scope.py (challenge_scope.json) when present.
            "challenge_caught_at_1pct": r("challenge_caught_at_1pct"),
            "challenge_scope_note": ("all file types incl. APK, ELF, PDF"
                                     if self._challenge_scope() else None),
            "challenge_pe_only_caught_at_1pct": (self._challenge_scope() or {}).get("rate"),
            "challenge_pe_only_files": (self._challenge_scope() or {}).get("total"),
            "calibration": "none: XGBoost log-loss output (Brier {0} on test)".format(r("brier")),
            "source": MODEL_SOURCE,
        }

    def _challenge_scope(self) -> dict | None:
        """PE-only challenge result written by training/eval_challenge_scope.py."""
        path = self.folder / "challenge_scope.json"
        try:
            pe = json.loads(path.read_text(encoding="utf-8")).get("pe_only") or {}
            return {"rate": round(float(pe["rate"]), 4), "total": int(pe["total"])}
        except (OSError, ValueError, KeyError, TypeError):
            return None

    # -- explanation -----------------------------------------------------
    def explain(self, vector, result, top_k: int | None = None):
        """Exact TreeSHAP contributions in log-odds, top ``top_k`` by size."""
        from malsight.ml.explain import Explanation

        import numpy as np

        top_k = top_k or settings.SHAP_TOP_K
        try:
            if hasattr(self.model, "get_booster"):  # XGBoost
                import xgboost

                booster = self.model.get_booster()
                matrix = xgboost.DMatrix(vector, feature_names=booster.feature_names)
                # Explain the same trees that scored the file: with early stopping,
                # predict_proba stops at best_iteration, the raw booster does not.
                best = getattr(self.model, "best_iteration", None)
                rng = (0, int(best) + 1) if best is not None else (0, 0)
                contributions = np.asarray(booster.predict(matrix, pred_contribs=True,
                                                           iteration_range=rng))[0]
            elif type(self.model).__name__.startswith("LGBM"):
                contributions = np.asarray(self.model.predict(vector, pred_contrib=True))[0]
            else:
                return Explanation("unavailable", 0.0, result.calibrated_probability, [])
        except Exception as exc:  # noqa: BLE001 - an unexplained score is still reported
            log.warning("EMBER2024 explanation failed", extra={"error": str(exc)})
            return Explanation("unavailable", 0.0, result.calibrated_probability, [])

        base = float(contributions[-1])
        values = vector[0]
        order = np.argsort(-np.abs(contributions[:-1]))
        peak = float(abs(contributions[order[0]])) or 1.0
        entries = []
        for index in order[:top_k]:
            contribution = float(contributions[index])
            if abs(contribution) <= 1e-9:
                break
            name, label, group = self.names[index]
            value = float(values[index])
            share = abs(contribution) / peak
            strength = ("strongly" if share >= 0.6 else
                        "moderately" if share >= 0.25 else "slightly")
            direction = "malicious" if contribution > 0 else "benign"
            entries.append({
                "feature": name,
                "label": label[:160],
                "group": GROUP_LABELS.get(group, group),
                "value": round(value, 6),
                "shap_value": round(contribution, 6),
                "direction": direction,
                "units": "log-odds",
                "explanation": "{0} = {1:g} pushed the EMBER2024 score {2} toward {3} "
                               "({4}).".format(label, value, strength, direction,
                                               GROUP_LABELS.get(group, group)),
            })
        return Explanation("shap-tree", base, result.calibrated_probability, entries,
                           units="log-odds")

    # -- model card ------------------------------------------------------
    def importances(self, top_k: int = 15) -> list:
        if not self.load():
            return []
        raw = getattr(self.model, "feature_importances_", None)
        if raw is None:
            return []
        import numpy as np

        raw = np.asarray(raw, dtype=float)
        total = float(raw.sum()) or 1.0
        rows = []
        for index in np.argsort(-raw)[:top_k]:
            name, label, group = self.names[index]
            rows.append({"feature": name, "label": label,
                         "group": GROUP_LABELS.get(group, group),
                         "importance": round(float(raw[index]) / total, 6)})
        return rows

    def model_card(self) -> dict:
        if not self.load():
            return {"status": "not_loaded", "error": self.error}
        return {
            "model_name": self.model_name,
            "model_version": "fv{0}".format(FEATURE_VERSION),
            "estimator": type(self.model).__name__,
            "training_source": MODEL_SOURCE,
            "trained_schema": "EMBER2024 feature version 3",
            "feature_count": FEATURE_DIM,
            "metrics": self.training_metrics(),
            "folder": str(self.folder),
            "intended_use": (
                "One signal for Windows PE files (EXE, DLL, .NET). The score is "
                "blended with the tools' evidence by the correlation engine; it is "
                "not a verdict on its own and must not be used to auto-block."),
            "limitations": (
                "Trained on EMBER2024 files first seen in 2023-2024 and tested on "
                "later weeks. On the separate challenge set of evasive malware it "
                "caught {0:.0%} at the 1% threshold, so packed or new families can "
                "be missed. Scores files from their bytes only; it knows nothing "
                "about behaviour. Hashed feature buckets (imports, section names) "
                "cannot be mapped back to a single API or name.").format(
                    float(self.metrics.get("challenge_caught_at_1pct") or 0.0)),
        }


# ==========================================================================
# Selection
# ==========================================================================
def ember2024_dir() -> Path:
    configured = settings.EMBER2024_DIR
    return Path(configured).resolve() if configured else settings.MODEL_DIR / "ember2024"


_ENGINE: Ember2024Engine | None = None
_ENGINE_KEY: tuple | None = None


def get_engine() -> Ember2024Engine:
    global _ENGINE, _ENGINE_KEY
    key = (str(ember2024_dir()), settings.EMBER2024_MODEL.lower())
    if _ENGINE is None or _ENGINE_KEY != key:
        _ENGINE, _ENGINE_KEY = Ember2024Engine(), key
    return _ENGINE


#: ``FeatureVector.schema_version`` of a stored EMBER2024 model input (thrember feature version 3).
EMBER2024_SCHEMA = "e2024v3"


def ember_input_provenance(vector, model_key: str) -> dict:
    """What identifies the exact model input: dimensions and a SHA-256 of the
    float32 values, so a re-extraction can be checked against it."""
    import hashlib

    import numpy as np
    values = np.asarray(vector, dtype="<f4").reshape(-1)
    return {"extractor": "thrember (vendored), feature version 3", "model": model_key,
            "dimensions": int(values.size), "dtype": "float32",
            "sha256": hashlib.sha256(values.tobytes()).hexdigest()}


def active_engine() -> Ember2024Engine | None:
    """The EMBER2024 engine when it should score PE files, else ``None``.

    ``MALSIGHT_ML_ENGINE``: ``auto`` (default) uses EMBER2024 when its model
    files are present and load; ``ember2024`` requires it (a load failure is
    logged and the EMBER 2018 model is used); ``ember2018`` never uses it.
    """
    choice = settings.ML_ENGINE.lower()
    if choice in ("ember2018", "legacy", "v1"):
        return None
    engine = get_engine()
    if choice == "auto" and not engine.files_present():
        return None
    return engine if engine.load() else None
