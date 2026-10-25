"""
MalSight :: EMBER dataset adapter.

EMBER (Endgame Malware BEnchmark for Research) publishes ~1.1M labelled PE
samples as *pre-extracted features* in JSON Lines - no binaries, so no malware
handling, no isolated machine, and no legal exposure. That makes it the only
realistic way for this project to train on real data.

    https://github.com/elastic/ember

The feature-subset problem
--------------------------
MalSight's v1 schema has 89 features. EMBER can supply the structural, header,
import, export and string-derived ones. It cannot supply the tool-derived ones -
YARA matches, capa capabilities, Ghidra control-flow metrics, DIE packer
detections, corpus similarity - because those come from running tools over the
binary, and EMBER has no binaries.

Zero-filling the missing features would be the easy mistake. A model trained
that way sees those columns as constantly zero, learns nothing from them, and
is then handed non-zero values at inference time: out-of-distribution input on
features it never learned. Quietly wrong, and hard to notice.

So an EMBER-trained model is trained on an **explicit named subset**, and the
classifier records which subset it used. At inference MalSight computes the
full 89 and the classifier slices out the columns the model actually knows.
The cost is real and should be stated in any write-up: an EMBER-trained model
cannot see YARA or capa evidence. Those signals still reach the verdict - they
carry weight in the Component 10 assessment and the Component 12 correlation -
just not through the classifier.

Usage
-----
    python main.py train --dataset ember --data-path /path/to/ember2018 --limit 200000
"""
from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from malsight.core.logging_conf import get_logger
from malsight.features.schema import FEATURE_NAMES
from malsight.tools.api_intel import classify_imports, match_combinations

log = get_logger("malsight.ml.ember")

#: The v1 features EMBER can genuinely populate. Everything absent from this
#: tuple is tool-derived and has no EMBER equivalent.
EMBER_FEATURE_NAMES: tuple[str, ...] = (
    # file
    "file_size_log", "file_entropy", "file_chi_square_norm",
    # header
    "pe_is_dll", "pe_is_driver", "pe_is_64bit",
    "pe_subsystem_gui", "pe_subsystem_cui", "pe_subsystem_native",
    "pe_has_aslr", "pe_has_dep", "pe_timestamp_suspicious",
    "pe_linker_major", "pe_dotnet",
    # sections
    "sec_count", "sec_max_entropy", "sec_mean_entropy", "sec_wx_count",
    "sec_nonstandard_ratio", "sec_entry_in_first", "sec_vsize_rsize_ratio",
    "sec_executable_count",
    # imports
    "imp_count_log", "imp_dll_count", "imp_absent", "imp_minimal",
    "imp_unmatched_ratio", "imp_chain_count", "imp_chain_weight",
    # API categories
    "api_process_injection", "api_persistence", "api_anti_analysis",
    "api_privilege_escalation", "api_credential_access", "api_discovery",
    "api_network", "api_crypto", "api_keylogging", "api_screen_capture",
    "api_dynamic_resolution", "api_defense_evasion", "api_execution",
    "api_service_control",
    # structure
    "exp_count_log", "exp_notable", "tls_callback_count", "resource_count",
    "has_signature",
    # strings
    "str_count_log", "str_url_count", "str_registry_count",
)

#: Features the v1 schema has but EMBER cannot supply. Named explicitly so the
#: gap is documented rather than implied by absence.
EMBER_MISSING_FEATURES: tuple[str, ...] = tuple(
    name for name in FEATURE_NAMES if name not in EMBER_FEATURE_NAMES
)

SCHEMA_VERSION = "v1-ember"

_STANDARD_SECTIONS = {
    ".text", ".data", ".rdata", ".bss", ".idata", ".edata", ".pdata", ".rsrc",
    ".reloc", ".tls", ".debug", ".didat", ".didata", "CODE", "DATA", "BSS",
    ".sdata", ".srdata", ".xdata", "INIT", "PAGE", ".gfids", ".00cfg",
    ".textbss", ".sxdata", ".rodata",
}
_NOTABLE_EXPORTS = {"ServiceMain", "DllRegisterServer", "DllInstall",
                    "DllGetClassObject", "CPlApplet"}


@dataclass
class DatasetStats:
    path: str = ""
    files: int = 0
    records_read: int = 0
    labelled: int = 0
    unlabelled_skipped: int = 0
    malformed_skipped: int = 0
    malicious: int = 0
    benign: int = 0
    feature_count: int = 0
    feature_names: tuple = field(default_factory=tuple)

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "files": self.files,
            "records_read": self.records_read,
            "labelled": self.labelled,
            "unlabelled_skipped": self.unlabelled_skipped,
            "malformed_skipped": self.malformed_skipped,
            "malicious": self.malicious,
            "benign": self.benign,
            "positive_rate": round(self.malicious / self.labelled, 4) if self.labelled else 0.0,
            "feature_count": self.feature_count,
            "schema_version": SCHEMA_VERSION,
        }


# --------------------------------------------------------------------------
# Scaling helpers - must match malsight.features.engineering exactly, or a
# model trained here is being fed a different scale at inference time.
# --------------------------------------------------------------------------
def _log10(value) -> float:
    try:
        return round(math.log10(max(float(value), 0) + 1), 5)
    except (TypeError, ValueError):
        return 0.0


def _ratio(numerator, denominator) -> float:
    try:
        denominator = float(denominator)
        if not denominator:
            return 0.0
        return round(max(0.0, min(1.0, float(numerator) / denominator)), 5)
    except (TypeError, ValueError):
        return 0.0


def _flag(condition) -> float:
    return 1.0 if condition else 0.0


def _histogram_entropy(histogram) -> float:
    """Shannon entropy from EMBER's 256-bin byte histogram."""
    if not histogram:
        return 0.0
    total = float(sum(histogram))
    if total <= 0:
        return 0.0
    entropy = 0.0
    for count in histogram:
        if count:
            p = count / total
            entropy -= p * math.log2(p)
    return round(entropy, 5)


def _histogram_chi_square_norm(histogram) -> float:
    """Normalised uniformity, matching ``engineering._flag`` semantics."""
    if not histogram:
        return 0.0
    total = float(sum(histogram))
    if total <= 0:
        return 0.0
    expected = total / 256.0
    chi = sum((count - expected) ** 2 / expected for count in histogram if expected)
    return round(max(0.0, min(1.0, 1.0 - min(chi / (expected * 256), 1.0))), 5)


def _timestamp_is_suspicious(timestamp) -> bool:
    import datetime as dt

    try:
        timestamp = int(timestamp)
    except (TypeError, ValueError):
        return True
    if timestamp <= 0:
        return True
    try:
        moment = dt.datetime.fromtimestamp(timestamp, dt.timezone.utc)
    except (OverflowError, OSError, ValueError):
        return True
    now = dt.datetime.now(dt.timezone.utc)
    return moment > now or moment.year < 1995


# --------------------------------------------------------------------------
# Record -> feature mapping
# --------------------------------------------------------------------------
def map_record(record: dict) -> dict:
    """Map one EMBER raw-features record onto the v1-ember feature subset.

    Tolerant by construction: EMBER records vary across releases and some are
    partially populated, so every lookup is defaulted rather than assumed. A
    record that cannot be mapped yields zeros, not an exception.
    """
    features: dict[str, float] = {}

    general = record.get("general") or {}
    header = record.get("header") or {}
    coff = header.get("coff") or {}
    optional = header.get("optional") or {}
    section_block = record.get("section") or {}
    sections = section_block.get("sections") or []
    imports = record.get("imports") or {}
    exports = record.get("exports") or []
    strings = record.get("strings") or {}
    histogram = record.get("histogram") or []
    datadirs = record.get("datadirectories") or []

    # ---------------- file ----------------
    features["file_size_log"] = _log10(general.get("size", 0))
    features["file_entropy"] = _histogram_entropy(histogram)
    features["file_chi_square_norm"] = _histogram_chi_square_norm(histogram)

    # ---------------- header ----------------
    characteristics = set(coff.get("characteristics") or [])
    dll_characteristics = set(optional.get("dll_characteristics") or [])
    subsystem = str(optional.get("subsystem") or "").upper()

    features["pe_is_dll"] = _flag("DLL" in characteristics)
    features["pe_is_driver"] = _flag("NATIVE" in subsystem or "EFI" in subsystem)
    features["pe_is_64bit"] = _flag(str(optional.get("magic", "")).upper() == "PE32_PLUS")
    features["pe_subsystem_gui"] = _flag(subsystem == "WINDOWS_GUI")
    features["pe_subsystem_cui"] = _flag(subsystem == "WINDOWS_CUI")
    features["pe_subsystem_native"] = _flag(subsystem == "NATIVE")
    features["pe_has_aslr"] = _flag("DYNAMIC_BASE" in dll_characteristics)
    features["pe_has_dep"] = _flag("NX_COMPAT" in dll_characteristics)
    features["pe_timestamp_suspicious"] = _flag(
        _timestamp_is_suspicious(coff.get("timestamp", 0)))
    try:
        features["pe_linker_major"] = float(int(optional.get("major_linker_version", 0) or 0))
    except (TypeError, ValueError):
        features["pe_linker_major"] = 0.0
    features["pe_dotnet"] = _flag(any(
        str(d.get("name", "")).upper().startswith("CLR") and d.get("size")
        for d in datadirs if isinstance(d, dict)
    ))

    # ---------------- sections ----------------
    entropies, executable, wx, nonstandard, ratios = [], 0, 0, 0, []
    for section in sections:
        if not isinstance(section, dict):
            continue
        props = set(section.get("props") or [])
        size = float(section.get("size", 0) or 0)
        vsize = float(section.get("vsize", 0) or 0)
        if size:
            entropies.append(float(section.get("entropy", 0) or 0))
            if vsize:
                ratios.append(vsize / size)
        if "MEM_EXECUTE" in props:
            executable += 1
            if "MEM_WRITE" in props:
                wx += 1
        if (section.get("name") or "") not in _STANDARD_SECTIONS:
            nonstandard += 1

    features["sec_count"] = _log10(len(sections))
    features["sec_max_entropy"] = round(max(entropies), 5) if entropies else 0.0
    features["sec_mean_entropy"] = round(sum(entropies) / len(entropies), 5) if entropies else 0.0
    features["sec_wx_count"] = float(wx)
    features["sec_nonstandard_ratio"] = _ratio(nonstandard, len(sections))
    entry_name = section_block.get("entry")
    features["sec_entry_in_first"] = _flag(
        sections and isinstance(sections[0], dict) and sections[0].get("name") == entry_name)
    features["sec_vsize_rsize_ratio"] = round(min(max(ratios) if ratios else 1.0, 50.0), 5)
    features["sec_executable_count"] = float(executable)

    # ---------------- imports ----------------
    api_names: list[str] = []
    for functions in imports.values():
        for function in (functions or []):
            if isinstance(function, str) and function:
                api_names.append(function)

    features["imp_count_log"] = _log10(len(api_names))
    features["imp_dll_count"] = float(len(imports))
    is_dotnet = bool(features["pe_dotnet"])
    features["imp_absent"] = _flag(not api_names and not is_dotnet)
    features["imp_minimal"] = _flag(0 < len(api_names) <= 10)

    buckets = classify_imports(api_names)
    unmatched = buckets.get("_unmatched", {}).get("count", 0)
    features["imp_unmatched_ratio"] = _ratio(unmatched, max(len(api_names), 1))

    chains = match_combinations(api_names)
    features["imp_chain_count"] = float(len(chains))
    features["imp_chain_weight"] = round(min(sum(c["weight"] for c in chains), 20.0), 5)

    for category in ("process_injection", "persistence", "anti_analysis",
                     "privilege_escalation", "credential_access", "discovery",
                     "network", "crypto", "keylogging", "screen_capture",
                     "dynamic_resolution", "defense_evasion", "execution",
                     "service_control"):
        bucket = buckets.get(category, {})
        features["api_{0}".format(category)] = round(
            min(float(bucket.get("weight", 0.0)), 12.0), 5)

    # ---------------- structure ----------------
    features["exp_count_log"] = _log10(len(exports))
    features["exp_notable"] = float(len(_NOTABLE_EXPORTS.intersection(exports)))
    # EMBER records only presence, never the callback count.
    features["tls_callback_count"] = _flag(general.get("has_tls"))
    features["resource_count"] = float(general.get("has_resources") or 0)
    features["has_signature"] = _flag(general.get("has_signature"))

    # ---------------- strings ----------------
    features["str_count_log"] = _log10(strings.get("numstrings", 0))
    features["str_url_count"] = _log10(strings.get("urls", 0))
    features["str_registry_count"] = _log10(strings.get("registry", 0))

    return features


def record_to_vector(record: dict) -> list:
    """Ordered v1-ember vector for one record."""
    mapping = map_record(record)
    return [float(mapping.get(name, 0.0)) for name in EMBER_FEATURE_NAMES]


# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------
def find_feature_files(path: Path, split: str | None = None) -> list:
    """Locate EMBER's JSONL feature files.

    Accepts a directory (the usual ``ember2018/`` layout) or a single file.
    ``split="train"`` / ``"test"`` selects EMBER's own partition; ``None``
    returns both.
    """
    path = Path(path)
    if path.is_file():
        return [path] if split in (None, "train") else []
    if not path.is_dir():
        return []
    train = sorted(path.glob("train_features_*.jsonl"))
    test = sorted(path.glob("test_features*.jsonl"))
    if split == "train":
        return train or sorted(path.glob("*.jsonl"))
    if split == "test":
        return test
    return (train + test) or sorted(path.glob("*.jsonl"))


def has_temporal_split(path) -> bool:
    """EMBER's test files are drawn from a later period than its training
    files. Evaluating on them measures how a model ages - the honest number."""
    return bool(find_feature_files(path, "train")) and bool(find_feature_files(path, "test"))


def iter_records(path: Path, limit: int | None = None,
                 split: str | None = None) -> Iterator[tuple]:
    """Stream ``(record, label)`` pairs. Unlabelled (-1) records are skipped.

    Streaming rather than loading: EMBER's training set is several GB of JSON
    and materialising it would be pointless when every record is consumed once.
    """
    emitted = 0
    for file_path in find_feature_files(path, split):
        with open(file_path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    yield None, None
                    continue
                label = record.get("label", -1)
                try:
                    label = int(label)
                except (TypeError, ValueError):
                    label = -1
                yield record, label
                emitted += 1
                if limit and emitted >= limit:
                    return


def load_dataset(path, limit: int | None = None, split: str | None = None) -> tuple:
    """Return ``(X, y, stats)`` over the v1-ember feature subset."""
    path = Path(path)
    stats = DatasetStats(path=str(path),
                         feature_names=EMBER_FEATURE_NAMES,
                         feature_count=len(EMBER_FEATURE_NAMES))
    stats.files = len(find_feature_files(path, split))
    if not stats.files:
        raise FileNotFoundError(
            "No EMBER .jsonl feature files under {0}. Download the dataset from "
            "https://github.com/elastic/ember and point --data-path at the "
            "extracted directory.".format(path)
        )

    rows: list[list] = []
    labels: list[int] = []

    for record, label in iter_records(path, limit=limit, split=split):
        if record is None:
            stats.malformed_skipped += 1
            continue
        stats.records_read += 1
        if label not in (0, 1):
            stats.unlabelled_skipped += 1
            continue
        try:
            rows.append(record_to_vector(record))
        except Exception:  # noqa: BLE001 - one bad record must not stop a 1M-row load
            stats.malformed_skipped += 1
            continue
        labels.append(label)
        if label:
            stats.malicious += 1
        else:
            stats.benign += 1

    stats.labelled = len(labels)
    log.info("EMBER dataset loaded", extra=stats.to_dict())
    return rows, labels, stats


def describe() -> dict:
    """Rendered on the model card so the feature gap is explicit."""
    return {
        "name": "EMBER",
        "url": "https://github.com/elastic/ember",
        "schema_version": SCHEMA_VERSION,
        "feature_count": len(EMBER_FEATURE_NAMES),
        "features": list(EMBER_FEATURE_NAMES),
        "missing_count": len(EMBER_MISSING_FEATURES),
        "missing_features": list(EMBER_MISSING_FEATURES),
        "note": (
            "EMBER ships pre-extracted features, not binaries, so the "
            "tool-derived features in the v1 schema (YARA, capa, Ghidra, DIE, "
            "corpus similarity) have no equivalent and are excluded rather "
            "than zero-filled. A model trained here cannot see those signals; "
            "they still reach the verdict through the Component 10 assessment "
            "and the Component 12 correlation, just not through the classifier."
        ),
    }
