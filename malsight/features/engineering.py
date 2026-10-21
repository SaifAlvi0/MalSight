"""
MalSight :: Component 7 - feature engineering.

Flattens the heterogeneous output of the whole static layer - PE structure,
import intelligence, recovered strings, YARA matches, capa capabilities, code
metrics, fuzzy-hash neighbours - into one fixed-width numeric vector conforming
to :mod:`malsight.features.schema`.

Three properties the rest of the pipeline relies on:

**Fixed width and fixed order.**  Every sample produces exactly
``len(FEATURE_NAMES)`` values in the same positions, whether a tool ran
natively, fell back, or failed outright.  A missing tool contributes zeros, not
a shorter vector, so the model always sees the shape it was trained on.

**Bounded ranges.**  Counts are log-compressed and ratios are clamped to
[0, 1].  Without this a 400 MB installer with 90,000 strings would dominate
every tree split purely on magnitude.

**Traceability.**  Every value comes from a named source that is already in the
evidence store, so a SHAP explanation can be walked back to the tool execution
that produced the number.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field

from malsight.features.schema import (
    FEATURE_GROUPS,
    FEATURE_NAMES,
    SCHEMA_VERSION,
    SPEC_BY_NAME,
)
from malsight.tools.api_intel import classify_imports, match_combinations
from malsight.tools.pe_structure import PEStructure

_URL_RE = re.compile(r"https?://[^\s\"'<>]{4,}", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_REGISTRY_RE = re.compile(r"(?:HKEY_[A-Z_]+|SOFTWARE\\[\w\\]+|SYSTEM\\CurrentControlSet)",
                          re.IGNORECASE)

# Tool implementations that MalSight considers "real" for coverage reporting.
_REAL_IMPLEMENTATIONS = {"native", "library"}


@dataclass
class FeatureInput:
    """Everything the builder reads. Assembled by the orchestrator."""

    size: int
    entropy: float
    chi_square: float
    pe: PEStructure
    tool_summaries: dict = field(default_factory=dict)
    tool_implementations: dict = field(default_factory=dict)
    evidence_items: list = field(default_factory=list)
    string_values: list = field(default_factory=list)
    signature_valid: bool = False


@dataclass
class FeatureVectorResult:
    names: tuple
    values: list
    groups: dict
    schema_version: str = SCHEMA_VERSION

    def as_mapping(self) -> dict:
        return dict(zip(self.names, self.values))

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "feature_count": len(self.names),
            "features": self.as_mapping(),
            "groups": self.groups,
        }


# --------------------------------------------------------------------------
# Scaling helpers
# --------------------------------------------------------------------------
def _log10(value: float) -> float:
    """log10(1+x), clamped. Keeps counts comparable across four orders of magnitude."""
    return round(math.log10(max(value, 0) + 1), 5)


def _ratio(numerator: float, denominator: float) -> float:
    if not denominator:
        return 0.0
    return round(max(0.0, min(1.0, numerator / denominator)), 5)


def _clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return round(max(low, min(high, value)), 5)


def _flag(condition) -> float:
    return 1.0 if condition else 0.0


# --------------------------------------------------------------------------
# Builder
# --------------------------------------------------------------------------
def build_features(data: FeatureInput) -> FeatureVectorResult:
    """Compute the full v1 feature mapping."""
    pe = data.pe
    features: dict[str, float] = {}

    # ---------------- file ----------------
    features["file_size_log"] = _log10(data.size)
    features["file_entropy"] = round(min(data.entropy, 8.0), 5)
    # Normalise chi-square so that "looks uniform/random" trends to 1.0.
    expected = max(data.size / 256.0, 1.0)
    features["file_chi_square_norm"] = _clamp(1.0 - min(data.chi_square / (expected * 256), 1.0))

    # ---------------- header ----------------
    features["pe_is_dll"] = _flag(pe.characteristics & 0x2000)
    features["pe_is_driver"] = _flag(pe.subsystem_value in (1, 11, 12))
    features["pe_is_64bit"] = _flag(pe.bitness == 64)
    features["pe_subsystem_gui"] = _flag(pe.subsystem_value == 2)
    features["pe_subsystem_cui"] = _flag(pe.subsystem_value == 3)
    features["pe_subsystem_native"] = _flag(pe.subsystem_value == 1)
    features["pe_has_aslr"] = _flag(pe.dll_characteristics & 0x0040)
    features["pe_has_dep"] = _flag(pe.dll_characteristics & 0x0100)
    features["pe_has_rich_header"] = _flag(bool(pe.rich_header))
    features["pe_timestamp_suspicious"] = _flag(_timestamp_is_suspicious(pe.timestamp))
    features["pe_linker_major"] = float(_linker_major(pe.linker_version))
    features["pe_dotnet"] = _flag(pe.is_dotnet)
    features["pe_parse_error_count"] = _log10(len(pe.parse_errors))
    features["pe_anomaly_count"] = _log10(len(pe.anomalies))

    # ---------------- sections ----------------
    sections = pe.sections
    entropies = [s.entropy for s in sections if s.raw_size]
    features["sec_count"] = _log10(len(sections))
    features["sec_max_entropy"] = round(max(entropies), 5) if entropies else 0.0
    features["sec_mean_entropy"] = round(sum(entropies) / len(entropies), 5) if entropies else 0.0
    features["sec_wx_count"] = float(sum(1 for s in sections if s.write_execute))
    nonstandard = sum(
        1 for s in sections
        if any("Non-standard section name" in a for a in s.anomalies)
    )
    features["sec_nonstandard_ratio"] = _ratio(nonstandard, len(sections))
    features["sec_entry_in_first"] = _flag(
        sections and pe.entry_point_section == sections[0].name
    )
    ratios = [
        (s.virtual_size / s.raw_size) for s in sections if s.raw_size and s.virtual_size
    ]
    features["sec_vsize_rsize_ratio"] = round(min(max(ratios) if ratios else 1.0, 50.0), 5)
    features["sec_anomaly_count"] = _log10(sum(len(s.anomalies) for s in sections))
    features["sec_executable_count"] = float(sum(1 for s in sections if s.is_executable))

    # ---------------- imports ----------------
    api_names = pe.imported_api_names
    features["imp_count_log"] = _log10(pe.import_count)
    features["imp_dll_count"] = float(len(pe.imports))
    features["imp_absent"] = _flag(pe.import_count == 0 and not pe.is_dotnet)
    features["imp_minimal"] = _flag(0 < pe.import_count <= 10)
    features["imp_has_imphash"] = _flag(bool(pe.imphash))

    buckets = classify_imports(api_names)
    unmatched = buckets.get("_unmatched", {}).get("count", 0)
    features["imp_unmatched_ratio"] = _ratio(unmatched, max(len(api_names), 1))

    chains = match_combinations(api_names)
    features["imp_chain_count"] = float(len(chains))
    features["imp_chain_weight"] = round(min(sum(c["weight"] for c in chains), 20.0), 5)

    # ---------------- API categories ----------------
    for category in (
        "process_injection", "persistence", "anti_analysis", "privilege_escalation",
        "credential_access", "discovery", "network", "crypto", "keylogging",
        "screen_capture", "dynamic_resolution", "defense_evasion", "execution",
        "service_control",
    ):
        bucket = buckets.get(category, {})
        features["api_{0}".format(category)] = round(
            min(float(bucket.get("weight", 0.0)), 12.0), 5
        )

    # ---------------- exports / TLS / resources / overlay ----------------
    features["exp_count_log"] = _log10(len(pe.exports))
    notable_exports = {"ServiceMain", "DllRegisterServer", "DllInstall",
                       "DllGetClassObject", "CPlApplet"}
    features["exp_notable"] = float(len(notable_exports.intersection(pe.exports)))
    features["tls_callback_count"] = float(len(pe.tls_callbacks))
    features["resource_count"] = float(pe.resource_count)
    features["overlay_ratio"] = _ratio(pe.overlay_size, data.size)
    features["overlay_entropy"] = round(min(pe.overlay_entropy, 8.0), 5)
    features["has_signature"] = _flag(pe.has_signature)
    features["signature_valid"] = _flag(data.signature_valid)

    capa_summary = data.tool_summaries.get("capa", {})
    structural_facts = capa_summary.get("structural_facts", {})
    features["embedded_pe_count"] = float(len(structural_facts.get("embedded_pe", [])))

    # ---------------- strings ----------------
    floss_summary = data.tool_summaries.get("floss", {})
    blob = "\n".join(data.string_values)
    features["str_count_log"] = _log10(floss_summary.get("static_count", len(data.string_values)))
    features["str_stack_count"] = _log10(floss_summary.get("stack_count", 0))
    features["str_xor_count"] = _log10(floss_summary.get("decoded_count", 0))
    features["str_url_count"] = _log10(len(set(_URL_RE.findall(blob))))
    features["str_ip_count"] = _log10(len(set(_IPV4_RE.findall(blob))))
    features["str_registry_count"] = _log10(len(set(_REGISTRY_RE.findall(blob))))

    by_category = _evidence_by_category(data.evidence_items)
    features["str_interesting_count"] = _log10(len(by_category.get("string", [])))
    features["str_command_count"] = float(len(by_category.get("command", [])))

    # ---------------- YARA ----------------
    yara_summary = data.tool_summaries.get("yara", {})
    yara_matches = yara_summary.get("matches", []) or []
    features["yara_match_count"] = float(len(yara_matches))
    features["yara_max_weight"] = round(
        min(max((_meta_weight(m) for m in yara_matches), default=0.0), 10.0), 5
    )
    names = " ".join(str(m.get("rule", "")) for m in yara_matches).lower()
    features["yara_packer_hit"] = _flag("packer" in names or "protector" in names)
    features["yara_ransomware_hit"] = _flag("ransomware" in names)
    features["yara_injection_hit"] = _flag("injection" in names)
    features["yara_credential_hit"] = _flag(
        "credential" in names or "lsass" in names or "mimikatz" in names
    )

    # ---------------- capa ----------------
    capabilities = capa_summary.get("capabilities", []) or []
    namespaces = " ".join(str(c.get("namespace", "")) for c in capabilities)
    features["capa_capability_count"] = float(len(capabilities))
    features["capa_injection"] = _flag("process/inject" in namespaces)
    features["capa_persistence"] = _flag("persistence/" in namespaces)
    features["capa_anti_analysis"] = _flag("anti-analysis/" in namespaces)
    features["capa_impact"] = _flag("impact/" in namespaces)
    features["capa_collection"] = _flag("collection/" in namespaces)
    features["capa_c2"] = _flag("communication/c2" in namespaces or
                                "communication/http" in namespaces)

    # ---------------- code structure ----------------
    ghidra_summary = (data.tool_summaries.get("ghidra", {}) or {}).get("metrics", {})
    direct = ghidra_summary.get("direct_calls", 0)
    indirect = ghidra_summary.get("indirect_calls", 0)
    features["cfg_function_count_log"] = _log10(ghidra_summary.get("function_count", 0))
    features["cfg_indirect_call_ratio"] = _ratio(indirect, direct + indirect)
    features["cfg_branch_density"] = round(
        min(float(ghidra_summary.get("branch_density_per_kb", 0.0)), 200.0), 5
    )
    features["cfg_avg_complexity"] = round(
        min(float(ghidra_summary.get("average_complexity", 0.0)), 100.0), 5
    )
    code_bytes = ghidra_summary.get("code_bytes", 0)
    function_count = ghidra_summary.get("function_count", 0)
    features["cfg_sparse_code"] = _flag(code_bytes > 65536 and 0 < function_count < 12)

    # ---------------- packer identification ----------------
    die_summary = data.tool_summaries.get("die", {})
    detections = die_summary.get("detections", []) or []
    kinds = {str(d.get("type", "")).lower() for d in detections}
    features["die_packer"] = _flag("packer" in kinds)
    features["die_protector"] = _flag("protector" in kinds)
    features["die_installer"] = _flag("installer" in kinds or "bundler" in kinds)
    features["die_detection_count"] = float(len(detections))

    # ---------------- similarity ----------------
    similarity_summary = data.tool_summaries.get("similarity", {})
    matches = similarity_summary.get("matches", []) or []
    features["sim_match_count"] = _log10(len(matches))
    features["sim_max_score"] = round(
        max((float(m.get("score", 0.0)) for m in matches), default=0.0) / 100.0, 5
    )

    # ---------------- assemble ----------------
    values = [float(features.get(name, 0.0)) for name in FEATURE_NAMES]
    groups = _group_summary(features)
    groups["_coverage"] = _coverage(data)

    return FeatureVectorResult(names=FEATURE_NAMES, values=values, groups=groups)


# --------------------------------------------------------------------------
def _timestamp_is_suspicious(timestamp: int) -> bool:
    import datetime as dt

    if timestamp <= 0:
        return True
    try:
        moment = dt.datetime.fromtimestamp(timestamp, dt.timezone.utc)
    except (OverflowError, OSError, ValueError):
        return True
    now = dt.datetime.now(dt.timezone.utc)
    return moment > now or moment.year < 1995


def _linker_major(version: str) -> int:
    try:
        return int(str(version).split(".")[0])
    except (ValueError, IndexError):
        return 0


def _meta_weight(match: dict) -> float:
    meta = match.get("meta", {}) or {}
    try:
        return float(meta.get("weight", 1.5))
    except (TypeError, ValueError):
        return 1.5


def _evidence_by_category(items: list) -> dict:
    grouped: dict[str, list] = {}
    for item in items:
        category = item.get("category") if isinstance(item, dict) else getattr(item, "category", "")
        grouped.setdefault(category or "unknown", []).append(item)
    return grouped


def _group_summary(features: dict) -> dict:
    """Per-group aggregates, rendered as the radar chart on the dashboard."""
    summary: dict[str, dict] = {}
    for group in FEATURE_GROUPS:
        names = [name for name, spec in SPEC_BY_NAME.items() if spec.group == group]
        values = [features.get(name, 0.0) for name in names]
        malicious_leaning = [
            features.get(name, 0.0) for name in names
            if SPEC_BY_NAME[name].high_means == "malicious"
        ]
        summary[group] = {
            "feature_count": len(names),
            "sum": round(sum(values), 4),
            "max": round(max(values), 4) if values else 0.0,
            "risk_signal": round(sum(malicious_leaning), 4),
        }
    return summary


def _coverage(data: FeatureInput) -> dict:
    """How much of the feature vector rests on a real tool versus a fallback.

    Surfaced in the report so nobody over-reads a classification that was built
    almost entirely on fallback parsers.
    """
    implementations = data.tool_implementations or {}
    native = [tool for tool, impl in implementations.items() if impl in _REAL_IMPLEMENTATIONS]
    fallback = [tool for tool, impl in implementations.items()
                if impl not in _REAL_IMPLEMENTATIONS]
    total = len(implementations) or 1
    return {
        "tools_total": len(implementations),
        "tools_native": len(native),
        "tools_fallback": len(fallback),
        "native_ratio": round(len(native) / total, 3),
        "native_tools": sorted(native),
        "fallback_tools": sorted(fallback),
    }
