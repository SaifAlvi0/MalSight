"""
MalSight :: Component 8 - synthetic bootstrap corpus.

The honest problem
------------------
A classifier needs labelled training data.  A university project cannot ship a
labelled malware corpus, and training on nothing is not an option if the
component is to exist at all.

The approach taken here is to generate training vectors from *documented
archetypes* - parameterised descriptions of what, say, a packed dropper or a
signed GUI application looks like in v1 feature space.  The archetypes encode
published, well-established characteristics (packers produce high-entropy
sections and tiny import tables; ransomware carries crypto APIs plus recovery
inhibition; signed productivity software has rich import tables, valid
signatures and standard sections).

What this buys and what it does not
-----------------------------------
It buys a model that is *internally consistent and explainable*: it learns the
relationships the archetypes encode, and SHAP then shows exactly which of those
relationships drove a given prediction.  That is genuinely useful for triage
and is exactly what the explainability component needs to demonstrate.

It does **not** buy real-world accuracy figures.  A model trained on synthetic
data has learned the analyst's priors, not the threat landscape, and any
accuracy number it reports is a statement about the generator, not about
malware.  Every classification produced from a bootstrap model is tagged
``model_source="bootstrap"`` and the UI and report say so plainly.

The retraining path (:func:`malsight.ml.classifier.retrain_from_corpus`) is
what resolves this: once analysts have labelled real samples in the evidence
store, the model is retrained on those and the source changes to ``corpus``.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field

from malsight.features.schema import FEATURE_NAMES, SPEC_BY_NAME

# Distribution shorthand:
#   ("n", mean, sigma)    normal, clipped at 0
#   ("u", low, high)      uniform
#   ("b", p)              Bernoulli flag
#   ("c", value)          constant
Dist = tuple


@dataclass
class Archetype:
    name: str
    label: int                      # 1 = malicious, 0 = benign
    description: str
    weight: float                   # relative share of the generated corpus
    features: dict = field(default_factory=dict)


# --------------------------------------------------------------------------
# Baseline: what an unremarkable compiled Windows binary looks like.
# Archetypes override only the features that distinguish them.
# --------------------------------------------------------------------------
BASELINE: dict = {
    "file_size_log": ("n", 5.6, 0.6),
    "file_entropy": ("n", 6.1, 0.5),
    "file_chi_square_norm": ("n", 0.45, 0.15),
    "pe_is_dll": ("b", 0.25),
    "pe_is_driver": ("b", 0.02),
    "pe_is_64bit": ("b", 0.6),
    "pe_subsystem_gui": ("b", 0.45),
    "pe_subsystem_cui": ("b", 0.5),
    "pe_subsystem_native": ("b", 0.02),
    "pe_has_aslr": ("b", 0.9),
    "pe_has_dep": ("b", 0.92),
    "pe_has_rich_header": ("b", 0.8),
    "pe_timestamp_suspicious": ("b", 0.05),
    "pe_linker_major": ("u", 10, 14),
    "pe_dotnet": ("b", 0.15),
    "pe_parse_error_count": ("c", 0.0),
    "pe_anomaly_count": ("n", 0.25, 0.2),
    "sec_count": ("n", 0.75, 0.1),
    "sec_max_entropy": ("n", 6.4, 0.4),
    "sec_mean_entropy": ("n", 5.2, 0.5),
    "sec_wx_count": ("c", 0.0),
    "sec_nonstandard_ratio": ("n", 0.05, 0.05),
    "sec_entry_in_first": ("b", 0.9),
    "sec_vsize_rsize_ratio": ("n", 1.1, 0.2),
    "sec_anomaly_count": ("n", 0.2, 0.2),
    "sec_executable_count": ("u", 1, 2),
    "imp_count_log": ("n", 2.1, 0.35),
    "imp_dll_count": ("u", 4, 14),
    "imp_absent": ("c", 0.0),
    "imp_minimal": ("c", 0.0),
    "imp_has_imphash": ("b", 0.95),
    "imp_unmatched_ratio": ("n", 0.6, 0.15),
    "imp_chain_count": ("c", 0.0),
    "imp_chain_weight": ("c", 0.0),
    "api_process_injection": ("n", 0.2, 0.3),
    "api_persistence": ("n", 0.5, 0.5),
    "api_anti_analysis": ("n", 0.4, 0.4),
    "api_privilege_escalation": ("n", 0.2, 0.3),
    "api_credential_access": ("c", 0.0),
    "api_discovery": ("n", 1.0, 0.6),
    "api_network": ("n", 0.8, 0.8),
    "api_crypto": ("n", 0.3, 0.4),
    "api_keylogging": ("c", 0.0),
    "api_screen_capture": ("n", 0.2, 0.3),
    "api_dynamic_resolution": ("n", 1.2, 0.5),
    "api_defense_evasion": ("n", 0.4, 0.4),
    "api_execution": ("n", 0.8, 0.5),
    "api_service_control": ("n", 0.2, 0.4),
    "exp_count_log": ("n", 0.2, 0.3),
    "exp_notable": ("c", 0.0),
    "tls_callback_count": ("c", 0.0),
    "resource_count": ("u", 2, 8),
    "overlay_ratio": ("n", 0.02, 0.03),
    "overlay_entropy": ("n", 2.0, 2.0),
    "has_signature": ("b", 0.45),
    "signature_valid": ("b", 0.4),
    "embedded_pe_count": ("c", 0.0),
    "str_count_log": ("n", 3.0, 0.4),
    "str_stack_count": ("c", 0.0),
    "str_xor_count": ("c", 0.0),
    "str_interesting_count": ("n", 1.1, 0.4),
    "str_url_count": ("n", 0.4, 0.3),
    "str_ip_count": ("n", 0.1, 0.2),
    "str_registry_count": ("n", 0.5, 0.4),
    "str_command_count": ("c", 0.0),
    "yara_match_count": ("c", 0.0),
    "yara_max_weight": ("c", 0.0),
    "yara_packer_hit": ("c", 0.0),
    "yara_ransomware_hit": ("c", 0.0),
    "yara_injection_hit": ("c", 0.0),
    "yara_credential_hit": ("c", 0.0),
    "capa_capability_count": ("n", 2.5, 1.2),
    "capa_injection": ("c", 0.0),
    "capa_persistence": ("b", 0.15),
    "capa_anti_analysis": ("b", 0.1),
    "capa_impact": ("c", 0.0),
    "capa_collection": ("c", 0.0),
    "capa_c2": ("b", 0.1),
    "cfg_function_count_log": ("n", 2.6, 0.5),
    "cfg_indirect_call_ratio": ("n", 0.22, 0.08),
    "cfg_branch_density": ("n", 32.0, 10.0),
    "cfg_avg_complexity": ("n", 3.4, 1.2),
    "cfg_sparse_code": ("c", 0.0),
    "die_packer": ("c", 0.0),
    "die_protector": ("c", 0.0),
    "die_installer": ("b", 0.12),
    "die_detection_count": ("u", 1, 3),
    "sim_match_count": ("n", 0.1, 0.15),
    "sim_max_score": ("n", 0.05, 0.1),
}


ARCHETYPES: tuple[Archetype, ...] = (
    # ------------------------- benign -------------------------
    Archetype(
        "benign_signed_application", 0, weight=1.6,
        description="Signed commercial GUI application: full import table, "
                    "standard sections, valid Authenticode.",
        features={
            "has_signature": ("c", 1.0), "signature_valid": ("c", 1.0),
            "imp_count_log": ("n", 2.5, 0.3), "imp_dll_count": ("u", 10, 30),
            "pe_has_aslr": ("c", 1.0), "pe_has_dep": ("c", 1.0),
            "pe_has_rich_header": ("c", 1.0),
            "resource_count": ("u", 6, 14),
            "str_count_log": ("n", 3.6, 0.3),
            "cfg_function_count_log": ("n", 3.2, 0.4),
        },
    ),
    Archetype(
        "benign_console_utility", 0, weight=1.2,
        description="Small unsigned console tool: modest imports, no resources, "
                    "standard structure.",
        features={
            "pe_subsystem_cui": ("c", 1.0), "pe_subsystem_gui": ("c", 0.0),
            "file_size_log": ("n", 4.9, 0.4),
            "has_signature": ("b", 0.15), "signature_valid": ("b", 0.12),
            "resource_count": ("u", 0, 3),
            "imp_count_log": ("n", 1.9, 0.3),
        },
    ),
    Archetype(
        "benign_library", 0, weight=1.0,
        description="Shared library with a populated export table.",
        features={
            "pe_is_dll": ("c", 1.0),
            "exp_count_log": ("n", 1.8, 0.5),
            "pe_subsystem_gui": ("c", 0.0), "pe_subsystem_cui": ("c", 1.0),
            "imp_count_log": ("n", 2.2, 0.3),
        },
    ),
    Archetype(
        "benign_installer", 0, weight=0.9,
        description="Legitimate installer: large overlay archive, moderate entropy, "
                    "signed. Structurally resembles a dropper, which is exactly why "
                    "it belongs in the training set.",
        features={
            "die_installer": ("c", 1.0),
            "overlay_ratio": ("n", 0.55, 0.15),
            "overlay_entropy": ("n", 7.5, 0.3),
            "file_size_log": ("n", 6.6, 0.4),
            "has_signature": ("c", 1.0), "signature_valid": ("c", 1.0),
            "file_entropy": ("n", 7.3, 0.3),
            "sec_max_entropy": ("n", 6.8, 0.4),
            "embedded_pe_count": ("u", 1, 4),
        },
    ),
    Archetype(
        "benign_dotnet_tool", 0, weight=0.8,
        description=".NET application: minimal native imports by construction, "
                    "which must not be read as evasion.",
        features={
            "pe_dotnet": ("c", 1.0),
            "imp_count_log": ("n", 0.4, 0.2), "imp_dll_count": ("u", 1, 2),
            "imp_minimal": ("c", 1.0),
            "cfg_function_count_log": ("n", 1.2, 0.4),
            "api_dynamic_resolution": ("n", 0.3, 0.2),
        },
    ),
    Archetype(
        "benign_system_binary", 0, weight=1.5,
        description=(
            "Microsoft system binary (the notepad.exe / explorer.exe shape). "
            "Parameterised from an actual measurement of C:\\Windows\\System32: "
            "a large import table spanning many DLLs, NO embedded Authenticode "
            "(system binaries are catalog-signed, so the PE itself is unsigned), "
            "a reproducible-build timestamp that decodes to a nonsense date, "
            "anti-debug and discovery APIs present as ordinary CRT and shell "
            "integration, and a high indirect-call ratio from Control Flow Guard. "
            "Without this archetype the model learns that 'unsigned + anti-debug "
            "APIs + odd timestamp' means malicious, and flags half of System32."
        ),
        features={
            "imp_count_log": ("n", 2.5, 0.25), "imp_dll_count": ("u", 20, 60),
            "has_signature": ("c", 0.0), "signature_valid": ("c", 0.0),
            "pe_has_rich_header": ("c", 1.0),
            "pe_has_aslr": ("c", 1.0), "pe_has_dep": ("c", 1.0),
            "pe_timestamp_suspicious": ("b", 0.85),
            "pe_is_64bit": ("b", 0.85),
            "api_anti_analysis": ("n", 2.6, 0.7),
            "api_discovery": ("n", 2.4, 0.7),
            "api_persistence": ("n", 1.8, 0.6),
            "api_defense_evasion": ("n", 2.0, 0.6),
            "api_execution": ("n", 1.6, 0.5),
            "api_dynamic_resolution": ("n", 1.8, 0.5),
            "capa_capability_count": ("n", 6.0, 1.5),
            "capa_anti_analysis": ("b", 0.8),
            "cfg_indirect_call_ratio": ("n", 0.44, 0.08),
            "cfg_function_count_log": ("n", 3.0, 0.3),
            "str_count_log": ("n", 3.4, 0.3),
            "str_stack_count": ("n", 1.8, 0.4),
            "resource_count": ("u", 4, 12),
            "sec_count": ("n", 0.9, 0.08),
            "file_entropy": ("n", 6.4, 0.3),
        },
    ),
    Archetype(
        "benign_packed_commercial", 0, weight=0.7,
        description="Commercially protected but legitimate software. Teaches the "
                    "model that packing alone is not malice.",
        features={
            "die_packer": ("c", 1.0),
            "die_protector": ("b", 0.5),
            "yara_packer_hit": ("c", 1.0),
            "sec_max_entropy": ("n", 7.6, 0.2),
            "file_entropy": ("n", 7.4, 0.2),
            "imp_minimal": ("c", 1.0), "imp_count_log": ("n", 0.9, 0.2),
            "has_signature": ("c", 1.0), "signature_valid": ("c", 1.0),
            "sec_nonstandard_ratio": ("n", 0.5, 0.2),
            "cfg_sparse_code": ("b", 0.6),
        },
    ),

    # ------------------------- malicious -------------------------
    Archetype(
        "mal_packed_dropper", 1, weight=1.5,
        description="Packed dropper: high-entropy sections, tiny import table, "
                    "download-and-execute chain, no signature.",
        features={
            "die_packer": ("c", 1.0), "yara_packer_hit": ("c", 1.0),
            "sec_max_entropy": ("n", 7.7, 0.2), "file_entropy": ("n", 7.5, 0.25),
            "sec_wx_count": ("u", 1, 2),
            "imp_minimal": ("c", 1.0), "imp_count_log": ("n", 0.9, 0.25),
            "imp_unmatched_ratio": ("n", 0.2, 0.1),
            "api_dynamic_resolution": ("n", 3.0, 0.8),
            "api_network": ("n", 3.2, 0.9),
            "api_execution": ("n", 2.4, 0.6),
            "imp_chain_count": ("u", 1, 2), "imp_chain_weight": ("n", 3.2, 0.8),
            "has_signature": ("c", 0.0), "signature_valid": ("c", 0.0),
            "pe_has_aslr": ("b", 0.2), "pe_has_rich_header": ("b", 0.2),
            "sec_nonstandard_ratio": ("n", 0.6, 0.2),
            "sec_vsize_rsize_ratio": ("n", 9.0, 3.0),
            "cfg_sparse_code": ("c", 1.0),
            "cfg_function_count_log": ("n", 0.9, 0.3),
            "capa_capability_count": ("n", 5.0, 1.5),
            "capa_anti_analysis": ("b", 0.6),
            "yara_match_count": ("u", 2, 5), "yara_max_weight": ("n", 2.6, 0.6),
            "str_count_log": ("n", 2.0, 0.4),
            "str_xor_count": ("n", 0.7, 0.4),
        },
    ),
    Archetype(
        "mal_ransomware", 1, weight=1.3,
        description="Ransomware: crypto chain, recovery inhibition commands, "
                    "extortion strings, mass file enumeration.",
        features={
            "api_crypto": ("n", 5.0, 1.0),
            "yara_ransomware_hit": ("c", 1.0),
            "capa_impact": ("c", 1.0),
            "str_command_count": ("u", 2, 5),
            "yara_match_count": ("u", 3, 6), "yara_max_weight": ("n", 3.8, 0.4),
            "capa_capability_count": ("n", 7.0, 1.5),
            "api_discovery": ("n", 2.5, 0.7),
            "api_defense_evasion": ("n", 2.4, 0.7),
            "api_execution": ("n", 2.2, 0.6),
            "has_signature": ("c", 0.0), "signature_valid": ("c", 0.0),
            "str_interesting_count": ("n", 1.9, 0.3),
            "imp_chain_count": ("u", 1, 3), "imp_chain_weight": ("n", 3.0, 0.8),
            "file_entropy": ("n", 6.9, 0.5),
            "capa_persistence": ("b", 0.5),
        },
    ),
    Archetype(
        "mal_infostealer", 1, weight=1.3,
        description="Information stealer: browser credential stores, clipboard, "
                    "screen capture, HTTP exfiltration.",
        features={
            "api_credential_access": ("n", 4.2, 0.9),
            "api_keylogging": ("n", 3.0, 1.0),
            "api_screen_capture": ("n", 2.6, 0.9),
            "api_network": ("n", 3.4, 0.8),
            "yara_credential_hit": ("c", 1.0),
            "capa_collection": ("c", 1.0), "capa_c2": ("c", 1.0),
            "yara_match_count": ("u", 2, 5), "yara_max_weight": ("n", 3.2, 0.5),
            "capa_capability_count": ("n", 8.0, 2.0),
            "str_url_count": ("n", 1.1, 0.4), "str_ip_count": ("n", 0.6, 0.3),
            "str_interesting_count": ("n", 2.0, 0.3),
            "has_signature": ("c", 0.0), "signature_valid": ("c", 0.0),
            "str_stack_count": ("n", 0.9, 0.5),
        },
    ),
    Archetype(
        "mal_rat_backdoor", 1, weight=1.2,
        description="Remote access trojan: C2 client, listening socket, "
                    "persistence, host fingerprinting.",
        features={
            "api_network": ("n", 4.0, 0.8),
            "api_persistence": ("n", 3.2, 0.8),
            "api_discovery": ("n", 2.8, 0.7),
            "api_execution": ("n", 2.6, 0.6),
            "capa_c2": ("c", 1.0), "capa_persistence": ("c", 1.0),
            "yara_match_count": ("u", 2, 4), "yara_max_weight": ("n", 2.6, 0.6),
            "capa_capability_count": ("n", 7.5, 2.0),
            "str_url_count": ("n", 0.9, 0.4), "str_ip_count": ("n", 0.8, 0.4),
            "str_registry_count": ("n", 1.2, 0.4),
            "has_signature": ("c", 0.0), "signature_valid": ("c", 0.0),
            "api_anti_analysis": ("n", 2.2, 0.8),
            "capa_anti_analysis": ("b", 0.7),
        },
    ),
    Archetype(
        "mal_injector_loader", 1, weight=1.2,
        description="Loader whose only job is to inject a payload into a host "
                    "process: full injection chain, embedded PE, TLS callbacks.",
        features={
            "api_process_injection": ("n", 6.0, 1.2),
            "capa_injection": ("c", 1.0),
            "yara_injection_hit": ("c", 1.0),
            "imp_chain_count": ("u", 2, 4), "imp_chain_weight": ("n", 5.5, 1.2),
            "embedded_pe_count": ("u", 1, 2),
            "tls_callback_count": ("u", 0, 2),
            "yara_match_count": ("u", 2, 5), "yara_max_weight": ("n", 3.4, 0.5),
            "capa_capability_count": ("n", 6.0, 1.5),
            "cfg_indirect_call_ratio": ("n", 0.55, 0.12),
            "api_dynamic_resolution": ("n", 3.2, 0.7),
            "has_signature": ("c", 0.0), "signature_valid": ("c", 0.0),
            "sec_wx_count": ("u", 0, 1),
            "file_size_log": ("n", 4.8, 0.5),
        },
    ),
    Archetype(
        "mal_rootkit_driver", 1, weight=0.8,
        description="Kernel-mode rootkit driver: native subsystem, driver imports, "
                    "minimal user-mode API surface.",
        features={
            "pe_is_driver": ("c", 1.0), "pe_subsystem_native": ("c", 1.0),
            "pe_subsystem_gui": ("c", 0.0), "pe_subsystem_cui": ("c", 0.0),
            "pe_is_64bit": ("c", 1.0),
            "imp_count_log": ("n", 1.4, 0.3), "imp_dll_count": ("u", 1, 3),
            "api_privilege_escalation": ("n", 3.4, 0.9),
            "api_defense_evasion": ("n", 2.8, 0.8),
            "has_signature": ("b", 0.4), "signature_valid": ("b", 0.15),
            "capa_capability_count": ("n", 4.0, 1.2),
            "yara_match_count": ("u", 1, 3),
            "file_size_log": ("n", 4.6, 0.4),
            "resource_count": ("u", 0, 2),
        },
    ),
    Archetype(
        "mal_obfuscated_script_bundle", 1, weight=0.9,
        description="Script bundler payload (AutoIt/PyInstaller) with heavy string "
                    "obfuscation and a large high-entropy overlay.",
        features={
            "die_installer": ("c", 1.0),
            "overlay_ratio": ("n", 0.65, 0.12), "overlay_entropy": ("n", 7.8, 0.15),
            "file_size_log": ("n", 6.3, 0.4),
            "str_xor_count": ("n", 1.2, 0.5), "str_stack_count": ("n", 1.0, 0.5),
            "has_signature": ("c", 0.0), "signature_valid": ("c", 0.0),
            "api_execution": ("n", 2.4, 0.6),
            "api_anti_analysis": ("n", 2.6, 0.8),
            "capa_anti_analysis": ("c", 1.0),
            "yara_match_count": ("u", 1, 4),
            "str_command_count": ("u", 1, 3),
            "cfg_sparse_code": ("b", 0.5),
        },
    ),
)


def _sample(dist: Dist, rng: random.Random) -> float:
    kind = dist[0]
    if kind == "n":
        return max(0.0, rng.gauss(dist[1], dist[2]))
    if kind == "u":
        return float(rng.uniform(dist[1], dist[2]))
    if kind == "b":
        return 1.0 if rng.random() < dist[1] else 0.0
    return float(dist[1])


LABEL_NOISE = 0.03


def generate_corpus(samples: int = 3000, seed: int = 20260101,
                    label_noise: float = LABEL_NOISE) -> tuple:
    """Generate ``(X, y, archetype_names)`` for training.

    A fixed seed makes the bootstrap model byte-reproducible, which matters for
    a dissertation: the same checkout produces the same model and therefore the
    same SHAP explanations.

    ``label_noise`` flips a small fraction of labels on purpose. Without it the
    archetypes are perfectly separable, the forest reports accuracy 1.0 and
    Brier 0.0, and then asserts probability 1.00 on real binaries it has never
    seen anything like. A model that cannot be wrong on its training set cannot
    express uncertainty on anything else, and a confidently wrong triage score
    is worse than no score. The noise keeps the calibrator honest and the
    reported metrics interpretable.
    """
    rng = random.Random(seed)
    total_weight = sum(a.weight for a in ARCHETYPES)

    rows: list[list] = []
    labels: list[int] = []
    origins: list[str] = []

    for archetype in ARCHETYPES:
        count = max(1, int(round(samples * archetype.weight / total_weight)))
        merged = dict(BASELINE)
        merged.update(archetype.features)
        for _ in range(count):
            vector = []
            for name in FEATURE_NAMES:
                dist = merged.get(name, ("c", 0.0))
                value = _sample(dist, rng)
                # Flags stay binary even after noise.
                spec = SPEC_BY_NAME.get(name)
                if spec and (name.startswith(("pe_is", "pe_has", "pe_subsystem"))
                             or name in _BINARY_FEATURES):
                    value = 1.0 if value >= 0.5 else 0.0
                vector.append(round(value, 5))
            rows.append(vector)
            label = archetype.label
            if label_noise and rng.random() < label_noise:
                label = 1 - label
            labels.append(label)
            origins.append(archetype.name)

    # Shuffle so a train/test split is not archetype-ordered.
    order = list(range(len(rows)))
    rng.shuffle(order)
    return (
        [rows[i] for i in order],
        [labels[i] for i in order],
        [origins[i] for i in order],
    )


_BINARY_FEATURES = {
    "pe_dotnet", "pe_timestamp_suspicious", "sec_entry_in_first", "imp_absent",
    "imp_minimal", "imp_has_imphash", "has_signature", "signature_valid",
    "yara_packer_hit", "yara_ransomware_hit", "yara_injection_hit",
    "yara_credential_hit", "capa_injection", "capa_persistence",
    "capa_anti_analysis", "capa_impact", "capa_collection", "capa_c2",
    "cfg_sparse_code", "die_packer", "die_protector", "die_installer",
}


def archetype_catalog() -> list:
    """Rendered in the model card so the training assumptions are inspectable."""
    return [
        {
            "name": a.name,
            "label": "malicious" if a.label else "benign",
            "description": a.description,
            "weight": a.weight,
            "overridden_features": len(a.features),
        }
        for a in ARCHETYPES
    ]
