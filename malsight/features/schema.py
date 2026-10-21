"""
MalSight :: Component 7 - the v1 feature schema.

The schema is an ordered, frozen list of named features.  Order is part of the
contract: a model trained on schema v1 can only be applied to a vector built
from schema v1, and the stored :class:`~malsight.db.models.FeatureVector` keeps
both the names and the values so a historical run stays interpretable even
after the schema advances.

Each feature carries a human-readable label and an explanation.  Component 9
reads those directly, which is what lets a SHAP chart say "entry point is not
in the first section" instead of "f_23".
"""
from __future__ import annotations

from dataclasses import dataclass

SCHEMA_VERSION = "v1"


@dataclass(frozen=True)
class FeatureSpec:
    name: str
    group: str
    label: str
    description: str
    # Direction a HIGH value argues for. Used by Component 9 to phrase a SHAP
    # contribution in plain language, and as a sanity check during training.
    high_means: str = "neutral"      # malicious | benign | neutral

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "group": self.group,
            "label": self.label,
            "description": self.description,
            "high_means": self.high_means,
        }


def _f(name, group, label, description, high_means="neutral") -> FeatureSpec:
    return FeatureSpec(name, group, label, description, high_means)


FEATURE_SPECS: tuple[FeatureSpec, ...] = (
    # ---------------- file-level ----------------
    _f("file_size_log", "file", "File size (log10 bytes)",
       "Order of magnitude of the sample size."),
    _f("file_entropy", "file", "Overall entropy",
       "Shannon entropy over the whole file, 0-8. Above ~7.2 indicates "
       "compression or encryption.", "malicious"),
    _f("file_chi_square_norm", "file", "Byte-distribution uniformity",
       "Normalised chi-square against a uniform distribution. Near zero means "
       "the bytes look random, consistent with packing.", "malicious"),

    # ---------------- PE header ----------------
    _f("pe_is_dll", "header", "Is a DLL", "Image is a dynamic-link library."),
    _f("pe_is_driver", "header", "Is a kernel driver",
       "Image runs in kernel mode, where a compromise is total.", "malicious"),
    _f("pe_is_64bit", "header", "64-bit image", "Targets the x64 architecture."),
    _f("pe_subsystem_gui", "header", "GUI subsystem", "Windows GUI subsystem."),
    _f("pe_subsystem_cui", "header", "Console subsystem", "Windows console subsystem."),
    _f("pe_subsystem_native", "header", "Native subsystem",
       "Native subsystem - drivers and early-boot components.", "malicious"),
    _f("pe_has_aslr", "header", "ASLR enabled",
       "DYNAMIC_BASE is set. Standard in modern builds.", "benign"),
    _f("pe_has_dep", "header", "DEP enabled",
       "NX_COMPAT is set. Standard in modern builds.", "benign"),
    _f("pe_has_rich_header", "header", "Rich header present",
       "Microsoft toolchain fingerprint survives. Its absence on an MSVC-linked "
       "binary means the header was stripped.", "benign"),
    _f("pe_timestamp_suspicious", "header", "Forged compile timestamp",
       "Compile timestamp is in the future or implausibly old.", "malicious"),
    _f("pe_linker_major", "header", "Linker major version",
       "Major version of the linker that produced the image."),
    _f("pe_dotnet", "header", "Managed .NET assembly",
       "Image is a .NET assembly; native disassembly will not reach the logic."),
    _f("pe_parse_error_count", "header", "Parser error count",
       "Structures the parser could not read. Non-zero on crafted headers.", "malicious"),
    _f("pe_anomaly_count", "header", "Header anomaly count",
       "Deviations from a well-formed image.", "malicious"),

    # ---------------- sections ----------------
    _f("sec_count", "sections", "Section count", "Number of sections in the image."),
    _f("sec_max_entropy", "sections", "Highest section entropy",
       "Entropy of the most random section. Above 7.4 means packed or encrypted.",
       "malicious"),
    _f("sec_mean_entropy", "sections", "Mean section entropy",
       "Average entropy across sections.", "malicious"),
    _f("sec_wx_count", "sections", "Writable+executable sections",
       "Sections that are both writable and executable. No mainstream compiler "
       "emits these.", "malicious"),
    _f("sec_nonstandard_ratio", "sections", "Non-standard section names",
       "Fraction of sections whose names are not standard compiler output.",
       "malicious"),
    _f("sec_entry_in_first", "sections", "Entry point in first section",
       "Entry point lies in the first section, as a normal compiler emits.", "benign"),
    _f("sec_vsize_rsize_ratio", "sections", "Virtual:raw size ratio",
       "Largest ratio of virtual to raw size. A large gap is space reserved for "
       "code that will be unpacked at runtime.", "malicious"),
    _f("sec_anomaly_count", "sections", "Section anomaly count",
       "Total structural anomalies across sections.", "malicious"),
    _f("sec_executable_count", "sections", "Executable sections",
       "Number of sections marked executable."),

    # ---------------- imports ----------------
    _f("imp_count_log", "imports", "Import count (log10)",
       "Order of magnitude of imported functions.", "benign"),
    _f("imp_dll_count", "imports", "Imported DLL count", "Distinct DLLs imported."),
    _f("imp_absent", "imports", "Empty import table",
       "No imports at all - APIs are resolved at runtime, hiding capability.",
       "malicious"),
    _f("imp_minimal", "imports", "Minimal import table",
       "Ten or fewer imports, the signature of a packer stub.", "malicious"),
    _f("imp_has_imphash", "imports", "Imphash computable",
       "An import hash could be derived, giving a pivot value."),
    _f("imp_unmatched_ratio", "imports", "Unrecognised import ratio",
       "Fraction of imports MalSight has no intelligence for. High values mean "
       "the capability picture is incomplete."),
    _f("imp_chain_count", "imports", "API chains matched",
       "Number of known multi-API behaviour chains present in the import table.",
       "malicious"),
    _f("imp_chain_weight", "imports", "API chain weight",
       "Summed weight of matched API chains.", "malicious"),

    # ---------------- API categories ----------------
    _f("api_process_injection", "api", "Process-injection APIs",
       "Weight of imports associated with injecting code into other processes.",
       "malicious"),
    _f("api_persistence", "api", "Persistence APIs",
       "Weight of imports used to survive reboot.", "malicious"),
    _f("api_anti_analysis", "api", "Anti-analysis APIs",
       "Weight of imports used to detect debuggers and sandboxes.", "malicious"),
    _f("api_privilege_escalation", "api", "Privilege-escalation APIs",
       "Weight of imports that manipulate tokens and privileges.", "malicious"),
    _f("api_credential_access", "api", "Credential-access APIs",
       "Weight of imports that reach credential stores.", "malicious"),
    _f("api_discovery", "api", "Discovery APIs",
       "Weight of imports that fingerprint the host."),
    _f("api_network", "api", "Network APIs",
       "Weight of imports used for network communication."),
    _f("api_crypto", "api", "Cryptography APIs",
       "Weight of cryptographic imports - payload protection or ransomware.",
       "malicious"),
    _f("api_keylogging", "api", "Keylogging APIs",
       "Weight of imports that capture keystrokes.", "malicious"),
    _f("api_screen_capture", "api", "Screen/audio capture APIs",
       "Weight of imports that capture the screen or microphone.", "malicious"),
    _f("api_dynamic_resolution", "api", "Runtime API resolution",
       "Weight of imports used to resolve other APIs at runtime.", "malicious"),
    _f("api_defense_evasion", "api", "Defence-evasion APIs",
       "Weight of imports used to hide files and tamper with defences.", "malicious"),
    _f("api_execution", "api", "Execution APIs",
       "Weight of imports that launch processes or commands."),
    _f("api_service_control", "api", "Service-control APIs",
       "Weight of imports that manage Windows services.", "malicious"),

    # ---------------- exports / TLS / resources / overlay ----------------
    _f("exp_count_log", "structure", "Export count (log10)", "Order of magnitude of exports."),
    _f("exp_notable", "structure", "Notable export entry points",
       "Exports such as ServiceMain or DllRegisterServer that define how the "
       "module is meant to be loaded.", "malicious"),
    _f("tls_callback_count", "structure", "TLS callbacks",
       "Callbacks that execute before the entry point, ahead of a debugger "
       "breakpoint.", "malicious"),
    _f("resource_count", "structure", "Resource types", "Top-level resource types present."),
    _f("overlay_ratio", "structure", "Overlay proportion",
       "Fraction of the file that lies past the last section.", "malicious"),
    _f("overlay_entropy", "structure", "Overlay entropy",
       "Entropy of appended data. High values suggest an encrypted second stage.",
       "malicious"),
    _f("has_signature", "structure", "Authenticode present",
       "A signature block exists.", "benign"),
    _f("signature_valid", "structure", "Authenticode verified",
       "The signature chain verified successfully.", "benign"),
    _f("embedded_pe_count", "structure", "Embedded PE images",
       "Additional PE images found inside the file.", "malicious"),

    # ---------------- strings ----------------
    _f("str_count_log", "strings", "String count (log10)", "Order of magnitude of recovered strings."),
    _f("str_stack_count", "strings", "Stack-built strings",
       "Strings assembled at runtime rather than stored, defeating `strings`.",
       "malicious"),
    _f("str_xor_count", "strings", "XOR-masked strings",
       "Strings recovered from single-byte XOR masking.", "malicious"),
    _f("str_interesting_count", "strings", "Operationally interesting strings",
       "Strings containing URLs, paths, registry keys or commands."),
    _f("str_url_count", "strings", "URLs", "Distinct URLs found.", "malicious"),
    _f("str_ip_count", "strings", "IP addresses", "Distinct IPv4 literals found.", "malicious"),
    _f("str_registry_count", "strings", "Registry paths", "Registry paths referenced.", "malicious"),
    _f("str_command_count", "strings", "Command patterns",
       "Recognised command-line invocations such as vssadmin or encoded PowerShell.",
       "malicious"),

    # ---------------- YARA ----------------
    _f("yara_match_count", "yara", "YARA matches", "Rules that matched.", "malicious"),
    _f("yara_max_weight", "yara", "Highest YARA weight",
       "Weight of the most severe matching rule.", "malicious"),
    _f("yara_packer_hit", "yara", "Packer rule matched", "A packer or protector rule fired.", "malicious"),
    _f("yara_ransomware_hit", "yara", "Ransomware rule matched",
       "A ransomware rule fired.", "malicious"),
    _f("yara_injection_hit", "yara", "Injection rule matched",
       "A process-injection rule fired.", "malicious"),
    _f("yara_credential_hit", "yara", "Credential-theft rule matched",
       "A credential-access rule fired.", "malicious"),

    # ---------------- capa ----------------
    _f("capa_capability_count", "capa", "Capabilities detected",
       "Distinct capabilities matched.", "malicious"),
    _f("capa_injection", "capa", "Injection capability", "Code injection capability present.", "malicious"),
    _f("capa_persistence", "capa", "Persistence capability", "Persistence capability present.", "malicious"),
    _f("capa_anti_analysis", "capa", "Anti-analysis capability",
       "Anti-debugging or anti-VM capability present.", "malicious"),
    _f("capa_impact", "capa", "Impact capability",
       "Destructive capability such as encryption or recovery inhibition.", "malicious"),
    _f("capa_collection", "capa", "Collection capability",
       "Data-collection capability such as keylogging or screen capture.", "malicious"),
    _f("capa_c2", "capa", "C2 capability", "Command-and-control capability present.", "malicious"),

    # ---------------- code structure ----------------
    _f("cfg_function_count_log", "code", "Function count (log10)",
       "Order of magnitude of discovered functions."),
    _f("cfg_indirect_call_ratio", "code", "Indirect call ratio",
       "Share of call sites that go through a register or memory rather than a "
       "fixed target.", "malicious"),
    _f("cfg_branch_density", "code", "Branch density per KB",
       "Conditional and unconditional branches per kilobyte of code."),
    _f("cfg_avg_complexity", "code", "Average cyclomatic complexity",
       "Mean branch count per function."),
    _f("cfg_sparse_code", "code", "Sparse recognisable code",
       "Large executable region yielding almost no recognisable functions - what "
       "packed code looks like before it unpacks.", "malicious"),

    # ---------------- packer identification ----------------
    _f("die_packer", "packer", "Packer identified", "A packer signature matched.", "malicious"),
    _f("die_protector", "packer", "Protector identified",
       "A commercial protector such as VMProtect or Themida matched.", "malicious"),
    _f("die_installer", "packer", "Installer identified",
       "The binary is an installer or script bundler."),
    _f("die_detection_count", "packer", "Toolchain detections",
       "Number of packer/compiler/installer signatures that matched."),

    # ---------------- corpus similarity ----------------
    _f("sim_match_count", "similarity", "Similar samples",
       "Previously analysed samples that cluster with this one.", "malicious"),
    _f("sim_max_score", "similarity", "Best similarity score",
       "Highest fuzzy-hash similarity to a known sample.", "malicious"),
)

FEATURE_NAMES: tuple[str, ...] = tuple(spec.name for spec in FEATURE_SPECS)
FEATURE_INDEX: dict[str, int] = {name: index for index, name in enumerate(FEATURE_NAMES)}
SPEC_BY_NAME: dict[str, FeatureSpec] = {spec.name: spec for spec in FEATURE_SPECS}
FEATURE_GROUPS: tuple[str, ...] = tuple(
    dict.fromkeys(spec.group for spec in FEATURE_SPECS)
)


def describe_feature(name: str) -> FeatureSpec:
    return SPEC_BY_NAME.get(
        name, FeatureSpec(name, "unknown", name, "No description available.")
    )


def schema_dict() -> dict:
    return {
        "version": SCHEMA_VERSION,
        "feature_count": len(FEATURE_SPECS),
        "groups": list(FEATURE_GROUPS),
        "features": [spec.to_dict() for spec in FEATURE_SPECS],
    }
