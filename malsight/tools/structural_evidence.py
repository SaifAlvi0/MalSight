"""
MalSight :: turn a parsed PE structure into weighted evidence.

Shared by the LIEF and pefile wrappers so that a structural finding reads
identically no matter which parser produced it - only the ``source_tool`` and
``implementation`` provenance fields differ.

The weighting philosophy, which the assessment layer depends on:

* Structural *facts* (architecture, section count, entry point) are neutral.
  They are recorded because the report and the feature vector need them, not
  because they argue for a verdict.
* Structural *anomalies* (W+X sections, entry point outside the code section,
  a virtual size far exceeding raw size) are supporting evidence, because they
  deviate from what any mainstream compiler emits.
* A handful of findings are explicitly *contradictory* - an Authenticode
  signature, a rich PDB path, a full standard import table.  An evidence
  model that can only accumulate guilt is not an evidence model, and the
  Component 10 assessment needs real counter-indicators to be meaningful.
"""
from __future__ import annotations

from malsight.ingest.magic import describe_timestamp
from malsight.tools.api_intel import (
    api_surface_profile,
    capability_api_names,
    classify_imports,
    lookup,
    match_combinations,
)
from malsight.tools.base import Direction, evidence
from malsight.tools.pe_structure import PEStructure

# Imports that benign software almost always carries. Their presence in bulk
# argues against a hand-crafted or packed binary.
_BENIGN_BULK_THRESHOLD = 40

# Categories whose heavy presence genuinely separates malware from ordinary
# software. Discovery, execution, registry and anti-debug APIs are deliberately
# NOT here: every Windows application imports them.
_HIGH_SIGNAL_CATEGORIES = frozenset({
    "process_injection", "credential_access", "keylogging", "screen_capture",
})
_HIGH_SIGNAL_THRESHOLD = 3.0


def structural_evidence(pe: PEStructure, source_tool: str, implementation: str,
                        signature=None) -> list:
    """Full structural evidence set for a parsed PE."""
    items: list[dict] = []
    if not pe.parsed:
        items.append(evidence(
            "parse", "pe.unparseable", "; ".join(pe.parse_errors) or "unknown",
            description=(
                "The PE could not be parsed into a usable structure. A binary that "
                "defeats a standard parser but still runs is itself an evasion signal."
            ),
            confidence=0.9, weight=1.8, direction=Direction.SUPPORTING,
            severity="medium", attack_technique="T1027",
            context={"errors": pe.parse_errors},
        ))
        return items

    items.extend(_header_evidence(pe))
    items.extend(_section_evidence(pe))
    items.extend(_import_evidence(pe))
    items.extend(_export_evidence(pe))
    items.extend(_tls_evidence(pe))
    items.extend(_misc_evidence(pe, signature))

    for item in items:
        item["source_tool"] = source_tool
        item["implementation"] = implementation
        item["source_component"] = "static"
    return items


# --------------------------------------------------------------------------
def _header_evidence(pe: PEStructure) -> list:
    items = [
        evidence(
            "pe_header", "pe.architecture", pe.architecture,
            description="Image targets {0} ({1}-bit, {2}).".format(
                pe.architecture, pe.bitness or "unknown", pe.pe_type or "unknown PE type"),
            confidence=0.98, weight=0.0, direction=Direction.NEUTRAL,
        ),
        evidence(
            "pe_header", "pe.subsystem", pe.subsystem or "unknown",
            description="Subsystem {0}.".format(pe.subsystem or "unknown"),
            confidence=0.95, weight=0.0, direction=Direction.NEUTRAL,
        ),
        evidence(
            "pe_header", "pe.entry_point", "0x{0:08X}".format(pe.entry_point),
            description="Entry point RVA 0x{0:08X} in section '{1}'.".format(
                pe.entry_point, pe.entry_point_section or "<none>"),
            confidence=0.95, weight=0.0, direction=Direction.NEUTRAL,
            context={"section": pe.entry_point_section,
                     "file_offset": pe.entry_point_offset},
        ),
    ]

    rendered = describe_timestamp(pe.timestamp)
    # A future-dated timestamp is anomalous. An implausibly OLD one usually is
    # not: reproducible builds (MSVC /Brepro, and every modern Microsoft system
    # binary) replace the timestamp with a content hash, which decodes to a
    # nonsense date. Weighting that as evasion flags half of System32.
    future_dated = "future-dated" in rendered
    reproducible = "implausibly old" in rendered or "invalid" in rendered
    items.append(evidence(
        "pe_header", "pe.timestamp", rendered,
        description="Compile timestamp: {0}.{1}".format(
            rendered,
            " A nonsense value here is most often a reproducible-build content "
            "hash rather than tampering, so it carries little weight on its own."
            if reproducible else ""),
        confidence=0.9,
        weight=1.2 if future_dated else (0.2 if reproducible else 0.0),
        direction=Direction.SUPPORTING if future_dated else Direction.NEUTRAL,
        severity="low" if future_dated else "informational",
        attack_technique="T1070.006" if future_dated else None,
        context={"raw": pe.timestamp, "reproducible_build_likely": reproducible},
    ))

    if pe.linker_version:
        items.append(evidence(
            "toolchain", "pe.linker_version", pe.linker_version,
            description="Linker version {0}.".format(pe.linker_version),
            confidence=0.85, weight=0.0, direction=Direction.NEUTRAL,
        ))

    # Mitigations. Their absence is weak evidence; modern compilers enable
    # them by default, so an image without them was built unusually.
    missing = []
    if not pe.dll_characteristics & 0x0040:
        missing.append("ASLR")
    if not pe.dll_characteristics & 0x0100:
        missing.append("DEP")
    if missing:
        items.append(evidence(
            "pe_header", "pe.missing_mitigations", ", ".join(missing),
            description=(
                "Image opts out of {0}. Mainstream toolchains enable these by "
                "default, so their absence suggests a hand-built or modified binary."
            ).format(" and ".join(missing)),
            confidence=0.9, weight=0.8, direction=Direction.SUPPORTING, severity="low",
        ))
    else:
        items.append(evidence(
            "pe_header", "pe.mitigations_present", "ASLR+DEP",
            description="ASLR and DEP are both enabled, consistent with a standard build.",
            confidence=0.9, weight=0.6, direction=Direction.CONTRADICTORY,
        ))

    if pe.rich_header:
        items.append(evidence(
            "toolchain", "pe.rich_header", pe.rich_header.get("checksum_hash", ""),
            description=(
                "Rich header present with {0} toolchain entries. The hash is a "
                "reliable clustering key across samples from the same build machine."
            ).format(pe.rich_header.get("entry_count", 0)),
            confidence=0.9, weight=0.3, direction=Direction.CONTRADICTORY,
            context=pe.rich_header,
        ))

    for anomaly in pe.anomalies:
        items.append(evidence(
            "pe_anomaly", "pe.anomaly", anomaly,
            description=anomaly,
            confidence=0.85, weight=1.1, direction=Direction.SUPPORTING, severity="low",
        ))

    for error in pe.parse_errors:
        items.append(evidence(
            "parse", "pe.parse_error", error,
            description="Parser could not fully read a structure: {0}".format(error),
            confidence=0.9, weight=0.9, direction=Direction.SUPPORTING, severity="low",
            attack_technique="T1027",
        ))

    return items


def _section_evidence(pe: PEStructure) -> list:
    items = [evidence(
        "pe_section", "pe.section_count", pe.number_of_sections,
        description="{0} section(s): {1}.".format(
            len(pe.sections), ", ".join(s.name for s in pe.sections[:12])),
        confidence=0.95, weight=0.0, direction=Direction.NEUTRAL,
        context={"sections": [s.to_dict() for s in pe.sections]},
    )]

    for section in pe.sections:
        if section.write_execute:
            items.append(evidence(
                "pe_section", "section.write_execute", section.name,
                description=(
                    "Section '{0}' is both writable and executable. No mainstream "
                    "compiler emits W+X; it is how a packer stages decompressed code."
                ).format(section.name),
                confidence=0.95, weight=2.0, direction=Direction.SUPPORTING,
                severity="high", attack_technique="T1027.002",
                context=section.to_dict(),
            ))

        if section.entropy >= 7.4 and section.raw_size >= 4096:
            items.append(evidence(
                "pe_section", "section.high_entropy", section.name,
                description=(
                    "Section '{0}' has entropy {1:.2f} over {2} bytes - compressed, "
                    "encrypted or packed content."
                ).format(section.name, section.entropy, section.raw_size),
                confidence=0.9, weight=1.5, direction=Direction.SUPPORTING,
                severity="medium", attack_technique="T1027.002",
                context={"entropy": section.entropy, "raw_size": section.raw_size},
            ))
        elif 6.0 <= section.entropy < 7.4 and section.is_code:
            items.append(evidence(
                "pe_section", "section.normal_entropy", section.name,
                description="Code section '{0}' entropy {1:.2f} is consistent with "
                            "ordinary compiled machine code.".format(section.name, section.entropy),
                confidence=0.8, weight=0.4, direction=Direction.CONTRADICTORY,
            ))

        for anomaly in section.anomalies:
            if "Non-standard section name" in anomaly:
                weight, severity = 0.7, "low"
            elif "past the end" in anomaly or "outside the file" in anomaly:
                weight, severity = 1.6, "medium"
            elif "dwarfs raw size" in anomaly:
                weight, severity = 1.8, "medium"
            else:
                weight, severity = 0.9, "low"
            if "writable and executable" in anomaly:
                continue  # already emitted above with full context
            items.append(evidence(
                "pe_section", "section.anomaly", "{0}: {1}".format(section.name, anomaly),
                description=anomaly,
                confidence=0.85, weight=weight, direction=Direction.SUPPORTING,
                severity=severity, context={"section": section.name},
            ))

    return items


def _import_evidence(pe: PEStructure) -> list:
    items: list[dict] = []

    # Forwarded imports are surface, not behaviour - see capability_api_names.
    api_names, surface = capability_api_names(pe)

    # A module whose job is to publish an API surface cannot be judged on the
    # APIs it touches: implementing CreateRemoteThread requires calling the
    # primitives CreateRemoteThread is built from. For these, capability
    # findings are recorded as context with no weight, and the fact that it is
    # a system-library shape becomes the finding instead.
    provider = surface["is_api_provider"]
    if provider:
        items.append(evidence(
            "import", "pe.api_surface_module", surface["imported"],
            description=(
                "{0} import(s), {1} of which are re-exported unchanged - this "
                "module forwards and implements an API surface rather than "
                "consuming one. Capability evidence from its import table is "
                "therefore recorded as context only: a library that implements "
                "process injection necessarily imports the primitives injection "
                "is built from, and that says nothing about intent."
            ).format(surface["imported"], surface["forwarded"]),
            confidence=0.9, weight=1.4, direction=Direction.CONTRADICTORY,
            context=surface,
        ))

    items.append(evidence(
        "import", "pe.import_summary", pe.import_count,
        description="{0} function(s) imported from {1} DLL(s): {2}.".format(
            pe.import_count, len(pe.imports), ", ".join(pe.imported_dlls[:10])),
        confidence=0.95, weight=0.0, direction=Direction.NEUTRAL,
        context={"dlls": pe.imported_dlls, "imphash": pe.imphash},
    ))

    if pe.imphash:
        items.append(evidence(
            "import", "pe.imphash", pe.imphash,
            description=(
                "Import hash {0}. Shared across samples built from the same source "
                "tree; a high-value pivot in threat-intelligence platforms."
            ).format(pe.imphash),
            confidence=0.95, weight=0.0, direction=Direction.NEUTRAL,
        ))

    if pe.import_count == 0 and not pe.is_dotnet:
        items.append(evidence(
            "import", "pe.no_imports", 0,
            description=(
                "The import table is empty. The binary resolves its APIs at runtime, "
                "which hides its capabilities from static inspection entirely."
            ),
            confidence=0.9, weight=2.2, direction=Direction.SUPPORTING,
            severity="high", attack_technique="T1027",
        ))
    # A .NET assembly imports exactly one function (mscoree.dll!_CorExeMain or
    # _CorDllMain, the CLR loader); its real dependencies are in the metadata.
    # A tiny import table means nothing for it, just as an empty one doesn't.
    elif 0 < pe.import_count <= 10 and not pe.is_dotnet:
        items.append(evidence(
            "import", "pe.minimal_imports", pe.import_count,
            description=(
                "Only {0} imported function(s). Packed binaries import just enough to "
                "unpack themselves - typically LoadLibrary/GetProcAddress/VirtualAlloc."
            ).format(pe.import_count),
            confidence=0.85, weight=1.7, direction=Direction.SUPPORTING, severity="medium",
            attack_technique="T1027.002",
        ))
    elif pe.import_count >= _BENIGN_BULK_THRESHOLD:
        items.append(evidence(
            "import", "pe.rich_import_table", pe.import_count,
            description=(
                "{0} imports across {1} DLLs - a full, unobfuscated import table "
                "consistent with ordinary compiled software."
            ).format(pe.import_count, len(pe.imports)),
            confidence=0.8, weight=0.8, direction=Direction.CONTRADICTORY,
        ))

    # Per-API intelligence.
    #
    # Import *categories* are recorded as context, not as accusation. Every
    # non-trivial Windows program imports discovery, execution, registry and
    # anti-debug APIs - notepad.exe imports all four - so treating a populated
    # category as supporting evidence scores programs for being programs. Only
    # two things here argue for malice: a category that is both inherently
    # high-signal AND heavily populated, and the API *chains* below.
    buckets = classify_imports(api_names)
    for category, bucket in buckets.items():
        if category == "_unmatched":
            continue
        apis = bucket["apis"]
        raw_weight = float(bucket["weight"])
        high_signal = category in _HIGH_SIGNAL_CATEGORIES
        decisive = high_signal and raw_weight >= _HIGH_SIGNAL_THRESHOLD

        items.append(evidence(
            "capability", "import.category.{0}".format(category),
            ", ".join(apis[:12]),
            description="{0} import(s) in the '{1}' category: {2}.{3}".format(
                len(apis), category.replace("_", " "), ", ".join(apis[:12]),
                "" if decisive else
                " Recorded as context: this category alone does not distinguish "
                "malicious from legitimate software."),
            confidence=0.85,
            # Capped well below the chain weights, because a cluster of related
            # APIs is weaker evidence than a known chain of them.
            weight=0.0 if provider else (min(raw_weight * 0.4, 1.5) if decisive else 0.0),
            direction=Direction.NEUTRAL if provider else
                      (Direction.SUPPORTING if decisive else Direction.NEUTRAL),
            severity="medium" if decisive else "informational",
            attack_technique=(bucket["techniques"] or [None])[0] if decisive else None,
            context={"apis": apis, "techniques": bucket["techniques"],
                     "category_weight": round(raw_weight, 3),
                     "high_signal": high_signal, "counted": decisive},
        ))

    provider_note = (
        " Weighted as context only: this module publishes an API surface, so "
        "importing this primitive is part of implementing it."
    ) if provider else ""

    # Individually notable APIs (weight >= 2.0) get their own row so the report
    # can cite the specific import rather than only the category.
    for name in api_names:
        intel = lookup(name)
        if intel and intel.weight >= 2.0:
            items.append(evidence(
                "capability", "import.api.{0}".format(name), name,
                description="{0}: {1}{2}".format(name, intel.note, provider_note),
                confidence=0.9,
                weight=0.0 if provider else intel.weight,
                direction=Direction.NEUTRAL if provider else Direction.SUPPORTING,
                severity="informational" if provider else
                         ("high" if intel.weight >= 2.2 else "medium"),
                attack_technique=None if provider else intel.technique,
                context={"category": intel.category, "api_provider": provider},
            ))

    # API chains - far more meaningful than any single import.
    for combination in match_combinations(api_names):
        items.append(evidence(
            "capability", "import.chain", combination["label"],
            description="{0} ({1}).{2}".format(
                combination["explanation"], ", ".join(combination["apis"]),
                provider_note),
            confidence=0.9 if combination["complete"] else 0.6,
            weight=0.0 if provider else combination["weight"],
            direction=Direction.NEUTRAL if provider else Direction.SUPPORTING,
            severity="informational" if provider else _chain_severity(combination["weight"]),
            attack_technique=None if provider else combination["technique"],
            context=combination,
        ))

    return items


def _export_evidence(pe: PEStructure) -> list:
    if not pe.exports:
        return []

    items = []
    surface = api_surface_profile(pe)
    if surface["is_api_provider"]:
        items.append(evidence(
            "export", "pe.api_provider", surface["export_count"],
            description=(
                "This module exports {0} symbol(s), {1} of which are recognised "
                "Windows APIs ({2:.0%} of the export table). It is a library that "
                "PROVIDES an API surface, not a program that consumes one - the "
                "shape of a system DLL. Capability matches driven solely by its "
                "own export names are suppressed, because exporting "
                "CreateRemoteThread is not the same as calling it."
            ).format(surface["export_count"], surface["known_api_exports"],
                     surface["overlap"]),
            confidence=0.9, weight=1.6, direction=Direction.CONTRADICTORY,
            context={k: v for k, v in surface.items() if k != "export_names"},
        ))

    items.append(evidence(
        "export", "pe.export_summary", len(pe.exports),
        description="Exports {0} symbol(s) as '{1}': {2}.".format(
            len(pe.exports), pe.export_dll_name or "<unnamed>",
            ", ".join(pe.exports[:12])),
        confidence=0.95, weight=0.0, direction=Direction.NEUTRAL,
        context={"exports": pe.exports[:100], "dll_name": pe.export_dll_name},
    ))

    # Exports named like service/COM entry points indicate how the module is
    # meant to be loaded - which is exactly what dynamic analysis needs.
    notable = {
        "ServiceMain": ("T1543.003", "Service entry point - the DLL is loaded by svchost."),
        "DllRegisterServer": ("T1218.010", "COM self-registration, invokable via regsvr32."),
        "DllInstall": ("T1218.010", "regsvr32 /i entry point."),
        "DllGetClassObject": ("T1546.015", "COM class factory - possible COM hijack payload."),
        "CPlApplet": ("T1218.002", "Control-panel applet entry point (.cpl execution)."),
    }
    for export in pe.exports:
        if export in notable:
            technique, note = notable[export]
            items.append(evidence(
                "export", "export.notable", export,
                description="{0}: {1}".format(export, note),
                confidence=0.9, weight=1.5, direction=Direction.SUPPORTING,
                severity="medium", attack_technique=technique,
            ))
    return items


def _chain_severity(weight: float) -> str:
    if weight >= 3.0:
        return "critical"
    if weight >= 2.0:
        return "high"
    return "medium" if weight >= 1.2 else "low"


def _tls_evidence(pe: PEStructure) -> list:
    if not pe.has_tls:
        return []
    if not pe.tls_callbacks:
        return [evidence(
            "pe_header", "pe.tls_directory", "present",
            description="A TLS directory exists but declares no callbacks.",
            confidence=0.8, weight=0.3, direction=Direction.NEUTRAL,
        )]
    # Weak on its own: the MinGW, Rust and MSVC runtimes register TLS callbacks
    # to initialise thread-local storage, so every MinGW build has them. Scored
    # as a high anti-debugging finding, it pushed ordinary programs towards
    # "suspicious". It stays in the record as context for the analyst.
    return [evidence(
        "anti_analysis", "pe.tls_callbacks", len(pe.tls_callbacks),
        description=(
            "{0} TLS callback(s) registered: {1}. TLS callbacks execute before the "
            "entry point, which malware uses to run before a debugger stops on "
            "main; compiler runtimes also use them to set up thread-local storage."
        ).format(len(pe.tls_callbacks),
                 ", ".join("0x{0:X}".format(cb) for cb in pe.tls_callbacks[:6])),
        confidence=0.9, weight=0.5, direction=Direction.SUPPORTING,
        severity="low", attack_technique=None,
        context={"callbacks": ["0x{0:X}".format(cb) for cb in pe.tls_callbacks]},
    )]


def _misc_evidence(pe: PEStructure, signature=None) -> list:
    items: list[dict] = []

    if pe.has_signature and signature is not None and signature.status == "verified":
        items.append(evidence(
            "signature", "pe.authenticode", "verified",
            description=(
                "The digital signature is genuine: the file is unchanged since {0} signed it, and "
                "the certificate leads to a trusted root. That says who made the file, not that it "
                "is harmless."
            ).format(signature.publisher or "its publisher"),
            confidence=0.95, weight=1.2, direction=Direction.CONTRADICTORY,
            context={"publisher": signature.publisher},
        ))
    elif pe.has_signature and signature is not None and signature.status == "broken":
        items.append(evidence(
            "signature", "pe.signature_broken", "does not match",
            description=(
                "The file carries a digital signature that does not belong to it: the signed hash "
                "does not match the content. Either the program was changed after it was signed, or "
                "the signature was copied from another file."
            ),
            confidence=0.95, weight=1.5, direction=Direction.SUPPORTING, severity="medium",
            attack_technique="T1036.001",
        ))
    elif pe.has_signature:
        items.append(evidence(
            "signature", "pe.authenticode", "present",
            description=(
                "An Authenticode signature block is present. MalSight does not "
                "validate the certificate chain, so this shows the binary claims to "
                "be signed - it is counter-evidence only until the chain is verified."
            ),
            confidence=0.9, weight=1.2, direction=Direction.CONTRADICTORY,
            context={"directory": pe.directories.get("SECURITY", {})},
        ))
    else:
        items.append(evidence(
            "signature", "pe.unsigned", "absent",
            description="No Authenticode signature block.",
            confidence=0.95, weight=0.7, direction=Direction.SUPPORTING, severity="low",
        ))

    if pe.pdb_path:
        items.append(evidence(
            "debug", "pe.pdb_path", pe.pdb_path,
            description=(
                "Debug data references '{0}'. A build path leaks the developer's "
                "directory layout, project name and sometimes their username."
            ).format(pe.pdb_path),
            confidence=0.9, weight=0.5, direction=Direction.NEUTRAL,
        ))

    if pe.is_dotnet:
        items.append(evidence(
            "toolchain", "pe.dotnet", "managed",
            description=(
                "Managed .NET assembly. Native disassembly will show only the CLR "
                "stub; the logic is in IL and needs a decompiler such as ILSpy or dnSpy."
            ),
            confidence=0.95, weight=0.0, direction=Direction.NEUTRAL,
        ))

    if pe.overlay_size:
        proportion = 100.0 * pe.overlay_size / max(pe.overlay_offset + pe.overlay_size, 1)
        high = pe.overlay_entropy >= 7.0
        items.append(evidence(
            "overlay", "pe.overlay", pe.overlay_size,
            description=(
                "{0} bytes of overlay data past the last section ({1:.1f}% of the file, "
                "entropy {2:.2f}).{3}"
            ).format(pe.overlay_size, proportion, pe.overlay_entropy,
                     " High entropy suggests an encrypted or compressed second stage."
                     if high else " Low entropy suggests configuration data or an installer archive."),
            confidence=0.9,
            weight=1.6 if high else 0.8,
            direction=Direction.SUPPORTING,
            severity="medium" if high else "low",
            attack_technique="T1027.009",
            context={"offset": pe.overlay_offset, "size": pe.overlay_size,
                     "entropy": pe.overlay_entropy},
        ))

    if pe.resource_count:
        items.append(evidence(
            "resource", "pe.resources", pe.resource_count,
            description="{0} top-level resource type(s): {1}.".format(
                pe.resource_count, ", ".join(sorted(set(pe.resources))[:10])),
            confidence=0.9, weight=0.0, direction=Direction.NEUTRAL,
            context={"types": pe.resources},
        ))

    return items


def _severity_for_weight(weight: float) -> str:
    if weight >= 3.0:
        return "critical"
    if weight >= 2.0:
        return "high"
    if weight >= 1.0:
        return "medium"
    if weight > 0:
        return "low"
    return "informational"
