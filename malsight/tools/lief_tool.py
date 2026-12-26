"""
MalSight :: Component 5 - LIEF (primary PE structural parser).

Architecture note
-----------------
The canonical structure for a run always comes from
:func:`malsight.tools.pe_structure.parse_pe`, which is total - it cannot raise
on hostile input.  LIEF, when installed, runs alongside it and is used for two
things our parser deliberately does not attempt:

* **Enrichment** - Authenticode signature verification, the full resource
  tree, load-configuration security cookies and CFG tables.
* **Cross-validation** - where LIEF and the internal parser disagree about a
  field, that disagreement is itself recorded as evidence.  Parser
  disagreement on a PE is rarely benign; it usually means the header was
  crafted so that different loaders see different things.

This arrangement is what keeps the pipeline honest on a machine with no LIEF
installed: the same structural evidence is produced either way, and the
``implementation`` field says which parser stood behind it.

Every LIEF access is individually guarded.  LIEF's Python API has moved
between 0.13, 0.14 and 0.16; a wrapper that assumes one shape breaks silently
on another, so each field is probed and failures are recorded rather than
raised.
"""
from __future__ import annotations

import io
import time

from malsight.db.models import ToolImplementation
from malsight.tools import authenticode
from malsight.tools.base import (
    Direction,
    StaticTool,
    StaticToolResult,
    ToolContext,
    evidence,
    register,
)
from malsight.tools.pe_structure import PEStructure, parse_pe
from malsight.tools.structural_evidence import structural_evidence

try:  # pragma: no cover - optional dependency
    import lief

    _LIEF_AVAILABLE = True
    _LIEF_VERSION = getattr(lief, "__version__", "unknown")
except Exception:  # noqa: BLE001
    lief = None
    _LIEF_AVAILABLE = False
    _LIEF_VERSION = None


def _try(fn, default=None):
    """Probe one LIEF attribute, swallowing API drift and parse failures."""
    try:
        return fn()
    except Exception:  # noqa: BLE001 - LIEF raises a wide variety of types
        return default


class LiefTool(StaticTool):
    name = "lief"
    label = "LIEF"
    component = "static"
    description = (
        "PE metadata, sections, imports/exports, entropy, TLS callbacks and "
        "Authenticode state."
    )
    cost = 1

    def implementation(self) -> str:
        return ToolImplementation.LIBRARY if _LIEF_AVAILABLE else ToolImplementation.FALLBACK

    def analyze(self, ctx: ToolContext) -> StaticToolResult:
        started = time.perf_counter()

        # The internal parser always runs and is cached for every later tool.
        pe: PEStructure = ctx.remember("pe_structure", lambda: parse_pe(ctx.data))

        result = StaticToolResult(
            tool=self.name,
            implementation=self.implementation(),
            version=_LIEF_VERSION or "malsight-pe/1.0",
        )

        signature = authenticode.check(ctx.data) if pe.has_signature else None
        result.extend(structural_evidence(pe, self.name, result.implementation, signature))

        summary = {
            "parser": "lief" if _LIEF_AVAILABLE else "malsight-internal",
            "lief_version": _LIEF_VERSION,
            "structure": pe.to_dict(),
        }

        if _LIEF_AVAILABLE:
            enrichment, discrepancies = self._enrich(ctx, pe, result)
            summary["lief_enrichment"] = enrichment
            summary["cross_validation"] = discrepancies
        else:
            result.add(evidence(
                "tooling", "lief.unavailable", "fallback",
                description=(
                    "LIEF is not installed; structural analysis used MalSight's "
                    "internal PE parser. Findings are equivalent for headers, "
                    "sections and imports, but Authenticode chain verification and "
                    "deep resource-tree walking were not performed."
                ),
                confidence=1.0, weight=0.0, direction=Direction.NEUTRAL,
                source_tool=self.name, implementation=ToolImplementation.FALLBACK,
            ))

        result.summary = summary
        result.duration_ms = int((time.perf_counter() - started) * 1000)
        return result

    # ------------------------------------------------------------------
    def _enrich(self, ctx: ToolContext, pe: PEStructure,
                result: StaticToolResult) -> tuple[dict, list]:
        """Run LIEF and fold in what only it can see."""
        binary = _try(lambda: lief.PE.parse(io.BytesIO(ctx.data)))
        if binary is None:
            binary = _try(lambda: lief.parse(io.BytesIO(ctx.data)))

        if binary is None:
            # LIEF refusing a file our parser handled is itself informative.
            result.add(evidence(
                "parse", "lief.parse_failed", "lief could not parse the image",
                description=(
                    "LIEF failed to parse this PE while the internal parser "
                    "succeeded. Binaries that break mainstream parsers but still "
                    "load are commonly crafted to frustrate automated analysis."
                ),
                confidence=0.85, weight=1.8, direction=Direction.SUPPORTING,
                severity="medium", attack_technique="T1027",
                source_tool=self.name, implementation=ToolImplementation.LIBRARY,
            ))
            return {"parsed": False}, []

        enrichment: dict = {"parsed": True}
        discrepancies: list = []

        # ---- Authenticode -------------------------------------------
        has_signatures = bool(_try(lambda: binary.has_signatures, False))
        enrichment["has_signatures"] = has_signatures
        if has_signatures:
            verification = _try(lambda: str(binary.verify_signature()), "UNKNOWN")
            enrichment["signature_verification"] = verification
            valid = "OK" in (verification or "").upper()
            signers = _try(
                lambda: [str(s.issuer) for sig in binary.signatures for s in sig.signers],
                [],
            )
            enrichment["signers"] = signers[:5]
            result.add(evidence(
                "signature", "lief.authenticode",
                "valid" if valid else "invalid: {0}".format(verification),
                description=(
                    "Authenticode chain verification returned {0}.{1}"
                ).format(
                    verification,
                    " A broken signature on a signed binary means the file was "
                    "modified after signing, or the certificate is untrusted - "
                    "stronger evidence than being unsigned in the first place."
                    if not valid else ""
                ),
                confidence=0.9,
                weight=0.0 if valid else 2.4,
                direction=Direction.CONTRADICTORY if valid else Direction.SUPPORTING,
                severity="informational" if valid else "high",
                attack_technique=None if valid else "T1553.002",
                context={"verification": verification, "signers": signers[:5]},
                source_tool=self.name, implementation=ToolImplementation.LIBRARY,
            ))

        # ---- Load configuration / exploit mitigations ----------------
        #
        # Deliberately NOT read through LIEF. lief 0.16.2's
        # LoadConfiguration.guard_flags accessor aborts the process with a
        # stack-buffer-overrun on some perfectly ordinary system binaries
        # (reproduced on Windows 11 notepad.exe). That is a native crash, so no
        # try/except can contain it - it would take the whole analysis worker
        # down with it. The Control Flow Guard bit we actually want is in
        # DllCharacteristics, which our own bounds-checked parser already read
        # safely, so we use that and record the reason.
        has_load_config = bool(_try(lambda: binary.has_configuration, False))
        enrichment["has_load_configuration"] = has_load_config
        enrichment["load_config_source"] = "malsight-parser (lief accessor is unsafe)"
        if has_load_config and not (pe.dll_characteristics & 0x4000):
            result.add(evidence(
                "pe_header", "pe.no_cfg", "Control Flow Guard absent",
                description=(
                    "A load configuration directory is present but the GUARD_CF "
                    "bit is not set. Contemporary MSVC builds enable Control Flow "
                    "Guard by default, so its absence suggests an older or "
                    "non-standard toolchain."
                ),
                confidence=0.85, weight=0.5, direction=Direction.SUPPORTING,
                severity="low",
                source_tool=self.name, implementation=ToolImplementation.LIBRARY,
            ))

        # ---- Resource tree -------------------------------------------
        manager = _try(lambda: binary.resources_manager)
        if manager is not None:
            version_info = _try(lambda: manager.version, None)
            if version_info is not None:
                strings = _try(lambda: dict(manager.version.string_file_info.langcode_items[0].items), {})
                cleaned = {str(k): str(v) for k, v in list(strings.items())[:20]}
                enrichment["version_info"] = cleaned
                if cleaned:
                    result.add(evidence(
                        "resource", "lief.version_info",
                        cleaned.get("ProductName") or cleaned.get("FileDescription") or "present",
                        description=(
                            "Version resource claims: {0}. Impersonating a known "
                            "product here is a cheap and common disguise, so treat "
                            "these strings as claims, not facts."
                        ).format(", ".join(
                            "{0}={1}".format(k, v) for k, v in list(cleaned.items())[:5])),
                        confidence=0.85, weight=0.4, direction=Direction.NEUTRAL,
                        context=cleaned,
                        source_tool=self.name, implementation=ToolImplementation.LIBRARY,
                    ))
            if _try(lambda: manager.has_manifest, False):
                manifest = _try(lambda: manager.manifest, "") or ""
                enrichment["manifest_length"] = len(manifest)
                if "requireAdministrator" in manifest:
                    result.add(evidence(
                        "pe_header", "lief.manifest_admin", "requireAdministrator",
                        description=(
                            "The embedded manifest requests administrator elevation at "
                            "launch, so execution triggers a UAC prompt."
                        ),
                        confidence=0.95, weight=1.4, direction=Direction.SUPPORTING,
                        severity="medium", attack_technique="T1548.002",
                        source_tool=self.name, implementation=ToolImplementation.LIBRARY,
                    ))

        # ---- Cross-validation ----------------------------------------
        checks = (
            ("section_count", len(pe.sections),
             _try(lambda: len(binary.sections), None)),
            ("entry_point", pe.entry_point,
             _try(lambda: int(binary.optional_header.addressof_entrypoint), None)),
            ("image_base", pe.image_base,
             _try(lambda: int(binary.optional_header.imagebase), None)),
            # Compare like with like: our parser lists delay-load descriptors
            # in `imports` as well, while LIEF keeps them in `delay_imports`.
            ("import_dll_count", sum(1 for lib in pe.imports if not lib.is_delayed),
             _try(lambda: len(binary.imports), None)),
            ("timestamp", pe.timestamp,
             _try(lambda: int(binary.header.time_date_stamps), None)),
        )
        for field, ours, theirs in checks:
            if theirs is None or ours == theirs:
                continue
            discrepancies.append({"field": field, "malsight": ours, "lief": theirs})
            result.add(evidence(
                "parse", "parser.disagreement", field,
                description=(
                    "LIEF and the internal parser disagree on '{0}' (internal={1}, "
                    "LIEF={2}). Parsers diverge on a PE when the header is crafted "
                    "so different loaders see different structures."
                ).format(field, ours, theirs),
                confidence=0.85, weight=1.5, direction=Direction.SUPPORTING,
                severity="medium", attack_technique="T1027",
                context={"field": field, "malsight": ours, "lief": theirs},
                source_tool=self.name, implementation=ToolImplementation.LIBRARY,
            ))

        enrichment["imphash_lief"] = _try(lambda: lief.PE.get_imphash(binary), None)
        return enrichment, discrepancies


register(LiefTool())
