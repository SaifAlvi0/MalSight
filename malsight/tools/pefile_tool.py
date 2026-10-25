"""
MalSight :: Component 5 - pefile (secondary parser, cross-validation).

This wrapper has a different job from the LIEF one.  It is not here to repeat
the same structural extraction with a different library; it is here to answer
the question *do independent readers of this header agree, and is the header
internally consistent with itself?*

Two layers of checking:

**Cross-validation** (when ``pefile`` is installed)
    Parse again with pefile, compare field by field against the internal
    parser, and report every divergence.  A PE on which two mature parsers
    disagree has usually been shaped so that different readers - including the
    Windows loader and an AV scanner - see different files.

**Self-consistency** (always)
    Validate the header against itself and against the file on disk:
    SizeOfImage against the section layout, SizeOfHeaders against the first
    section, alignment rules, overlapping section ranges, and the real
    PE checksum recomputed from the bytes.  These checks need no second
    library, so they run even in a bare environment - which is exactly the
    "handle malformed PE files" role this component plays in the architecture.
"""
from __future__ import annotations

import re

import struct
import time

from malsight.db.models import ToolImplementation
from malsight.tools.base import (
    Direction,
    StaticTool,
    StaticToolResult,
    ToolContext,
    evidence,
    register,
)
from malsight.tools.pe_structure import PEStructure, parse_pe

try:  # pragma: no cover - optional dependency
    import pefile

    _PEFILE_AVAILABLE = True
    _PEFILE_VERSION = getattr(pefile, "__version__", "unknown")
except Exception:  # noqa: BLE001
    pefile = None
    _PEFILE_AVAILABLE = False
    _PEFILE_VERSION = None


def _try(fn, default=None):
    try:
        return fn()
    except Exception:  # noqa: BLE001
        return default



# Warnings that reflect pefile's own parser rather than anything in the file.
_PEFILE_OWN_LIMITS = (
    "UNWIND_INFO",                 # chained x64 unwind entries (all modern MSVC)
    "Byte # makes up",             # byte-frequency heuristic, fires on data
)

class PefileTool(StaticTool):
    name = "pefile"
    label = "pefile"
    component = "static"
    description = "Secondary PE parser, cross-validation and header self-consistency checks."
    cost = 1

    def implementation(self) -> str:
        return ToolImplementation.LIBRARY if _PEFILE_AVAILABLE else ToolImplementation.FALLBACK

    def analyze(self, ctx: ToolContext) -> StaticToolResult:
        started = time.perf_counter()
        pe: PEStructure = ctx.remember("pe_structure", lambda: parse_pe(ctx.data))

        result = StaticToolResult(
            tool=self.name,
            implementation=self.implementation(),
            version=_PEFILE_VERSION or "malsight-consistency/1.0",
        )

        consistency = self._consistency_checks(ctx.data, pe, result)
        summary = {
            "backend": "pefile" if _PEFILE_AVAILABLE else "malsight-internal",
            "pefile_version": _PEFILE_VERSION,
            "consistency": consistency,
        }

        if _PEFILE_AVAILABLE:
            summary["cross_validation"] = self._cross_validate(ctx, pe, result)
        else:
            result.add(evidence(
                "tooling", "pefile.unavailable", "consistency-only",
                description=(
                    "pefile is not installed, so no independent second parse was "
                    "possible. Header self-consistency validation still ran and is "
                    "reported below."
                ),
                confidence=1.0, weight=0.0, direction=Direction.NEUTRAL,
                source_tool=self.name, implementation=ToolImplementation.FALLBACK,
            ))

        result.summary = summary
        result.duration_ms = int((time.perf_counter() - started) * 1000)
        return result

    # ------------------------------------------------------------------
    # Self-consistency
    # ------------------------------------------------------------------
    def _consistency_checks(self, data: bytes, pe: PEStructure,
                            result: StaticToolResult) -> dict:
        findings: list[dict] = []

        def flag(check: str, detail: str, weight: float, severity: str,
                 technique: str | None = None) -> None:
            findings.append({"check": check, "detail": detail})
            result.add(evidence(
                "pe_consistency", "consistency.{0}".format(check), detail,
                description=detail,
                confidence=0.9, weight=weight, direction=Direction.SUPPORTING,
                severity=severity, attack_technique=technique,
                source_tool=self.name, implementation=self.implementation(),
            ))

        if not pe.parsed:
            return {"checks_run": 0, "findings": findings,
                    "note": "structure unavailable"}

        checks_run = 0

        # ---- alignment rules ------------------------------------------
        checks_run += 1
        if pe.file_alignment and (pe.file_alignment & (pe.file_alignment - 1)):
            flag("file_alignment_not_power_of_two",
                 "FileAlignment is {0}, which is not a power of two - the loader "
                 "requires one.".format(pe.file_alignment), 1.6, "medium", "T1027")
        elif pe.file_alignment and not (512 <= pe.file_alignment <= 65536):
            flag("file_alignment_out_of_range",
                 "FileAlignment {0} is outside the documented 512-65536 range.".format(
                     pe.file_alignment), 1.4, "medium", "T1027")

        checks_run += 1
        if pe.section_alignment and pe.file_alignment and \
                pe.section_alignment < pe.file_alignment:
            flag("section_alignment_below_file_alignment",
                 "SectionAlignment ({0}) is smaller than FileAlignment ({1}), which "
                 "the specification forbids.".format(pe.section_alignment, pe.file_alignment),
                 1.5, "medium", "T1027")

        # ---- SizeOfHeaders --------------------------------------------
        checks_run += 1
        first_raw = min((s.raw_pointer for s in pe.sections if s.raw_size), default=0)
        if first_raw and pe.size_of_headers and pe.size_of_headers > first_raw:
            flag("headers_overlap_first_section",
                 "SizeOfHeaders ({0}) extends past the first section's raw offset "
                 "({1}) - headers and section data overlap.".format(
                     pe.size_of_headers, first_raw), 1.7, "medium", "T1027")

        # ---- SizeOfImage ----------------------------------------------
        checks_run += 1
        if pe.sections and pe.section_alignment:
            last = max(pe.sections, key=lambda s: s.virtual_address)
            needed = last.virtual_address + max(last.virtual_size, last.raw_size)
            aligned = ((needed + pe.section_alignment - 1) // pe.section_alignment) \
                * pe.section_alignment
            if pe.size_of_image and abs(pe.size_of_image - aligned) > pe.section_alignment:
                flag("size_of_image_mismatch",
                     "SizeOfImage is {0} but the section layout needs {1} - the "
                     "header does not describe its own sections.".format(
                         pe.size_of_image, aligned), 1.5, "medium", "T1027")

        # ---- overlapping sections --------------------------------------
        checks_run += 1
        ordered = sorted((s for s in pe.sections if s.raw_size),
                         key=lambda s: s.raw_pointer)
        for previous, current in zip(ordered, ordered[1:]):
            previous_end = previous.raw_pointer + previous.raw_size
            if current.raw_pointer < previous_end:
                flag("overlapping_sections",
                     "Sections '{0}' and '{1}' overlap in the file ({2} bytes). "
                     "Overlapping raw ranges make the same bytes serve two sections, "
                     "a known way to confuse static scanners.".format(
                         previous.name, current.name, previous_end - current.raw_pointer),
                     2.0, "high", "T1027")
                break

        # ---- entry point ------------------------------------------------
        checks_run += 1
        if pe.entry_point == 0 and not pe.is_dotnet and \
                not (pe.characteristics & 0x2000):
            flag("null_entry_point",
                 "AddressOfEntryPoint is zero on a non-DLL image.", 1.6, "medium")

        # ---- real checksum ----------------------------------------------
        checks_run += 1
        computed = compute_pe_checksum(data, pe)
        if computed is not None and pe.checksum:
            matches = computed == pe.checksum
            pe.computed_checksum_ok = matches
            if not matches:
                flag("checksum_mismatch",
                     "Stored PE checksum 0x{0:08X} does not match the recomputed "
                     "0x{1:08X} - the file was modified after it was linked "
                     "(patched, infected, or appended to).".format(pe.checksum, computed),
                     1.8, "high", "T1027")
            else:
                result.add(evidence(
                    "pe_consistency", "consistency.checksum_valid",
                    "0x{0:08X}".format(computed),
                    description="PE checksum recomputes correctly; the image is "
                                "byte-identical to what the linker produced.",
                    confidence=0.95, weight=0.8, direction=Direction.CONTRADICTORY,
                    source_tool=self.name, implementation=self.implementation(),
                ))

        # ---- section raw offsets inside the file -------------------------
        checks_run += 1
        for section in pe.sections:
            if section.raw_size and section.raw_pointer + section.raw_size > len(data):
                flag("section_beyond_eof",
                     "Section '{0}' claims {1} bytes at offset {2}, past the {3}-byte "
                     "end of file.".format(section.name, section.raw_size,
                                           section.raw_pointer, len(data)),
                     1.8, "high", "T1027")
                break

        return {
            "checks_run": checks_run,
            "findings": findings,
            "finding_count": len(findings),
            "checksum_stored": "0x{0:08X}".format(pe.checksum),
            "checksum_computed": "0x{0:08X}".format(computed) if computed is not None else None,
        }

    # ------------------------------------------------------------------
    # Cross-validation against pefile
    # ------------------------------------------------------------------
    def _cross_validate(self, ctx: ToolContext, pe: PEStructure,
                        result: StaticToolResult) -> dict:
        parsed = _try(lambda: pefile.PE(data=ctx.data, fast_load=False))
        if parsed is None:
            # Try the forgiving path before concluding anything.
            parsed = _try(lambda: pefile.PE(data=ctx.data, fast_load=True))
            if parsed is None:
                result.add(evidence(
                    "parse", "pefile.parse_failed", "pefile rejected the image",
                    description=(
                        "pefile could not parse this binary while the internal parser "
                        "recovered a usable structure. Resilience to a malformed header "
                        "is precisely why MalSight keeps its own parser in the pipeline."
                    ),
                    confidence=0.9, weight=1.6, direction=Direction.SUPPORTING,
                    severity="medium", attack_technique="T1027",
                    source_tool=self.name, implementation=ToolImplementation.LIBRARY,
                ))
                return {"parsed": False}
            result.add(evidence(
                "parse", "pefile.partial_parse", "fast_load fallback",
                description=(
                    "pefile needed its degraded fast_load mode to read this image; "
                    "a full directory parse failed."
                ),
                confidence=0.85, weight=1.2, direction=Direction.SUPPORTING,
                severity="low", attack_technique="T1027",
                source_tool=self.name, implementation=ToolImplementation.LIBRARY,
            ))

        warnings = _try(lambda: parsed.get_warnings(), []) or []
        discrepancies = []

        checks = (
            ("section_count", len(pe.sections),
             _try(lambda: len(parsed.sections), None)),
            ("entry_point", pe.entry_point,
             _try(lambda: int(parsed.OPTIONAL_HEADER.AddressOfEntryPoint), None)),
            ("image_base", pe.image_base,
             _try(lambda: int(parsed.OPTIONAL_HEADER.ImageBase), None)),
            ("timestamp", pe.timestamp,
             _try(lambda: int(parsed.FILE_HEADER.TimeDateStamp), None)),
            ("imphash", pe.imphash, _try(lambda: parsed.get_imphash() or None, None)),
        )
        for field, ours, theirs in checks:
            if theirs is None or ours == theirs:
                continue
            discrepancies.append({"field": field, "malsight": ours, "pefile": theirs})
            # imphash differs between implementations for a mundane reason:
            # pefile resolves ws2_32/oleaut32 ordinals to names before hashing
            # and the internal parser does not. That is not a crafted header.
            cosmetic = field == "imphash"
            result.add(evidence(
                "parse", "parser.disagreement", field,
                description=(
                    "pefile and the internal parser disagree on '{0}' "
                    "(internal={1}, pefile={2}).{3}"
                ).format(field, ours, theirs,
                         " Implementations hash ordinal imports differently; "
                         "recorded for completeness, not as evidence." if cosmetic else ""),
                confidence=0.85, weight=0.0 if cosmetic else 1.4,
                direction=Direction.NEUTRAL if cosmetic else Direction.SUPPORTING,
                severity="informational" if cosmetic else "medium",
                attack_technique=None if cosmetic else "T1027",
                context={"field": field, "malsight": ours, "pefile": theirs},
                source_tool=self.name, implementation=ToolImplementation.LIBRARY,
            ))

        # One finding per *kind* of warning, not per occurrence: a large x64
        # binary can raise the same harmless warning hundreds of times, and
        # 25 copies at 0.9 each made legitimate software look malformed.
        # Warnings that describe pefile's own parsing limits (chained x64
        # UNWIND_INFO, which every modern MSVC binary has) say nothing about
        # the sample and carry no weight.
        kinds: dict[str, list] = {}
        for warning in warnings:
            text = str(warning)
            kind = re.sub(r"0x[0-9a-fA-F]+|\b[0-9a-fA-F]{4,}\b|\d+", "#", text)[:140]
            kinds.setdefault(kind, []).append(text)
        for kind, occurrences in list(kinds.items())[:12]:
            benign = any(pattern in kind for pattern in _PEFILE_OWN_LIMITS)
            result.add(evidence(
                "pe_anomaly", "pefile.warning", occurrences[0][:180],
                description="pefile structural warning{0}: {1}{2}".format(
                    " (x{0})".format(len(occurrences)) if len(occurrences) > 1 else "",
                    occurrences[0][:200],
                    " - a known limitation of pefile's parser on ordinary "
                    "compiler output, not a property of the sample." if benign else ""),
                confidence=0.8, weight=0.0 if benign else 0.9,
                direction=Direction.NEUTRAL if benign else Direction.SUPPORTING,
                severity="informational" if benign else "low",
                context={"occurrences": len(occurrences)},
                source_tool=self.name, implementation=ToolImplementation.LIBRARY,
            ))

        _try(lambda: parsed.close())
        return {
            "parsed": True,
            "warning_count": len(warnings),
            "warnings": [str(w)[:200] for w in warnings[:25]],
            "discrepancies": discrepancies,
        }


def compute_pe_checksum(data: bytes, pe: PEStructure) -> int | None:
    """Recompute the PE image checksum the way the Windows loader does.

    16-bit one's-complement accumulation over the whole file with the stored
    CheckSum field treated as zero, then the file length added.  A mismatch
    means the image changed after linking - appended data, a patched
    instruction, or a file infector.
    """
    if not pe.parsed:
        return None

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0] if len(data) >= 0x40 else 0
    if not e_lfanew or e_lfanew + 24 > len(data):
        return None
    # CheckSum lives 64 bytes into the optional header, which starts at
    # e_lfanew + 4 (signature) + 20 (COFF header).
    checksum_offset = e_lfanew + 24 + 64
    if checksum_offset + 4 > len(data):
        return None

    total = 0
    length = len(data)
    padded = data + (b"\x00" if length % 2 else b"")

    for position in range(0, len(padded), 2):
        if checksum_offset <= position < checksum_offset + 4:
            continue  # the stored checksum counts as zero
        word = padded[position] | (padded[position + 1] << 8)
        total = (total & 0xFFFFFFFF) + word + (total >> 32)

    total = (total >> 16) + (total & 0xFFFF)
    total = total + (total >> 16)
    total &= 0xFFFF
    return (total + length) & 0xFFFFFFFF


register(PefileTool())
