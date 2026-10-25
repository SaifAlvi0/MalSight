"""
MalSight :: Component 5 - Detect It Easy (packer / compiler / protector ID).

Native path
-----------
Runs ``diec -j`` (Detect It Easy console) and parses its JSON detection array.

Fallback path
-------------
A deterministic signature engine that reaches the same *kind* of conclusion
from the sample bytes: toolchain fingerprints from the Rich header and section
layout, packer fingerprints from section names and entry-point byte patterns,
and installer/runtime fingerprints from embedded marker strings.

Knowing what *built* a binary is not trivia.  A PE that claims an MSVC linker
version but carries no Rich header has had its header rewritten; a 2 MB
"installer" that is really PyInstaller tells the analyst to go looking for a
bundled .pyc rather than for shellcode.
"""
from __future__ import annotations

import json
import re
import time

from malsight.config import settings
from malsight.core.exceptions import ToolError, ToolInvocationError
from malsight.core.exec_guard import probe, resolve, run_tool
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

# --------------------------------------------------------------------------
# Fallback signature database
# --------------------------------------------------------------------------
# (marker bytes, family, kind, confidence, note)
_BYTE_SIGNATURES: tuple[tuple[bytes, str, str, float, str], ...] = (
    (b"UPX!", "UPX", "packer", 0.95, "UPX magic present in the image"),
    (b"$Info: This file is packed with the UPX", "UPX", "packer", 0.98, "UPX banner string"),
    (b"MPRESS1", "MPRESS", "packer", 0.9, "MPRESS section marker"),
    (b"ASPack", "ASPack", "packer", 0.9, "ASPack marker"),
    (b"PECompact2", "PECompact", "packer", 0.9, "PECompact marker"),
    (b"VMProtect", "VMProtect", "protector", 0.92, "VMProtect marker"),
    (b"Themida", "Themida", "protector", 0.92, "Themida marker"),
    (b"WinLicense", "WinLicense", "protector", 0.9, "WinLicense marker"),
    (b"Enigma", "Enigma Protector", "protector", 0.7, "Enigma marker"),
    (b".NET Framework", ".NET", "runtime", 0.7, ".NET framework reference"),
    (b"BSJB", ".NET", "runtime", 0.85, "CLI metadata BSJB signature"),
    (b"mscoree.dll", ".NET", "runtime", 0.9, "CLR entry stub import"),
    (b"AU3!EA06", "AutoIt", "script-compiler", 0.95, "AutoIt v3 compiled script marker"),
    (b"AU3!EA05", "AutoIt", "script-compiler", 0.95, "AutoIt v3 compiled script marker"),
    (b">AUTOHOTKEY SCRIPT<", "AutoHotkey", "script-compiler", 0.95, "AHK compiled script"),
    (b"PyInstaller", "PyInstaller", "bundler", 0.95, "PyInstaller marker"),
    (b"MEI\x0c\x0b\x0a\x0b\x0e", "PyInstaller", "bundler", 0.97, "PyInstaller CArchive cookie"),
    (b"py2exe", "py2exe", "bundler", 0.9, "py2exe marker"),
    (b"Nullsoft Install System", "NSIS", "installer", 0.95, "NSIS banner"),
    (b"NullsoftInst", "NSIS", "installer", 0.9, "NSIS marker"),
    (b"Inno Setup", "Inno Setup", "installer", 0.95, "Inno Setup banner"),
    (b"JR.Inno.Setup", "Inno Setup", "installer", 0.9, "Inno Setup class name"),
    (b"InstallShield", "InstallShield", "installer", 0.9, "InstallShield marker"),
    (b"WiX Toolset", "WiX", "installer", 0.85, "WiX marker"),
    (b"Go build ID:", "Go", "compiler", 0.95, "Go build identifier"),
    (b".gopclntab", "Go", "compiler", 0.9, "Go pcln table section"),
    (b"/rustc/", "Rust", "compiler", 0.9, "Rust source path in debug data"),
    (b"rust_eh_personality", "Rust", "compiler", 0.9, "Rust unwinding symbol"),
    (b"@nim", "Nim", "compiler", 0.8, "Nim runtime marker"),
    (b"GCC: (", "GCC/MinGW", "compiler", 0.9, "GCC version banner"),
    (b"Borland", "Borland/Delphi", "compiler", 0.85, "Borland runtime marker"),
    (b"SOFTWARE\\Borland\\Delphi", "Delphi", "compiler", 0.9, "Delphi registry path"),
    (b"Microsoft Visual C++ Runtime", "MSVC", "compiler", 0.8, "MSVC runtime banner"),
    (b"_CorExeMain", ".NET", "runtime", 0.85, "CLR managed entry point"),
    (b"UPX0", "UPX", "packer", 0.8, "UPX section name in the raw image"),
)

# Entry-point byte prologues. Keyed on the first bytes at the entry point.
_ENTRY_SIGNATURES: tuple[tuple[bytes, str, str, float], ...] = (
    (b"\x60\xbe", "UPX", "packer", 0.85),                 # pushad; mov esi, imm32
    (b"\x60\xe8", "ASPack/generic", "packer", 0.6),       # pushad; call
    (b"\x55\x8b\xec", "MSVC/generic", "compiler", 0.3),   # push ebp; mov ebp,esp
    (b"\xe8\x00\x00\x00\x00\x58", "Position-independent stub", "shellcode-like", 0.7),
    (b"\xeb", "Short jump at entry", "stub", 0.35),
)

# MSVC linker version -> toolchain. Used when the Rich header is absent.
_MSVC_LINKER = {
    "14.4": "Visual Studio 2022 (17.10+)",
    "14.3": "Visual Studio 2022",
    "14.2": "Visual Studio 2019",
    "14.1": "Visual Studio 2017",
    "14.0": "Visual Studio 2015",
    "12.0": "Visual Studio 2013",
    "11.0": "Visual Studio 2012",
    "10.0": "Visual Studio 2010",
    "9.0": "Visual Studio 2008",
    "8.0": "Visual Studio 2005",
    "7.1": "Visual Studio 2003",
    "6.0": "Visual C++ 6.0",
}

_DIEC_JSON_RE = re.compile(r"\{.*\}", re.DOTALL)


class DetectItEasyTool(StaticTool):
    name = "die"
    label = "Detect It Easy"
    component = "static"
    description = "Packer, protector, compiler and installer identification."
    cost = 1

    def is_available(self) -> bool:
        return True  # the fallback always produces a result

    def implementation(self) -> str:
        if probe("diec", settings.DIE_PATH) or probe("die", settings.DIE_PATH):
            return ToolImplementation.NATIVE
        return ToolImplementation.FALLBACK

    def analyze(self, ctx: ToolContext) -> StaticToolResult:
        if self.implementation() == ToolImplementation.NATIVE:
            try:
                return self._run_native(ctx)
            except ToolError as exc:
                # Native run failed; the fallback still has to answer.
                result = self._run_fallback(ctx)
                result.summary["native_error"] = str(exc)
                result.summary["native_error_detail"] = getattr(exc, "detail", None)
                return result
        return self._run_fallback(ctx)

    # ------------------------------------------------------------------
    # Native
    # ------------------------------------------------------------------
    def _run_native(self, ctx: ToolContext) -> StaticToolResult:
        binary = "diec" if probe("diec", settings.DIE_PATH) else "die"
        resolution = resolve(binary, settings.DIE_PATH)

        with ctx.materialize(suffix=".bin") as path:
            outcome = run_tool(binary, ["-j", str(path)], explicit_path=settings.DIE_PATH,
                               path_args=(1,))

        result = StaticToolResult(
            tool=self.name,
            implementation=ToolImplementation.NATIVE,
            version=binary,
            binary_path=resolution.path,
            duration_ms=outcome.duration_ms,
            returncode=outcome.returncode,
            argv=outcome.argv,
            raw_output=outcome.stdout,
        )

        detections = []
        parse_warning = None
        match = _DIEC_JSON_RE.search(outcome.stdout or "")
        if match:
            try:
                payload = json.loads(match.group(0))
                detections = _flatten_detects(payload.get("detects", []) or [])
            except json.JSONDecodeError:
                parse_warning = "diec emitted non-JSON output"
        elif not outcome.ok:
            raise ToolInvocationError(
                "diec exited with status {0}".format(outcome.returncode),
                detail={"stderr": (outcome.stderr or "")[-2000:]},
            )

        for detection in detections:
            kind = (detection.get("type") or "unknown").lower()
            family = detection.get("name") or "unknown"
            version = detection.get("version") or ""
            label = "{0} {1}".format(family, version).strip()
            confidence = 0.65 if detection.get("heuristic") else 0.9
            result.add(_detection_evidence(kind, label, family, confidence,
                                           "Detect It Easy", "diec"))

        result.summary = {
            "backend": "diec",
            "detections": [
                {"type": d.get("die_type", d.get("type")), "name": d.get("name"),
                 "version": d.get("version"), "heuristic": d.get("heuristic", False)}
                for d in detections
            ],
            "detection_count": len(detections),
        }
        if parse_warning:
            result.summary["parse_warning"] = parse_warning
        if not detections:
            result.add(evidence(
                "packer", "die.no_detection", "none",
                description="Detect It Easy returned no signature match.",
                confidence=0.6, weight=0.3, direction=Direction.NEUTRAL,
                context={"backend": "diec"},
            ))
        return result

    # ------------------------------------------------------------------
    # Fallback
    # ------------------------------------------------------------------
    def _run_fallback(self, ctx: ToolContext) -> StaticToolResult:
        started = time.perf_counter()
        pe: PEStructure = ctx.remember("pe_structure", lambda: parse_pe(ctx.data))

        result = StaticToolResult(
            tool=self.name,
            implementation=ToolImplementation.FALLBACK,
            version="malsight-signatures/1.0",
        )

        detections: list[dict] = []
        seen: set[tuple[str, str]] = set()

        def record(kind: str, family: str, confidence: float, note: str) -> None:
            key = (kind, family)
            if key in seen:
                return
            seen.add(key)
            detections.append(
                {"type": kind, "name": family, "confidence": confidence, "note": note}
            )

        # ---- 1. byte markers -------------------------------------------
        haystack = ctx.data if len(ctx.data) <= 32 * 1024 * 1024 else ctx.data[: 32 * 1024 * 1024]
        for marker, family, kind, confidence, note in _BYTE_SIGNATURES:
            if marker in haystack:
                record(kind, family, confidence, note)

        # ---- 2. section-name packer tells ------------------------------
        for indicator in pe.packer_indicators:
            if indicator["signal"] == "section_name":
                record("packer", indicator["family"], indicator["confidence"],
                       "Section '{0}' is characteristic of {1}".format(
                           indicator["detail"], indicator["family"]))

        # ---- 3. entry-point prologue -----------------------------------
        entry_bytes = b""
        if pe.entry_point_offset is not None and pe.entry_point_offset < len(ctx.data):
            entry_bytes = ctx.data[pe.entry_point_offset:pe.entry_point_offset + 16]
            for prologue, family, kind, confidence in _ENTRY_SIGNATURES:
                if entry_bytes.startswith(prologue):
                    record(kind, family, confidence,
                           "Entry point begins with {0}".format(prologue.hex(" ")))
                    break

        # ---- 4. toolchain from the Rich header / linker ----------------
        if pe.rich_header:
            record("compiler", "Microsoft Visual C++", 0.85,
                   "Rich header present with {0} toolchain entries".format(
                       pe.rich_header.get("entry_count", 0)))
        elif pe.linker_version in _MSVC_LINKER:
            record("compiler", _MSVC_LINKER[pe.linker_version], 0.5,
                   "Linker version {0} matches {1}, but the Rich header is absent - "
                   "the header was stripped or forged".format(
                       pe.linker_version, _MSVC_LINKER[pe.linker_version]))
        if pe.is_dotnet:
            record("runtime", ".NET", 0.95, "COM descriptor data directory present")

        # ---- 5. entropy-driven generic packing -------------------------
        packed_sections = [s for s in pe.sections if s.entropy >= 7.2 and s.raw_size >= 2048]
        if packed_sections and not any(d["type"] == "packer" for d in detections):
            record("packer", "Unknown packer/crypter", 0.55,
                   "{0} high-entropy section(s): {1}".format(
                       len(packed_sections),
                       ", ".join("{0} ({1:.2f})".format(s.name, s.entropy)
                                 for s in packed_sections[:4])))

        # ---- emit evidence ---------------------------------------------
        for detection in detections:
            result.add(_detection_evidence(
                detection["type"], detection["name"], detection["name"],
                detection["confidence"], detection["note"], "malsight-fallback",
            ))

        if not detections:
            result.add(evidence(
                "packer", "die.no_detection", "none",
                description=(
                    "No packer, protector or recognised toolchain signature matched. "
                    "The binary appears to be a plain compiled image."
                ),
                confidence=0.55, weight=0.6, direction=Direction.CONTRADICTORY,
                context={"backend": "malsight-fallback"},
            ))

        result.summary = {
            "backend": "malsight-fallback",
            "detections": detections,
            "detection_count": len(detections),
            "entry_point_bytes": entry_bytes.hex(" ") if entry_bytes else None,
            "packed_section_count": len(packed_sections),
            "linker_version": pe.linker_version,
            "rich_header_present": bool(pe.rich_header),
        }
        result.duration_ms = int((time.perf_counter() - started) * 1000)
        return result


# DIE's detection types -> the kinds _detection_evidence weighs. Anything not
# listed (Format, Overlay, Operation system, Sign tool, ...) stays neutral.
_DIE_KIND = {
    "packer": "packer", "cryptor": "protector", "protector": "protector",
    "protection": "protector", "joiner": "packer", "sfx": "installer",
    "installer": "installer", "compiler": "compiler", "linker": "compiler",
    "library": "library", "tool": "tool",
}


def _flatten_detects(detects: list) -> list[dict]:
    """Normalise ``diec -j`` output to flat ``{type, name, version}`` rows.

    DIE 3.x nests detections one level down::

        {"detects": [{"filetype": "PE64", "parentfilepart": "Header",
                      "values": [{"type": "Compiler", "name": "...", ...}]}]}

    while older builds emitted the rows directly. Heuristic hits are typed
    ``(Heur)Packer`` and are kept, with the confidence lowered by the caller.
    """
    rows: list[dict] = []
    for entry in detects:
        if not isinstance(entry, dict):
            continue
        values = entry.get("values")
        for value in (values if isinstance(values, list) else [entry]):
            if not isinstance(value, dict) or not value.get("name"):
                continue
            if str(value.get("name")).lower() == "unknown":   # DIE's "no match" row
                continue
            raw_type = str(value.get("type") or "unknown")
            heuristic = raw_type.lower().startswith("(heur)")
            base = raw_type.lower().replace("(heur)", "").strip()
            rows.append({
                "type": _DIE_KIND.get(base, base or "unknown"),
                "die_type": raw_type,
                "name": value.get("name"),
                "version": value.get("version") or "",
                "info": value.get("info") or "",
                "heuristic": heuristic,
                "filetype": entry.get("filetype"),
            })
    return rows


def _detection_evidence(kind: str, label: str, family: str, confidence: float,
                        note: str, backend: str) -> dict:
    """Map a DIE-style detection onto a weighted evidence record.

    Packers and protectors carry real weight because they obstruct analysis;
    compilers and installers are context, not accusation.
    """
    if kind in ("packer", "protector"):
        direction = Direction.SUPPORTING
        weight = 1.6 if kind == "protector" else 1.3
        severity = "medium"
        description = (
            "{0} identified as {1}. Packed code is opaque to static analysis and "
            "is used by both commercial software and malware; treat it as an "
            "analysis obstacle, not proof of malice.".format(kind.capitalize(), label)
        )
        technique = "T1027.002"  # Obfuscated Files or Information: Software Packing
    elif kind == "shellcode-like":
        direction = Direction.SUPPORTING
        weight = 1.4
        severity = "medium"
        description = "Entry point uses a position-independent code prologue: {0}".format(note)
        technique = "T1027"
    elif kind in ("bundler", "script-compiler"):
        direction = Direction.NEUTRAL
        weight = 0.8
        severity = "low"
        description = (
            "{0} produced by {1}. The real logic lives in a bundled script, so "
            "disassembly of the host binary will be unproductive.".format(
                kind.replace("-", " ").capitalize(), label)
        )
        technique = None
    else:
        direction = Direction.NEUTRAL
        weight = 0.4
        severity = "informational"
        description = "{0}: {1}. {2}".format(kind.capitalize(), label, note)
        technique = None

    return evidence(
        "packer" if kind in ("packer", "protector") else "toolchain",
        "die.{0}".format(kind),
        label,
        description=description,
        confidence=confidence,
        weight=weight,
        direction=direction,
        severity=severity,
        attack_technique=technique,
        context={"family": family, "kind": kind, "note": note, "backend": backend},
    )


register(DetectItEasyTool())
