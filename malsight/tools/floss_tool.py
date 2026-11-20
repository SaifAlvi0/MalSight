"""
MalSight :: Component 5 - FLOSS (string recovery and de-obfuscation).

Native path
-----------
``floss --json`` from Mandiant's FLARE team, which emulates the binary to
recover strings that are decoded at runtime.

Fallback path
-------------
:mod:`malsight.tools.strings_extract` - static ASCII/UTF-16 extraction plus two
genuine de-obfuscation techniques (stack-string reconstruction from immediate
byte moves, and inverted single-byte XOR search).  It does not emulate, so it
will miss strings produced by a custom decoder routine; what it does recover is
real and is labelled as fallback-derived.

Why obfuscated strings carry more weight than plain ones
--------------------------------------------------------
A URL sitting in ``.rdata`` tells you the program talks to a host.  The *same*
URL assembled byte-by-byte on the stack tells you the author expected someone
to run ``strings`` and took steps to defeat it.  The second is evidence of
intent, and the weights here reflect that.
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
from malsight.tools.pe_structure import parse_pe
from malsight.tools.strings_extract import (
    ExtractedString,
    StringHarvest,
    harvest,
    interesting_strings,
    is_operational as _is_operational,
)

# Command-line patterns that describe an action, not just a name.
_COMMAND_PATTERNS: tuple[tuple[str, str, float, str, str], ...] = (
    (r"vssadmin\s+delete\s+shadows", "Shadow copy deletion", 3.6, "T1490",
     "Deletes Volume Shadow Copies - removes the victim's ability to roll back. "
     "Essentially diagnostic of ransomware."),
    (r"wbadmin\s+delete\s+catalog", "Backup catalog deletion", 3.4, "T1490",
     "Destroys the Windows Backup catalog."),
    (r"bcdedit.*recoveryenabled\s+no", "Recovery disabled", 3.2, "T1490",
     "Disables Windows recovery mode via bcdedit."),
    (r"bcdedit.*bootstatuspolicy\s+ignoreallfailures", "Boot failure policy", 3.0, "T1490",
     "Suppresses boot failure handling so the victim cannot reach recovery."),
    (r"wmic\s+shadowcopy\s+delete", "Shadow copy deletion via WMI", 3.4, "T1490",
     "Deletes shadow copies through WMI."),
    (r"cipher\s+/w", "Free space wiping", 2.6, "T1485",
     "Overwrites free space, defeating file recovery."),
    (r"schtasks\s+/create", "Scheduled task creation", 2.4, "T1053.005",
     "Creates a scheduled task - a standard persistence mechanism."),
    (r"reg\s+add.*\\\\(?:CurrentVersion\\\\Run|Winlogon)", "Run-key persistence", 2.6,
     "T1547.001", "Writes an autorun registry value."),
    (r"netsh\s+(?:advfirewall|firewall)", "Firewall modification", 2.4, "T1562.004",
     "Alters the Windows firewall configuration."),
    (r"Set-MpPreference|Add-MpPreference|DisableRealtimeMonitoring",
     "Defender tampering", 3.4, "T1562.001",
     "Disables or excludes paths from Microsoft Defender."),
    (r"powershell.*(?:-enc|-EncodedCommand)", "Encoded PowerShell", 3.0, "T1059.001",
     "Base64-encoded PowerShell command line - deliberately unreadable in logs."),
    (r"powershell.*(?:-w\s+hidden|-WindowStyle\s+Hidden)", "Hidden PowerShell", 2.6,
     "T1059.001", "Runs PowerShell with no visible window."),
    (r"certutil.*-(?:urlcache|decode)", "certutil abuse", 3.0, "T1105",
     "Uses certutil as a downloader or decoder - a living-off-the-land technique."),
    (r"bitsadmin\s+/transfer", "BITS transfer", 2.8, "T1197",
     "Downloads via the Background Intelligent Transfer Service."),
    (r"rundll32\s+.*,\s*\w+", "rundll32 export execution", 2.2, "T1218.011",
     "Executes a DLL export through rundll32."),
    (r"regsvr32\s+/s.*scrobj", "regsvr32 scriptlet", 3.0, "T1218.010",
     "Squiblydoo - executes a remote scriptlet through regsvr32."),
    (r"mshta\s+(?:http|javascript:)", "mshta execution", 2.8, "T1218.005",
     "Executes remote or inline script through mshta."),
    (r"net\s+(?:user|localgroup)\s+\w+\s+/add", "Account creation", 2.8, "T1136.001",
     "Creates a local account for persistence."),
    (r"taskkill\s+/f\s+/im", "Process termination", 1.8, "T1562.001",
     "Force-kills processes - often security products or database locks."),
    (r"icacls.*\/grant.*:F", "ACL modification", 2.2, "T1222.001",
     "Grants full control on a file or directory."),
    (r"attrib\s+\+[hs]", "File hiding", 1.8, "T1564.001",
     "Sets hidden/system attributes to conceal files."),
)

# Extortion language, in two tiers. Generic words ("bitcoin", "contact us
# at", "recover your data") appear in help text, wallets and updaters - the
# Epic Games updater matched three of them. A ransom note needs at least one
# unmistakable extortion phrase *and* corroborating payment / contact detail.
_RANSOM_STRONG_RE = re.compile(
    r"(your (important )?files (have been|were|are) encrypted|"
    r"(pay|send) (the )?ransom|ransom note|"
    r"to (decrypt|recover|restore) your files|decryption (key|tool|software) "
    r"(will be|is) (sent|provided)|all (of )?your files (have been|are) (encrypted|locked))",
    re.IGNORECASE,
)
_RANSOM_NOTE_RE = re.compile(
    r"(bitcoin|monero|btc wallet|\.onion|tor browser|decrypt(ion)? key|"
    r"contact us (at|via)|recover your (files|data)|ransom)",
    re.IGNORECASE,
)


class FlossTool(StaticTool):
    name = "floss"
    label = "FLOSS"
    component = "static"
    description = "Static, stack and obfuscated string recovery."
    cost = 3

    def implementation(self) -> str:
        return (ToolImplementation.NATIVE
                if probe("floss", settings.FLOSS_PATH)
                else ToolImplementation.FALLBACK)

    def analyze(self, ctx: ToolContext) -> StaticToolResult:
        if self.implementation() == ToolImplementation.NATIVE:
            try:
                return self._run_native(ctx)
            except ToolError as exc:
                result = self._run_fallback(ctx)
                result.summary["native_error"] = str(exc)
                result.summary["native_error_detail"] = getattr(exc, "detail", None)
                return result
        return self._run_fallback(ctx)

    # ------------------------------------------------------------------
    def _run_native(self, ctx: ToolContext) -> StaticToolResult:
        resolution = resolve("floss", settings.FLOSS_PATH)
        # Go and Rust store string literals back to back with no terminator, so
        # a plain strings pass runs them together ("0github.com",
        # "atomic.storei64.atomic.store") and invents indicators. FLOSS splits
        # them properly, but only with static extraction switched on.
        language = _compiled_language(ctx.data)
        with ctx.materialize(suffix=".bin") as path:
            outcome = run_tool(
                "floss",
                # The sample goes before `--no`: that option takes a list and
                # would otherwise swallow the path as a second string type.
                ["--json", str(path)] + ([] if language else ["--no", "static"]),
                explicit_path=settings.FLOSS_PATH,
                path_args=(1,),
                timeout=settings.FLOSS_TIMEOUT_SECONDS,
                capture_limit=64 * 1024 * 1024,
            )
        if not outcome.ok or not (outcome.stdout or "").strip():
            raise ToolInvocationError(
                "FLOSS exited with status {0}".format(outcome.returncode),
                detail={"stderr": (outcome.stderr or "")[-2000:]},
            )

        result = StaticToolResult(
            tool=self.name,
            implementation=ToolImplementation.NATIVE,
            version="floss",
            binary_path=resolution.path,
            duration_ms=outcome.duration_ms,
            returncode=outcome.returncode,
            argv=outcome.argv,
        )

        payload = {}
        try:
            payload = json.loads(outcome.stdout or "{}")
        except json.JSONDecodeError:
            result.summary["parse_warning"] = "FLOSS emitted non-JSON output"

        strings_block = (payload.get("strings") or {})
        native_harvest = StringHarvest()
        # For Go/Rust, the language-aware strings replace the plain static pass.
        static_key = "language_strings" if language and strings_block.get("language_strings") \
            else "static_strings" if not language else None
        for key, encoding in (
            (static_key, "ascii"),
            ("stack_strings", "stack"),
            ("tight_strings", "stack"),
            ("decoded_strings", "decoded"),
        ):
            if key is None:
                continue
            for entry in strings_block.get(key, []) or []:
                value = entry.get("string") if isinstance(entry, dict) else str(entry)
                if not value:
                    continue
                item = ExtractedString(
                    value=value,
                    offset=int(entry.get("address", 0)) if isinstance(entry, dict) else 0,
                    encoding=encoding,
                    note="Recovered by FLOSS ({0}).".format(key.replace("_", " ")),
                )
                if encoding == "ascii":
                    native_harvest.static.append(item)
                elif encoding == "stack":
                    native_harvest.stack.append(item)
                else:
                    native_harvest.decoded.append(item)

        # Static strings are cheap and FLOSS was told to skip them; fill in.
        if not native_harvest.static:
            pe = ctx.remember("pe_structure", lambda: parse_pe(ctx.data))
            fallback = harvest(ctx.data, pe, deobfuscate=False)
            native_harvest.static = fallback.static

        ctx.cache["string_harvest"] = native_harvest
        self._emit(result, native_harvest, ToolImplementation.NATIVE)
        result.summary.update({
            "backend": "floss",
            "language": language or (payload.get("metadata") or {}).get("language") or "unknown",
            "static_count": len(native_harvest.static),
            "stack_count": len(native_harvest.stack),
            "decoded_count": len(native_harvest.decoded),
        })
        return result

    # ------------------------------------------------------------------
    def _run_fallback(self, ctx: ToolContext) -> StaticToolResult:
        started = time.perf_counter()
        pe = ctx.remember("pe_structure", lambda: parse_pe(ctx.data))
        found = ctx.remember("string_harvest", lambda: harvest(ctx.data, pe))

        result = StaticToolResult(
            tool=self.name,
            implementation=ToolImplementation.FALLBACK,
            version="malsight-strings/1.0",
        )
        self._emit(result, found, ToolImplementation.FALLBACK)

        result.add(evidence(
            "tooling", "floss.fallback_notice", "pattern-based",
            description=(
                "FLOSS is not installed. Strings were recovered by MalSight's own "
                "extractor: static ASCII/UTF-16, stack-string reconstruction from "
                "immediate byte moves, and inverted single-byte XOR search. No "
                "emulation was performed, so strings produced by a custom runtime "
                "decoder would not be recovered."
            ),
            confidence=1.0, weight=0.0, direction=Direction.NEUTRAL,
            source_tool=self.name, implementation=ToolImplementation.FALLBACK,
        ))

        result.summary.update({
            "backend": "malsight-fallback",
            "static_count": len(found.static),
            "stack_count": len(found.stack),
            "decoded_count": len(found.decoded),
        })
        result.duration_ms = int((time.perf_counter() - started) * 1000)
        return result

    # ------------------------------------------------------------------
    def _emit(self, result: StaticToolResult, found: StringHarvest,
              implementation: str) -> None:
        notable = interesting_strings(found.all, limit=150)

        result.add(evidence(
            "string", "strings.summary", len(found.all),
            description="Recovered {0} string(s): {1} static, {2} stack-built, "
                        "{3} de-obfuscated.".format(
                            len(found.all), len(found.static),
                            len(found.stack), len(found.decoded)),
            confidence=0.95, weight=0.0, direction=Direction.NEUTRAL,
            context={"sample": [s.value for s in notable[:60]]},
            source_tool=self.name, implementation=implementation,
        ))

        # Obfuscated strings. Hiding a string is only meaningful when the string
        # is worth hiding: MSVC routinely builds short literals on the stack
        # (FLOSS finds the font name "Lucida C" in stock notepad.exe), so what
        # counts is whether the recovered text is *operational* - an API name,
        # URL, path, registry key or command - or whether there is a lot of it.
        if found.stack:
            operational = [s for s in found.stack if _is_operational(s.value)]
            if operational:
                weight, direction, severity = 2.2, Direction.SUPPORTING, "high"
                verdict = ("{0} of them carry operational content ({1}); hiding API "
                           "names, paths or commands from a `strings` dump is deliberate."
                           ).format(len(operational),
                                    "; ".join(s.value[:40] for s in operational[:4]))
            elif len(found.stack) >= 8:
                weight, direction, severity = 1.2, Direction.SUPPORTING, "medium"
                verdict = ("None is overtly operational, but the volume is above what "
                           "compiler-generated initialisation produces.")
            else:
                weight, direction, severity = 0.3, Direction.NEUTRAL, "informational"
                verdict = ("None carries operational content; a few short stack-built "
                           "literals are normal compiler output and are not evidence "
                           "of obfuscation on their own.")
            result.add(evidence(
                "obfuscation", "strings.stack_constructed", len(found.stack),
                description=(
                    "{0} string(s) are assembled on the stack rather than stored as "
                    "literals. Examples: {1}. {2}"
                ).format(len(found.stack),
                         "; ".join(s.value[:48] for s in found.stack[:5]), verdict),
                confidence=0.85, weight=weight, direction=direction,
                severity=severity, attack_technique="T1027" if weight >= 1 else None,
                context={"strings": [s.to_dict() for s in found.stack[:60]],
                         "operational": [s.value for s in operational[:30]]},
                source_tool=self.name, implementation=implementation,
            ))

        if found.decoded:
            keys = sorted({s.key for s in found.decoded if s.key is not None})
            operational = [s for s in found.decoded if _is_operational(s.value)]
            if operational or len(found.decoded) >= 3:
                weight, direction, severity = (2.4 if operational else 1.2), \
                    Direction.SUPPORTING, "high" if operational else "medium"
            else:
                weight, direction, severity = 0.4, Direction.NEUTRAL, "low"
            how = ("single-byte XOR masking (key{0} {1})".format(
                       "" if len(keys) == 1 else "s",
                       ", ".join("0x{0:02X}".format(k) for k in keys[:6]))
                   if keys else "emulated decoding routines")
            result.add(evidence(
                "obfuscation", "strings.xor_encoded", len(found.decoded),
                description=(
                    "{0} string(s) recovered from {1}. Encoding strings at rest is a "
                    "deliberate step to frustrate signature matching. Examples: {2}."
                ).format(len(found.decoded), how,
                         "; ".join(s.value[:48] for s in found.decoded[:4])),
                confidence=0.8, weight=weight, direction=direction,
                severity=severity, attack_technique="T1027.013" if weight >= 1 else None,
                context={"keys": keys, "strings": [s.to_dict() for s in found.decoded[:60]],
                         "operational": [s.value for s in operational[:30]]},
                source_tool=self.name, implementation=implementation,
            ))

        self._emit_concealed(result, found, implementation)

        # Command lines.
        blob = "\n".join(s.value for s in found.all)
        for pattern, label, weight, technique, explanation in _COMMAND_PATTERNS:
            match = re.search(pattern, blob, re.IGNORECASE)
            if not match:
                continue
            result.add(evidence(
                "command", "strings.command", label,
                description="{0} Matched text: '{1}'.".format(
                    explanation, match.group(0)[:160]),
                confidence=0.75, weight=weight, direction=Direction.SUPPORTING,
                severity="critical" if weight >= 3.0 else "high",
                attack_technique=technique,
                context={"match": match.group(0)[:300], "pattern": pattern},
                source_tool=self.name, implementation=implementation,
            ))

        strong_hits = _RANSOM_STRONG_RE.findall(blob)
        note_hits = _RANSOM_NOTE_RE.findall(blob)
        if strong_hits and len(note_hits) >= 2:
            note_hits = strong_hits + note_hits
            result.add(evidence(
                "extortion", "strings.ransom_note", len(note_hits),
                description=(
                    "{0} ransom-note phrases present (e.g. {1}). Extortion language "
                    "embedded in a binary is close to conclusive for ransomware."
                ).format(len(note_hits),
                         ", ".join(sorted({str(h[0] if isinstance(h, tuple) else h)
                                           for h in note_hits})[:5])),
                confidence=0.85, weight=3.8, direction=Direction.SUPPORTING,
                severity="critical", attack_technique="T1486",
                source_tool=self.name, implementation=implementation,
            ))

        # A handful of the most operationally useful strings, individually.
        for item in notable[:40]:
            result.add(evidence(
                "string", "strings.notable", item.value[:180],
                description="{0} string in {1}: {2}".format(
                    item.encoding, item.section or "unknown section", item.value[:180]),
                confidence=0.7,
                weight=0.6 if item.encoding in ("stack", "xor") else 0.2,
                direction=Direction.NEUTRAL,
                context=item.to_dict(),
                source_tool=self.name, implementation=implementation,
            ))


    def _emit_concealed(self, result: StaticToolResult, found: StringHarvest,
                        implementation: str) -> None:
        """A network address or command line that exists only in stack-built
        or decoded strings was hidden on purpose: no ordinary program encrypts
        its update URL or assembles ``cmd.exe /c`` byte by byte. FLOSS recovers
        these by emulation, so this is an observation rather than a guess."""
        hidden = found.stack + found.decoded
        if not hidden:
            return
        from malsight.intel.ioc import extract_from_strings

        visible = "\n".join(s.value for s in found.static).lower()
        network = [i for i in extract_from_strings([s.value for s in hidden],
                                                    source_tool=self.name)
                   if i.ioc_type in ("url", "domain", "ipv4", "onion")
                   and not i.known_benign and i.value.lower() not in visible]
        commands = [s.value for s in hidden
                    if _HIDDEN_COMMAND_RE.search(s.value) and s.value.lower() not in visible]
        if not network and not commands:
            return
        shown = [i.to_dict()["defanged"] for i in network[:4]] + [c[:60] for c in commands[:3]]
        result.add(evidence(
            "obfuscation", "strings.concealed_indicator", len(network) + len(commands),
            description=(
                "{0} network indicator(s) and {1} command line(s) appear only in "
                "stack-built or encoded strings, never as plain text: {2}. Hiding an "
                "address or a command from a strings dump is a deliberate step."
            ).format(len(network), len(commands), "; ".join(shown)),
            confidence=0.85, weight=3.0, direction=Direction.SUPPORTING,
            severity="critical", attack_technique="T1027.013",
            context={"network": [i.to_dict()["defanged"] for i in network[:20]],
                     "commands": [c[:200] for c in commands[:20]]},
            source_tool=self.name, implementation=implementation,
        ))


def _compiled_language(data: bytes) -> str | None:
    """'go' or 'rust' when the binary's toolchain markers say so."""
    if b"Go build ID: \"" in data or b"\xff Go buildinf:" in data:
        return "go"
    if b"/rustc/" in data or b"rust_panic" in data:
        return "rust"
    return None


# Command interpreters and living-off-the-land binaries worth hiding.
_HIDDEN_COMMAND_RE = re.compile(
    r"\b(cmd(\.exe)?\s+/[ck]|powershell(\.exe)?\s|pwsh\s|whoami|net(\.exe)?\s+(user|localgroup)"
    r"|rundll32|regsvr32|mshta|certutil|bitsadmin|schtasks|wmic\s|vssadmin)",
    re.IGNORECASE)


register(FlossTool())
