"""
MalSight :: static unpacking (UPX).

Most malware ships packed. UPX is the most common packer, and it is
reversible without running anything: ``upx -d`` decompresses the image the
same way the stub would at load time. Without this, every tool sees only the
unpacking stub - a few imports, compressed sections - and a packed sample is
judged on its wrapper.

When the sample carries UPX markers this tool unpacks it and runs the
content tools (DIE, LIEF, pefile, YARA, FLOSS, capa) on the payload. Their
findings join this run's evidence, keyed ``payload.*`` and labelled
"[Unpacked payload]", so one verdict covers both layers. The payload's
strings feed indicator extraction. Nothing is executed: UPX only rewrites
bytes, and on Windows it runs inside the sealed tool container.

A file whose UPX markers are present but which UPX refuses to unpack has
usually had its headers tampered with to stop exactly this - itself a
finding.
"""
from __future__ import annotations

import hashlib
import os
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from malsight.config import TEMP_DIR, settings
from malsight.core.exceptions import ToolError
from malsight.core.exec_guard import probe, resolve, run_tool
from malsight.core.logging_conf import get_logger
from malsight.db.models import ToolImplementation
from malsight.ingest.magic import identify
from malsight.router import analysis_router
from malsight.tools.base import (
    Direction,
    StaticTool,
    StaticToolResult,
    ToolContext,
    evidence,
    get_tool,
    register,
)
from malsight.tools.pe_structure import parse_pe

log = get_logger("malsight.tools.unpack")

# Content tools re-run on the payload. Reputation and similarity describe the
# submitted file and the corpus; Ghidra stays an escalation the agent chooses.
PAYLOAD_TOOLS = ("die", "lief", "pefile", "yara", "floss", "ai_service", "capa")
# A decompressed image larger than this is refused (decompression bomb).
MAX_PAYLOAD_BYTES = 256 * 1024 * 1024


def upx_markers(ctx: ToolContext) -> list:
    """Why this file looks UPX-packed, or [] when it does not."""
    found = []
    pe = ctx.cache.get("pe_structure")
    names = [str(getattr(s, "name", "")).strip("\x00") for s in getattr(pe, "sections", [])]
    upx_sections = [n for n in names if n.upper().startswith("UPX")]
    if upx_sections:
        found.append("sections " + ", ".join(upx_sections))
    if b"UPX!" in ctx.data[:0x2000]:
        found.append("'UPX!' header")
    return found


class UnpackTool(StaticTool):
    name = "unpack"
    label = "UPX unpacker"
    component = "static"
    description = ("Statically unpacks UPX-packed files and analyses the payload with "
                   "DIE, LIEF, pefile, YARA, FLOSS and capa.")
    cost = 3

    def implementation(self) -> str:
        return (ToolImplementation.NATIVE if probe("upx", settings.UPX_PATH)
                else ToolImplementation.FALLBACK)

    def analyze(self, ctx: ToolContext) -> StaticToolResult:
        markers = upx_markers(ctx)
        implementation = self.implementation()
        result = StaticToolResult(tool=self.name, implementation=implementation,
                                  version="upx")
        if not markers:
            result.summary = {"packed": False}
            return result
        if implementation != ToolImplementation.NATIVE:
            result.summary = {"packed": True, "markers": markers, "unpacked": False}
            result.add(evidence(
                "packer", "unpack.unavailable", "upx",
                description="UPX packing detected ({0}), but no UPX binary is available "
                            "to unpack it, so only the stub was analysed.".format(
                                "; ".join(markers)),
                confidence=0.9, weight=0.0, direction=Direction.NEUTRAL,
                source_tool=self.name, implementation=implementation))
            return result

        started = time.perf_counter()
        payload, outcome = self._unpack(ctx)
        resolution = resolve("upx", settings.UPX_PATH)
        result.binary_path, result.returncode = resolution.path, outcome.returncode
        result.argv = outcome.argv

        if payload is None:
            message = (outcome.stderr or outcome.stdout or "").strip().splitlines()
            reason = message[-1][:200] if message else "no output"
            result.summary = {"packed": True, "markers": markers, "unpacked": False,
                              "upx_error": reason}
            result.add(evidence(
                "packer", "unpack.refused", reason,
                description=("The file carries UPX markers ({0}) but UPX refused to unpack "
                             "it: {1}. Stock UPX output always unpacks, so this usually "
                             "means the headers were altered to defeat unpacking - "
                             "deliberate anti-analysis.").format("; ".join(markers), reason),
                confidence=0.75, weight=1.6, direction=Direction.SUPPORTING,
                severity="medium", attack_technique="T1027.002",
                source_tool=self.name, implementation=implementation))
            return result

        digest = hashlib.sha256(payload).hexdigest()
        result.add(evidence(
            "packer", "unpack.upx", digest,
            description=("Unpacked statically with UPX: {0:,} bytes -> {1:,} bytes. The "
                         "payload (SHA-256 {2}) was analysed by {3}; its findings are "
                         "labelled [Unpacked payload].").format(
                             ctx.size, len(payload), digest, ", ".join(PAYLOAD_TOOLS)),
            confidence=0.95, weight=0.0, direction=Direction.NEUTRAL,
            context={"payload_sha256": digest, "payload_size": len(payload),
                     "packed_size": ctx.size, "markers": markers},
            source_tool=self.name, implementation=implementation))

        tools = self._analyse_payload(ctx, payload, result)
        result.summary = {
            "packed": True, "markers": markers, "unpacked": True,
            "payload_sha256": digest, "payload_size": len(payload),
            "unpack_ms": int((time.perf_counter() - started) * 1000),
            "payload_tools": tools,
        }
        return result

    # ------------------------------------------------------------------
    def _unpack(self, ctx: ToolContext):
        """Run ``upx -d`` into a private directory; return (bytes or None, outcome)."""
        out_dir = Path(tempfile.mkdtemp(prefix="malsight_unpack_", dir=str(TEMP_DIR)))
        target = out_dir / "payload.bin"
        try:
            with ctx.materialize(suffix=".bin") as source:
                try:
                    outcome = run_tool(
                        "upx", ["-d", "-q", "-o", str(target), str(source)],
                        explicit_path=settings.UPX_PATH, path_args=(4,), output_args=(3,),
                        timeout=180)
                except ToolError as exc:
                    log.warning("UPX did not run", extra={"error": str(exc)})
                    return None, _Failed(str(exc))
            if outcome.returncode != 0 or not target.is_file():
                return None, outcome
            if target.stat().st_size > MAX_PAYLOAD_BYTES:
                return None, _Failed("payload exceeds {0} MiB".format(MAX_PAYLOAD_BYTES >> 20))
            payload = target.read_bytes()
            return (payload if payload[:2] == b"MZ" else None), outcome
        finally:
            _shred_dir(out_dir)

    def _analyse_payload(self, ctx: ToolContext, payload: bytes,
                         result: StaticToolResult) -> dict:
        identification = identify(payload, ".exe")
        payload_ctx = ToolContext(
            sample_id="{0}-payload".format(ctx.sample_id), data=payload,
            identification=identification,
            variant=analysis_router.route(identification).variant
            if identification.is_pe else ctx.variant,
            run_id=ctx.run_id, in_memory=True)
        payload_ctx.cache["pe_structure"] = parse_pe(payload)

        # In parallel: capa and FLOSS each take minutes on a large payload (a Go
        # binary took 26 minutes run one after another), and they are separate
        # processes, so threads overlap them. The PE parse is cached up front.
        names = [n for n in PAYLOAD_TOOLS if get_tool(n) is not None]
        with ThreadPoolExecutor(max_workers=len(names) or 1,
                                thread_name_prefix="malsight-payload") as pool:
            outcomes = dict(zip(names, pool.map(lambda n: get_tool(n).run(payload_ctx), names)))

        tools = {}
        for name in names:
            outcome = outcomes[name]
            tools[name] = {"implementation": outcome.implementation, "status": outcome.status,
                           "evidence": len(outcome.evidence), "error": outcome.error}
            for item in outcome.evidence:
                item["key"] = "payload." + str(item.get("key", ""))
                item["description"] = "[Unpacked payload] " + str(item.get("description", ""))
                item.setdefault("source_tool", name)
                item.setdefault("implementation", outcome.implementation)
                context = item.get("context")
                if not isinstance(context, dict):
                    context = item["context"] = {}
                context["layer"] = "unpacked payload"
                result.add(item)

        # The payload's strings feed indicator extraction for this run.
        payload_strings = payload_ctx.cache.get("string_harvest")
        if payload_strings is not None:
            own = ctx.cache.get("string_harvest")
            if own is None:
                ctx.cache["string_harvest"] = payload_strings
            else:
                own.static.extend(payload_strings.static)
                own.stack.extend(payload_strings.stack)
                own.decoded.extend(payload_strings.decoded)
        return tools


class _Failed:
    """Stand-in outcome for a run that could not happen."""

    def __init__(self, message: str) -> None:
        self.returncode, self.stdout, self.stderr, self.argv = None, "", message, []


def _shred_dir(directory: Path) -> None:
    """Overwrite and delete everything UPX wrote: the payload is live code."""
    for path in directory.glob("*"):
        try:
            with open(path, "r+b") as handle:
                length = handle.seek(0, os.SEEK_END)
                handle.seek(0)
                handle.write(b"\x00" * min(length, 8 * 1024 * 1024))
            path.unlink()
        except OSError:
            log.warning("Could not shred unpacked file", extra={"path": str(path)})
    try:
        directory.rmdir()
    except OSError:
        pass


register(UnpackTool())
