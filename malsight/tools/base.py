"""
MalSight :: Component 5 - static analysis tool contract and registry.

Every tool in the PE pipeline implements the same contract, which is what lets
the Orchestrator Agent treat them interchangeably and decide at runtime which
to call next.

The two rules every wrapper obeys
---------------------------------
1. **Never raise into the agent.**  A tool that fails returns a result with
   ``status="failed"`` and an error string.  One broken parser must not abort
   an investigation - the agent needs to see the gap and route around it.

2. **Always declare provenance.**  ``implementation`` records whether the
   finding came from the real binary (``native``), a Python library
   (``library``), or MalSight's internal deterministic parser (``fallback``).
   This propagates to every evidence row and into the final report, so an
   analyst is never misled about where a claim originated.

The fallback parsers are not stubs.  Each inspects the actual sample bytes and
derives real structure, so the platform produces meaningful, reproducible
output on a machine with no security tooling installed - while being explicit
that a native run would be richer.
"""
from __future__ import annotations

import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

from malsight.core.logging_conf import get_logger, safe_extra
from malsight.core.security import vault
from malsight.db.models import ToolImplementation
from malsight.ingest.magic import FileIdentification

log = get_logger("malsight.tools")


# ==========================================================================
# Evidence helper
# ==========================================================================
class Direction:
    SUPPORTING = "supporting"
    CONTRADICTORY = "contradictory"
    NEUTRAL = "neutral"


def evidence(
    category: str,
    key: str,
    value: Any = "",
    *,
    description: str = "",
    confidence: float = 0.5,
    weight: float = 1.0,
    direction: str = Direction.NEUTRAL,
    severity: str = "informational",
    attack_technique: str | None = None,
    context: dict | None = None,
    source_tool: str | None = None,
    source_component: str | None = None,
    implementation: str | None = None,
) -> dict:
    """Build one normalised evidence record.

    ``weight`` is the influence this item carries in the Component 10
    sufficiency calculation; ``confidence`` is how sure the *tool* is that the
    observation is correct.  They are deliberately separate: a tool can be
    certain it saw a packed section (high confidence) while packing itself is
    only weak evidence of malice (low weight).

    Provenance fields may be set here or stamped afterwards by the caller; the
    repository fills in anything still missing from the owning tool execution,
    so an evidence row can never reach the database without provenance.
    """
    record = {
        "category": category,
        "key": str(key)[:192],
        "value": "" if value is None else str(value),
        "description": description,
        "confidence": max(0.0, min(1.0, confidence)),
        "weight": max(0.0, weight),
        "direction": direction,
        "severity": severity,
        "attack_technique": attack_technique,
        "context": context or {},
    }
    if source_tool is not None:
        record["source_tool"] = source_tool
    if source_component is not None:
        record["source_component"] = source_component
    if implementation is not None:
        record["implementation"] = implementation
    return record


# ==========================================================================
# Tool execution context
# ==========================================================================
@dataclass
class ToolContext:
    """Everything a tool needs, and nothing it does not.

    Tools receive the sample bytes in memory.  Only tools that genuinely need
    a filesystem path (native YARA, capa, Ghidra) call :meth:`materialize`,
    which routes through the vault's shredding temp-file helper (SC-1).
    """

    sample_id: str
    data: bytes
    identification: FileIdentification
    variant: str = "pe-exe"
    run_id: str = ""
    # Shared scratch space so later tools reuse earlier parses instead of
    # re-reading the PE from scratch (LIEF/pefile publish their parse here).
    cache: dict = field(default_factory=dict)

    # Set by the orchestrator for the handful of tools that legitimately need
    # to look across the corpus rather than at this sample alone (fuzzy-hash
    # clustering). Tools must treat the session as read-only; all writes go
    # through the orchestrator so provenance stays in one place.
    session: Any = None
    sample_pk: int = 0
    hashes: dict = field(default_factory=dict)
    # True for bytes that exist only in memory - a payload unpacked from the
    # vaulted sample. Native tools then get the same shredding temp file,
    # written from these bytes instead of loaded from the vault.
    in_memory: bool = False

    @property
    def size(self) -> int:
        return len(self.data)

    @contextmanager
    def materialize(self, suffix: str = ".vir") -> Iterator[Path]:
        if self.in_memory:
            with vault.materialize_bytes(self.data, self.sample_id, suffix=suffix) as path:
                yield path
        else:
            with vault.materialize(self.sample_id, suffix=suffix) as path:
                yield path

    def remember(self, key: str, factory: Callable[[], Any]) -> Any:
        """Memoised cache accessor shared across tools in one run."""
        if key not in self.cache:
            self.cache[key] = factory()
        return self.cache[key]


# ==========================================================================
# Tool result
# ==========================================================================
@dataclass
class StaticToolResult:
    """Uniform return value for every Component 5 tool."""

    tool: str
    implementation: str = ToolImplementation.FALLBACK
    status: str = "completed"             # completed | failed | skipped
    component: str = "static"
    version: str | None = None
    binary_path: str | None = None
    duration_ms: int = 0
    returncode: int | None = None
    summary: dict = field(default_factory=dict)
    evidence: list = field(default_factory=list)
    argv: list = field(default_factory=list)
    error: str | None = None
    raw_output: str | None = None

    @property
    def ok(self) -> bool:
        return self.status == "completed"

    @property
    def used_fallback(self) -> bool:
        return self.implementation == ToolImplementation.FALLBACK

    def add(self, item: dict) -> None:
        self.evidence.append(item)

    def extend(self, items: list) -> None:
        self.evidence.extend(items)

    def to_dict(self) -> dict:
        return {
            "tool": self.tool,
            "implementation": self.implementation,
            "status": self.status,
            "version": self.version,
            "duration_ms": self.duration_ms,
            "evidence_count": len(self.evidence),
            "summary": self.summary,
            "error": self.error,
        }


# ==========================================================================
# Base class + registry
# ==========================================================================
class StaticTool:
    """Base class for every Component 5 wrapper."""

    name: str = "unnamed"
    label: str = "Unnamed tool"
    component: str = "static"
    description: str = ""
    # Roughly how expensive this tool is, used by the agent when it decides
    # whether an escalation is worth running. 1 = trivial, 5 = minutes.
    cost: int = 1

    def is_available(self) -> bool:
        """Whether the tool can produce anything at all. Fallbacks always can."""
        return True

    def implementation(self) -> str:
        """Which backend this tool will actually use for the next run."""
        return ToolImplementation.FALLBACK

    def analyze(self, ctx: ToolContext) -> StaticToolResult:  # pragma: no cover - abstract
        raise NotImplementedError

    # -- driver ----------------------------------------------------------
    def run(self, ctx: ToolContext) -> StaticToolResult:
        """Execute the tool, converting any failure into a failed result."""
        started = time.perf_counter()
        try:
            result = self.analyze(ctx)
        except Exception as exc:  # noqa: BLE001 - rule 1: never raise into the agent
            log.exception(
                "Tool raised and was contained",
                extra={"tool": self.name, "sample_id": ctx.sample_id},
            )
            result = StaticToolResult(
                tool=self.name,
                component=self.component,
                status="failed",
                error="{0}: {1}".format(type(exc).__name__, exc),
            )
        result.duration_ms = result.duration_ms or int((time.perf_counter() - started) * 1000)
        result.tool = result.tool or self.name
        result.component = result.component or self.component
        log.info("Tool finished", extra=safe_extra(result.to_dict()))
        return result

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "label": self.label,
            "description": self.description,
            "component": self.component,
            "cost": self.cost,
            "available": self.is_available(),
            "implementation": self.implementation(),
        }


_REGISTRY: dict[str, StaticTool] = {}


def register(tool: StaticTool) -> StaticTool:
    """Register a tool instance under its name."""
    if tool.name in _REGISTRY:
        log.warning("Overwriting registered tool", extra={"tool": tool.name})
    _REGISTRY[tool.name] = tool
    return tool


def get_tool(name: str) -> StaticTool | None:
    _ensure_loaded()
    return _REGISTRY.get(name)


def all_tools() -> dict:
    _ensure_loaded()
    return dict(_REGISTRY)


def tool_catalog() -> list:
    """Dashboard view of the whole Component 5 layer."""
    _ensure_loaded()
    return [tool.to_dict() for tool in _REGISTRY.values()]


_LOADED = False


def _ensure_loaded() -> None:
    """Import every wrapper module once so registration side effects run."""
    global _LOADED
    if _LOADED:
        return
    _LOADED = True
    from malsight.tools import (  # noqa: F401
        capa_tool,
        die_tool,
        floss_tool,
        ghidra_tool,
        lief_tool,
        office_tool,
        pdf_tool,
        pefile_tool,
        reputation_tool,
        script_tool,
        similarity_tool,
        ai_service_tool,
        unpack_tool,
        yara_tool,
    )
