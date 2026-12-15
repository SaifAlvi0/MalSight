"""
MalSight :: Component 3 - the Analysis Router.

The router answers one question: *given what the bytes say this file is,
which analysis pipeline should the orchestrator drive, and with which tools?*

It does not run anything.  It produces a :class:`RoutingDecision` - a declared
plan that the Orchestrator Agent (Component 4) is then free to deviate from as
evidence accumulates.  Keeping the initial plan separate from the agent's
runtime decisions is what makes a run auditable: the report can show both the
plan the router chose and every departure the agent made from it.

Registering future pipelines here, rather than omitting them, means an
unsupported file produces a specific, honest rejection ("Office documents are
planned, no pipeline in v1") instead of a generic failure.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from malsight.core.logging_conf import get_logger
from malsight.ingest.magic import SCRIPT_LABELS, FileIdentification

log = get_logger("malsight.router")


@dataclass(frozen=True)
class Pipeline:
    """A named analysis plan."""

    name: str
    label: str
    description: str
    available: bool
    # Ordered tool plan. The agent executes the baseline stage first, then
    # decides which of the escalation tools are worth their cost.
    baseline_tools: tuple = ()
    escalation_tools: tuple = ()

    @property
    def all_tools(self) -> tuple:
        return self.baseline_tools + self.escalation_tools

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "label": self.label,
            "description": self.description,
            "available": self.available,
            "baseline_tools": list(self.baseline_tools),
            "escalation_tools": list(self.escalation_tools),
        }


@dataclass
class RoutingDecision:
    """The router's verdict for one sample."""

    accepted: bool
    pipeline: Pipeline | None
    variant: str = "generic"
    reason: str = ""
    confidence: float = 0.0
    tool_plan: list = field(default_factory=list)
    notes: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "accepted": self.accepted,
            "pipeline": self.pipeline.name if self.pipeline else None,
            "pipeline_label": self.pipeline.label if self.pipeline else None,
            "variant": self.variant,
            "reason": self.reason,
            "confidence": round(self.confidence, 3),
            "tool_plan": self.tool_plan,
            "notes": self.notes,
        }


# --------------------------------------------------------------------------
# Pipeline registry
# --------------------------------------------------------------------------
# Tool names here are the keys the Component 5 registry dispatches on.
# Reputation first: a one-line lookup that can settle a known-good file.
# "unpack" comes last: it reuses the PE parse, and when it unpacks a payload
# it adds the payload's strings to the harvest FLOSS has already built. On a
# file without UPX markers it returns at once.
PE_BASELINE = ("reputation", "die", "lief", "pefile", "yara", "floss", "ai_service", "capa", "unpack")
PE_ESCALATION = ("ghidra", "similarity")

PE_PIPELINE = Pipeline(
    name="pe",
    label="Portable Executable",
    description=(
        "Full static pipeline for Windows PE binaries: packer identification, "
        "structural parsing, signature matching, string de-obfuscation, "
        "capability detection, optional disassembly, and fuzzy-hash clustering."
    ),
    available=True,
    baseline_tools=PE_BASELINE,
    escalation_tools=PE_ESCALATION,
)

# Office documents: macros, DDE, remote templates and embedded objects
# (oletools), plus signature matching and corpus similarity. The PE-only tools
# (LIEF, pefile, FLOSS, capa, Ghidra, UPX) have nothing to read here.
OFFICE_BASELINE = ("reputation", "die", "yara", "oletools")
OFFICE_PIPELINE = Pipeline(
    name="office",
    label="Office document",
    description=(
        "OLE2, OOXML and RTF documents: VBA and Excel 4.0 macros, auto-run triggers, "
        "VBA stomping, DDE fields, remote template injection, embedded objects and "
        "encryption, via oletools."
    ),
    available=True,
    baseline_tools=OFFICE_BASELINE,
    escalation_tools=("similarity",),
)
OFFICE_FORMATS = {"ole2": "office-ole2", "ooxml": "office-ooxml", "rtf": "office-rtf"}

# PDF documents: the object graph is walked for JavaScript, auto-run and
# launch actions, embedded files and exploit-prone features (pdf tool).
PDF_BASELINE = ("reputation", "die", "yara", "pdf")
PDF_PIPELINE = Pipeline(
    name="pdf",
    label="PDF document",
    description=(
        "Object graph walk: JavaScript extraction and exploit-API scan, auto-run and "
        "launch actions, embedded files, XFA/Flash/JBIG2, hex-obfuscated names and "
        "encryption, via pypdf and a raw keyword scan."
    ),
    available=True,
    baseline_tools=PDF_BASELINE,
    escalation_tools=("similarity",),
)

# Scripts: hidden layers are decoded as text, then every layer is read for
# behaviour (script tool). YARA runs on the file as submitted.
SCRIPT_BASELINE = ("reputation", "yara", "script", "ai_service")
SCRIPT_PIPELINE = Pipeline(
    name="script",
    label="Script",
    description=(
        "PowerShell, JScript, VBScript, batch, HTA and WSF: layer-by-layer decoding of "
        "base64, character codes, escapes and split strings, then behaviour rules over "
        "every layer. Nothing is executed."
    ),
    available=True,
    baseline_tools=SCRIPT_BASELINE,
    escalation_tools=("similarity",),
)

# Declared, not implemented. The router names them so rejections are specific.
PLANNED_PIPELINES = {
    "elf": Pipeline(
        name="elf",
        label="Linux ELF",
        description="ELF structural parsing, section analysis and syscall capability mapping.",
        available=False,
    ),
}

PIPELINES = {PE_PIPELINE.name: PE_PIPELINE, OFFICE_PIPELINE.name: OFFICE_PIPELINE,
             PDF_PIPELINE.name: PDF_PIPELINE, SCRIPT_PIPELINE.name: SCRIPT_PIPELINE}


# --------------------------------------------------------------------------
# Routing
# --------------------------------------------------------------------------
def route(identification: FileIdentification) -> RoutingDecision:
    """Select a pipeline from a content-based identification."""
    if identification.is_pe:
        return _route_pe(identification)
    if identification.file_format in OFFICE_FORMATS:
        return RoutingDecision(
            accepted=True, pipeline=OFFICE_PIPELINE,
            variant=OFFICE_FORMATS[identification.file_format],
            reason="{0} routed to the Office document pipeline.".format(identification.label),
            confidence=identification.confidence,
            tool_plan=list(OFFICE_PIPELINE.baseline_tools),
            notes=["The classification model is trained on Windows executables only, so "
                   "the verdict rests on the document's evidence."])
    if identification.file_format == "pdf":
        return RoutingDecision(
            accepted=True, pipeline=PDF_PIPELINE, variant="pdf",
            reason="PDF document routed to the PDF pipeline.",
            confidence=identification.confidence,
            tool_plan=list(PDF_PIPELINE.baseline_tools),
            notes=["The classification model is trained on Windows executables only, so "
                   "the verdict rests on the document's evidence."])

    if identification.file_format == "script":
        language = next(key for key, label in SCRIPT_LABELS.items()
                        if label == identification.label)
        return RoutingDecision(
            accepted=True, pipeline=SCRIPT_PIPELINE, variant="script-" + language,
            reason="{0} routed to the script pipeline.".format(identification.label),
            confidence=identification.confidence,
            tool_plan=list(SCRIPT_PIPELINE.baseline_tools),
            notes=["The classification model is trained on Windows executables only, so "
                   "the verdict rests on what the script does."])

    planned = PLANNED_PIPELINES.get(identification.file_format)
    if planned is not None:
        decision = RoutingDecision(
            accepted=False,
            pipeline=planned,
            reason=(
                "Content identified as {0}. The {1} pipeline is on the roadmap "
                "but is not implemented in v1.".format(identification.label, planned.label)
            ),
            confidence=identification.confidence,
        )
        log.info("Routing rejected - planned pipeline", extra=decision.to_dict())
        return decision

    decision = RoutingDecision(
        accepted=False,
        pipeline=None,
        reason="No pipeline handles '{0}' (magic bytes: {1}).".format(
            identification.label, identification.magic_signature
        ),
        confidence=identification.confidence,
    )
    log.info("Routing rejected - no pipeline", extra=decision.to_dict())
    return decision


def _route_pe(identification: FileIdentification) -> RoutingDecision:
    """Pick the PE variant and tailor the tool plan to it."""
    notes: list[str] = []
    tools = list(PE_PIPELINE.baseline_tools)

    if identification.shape == "driver":
        variant = "pe-driver"
        notes.append(
            "Kernel-mode image (subsystem {0}). Imports resolve against ntoskrnl/hal "
            "rather than kernel32, so user-mode API heuristics are suppressed and "
            "driver-specific capability rules are weighted up.".format(
                identification.subsystem or "NATIVE"
            )
        )
        notes.append(
            "Dynamic analysis of a driver requires a kernel-debug-capable VM; the "
            "agent will not request detonation on a stock sandbox image."
        )
    elif identification.shape == "library":
        variant = "pe-dll"
        notes.append(
            "DLL image. Export table and DllMain reachability drive the capability "
            "analysis, and dynamic analysis would need an explicit rundll32 entry point."
        )
    else:
        variant = "pe-exe"

    if identification.bitness == 64:
        notes.append("64-bit image: x64 calling convention assumed for stack-string recovery.")
    elif identification.bitness == 32:
        notes.append("32-bit image: cdecl/stdcall heuristics apply to stack-string recovery.")

    # Header damage is not a reason to refuse - it is a reason to lead with the
    # resilient parser. This is exactly the pefile fallback path in the diagram.
    if identification.warnings:
        notes.append(
            "Header anomalies detected ({0}); the resilient pefile parser is promoted "
            "ahead of LIEF for structural extraction.".format(len(identification.warnings))
        )
        if "lief" in tools and "pefile" in tools:
            tools.remove("pefile")
            tools.insert(tools.index("lief"), "pefile")

    confidence = identification.confidence
    if identification.pe_type is None:
        confidence *= 0.8
        notes.append("Optional header unreadable; structural confidence reduced.")

    decision = RoutingDecision(
        accepted=True,
        pipeline=PE_PIPELINE,
        variant=variant,
        reason="Windows PE image ({0}, {1}) routed to the Portable Executable pipeline.".format(
            identification.pe_type or "unknown PE type",
            identification.architecture or "unknown architecture",
        ),
        confidence=confidence,
        tool_plan=tools,
        notes=notes,
    )
    log.info(
        "Routing accepted",
        extra={"variant": variant, "tools": tools, "confidence": round(confidence, 3)},
    )
    return decision


def describe_pipelines() -> list:
    """Rendered on the dashboard so an analyst knows what v1 covers."""
    rows = [pipeline.to_dict() for pipeline in PIPELINES.values()]
    seen = set(PIPELINES)
    for pipeline in PLANNED_PIPELINES.values():
        if pipeline.name not in seen:
            seen.add(pipeline.name)
            rows.append(pipeline.to_dict())
    return rows
