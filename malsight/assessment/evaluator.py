"""
MalSight :: Component 10 - Evidence Assessment.

Answers the question the Orchestrator Agent asks after every iteration: *do I
know enough to stop?*

Three buckets, as the architecture requires:

**Supporting**      indicators that argue the sample is malicious
**Contradictory**   indicators that argue against it, or weaken the case
**Missing**         things a competent analyst would expect to have at this
                    point and does not

The third is the one that makes the loop agentic.  Counting what is present is
easy; naming what is *absent* is what lets the agent decide to run another tool
or escalate to dynamic analysis instead of concluding from a thin record.

Sufficiency is deliberately not just "how much evidence do I have".  A hundred
neutral header facts is not a case.  The score combines:

* **separation**  - how decisively one side outweighs the other.  Evenly
  balanced evidence is *less* sufficient than a small amount of one-sided
  evidence, because it means the sample is genuinely ambiguous.
* **coverage**    - whether the expected evidence categories were actually
  reached.  Loud findings from a single tool do not make a complete picture.
* **volume**      - a floor, so a conclusion is never drawn from two facts.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from malsight.config import settings
from malsight.core.logging_conf import get_logger
from malsight.db.models import EvidenceDirection

log = get_logger("malsight.assessment")

# Evidence categories a complete PE investigation is expected to reach.
EXPECTED_CATEGORIES: tuple[tuple[str, str], ...] = (
    ("pe_header", "PE header and architecture facts"),
    ("pe_section", "Section layout and entropy profile"),
    ("import", "Import table analysis"),
    ("capability", "Behavioural capability detection"),
    ("string", "Recovered string content"),
    ("signature", "Code-signing status"),
    ("code_structure", "Control-flow and call-graph metrics"),
    ("packer", "Packer and toolchain identification"),
)

# Categories only expected for particular variants.
VARIANT_CATEGORIES: dict[str, tuple] = {
    "pe-dll": (("export", "Export table analysis"),),
    "pe-driver": (("export", "Driver dispatch entry points"),),
}
# A document has no headers, imports or code to disassemble. What a complete
# document investigation reaches is its structure and active content.
DOCUMENT_CATEGORIES: tuple[tuple[str, str], ...] = (
    ("document", "Document structure and active content"),
)
SCRIPT_CATEGORIES: tuple[tuple[str, str], ...] = (
    ("script", "Script content and behaviour"),
)


def expected_categories(variant: str) -> list:
    if variant.startswith(("office", "pdf")):
        return list(DOCUMENT_CATEGORIES)
    if variant.startswith("script"):
        return list(SCRIPT_CATEGORIES)
    return list(EXPECTED_CATEGORIES) + list(VARIANT_CATEGORIES.get(variant, ()))


@dataclass
class MissingItem:
    key: str
    description: str
    why_it_matters: str
    suggested_action: str
    tool: str | None = None
    blocking: bool = False

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "description": self.description,
            "why_it_matters": self.why_it_matters,
            "suggested_action": self.suggested_action,
            "tool": self.tool,
            "blocking": self.blocking,
        }


@dataclass
class AssessmentResult:
    iteration: int
    supporting_count: int = 0
    contradictory_count: int = 0
    neutral_count: int = 0
    supporting_weight: float = 0.0
    contradictory_weight: float = 0.0
    separation: float = 0.0
    coverage_score: float = 0.0
    volume_score: float = 0.0
    sufficiency_score: float = 0.0
    is_sufficient: bool = False
    recommendation: str = "continue"
    rationale: str = ""
    missing: list = field(default_factory=list)
    # Why the evidence is not yet enough to decide, in plain words.
    shortfalls: list = field(default_factory=list)
    coverage: dict = field(default_factory=dict)
    top_supporting: list = field(default_factory=list)
    top_contradictory: list = field(default_factory=list)

    def to_payload(self) -> dict:
        """Shape expected by :func:`malsight.db.repository.save_assessment`."""
        return {
            "iteration": self.iteration,
            "supporting_count": self.supporting_count,
            "contradictory_count": self.contradictory_count,
            "neutral_count": self.neutral_count,
            "supporting_weight": self.supporting_weight,
            "contradictory_weight": self.contradictory_weight,
            "missing_evidence": [m.to_dict() for m in self.missing],
            "coverage": self.coverage,
            "sufficiency_score": self.sufficiency_score,
            "is_sufficient": self.is_sufficient,
            "recommendation": self.recommendation,
            "rationale": self.rationale,
        }

    def to_dict(self) -> dict:
        payload = self.to_payload()
        payload.update({
            "separation": round(self.separation, 4),
            "coverage_score": round(self.coverage_score, 4),
            "volume_score": round(self.volume_score, 4),
            "top_supporting": self.top_supporting,
            "top_contradictory": self.top_contradictory,
        })
        return payload


# ==========================================================================
def assess(
    evidence_items: list,
    *,
    iteration: int = 0,
    variant: str = "pe-exe",
    tools_run: set | None = None,
    dynamic_done: bool = False,
    max_iterations: int | None = None,
) -> AssessmentResult:
    """Evaluate the current evidence set."""
    tools_run = tools_run or set()
    max_iterations = max_iterations or settings.AGENT_MAX_ITERATIONS

    result = AssessmentResult(iteration=iteration)
    categories_seen: dict[str, int] = {}
    supporting: list[dict] = []
    contradictory: list[dict] = []

    for item in evidence_items:
        direction = _get(item, "direction", EvidenceDirection.NEUTRAL)
        weight = float(_get(item, "weight", 0.0) or 0.0)
        confidence = float(_get(item, "confidence", 0.5) or 0.5)
        category = _get(item, "category", "unknown")
        categories_seen[category] = categories_seen.get(category, 0) + 1

        # Weight is scaled by the tool's own confidence: a high-weight finding
        # the tool is unsure about should not count as a certain one.
        effective = weight * confidence

        if direction == EvidenceDirection.SUPPORTING:
            result.supporting_count += 1
            result.supporting_weight += effective
            if effective > 0:
                supporting.append(_summarise(item, effective))
        elif direction == EvidenceDirection.CONTRADICTORY:
            result.contradictory_count += 1
            result.contradictory_weight += effective
            if effective > 0:
                contradictory.append(_summarise(item, effective))
        else:
            result.neutral_count += 1

    supporting.sort(key=lambda e: e["effective_weight"], reverse=True)
    contradictory.sort(key=lambda e: e["effective_weight"], reverse=True)
    result.top_supporting = supporting[:8]
    result.top_contradictory = contradictory[:8]

    # ---- separation ---------------------------------------------------
    total_weight = result.supporting_weight + result.contradictory_weight
    # The +4.0 damping keeps a single loud finding from reading as decisive.
    result.separation = round(
        abs(result.supporting_weight - result.contradictory_weight) / (total_weight + 4.0), 5
    )

    # ---- coverage -----------------------------------------------------
    expected = expected_categories(variant)
    covered = [key for key, _label in expected if categories_seen.get(key)]
    result.coverage = {
        "expected": [{"key": key, "label": label, "present": bool(categories_seen.get(key))}
                     for key, label in expected],
        "categories_seen": categories_seen,
        "covered": len(covered),
        "expected_total": len(expected),
    }
    result.coverage_score = round(len(covered) / max(len(expected), 1), 5)

    # ---- volume -------------------------------------------------------
    total_items = len(evidence_items)
    result.volume_score = round(
        min(1.0, total_items / max(settings.AGENT_MIN_EVIDENCE_ITEMS, 1)), 5
    )

    # ---- combined -----------------------------------------------------
    result.sufficiency_score = round(
        0.45 * result.separation + 0.30 * result.coverage_score + 0.25 * result.volume_score, 5
    )

    # ---- missing evidence ---------------------------------------------
    result.missing = _identify_missing(
        evidence_items, categories_seen, expected, tools_run, dynamic_done, result,
        document=variant.startswith(("office", "pdf", "script")),
    )

    # ---- decision ------------------------------------------------------
    threshold = settings.AGENT_EVIDENCE_SUFFICIENCY
    blocking = [m for m in result.missing if m.blocking]
    result.is_sufficient = (
        result.sufficiency_score >= threshold
        and not blocking
        and total_items >= settings.AGENT_MIN_EVIDENCE_ITEMS
    )

    if result.sufficiency_score < threshold:
        result.shortfalls.append("sufficiency {0:.2f} is below the {1:.2f} threshold".format(
            result.sufficiency_score, threshold))
    if blocking:
        result.shortfalls.append("{0} blocking gap(s) remain".format(len(blocking)))
    if total_items < settings.AGENT_MIN_EVIDENCE_ITEMS:
        result.shortfalls.append("only {0} of the {1} evidence records required".format(
            total_items, settings.AGENT_MIN_EVIDENCE_ITEMS))

    if result.is_sufficient:
        result.recommendation = "conclude"
        result.rationale = (
            "Sufficiency {0:.2f} meets the {1:.2f} threshold. Evidence separation is "
            "{2:.2f} with {3} supporting (weight {4:.1f}) against {5} contradictory "
            "(weight {6:.1f}), across {7} of {8} expected evidence categories. "
            "No blocking gaps remain."
        ).format(result.sufficiency_score, threshold, result.separation,
                 result.supporting_count, result.supporting_weight,
                 result.contradictory_count, result.contradictory_weight,
                 len(covered), len(expected))
    elif iteration + 1 >= max_iterations:
        result.recommendation = "conclude_on_budget"
        result.rationale = (
            "Not yet enough to decide ({0}), but the iteration budget ({1}) is "
            "exhausted. Concluding with reduced confidence and recording {2} "
            "unresolved gap(s) for the analyst."
        ).format("; ".join(result.shortfalls), max_iterations, len(result.missing))
    elif any(m.key == "runtime_behaviour" for m in result.missing) and not dynamic_done:
        result.recommendation = "request_dynamic"
        result.rationale = (
            "Static evidence is inconclusive (sufficiency {0:.2f}, separation {1:.2f}). "
            "The remaining uncertainty is about what the sample *does*, which static "
            "analysis cannot resolve. Recommending dynamic analysis."
        ).format(result.sufficiency_score, result.separation)
    elif blocking:
        result.recommendation = "run_tools"
        result.rationale = (
            "Sufficiency {0:.2f} is below threshold and {1} blocking gap(s) remain: "
            "{2}. Recommending further static collection."
        ).format(result.sufficiency_score, len(blocking),
                 "; ".join(m.description for m in blocking[:3]))
    else:
        result.recommendation = "run_tools"
        result.rationale = (
            "Not yet enough to decide: {0}. Sufficiency is {1:.2f} with {2} evidence "
            "item(s) across {3} of {4} categories. More collection is warranted."
        ).format("; ".join(result.shortfalls), result.sufficiency_score, total_items,
                 len(covered), len(expected))

    log.info("Assessment complete", extra={
        "iteration": iteration,
        "sufficiency": result.sufficiency_score,
        "recommendation": result.recommendation,
        "supporting": result.supporting_count,
        "contradictory": result.contradictory_count,
        "missing": len(result.missing),
    })
    return result


# --------------------------------------------------------------------------
def _identify_missing(evidence_items, categories_seen, expected, tools_run,
                      dynamic_done, result, document: bool = False) -> list:
    """Name what a competent analyst would still want."""
    missing: list[MissingItem] = []
    values_blob = " ".join(str(_get(item, "value", "")) for item in evidence_items).lower()

    # 1. Expected categories that were never reached.
    for key, label in expected:
        if categories_seen.get(key):
            continue
        tool = _TOOL_FOR_CATEGORY.get(key)
        missing.append(MissingItem(
            key="category_{0}".format(key),
            description="No {0} evidence".format(label.lower()),
            why_it_matters=(
                "This category is part of a complete {0} assessment; its absence "
                "means the picture has a known hole rather than a clean result."
                .format("file" if document else "PE")
            ),
            suggested_action=("Run the {0} tool".format(tool) if tool
                              else "Collect {0}".format(label.lower())),
            tool=tool,
            blocking=key in ("import", "pe_section", "capability", "document", "script"),
        ))

    # 2. Packed sample with no view past the packer.
    packed = any("packer" in str(_get(i, "key", "")) or
                 "high_entropy" in str(_get(i, "key", ""))
                 for i in evidence_items)
    # A payload unpacked statically (unpack.upx) is that view.
    unpacked = any(_get(i, "key") == "unpack.upx" for i in evidence_items)
    if packed and not unpacked and not dynamic_done:
        missing.append(MissingItem(
            key="unpacked_view",
            description="No visibility into the unpacked payload",
            why_it_matters=(
                "The sample is packed, so static analysis sees the unpacking stub "
                "rather than the real code. Capability findings describe the stub, "
                "not the payload, and absence of a capability proves nothing."
            ),
            suggested_action="Detonate in the sandbox and capture the unpacked image",
            tool="dynamic",
        ))

    # 3. Network capability with no concrete destination.
    network_capability = any(
        "network" in str(_get(i, "key", "")) or "c2" in str(_get(i, "key", "")).lower()
        for i in evidence_items
    )
    has_destination = ("http" in values_blob or "://" in values_blob or
                       any(_get(i, "category", "") == "network_indicator"
                           for i in evidence_items))
    if network_capability and not has_destination:
        missing.append(MissingItem(
            key="c2_destination",
            description="Network capability present but no destination recovered",
            why_it_matters=(
                "The sample can communicate, but no host, URL or IP was found "
                "statically - the configuration is probably encrypted or resolved "
                "at runtime. Without a destination there is no network IOC to block."
            ),
            suggested_action=("Run it in the isolated VM: Sysmon records the host names it "
                              "tries to resolve, even though the VM has no network"),
            tool="dynamic",
        ))

    # 4. No execution evidence at all when the static case is not decisive.
    # The lower bound is deliberately low: weak separation means the static
    # record has not settled anything, which is exactly when behaviour helps.
    if 0.12 <= result.separation < 0.55 and not dynamic_done:
        missing.append(MissingItem(
            key="runtime_behaviour",
            description="No runtime behavioural evidence",
            why_it_matters=(
                "Supporting and contradictory evidence are close enough that the "
                "static record cannot settle the question. Observed behaviour would."
            ),
            suggested_action="Run dynamic analysis in the isolated sandbox",
            tool="dynamic",
        ))

    # 5. Signature claimed but never verified.
    if any("authenticode" in str(_get(i, "key", "")).lower() for i in evidence_items) \
            and not any("lief.authenticode" in str(_get(i, "key", "")) for i in evidence_items):
        missing.append(MissingItem(
            key="signature_verification",
            description="Signature present but the certificate chain was not verified",
            why_it_matters=(
                "An unverified signature block is not evidence of legitimacy - "
                "malware is routinely signed with stolen or self-issued certificates."
            ),
            suggested_action="Install LIEF to enable Authenticode chain verification",
            tool="lief",
        ))

    # 6. Escalation tools not yet attempted.
    escalations = [
        ("ghidra", "code structure analysis",
         "Function and call-graph metrics distinguish real program logic from a stub."),
        ("similarity", "corpus clustering",
         "A fuzzy-hash neighbour would connect this sample to prior findings."),
    ]
    if document:
        escalations = escalations[1:]       # no code to disassemble
        # The sandbox detonates executables; a document's open questions are
        # recorded, but not as a request the agent cannot act on.
        missing = [m for m in missing if m.tool != "dynamic"]
    for tool_name, label, reason in escalations:
        if tool_name not in tools_run:
            missing.append(MissingItem(
                key="tool_{0}".format(tool_name),
                description="{0} has not been run".format(label.capitalize()),
                why_it_matters=reason,
                suggested_action="Run {0}".format(tool_name),
                tool=tool_name,
            ))

    return missing


_TOOL_FOR_CATEGORY = {
    "pe_header": "lief",
    "pe_section": "lief",
    "import": "lief",
    "export": "lief",
    "capability": "capa",
    "string": "floss",
    "signature": "lief",
    "code_structure": "ghidra",
    "document": "oletools",
    "script": "script",
    "packer": "die",
    "similarity": "similarity",
}


def _get(item, attribute: str, default=None):
    """Read from either an ORM row or a plain dict."""
    if isinstance(item, dict):
        return item.get(attribute, default)
    return getattr(item, attribute, default)


def _summarise(item, effective_weight: float) -> dict:
    return {
        "key": _get(item, "key", ""),
        "category": _get(item, "category", ""),
        "value": str(_get(item, "value", ""))[:120],
        "description": str(_get(item, "description", ""))[:300],
        "source_tool": _get(item, "source_tool", ""),
        "severity": _get(item, "severity", "informational"),
        "attack_technique": _get(item, "attack_technique"),
        "effective_weight": round(effective_weight, 4),
    }
