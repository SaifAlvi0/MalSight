"""
MalSight :: Component 14 - report payload assembly.

Builds one canonical dictionary describing a finished investigation. Every
renderer (JSON, HTML, PDF) consumes this same structure, so the three export
formats can never disagree about what the analysis found.

The payload is ordered the way a SOC analyst reads: verdict first, then the
evidence that produced it, then the detail. A report that buries the answer on
page four is a report nobody finishes.
"""
from __future__ import annotations

import datetime as dt

from malsight import presentation, specimen
from malsight.config import settings
from malsight.db.models import AnalysisRun
from malsight.features.schema import SCHEMA_VERSION


def build_payload(run: AnalysisRun, *, tier: str = "full") -> dict:
    """Assemble the full report payload from an eagerly-loaded run."""
    sample = run.sample
    classification = run.classifications[0] if run.classifications else None
    assessment = run.assessments[-1] if run.assessments else None
    dynamic = run.dynamic_runs[0] if run.dynamic_runs else None
    # The MalSight v1 vector (89 evidence features) drives coverage and the
    # feature table; the model's own input may be a different, EMBER2024 vector.
    vectors = list(run.feature_vectors or [])
    vector = next((v for v in reversed(vectors) if v.schema_version == SCHEMA_VERSION), None) \
        or (vectors[-1] if vectors else None)
    model_input = classification.feature_vector if classification else None

    evidence = sorted(
        run.evidence,
        key=lambda e: (e.weight * e.confidence),
        reverse=True,
    )
    supporting = [e for e in evidence if e.direction == "supporting"]
    contradictory = [e for e in evidence if e.direction == "contradictory"]
    neutral = [e for e in evidence if e.direction == "neutral"]

    actionable_iocs = [i for i in run.iocs if not i.is_benign_known and i.confidence >= 0.6]
    benign_iocs = [i for i in run.iocs if i.is_benign_known]

    payload = {
        "meta": {
            "generator": "{0} {1}".format(settings.APP_NAME, settings.VERSION),
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "tier": tier,
            "feature_schema": settings.FEATURE_SCHEMA_VERSION,
            "environment": settings.ENV,
        },

        # ---- the answer, first ----
        "verdict": {
            "verdict": run.verdict,
            "confidence": round(run.confidence, 4),
            "threat_score": round(run.threat_score, 2),
            "severity": run.severity,
            "malware_family": run.malware_family,
            "summary": _first_insight(run, "summary"),
        },

        "decisive_finding": presentation.decisive_finding(evidence, run.verdict),
        "decision_path": presentation.decision_stages(run),
        "specimen": specimen.for_sample(sample),

        "sample": sample.to_dict(),
        "run": run.to_dict(),

        "classification": classification.to_dict() if classification else None,
        # Category and family from the classification engine (rule-based,
        # evidence-linked); "classification" above is the ML model's score.
        "malware_classification": (dict(run.malware_classification.payload)
                                   if run.malware_classification is not None else None),
        "explainability": {
            # Taken from the recorded metrics, not inferred from the prose -
            # the engine and the unit the contributions are expressed in are
            # facts about the run, and a number without its unit is misleading.
            "engine": (classification.training_metrics or {}).get("shap_engine")
            if classification else None,
            "units": (classification.training_metrics or {}).get("shap_units")
            if classification else None,
            "unit_note": (classification.training_metrics or {}).get("shap_note")
            if classification else None,
            "base_value": (classification.training_metrics or {}).get("shap_base_value")
            if classification else None,
            "top_features": [s.to_dict() for s in classification.shap_values]
            if classification else [],
        },

        "assessment": assessment.to_dict() if assessment else None,

        "evidence": {
            "total": len(evidence),
            "supporting_count": len(supporting),
            "contradictory_count": len(contradictory),
            "neutral_count": len(neutral),
            "supporting": [e.to_dict() for e in supporting[:60]],
            "contradictory": [e.to_dict() for e in contradictory[:30]],
            "context": [e.to_dict() for e in neutral[:60]] if tier == "full" else [],
        },

        "attack": {
            "catalog": "ATT&CK Enterprise (local subset)",
            "technique_count": len(run.attack_mappings),
            "techniques": [m.to_dict() for m in run.attack_mappings],
            "tactics": _tactic_rollup(run.attack_mappings),
        },

        "iocs": {
            "actionable_count": len(actionable_iocs),
            "total": len(run.iocs),
            "actionable": [i.to_dict() for i in actionable_iocs],
            "known_benign": [i.to_dict() for i in benign_iocs] if tier == "full" else [],
            "by_type": _ioc_rollup(actionable_iocs),
        },

        "dynamic": _dynamic_block(dynamic, tier),

        "similar_samples": [s.to_dict() for s in run.similar_samples],

        "insights": [i.to_dict() for i in sorted(run.insights, key=lambda x: x.order_index)],

        "tooling": {
            "executions": [t.to_dict() for t in run.tool_executions],
            "native_count": sum(1 for t in run.tool_executions
                                if t.implementation in ("native", "library")),
            "fallback_count": sum(1 for t in run.tool_executions
                                  if t.implementation == "fallback"),
            "coverage": (vector.groups or {}).get("_coverage", {}) if vector else {},
        },

        "timeline": [s.to_dict() for s in run.steps] if tier == "full" else [],

        "features": vector.to_dict() if (vector and tier == "full") else None,
        "model_input": ({"schema_version": model_input.schema_version,
                         "feature_count": model_input.feature_count,
                         **(model_input.groups or {}).get("_provenance", {})}
                        if model_input else None),

        "limitations": _limitations(run, classification, dynamic, vector),
    }
    return payload


# --------------------------------------------------------------------------
def _first_insight(run: AnalysisRun, kind: str) -> str:
    for insight in sorted(run.insights, key=lambda x: x.order_index):
        if insight.kind == kind:
            return insight.body
    return ""


def _tactic_rollup(mappings) -> list:
    buckets: dict[str, dict] = {}
    for mapping in mappings:
        bucket = buckets.setdefault(mapping.tactic_id, {
            "tactic_id": mapping.tactic_id,
            "tactic": mapping.tactic_name,
            "techniques": [],
        })
        bucket["techniques"].append(mapping.full_id)
    return sorted(buckets.values(), key=lambda b: b["tactic_id"])


def _ioc_rollup(indicators) -> dict:
    rollup: dict[str, list] = {}
    for indicator in indicators:
        rollup.setdefault(indicator.ioc_type, []).append(
            indicator.defanged_value or indicator.value
        )
    return rollup


def _dynamic_block(dynamic, tier: str) -> dict | None:
    if dynamic is None:
        return None
    block = dynamic.to_dict()
    events = dynamic.events
    block["event_count"] = len(events)
    block["events"] = [e.to_dict() for e in events] if tier == "full" else []
    block["is_observation"] = not dynamic.simulated
    block["caveat"] = (
        "PROJECTION, NOT OBSERVATION. The sample was not executed. Every event "
        "below is forecast from a specific static finding, named in its "
        "'derived_from' field, and describes what the code is equipped to do - "
        "not what it did. None of them contributed to the threat score or to "
        "the ATT&CK mapping, because they restate evidence that was already "
        "weighed."
        if dynamic.simulated else
        "OBSERVED during real execution in the isolated sandbox."
    )
    return block


def _limitations(run, classification, dynamic, vector) -> list:
    """Stated plainly, in the report, every time.

    A SOC report that does not say what it could not see invites the reader to
    assume it saw everything.
    """
    limitations = []

    if classification and classification.model_source == "bootstrap":
        limitations.append(
            "The classifier is a bootstrap model trained on a synthetic archetype "
            "corpus, not on real malware. Its probability expresses resemblance to "
            "those archetypes and must not be read as a measured detection rate."
        )

    coverage = (vector.groups or {}).get("_coverage", {}) if vector else {}
    native_ratio = coverage.get("native_ratio", 0.0)
    if native_ratio < 0.5:
        limitations.append(
            "Only {0:.0%} of the analysis tools ran natively; the rest used "
            "MalSight's internal fallback parsers ({1}). Findings are real but a "
            "fully-tooled environment would see more.".format(
                native_ratio, ", ".join(coverage.get("fallback_tools", [])[:6]))
        )

    if dynamic is not None and dynamic.simulated:
        limitations.append(
            "The behavioural timeline is a PROJECTION derived from static "
            "findings, not an observation - MalSight does not execute samples. "
            "It shows what the code is equipped to do, not what it did, and "
            "contributed nothing to the score or the ATT&CK mapping."
        )
    elif dynamic is None:
        limitations.append(
            "No behavioural analysis was performed for this run. Configuration "
            "resolved at run time, unpacked payloads and live C2 destinations are "
            "outside what static analysis can recover."
        )

    packed = any("packer" in (e.key or "").lower() or
                 "high_entropy" in (e.key or "").lower()
                 for e in run.evidence)
    unpacked = any(e.key == "unpack.upx" for e in run.evidence)
    if unpacked:
        limitations.append(
            "The sample was UPX-packed and was unpacked statically. Findings marked "
            "[Unpacked payload] describe the real program; packers other than UPX "
            "inside it would still hide code from static analysis."
        )
    elif packed:
        limitations.append(
            "The sample is packed. Static findings describe the unpacking stub "
            "rather than the payload, so any capability NOT reported here cannot "
            "be ruled out."
        )

    if run.sufficiency_score < settings.AGENT_EVIDENCE_SUFFICIENCY:
        limitations.append(
            "Evidence sufficiency reached {0:.2f} against a {1:.2f} target, so this "
            "conclusion rests on an incomplete record.".format(
                run.sufficiency_score, settings.AGENT_EVIDENCE_SUFFICIENCY)
        )

    if not limitations:
        limitations.append(
            "No material limitations identified: tooling coverage was adequate and "
            "the evidence record met the sufficiency threshold."
        )
    return limitations
