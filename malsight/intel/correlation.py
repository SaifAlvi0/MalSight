"""
MalSight :: Component 12 - Evidence correlation and intelligence synthesis.

The join point of the whole pipeline.  Takes everything collected - static
evidence, optional dynamic telemetry, the ML classification, the sufficiency
assessment - and produces the four things a SOC analyst actually acts on:

1. a **verdict** with a stated confidence,
2. a **threat score** and severity band for queue ordering,
3. an **ATT&CK mapping** grounded in specific evidence,
4. an **IOC set** split into actionable and known-benign.

Verdict policy
--------------
The ML probability is one input, not the answer.  A model trained on a
synthetic corpus that disagrees with a wall of concrete evidence should lose,
and a model that is confident on a sample where every tool fell back should be
discounted.  :func:`determine_verdict` therefore blends the evidence score and
the model score, weighting the model by how much of the analysis rested on real
tooling, and routes genuine ambiguity to ``suspicious`` rather than forcing a
binary call.  "Suspicious" is a real answer in a SOC; a coin-flip "malicious"
is not.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from malsight.config import settings
from malsight.core.logging_conf import get_logger
from malsight.db.models import Verdict
from malsight.intel import attack as attack_module
from malsight.intel import ioc as ioc_module

log = get_logger("malsight.intel.correlation")

#: Model sources trained on a large external corpus and validated on held-out
#: data, as opposed to the synthetic bootstrap or analyst-labelled samples.
REAL_CORPUS_SOURCES = frozenset({"ember"})

# Capability profiles used for a best-effort family-class guess. Each entry is
# (label, required markers, supporting markers, description). A required
# marker may list alternatives separated by "|": MalSight's fallback capa uses
# its own namespaces (impact/encrypt), native capa uses the capa-rules ones,
# and both attach ATT&CK ids, so the technique id is the common currency.
_FAMILY_PROFILES: tuple[tuple[str, tuple, tuple, str], ...] = (
    ("Ransomware",
     ("impact/encrypt|T1486",),
     ("impact/inhibit-recovery", "T1486", "T1490", "ransom"),
     "Encrypts victim data and removes recovery options."),
    ("Information stealer",
     ("collection/credential-access|collection/browser|credential-access/|T1555|T1539",),
     ("T1555", "T1115", "communication/c2", "collection/clipboard"),
     "Harvests credentials and local data, then exfiltrates over a C2 channel."),
    ("Remote access trojan",
     ("communication/c2|T1219",),
     ("persistence/", "collection/screenshot", "collection/keylog", "T1571"),
     "Maintains a controlled channel and supports interactive operator actions."),
    ("Loader / dropper",
     ("communication/http/client",),
     ("defense-evasion/embedded-payload", "T1105", "anti-analysis/packer",
      "host-interaction/process/inject"),
     "Retrieves or carries a second stage and executes it."),
    ("Process injector",
     ("host-interaction/process/inject|T1055",),
     ("T1055.012", "T1055.004", "linking/runtime-linking"),
     "Runs its payload inside another process to evade detection."),
    ("Keylogger / spyware",
     ("collection/keylog|T1056.001",),
     ("collection/screenshot", "T1113", "T1056.001"),
     "Captures user input and screen content."),
    ("Rootkit / kernel driver",
     ("privilege-escalation/driver|T1014",),
     ("T1543.003", "T1068"),
     "Operates in kernel mode, where detection and removal are much harder."),
    ("Cryptocurrency clipper",
     ("collection/clipboard",),
     ("bitcoin", "ethereum", "T1115"),
     "Substitutes wallet addresses in the clipboard."),
)


@dataclass
class CorrelationResult:
    verdict: str = Verdict.UNKNOWN
    confidence: float = 0.0
    threat_score: float = 0.0
    severity: str = "informational"
    malware_family: str | None = None
    family_rationale: str = ""
    attack_mappings: list = field(default_factory=list)
    attack_matrix: dict = field(default_factory=dict)
    kill_chain: dict = field(default_factory=dict)
    indicators: list = field(default_factory=list)
    ioc_summary: dict = field(default_factory=dict)
    score_breakdown: dict = field(default_factory=dict)
    rationale: str = ""

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "confidence": round(self.confidence, 4),
            "threat_score": round(self.threat_score, 2),
            "severity": self.severity,
            "malware_family": self.malware_family,
            "family_rationale": self.family_rationale,
            "attack_mappings": self.attack_mappings,
            "kill_chain": self.kill_chain,
            "ioc_summary": self.ioc_summary,
            "score_breakdown": self.score_breakdown,
            "rationale": self.rationale,
        }


# ==========================================================================
def correlate(
    *,
    evidence_items: list,
    string_values: list,
    dynamic_events: list,
    classification,
    assessment,
    native_ratio: float = 0.0,
) -> CorrelationResult:
    """Fuse every signal into one assessment."""
    result = CorrelationResult()

    # ---- 1. ATT&CK ----------------------------------------------------
    result.attack_mappings = attack_module.map_evidence_to_attack(evidence_items)
    result.attack_matrix = attack_module.build_matrix(result.attack_mappings)
    result.kill_chain = attack_module.kill_chain_coverage(result.attack_mappings)

    # ---- 2. IOCs ------------------------------------------------------
    static_indicators = ioc_module.extract_from_strings(string_values)
    dynamic_indicators = ioc_module.extract_from_dynamic(dynamic_events)
    result.indicators = ioc_module.merge_indicators(static_indicators, dynamic_indicators)
    result.ioc_summary = ioc_module.summarise(result.indicators)

    # ---- 3. threat score ----------------------------------------------
    breakdown = _score(evidence_items, result, classification, assessment)
    result.score_breakdown = breakdown
    result.threat_score = breakdown["total"]
    result.severity = severity_for(result.threat_score)

    # ---- 4. verdict ----------------------------------------------------
    verdict, confidence, rationale = determine_verdict(
        evidence_score=breakdown["evidence_component"],
        model_probability=(classification.calibrated_probability if classification else 0.0),
        model_source=(classification.model_source if classification else "none"),
        assessment=assessment,
        native_ratio=native_ratio,
        threat_score=result.threat_score,
    )
    # ---- 4b. reputation ------------------------------------------------
    # An exact-hash match with a signature-verified vendor file settles what
    # the file IS. Capability evidence still stands in the report - a trusted
    # binary can be abused - but it does not make the file malware.
    known_good = next((item for item in evidence_items
                       if _get(item, "key") == "reputation.known_good"), None)
    if known_good is not None:
        context = _get(known_good, "context", {}) or {}
        capped = min(result.threat_score, 15.0)
        breakdown["reputation_cap"] = {"before": result.threat_score, "after": capped}
        result.threat_score = capped
        result.severity = severity_for(capped)
        verdict, confidence = Verdict.BENIGN, 0.92
        rationale = (
            "Known-good by reputation: the SHA-256 exactly matches '{0}', signed by "
            "{1} and verified when the allowlist was built. Static capabilities "
            "were still collected and are listed below - dual-use binaries such as "
            "certutil can be abused - but they describe what the file can do, not "
            "what it is. Pre-reputation threat score was {2:.0f}. ".format(
                context.get("filename", "?"), context.get("signer", "?"),
                breakdown["total"]) + rationale)

    if verdict == Verdict.BENIGN and result.threat_score >= 40 and known_good is None:
        breakdown["model_cap"] = {"before": result.threat_score, "after": 39.0}
        result.threat_score = 39.0
        result.severity = severity_for(39.0)

    result.verdict = verdict
    result.confidence = confidence
    result.rationale = rationale

    # ---- 5. family -----------------------------------------------------
    # Only attribute a family class to something actually assessed as a threat.
    # The capability profiles will happily match a benign binary - ws2_32.dll
    # looks like a "rootkit" by marker overlap alone - and printing a malware
    # family next to a benign verdict reads as a contradiction the analyst then
    # has to resolve.
    if result.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
        family, family_rationale = infer_family(evidence_items, result)
    else:
        family, family_rationale = None, (
            "Family attribution is only performed for samples assessed as "
            "malicious or suspicious; this sample was not."
        )
    result.malware_family = family
    result.family_rationale = family_rationale

    log.info("Correlation complete", extra={
        "verdict": verdict, "threat_score": result.threat_score,
        "severity": result.severity, "techniques": len(result.attack_mappings),
        "iocs": result.ioc_summary.get("actionable", 0),
    })
    return result


# --------------------------------------------------------------------------
def _score(evidence_items: list, result: CorrelationResult,
           classification, assessment) -> dict:
    """Threat score out of 100, from five independently meaningful components."""

    # A model validated on a real corpus earns a larger share of the score,
    # taken from the heuristic evidence component, whose weights are expert
    # judgement rather than measurement. Totals stay out of 100 either way.
    real_model = (classification is not None
                  and getattr(classification, "model_source", "") in REAL_CORPUS_SOURCES)
    evidence_cap, model_cap = (30.0, 25.0) if real_model else (40.0, 15.0)

    # (a) Evidence weight, 0-40 (0-30 beside a real-corpus model).
    # Separation-based so a pile of neutral facts does not inflate the score.
    supporting = getattr(assessment, "supporting_weight", 0.0)
    contradictory = getattr(assessment, "contradictory_weight", 0.0)
    net = max(0.0, supporting - contradictory)
    evidence_component = min(evidence_cap, evidence_cap * (net / (net + 18.0)))

    # (b) Severity of the worst findings, 0-20.
    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1,
                     "informational": 0}
    severities = [
        severity_rank.get(_get(item, "severity", "informational"), 0)
        for item in evidence_items
        if _get(item, "direction") == "supporting"
    ]
    critical_count = sum(1 for s in severities if s == 4)
    high_count = sum(1 for s in severities if s == 3)
    severity_component = min(20.0, critical_count * 7.0 + high_count * 2.5)

    # (c) ATT&CK breadth and depth, 0-20. Reaching Impact or Credential Access
    # matters more than technique count.
    kill_chain = result.kill_chain
    attack_component = min(12.0, len(result.attack_mappings) * 1.2)
    if kill_chain.get("has_impact"):
        attack_component += 5.0
    if kill_chain.get("has_credential_access"):
        attack_component += 2.0
    if kill_chain.get("has_c2"):
        attack_component += 1.0
    attack_component = min(20.0, attack_component)

    # (d) Model probability, 0-15 (0-25 for a real-corpus model).
    model_component = 0.0
    if classification is not None:
        model_component = model_cap * float(classification.calibrated_probability)

    # (e) Actionable network indicators, 0-5. A sample with a live destination
    # is immediately actionable regardless of everything else.
    network_iocs = result.ioc_summary.get("network_indicators", 0)
    ioc_component = min(5.0, network_iocs * 1.5)

    total = round(evidence_component + severity_component + attack_component
                  + model_component + ioc_component, 2)

    return {
        "evidence_component": round(evidence_component, 2),
        "severity_component": round(severity_component, 2),
        "attack_component": round(attack_component, 2),
        "model_component": round(model_component, 2),
        "ioc_component": round(ioc_component, 2),
        "total": min(100.0, total),
        "max_possible": 100.0,
        "notes": {
            "critical_findings": critical_count,
            "high_findings": high_count,
            "techniques": len(result.attack_mappings),
            "net_evidence_weight": round(net, 2),
            "network_iocs": network_iocs,
        },
    }


def severity_for(threat_score: float) -> str:
    for label, floor in settings.SEVERITY_BANDS:
        if threat_score >= floor:
            return label
    return "informational"


# --------------------------------------------------------------------------
def determine_verdict(*, evidence_score: float, model_probability: float,
                      model_source: str, assessment, native_ratio: float,
                      threat_score: float) -> tuple:
    """Blend evidence and model into a verdict, with an explicit rationale."""
    # Evidence component is 0-40 (0-30 beside a real-corpus model); normalise.
    evidence_signal = min(1.0, evidence_score /
                          (30.0 if model_source in REAL_CORPUS_SOURCES else 40.0))

    # How much to trust the model. A bootstrap model is a prior, not a
    # measurement, and a run where every tool fell back saw less than a run
    # with real tooling behind it.
    if model_source in REAL_CORPUS_SOURCES:
        # Trained on hundreds of thousands of real samples and measured on a
        # held-out later period (EMBER: ROC AUC 0.981). The heuristic evidence
        # weights have no such measurement behind them.
        model_trust = 0.5
    elif model_source == "corpus":
        model_trust = 0.45
    elif model_source == "bootstrap":
        model_trust = 0.25
    elif model_source == "heuristic":
        model_trust = 0.20
    else:
        model_trust = 0.0
    model_trust *= 0.6 + 0.4 * max(0.0, min(1.0, native_ratio))

    blended = (1 - model_trust) * evidence_signal + model_trust * model_probability

    # Most of the threat score is heuristic weight, which no measurement backs.
    # When a model validated on a real corpus is confident the file is benign,
    # that heuristic score alone may not make it suspicious - the blended
    # signal has to get there. Malware with strong evidence still does: an
    # evidence signal near 1.0 clears the blend whatever the model says.
    model_vetoes = model_source in REAL_CORPUS_SOURCES and model_probability < 0.2
    sufficiency = getattr(assessment, "sufficiency_score", 0.0)
    contradictory = getattr(assessment, "contradictory_weight", 0.0)
    supporting = getattr(assessment, "supporting_weight", 0.0)

    reasons = [
        "Evidence signal {0:.2f} (net weight {1:.1f} supporting vs {2:.1f} "
        "contradictory).".format(evidence_signal, supporting, contradictory),
        "Model probability {0:.2f} from a '{1}' model, weighted at {2:.0%} "
        "because {3}.".format(
            model_probability, model_source, model_trust,
            "it was trained on a large real-world corpus and validated on a later "
            "held-out period" if model_source in REAL_CORPUS_SOURCES
            else "it was trained on analyst-labelled data" if model_source == "corpus"
            else "it was trained on a synthetic corpus" if model_source == "bootstrap"
            else "it is a rule-based scorer" if model_source == "heuristic"
            else "no model was available"),
        "Blended score {0:.2f}; evidence sufficiency {1:.2f}.".format(blended, sufficiency),
    ]

    if blended >= 0.70 and threat_score >= 55:
        verdict = Verdict.MALICIOUS
        confidence = min(0.95, 0.55 + 0.4 * blended * max(sufficiency, 0.5))
        reasons.append("Both the evidence and the threat score clear the malicious "
                       "thresholds.")
    elif blended >= 0.42 or (threat_score >= 40 and not model_vetoes):
        verdict = Verdict.SUSPICIOUS
        confidence = min(0.85, 0.40 + 0.35 * blended)
        reasons.append("Signals are material but fall short of a malicious call; "
                       "flagged suspicious for analyst review rather than forced "
                       "into a binary.")
    elif sufficiency < 0.45:
        verdict = Verdict.UNKNOWN
        confidence = 0.30
        reasons.append("Too little evidence was gathered to make any call; the "
                       "result is an absence of findings, not a clean bill of health.")
    else:
        verdict = Verdict.BENIGN
        confidence = min(0.85, 0.45 + 0.4 * (1 - blended) * sufficiency)
        reasons.append(
            "A model validated on a real corpus puts the probability of malice at "
            "{0:.0%}, and the heuristic evidence is not strong enough to outweigh it; "
            "the capabilities found are listed for review.".format(model_probability)
            if model_vetoes and threat_score >= 40 else
            "Evidence is sufficient and predominantly contradictory or "
            "neutral; no malicious behaviour was established.")

    return verdict, round(confidence, 4), " ".join(reasons)


# --------------------------------------------------------------------------
def infer_family(evidence_items: list, result: CorrelationResult) -> tuple:
    """Best-effort family class. Deliberately conservative."""
    # A YARA rule that names a family is the strongest signal available - but
    # only when the rule identifies malware. "UPX" and "Themida" are packers;
    # reporting them as the family tells an analyst what the binary was wrapped
    # in, not what it is, and plenty of legitimate software is UPX-packed.
    for item in evidence_items:
        context = _get(item, "context", {}) or {}
        if not isinstance(context, dict) or _get(item, "category") != "signature":
            continue
        family = context.get("family")
        tags = {str(t).lower() for t in (context.get("tags") or [])}
        if not family or family in ("unknown", "Unknown packer/crypter"):
            continue
        if tags & {"packer", "protector"}:
            continue
        return family, (
            "Named directly by the YARA rule '{0}', which is the most "
            "specific attribution available.".format(context.get("rule", "?"))
        )

    # Only evidence that actually counted may name a family. Zero-weight
    # context rows (an imported crypto API, a corroborating YARA hit) describe
    # capabilities the verdict already set aside; letting them pick the family
    # labelled crypt32.dll "Ransomware".
    markers = set()
    for item in evidence_items:
        if _get(item, "direction") != "supporting" or \
                float(_get(item, "weight", 0.0) or 0.0) <= 0.0:
            continue
        context = _get(item, "context", {}) or {}
        if isinstance(context, dict) and context.get("namespace"):
            markers.add(str(context["namespace"]).lower())
        technique = _get(item, "attack_technique")
        if technique:
            markers.add(technique)
        markers.add(str(_get(item, "key", "")).lower())
    for indicator in result.indicators:
        markers.add(indicator.ioc_type)

    marker_blob = " ".join(markers)

    best = None
    for label, required, supporting, description in _FAMILY_PROFILES:
        if not all(any(alt in marker_blob or any(alt in m for m in markers)
                       for alt in req.split("|"))
                   for req in required):
            continue
        hits = sum(1 for s in supporting if s in marker_blob or
                   any(s in m for m in markers))
        score = len(required) * 2 + hits
        if best is None or score > best[0]:
            best = (score, label, description, hits, len(supporting))

    if best is None:
        return None, ("No capability profile matched closely enough to name a "
                      "family class. The sample's behaviour does not align with a "
                      "single archetype, which is common for multi-purpose tooling "
                      "and for samples whose payload is still packed.")

    _score, label, description, hits, total = best
    return label, (
        "Capability profile matches '{0}' ({1}). {2} of {3} supporting markers "
        "present. This is a behavioural class, not a named family attribution - "
        "treat it as a starting point for threat-intel lookup, not a conclusion."
    ).format(label, description, hits, total)


def _get(item, attribute: str, default=None):
    if isinstance(item, dict):
        return item.get(attribute, default)
    return getattr(item, attribute, default)
