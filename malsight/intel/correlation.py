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

import re
from dataclasses import dataclass, field

from malsight.config import settings
from malsight.core.logging_conf import get_logger
from malsight.db.models import Verdict
from malsight.intel import attack as attack_module
from malsight.intel import classifier as classifier_module
from malsight.intel import ioc as ioc_module

log = get_logger("malsight.intel.correlation")

#: Model sources trained on a large external corpus and validated on held-out
#: data, as opposed to the synthetic bootstrap or analyst-labelled samples.
REAL_CORPUS_SOURCES = frozenset({"ember", "ember2024"})


def model_signal(classification) -> float:
    """The model's score on its own decision scale, 0-1 with 0.5 = threshold.

    A tree model's raw score is not a calibrated probability. The EMBER2024
    model decides at 0.8616 (1% false alarms on validation), so a raw 0.70
    is a benign call - yet a blend that reads 0.70 as "70% malicious" would
    count it as evidence of malice. Mapping the threshold to 0.5 (linearly
    on each side) keeps the model's own ranking and decision line, and makes
    0.5 mean "on the line" in the blend, the threat score and the veto.
    """
    if classification is None:
        return 0.0
    score = float(getattr(classification, "calibrated_probability", 0.0) or 0.0)
    threshold = getattr(classification, "decision_threshold", None)
    try:
        threshold = float(threshold)
    except (TypeError, ValueError):
        return score
    if not 0.0 < threshold < 1.0 or abs(threshold - 0.5) < 1e-9:
        return score
    if score <= threshold:
        return round(0.5 * score / threshold, 6)
    return round(0.5 + 0.5 * (score - threshold) / (1.0 - threshold), 6)

# Capability profiles used for a best-effort family-class guess. Each entry is
# (label, required markers, supporting markers, description). A required
# marker may list alternatives separated by "|": MalSight's fallback capa uses
# its own namespaces (impact/encrypt), native capa uses the capa-rules ones,
# and both attach ATT&CK ids, so the technique id is the common currency.
# Supporting markers work the same way: each entry is one behaviour, counted
# once however many names it appears under, so a profile cannot win by
# counting the same screenshot capability as both "collection/screenshot"
# and "T1113". A profile's own required marker is never also supporting.
_FAMILY_PROFILES: tuple[tuple[str, tuple, tuple, str], ...] = (
    ("Ransomware",
     ("impact/encrypt|T1486",),
     ("impact/inhibit-recovery|T1490", "ransom"),
     "Encrypts victim data and removes recovery options."),
    ("Information stealer",
     ("collection/credential-access|collection/browser|credential-access/|T1555|T1539",),
     ("collection/clipboard|T1115", "communication/c2", "collection/screenshot|T1113"),
     "Harvests credentials and local data, then exfiltrates over a C2 channel."),
    ("Remote access trojan",
     ("communication/c2|T1219|T1095",),
     ("persistence/|T1547|T1543|T1053", "collection/screenshot|T1113",
      "collection/keylog|T1056.001", "collection/clipboard|T1115",
      "host-interaction/process/inject|T1055", "T1571"),
     "Keeps a command channel open and offers operator actions: screen, keyboard, "
     "clipboard, injection."),
    ("Loader / dropper",
     ("communication/http/client",),
     ("defense-evasion/embedded-payload", "T1105", "anti-analysis/packer",
      "host-interaction/process/inject|T1055"),
     "Retrieves or carries a second stage and executes it."),
    ("Process injector",
     ("host-interaction/process/inject|T1055",),
     ("T1055.012|T1055.003", "T1055.004", "linking/runtime-linking"),
     "Runs its payload inside another process to evade detection."),
    ("Keylogger / spyware",
     ("collection/keylog|T1056.001",),
     ("collection/screenshot|T1113", "collection/clipboard|T1115"),
     "Captures user input and screen content."),
    ("Rootkit / kernel driver",
     ("privilege-escalation/driver|T1014",),
     ("T1543.003", "T1068"),
     "Operates in kernel mode, where detection and removal are much harder."),
    ("Cryptocurrency clipper",
     ("collection/clipboard",),
     ("bitcoin", "ethereum"),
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
    classification: dict = field(default_factory=dict)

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
            "classification": self.classification,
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
    sha256: str = "",
    file_type: str = "",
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
        model_probability=model_signal(classification),
        model_source=(classification.model_source if classification else "none"),
        assessment=assessment,
        native_ratio=native_ratio,
        threat_score=result.threat_score,
    )
    # ---- 4a. corroborated behaviour --------------------------------------
    # The model scores how a file is *built*; it cannot see what the code
    # *does*. When independent tools confirm the same malicious behaviour,
    # that observation may not be vetoed by a structural score.
    behaviour = corroborated_behaviour(evidence_items)
    behaviour["trusted_publisher"] = (
        classification is not None and model_signal(classification) < 0.5
        and any(_get(i, "key") == "pe.authenticode" and _get(i, "value") == "verified"
                for i in evidence_items))
    breakdown["corroborated"] = behaviour
    verdict, confidence, rationale = _apply_corroboration(
        behaviour, verdict, confidence, rationale, result, breakdown)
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

    # ---- 5. category and family ------------------------------------------
    # The classification engine (malsight/intel/classifier.py, rules in
    # rules/classification/) decides the malware category and, separately and
    # more strictly, the family. It does not change the verdict, and it gives
    # benign files no category: capability rules match plenty of benign
    # binaries (ws2_32.dll "looks like" a rootkit by marker overlap alone).
    # classify() never raises; this guard also covers building the result.
    try:
        classified = classifier_module.classify(
            evidence_items, verdict=result.verdict, classification=classification,
            sha256=sha256, file_type=file_type)
        result.classification = classified.to_dict()
        result.malware_family = classified.display_label
        result.family_rationale = classified.reason
    except Exception as exc:  # noqa: BLE001 - a label must never fail the run
        log.exception("Malware classification failed", extra={"error": str(exc)})
        result.classification = {}
        result.malware_family = None
        result.family_rationale = "Malware classification could not be completed."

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
        model_component = model_cap * model_signal(classification)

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
        # held-out later period (EMBER 2018: ROC AUC 0.981; EMBER2024: 0.997). The heuristic evidence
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
        "Model signal {0:.2f} (0.5 is the model's own decision line) from a '{1}' model, weighted at {2:.0%} "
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
            "A model validated on a real corpus scores the file well below its own "
            "decision line (signal {0:.2f}), and the heuristic evidence is not strong "
            "enough to outweigh it; "
            "the capabilities found are listed for review.".format(model_probability)
            if model_vetoes and threat_score >= 40 else
            "Evidence is sufficient and predominantly contradictory or "
            "neutral; the weighted score does not establish malicious behaviour.")

    return verdict, round(confidence, 4), " ".join(reasons)


# --------------------------------------------------------------------------
# Corroborated behaviour
# --------------------------------------------------------------------------
# ATT&CK techniques that show intent once two independent tools confirm them.
# Deliberately absent: generic ones every program can match - obfuscation
# (T1027), dynamic loading (T1129), discovery (T1082, T1083, T1057) and
# debugger checks (T1622), which protected commercial software also does.
_INTENT_TECHNIQUES = frozenset({
    "T1056", "T1055", "T1547", "T1543", "T1053", "T1486", "T1490", "T1485", "T1489",
    "T1105", "T1497", "T1555", "T1003", "T1539", "T1552", "T1113", "T1115", "T1219",
    "T1562", "T1620", "T1071", "T1571", "T1573",
})
# Of those, behaviour with direct harm - destroying or holding data, stealing
# credentials or keystrokes, running inside other processes.
_HIGH_IMPACT_TECHNIQUES = frozenset({
    "T1486", "T1490", "T1485", "T1055", "T1056", "T1555", "T1003", "T1539",
})
# Findings that are observations in their own right, needing no second tool:
# FLOSS recovering a URL or command that exists only in hidden form, and the
# document behaviours oletools reads straight from the file's structure.
_SELF_EVIDENT_KEYS = frozenset({
    "strings.concealed_indicator",
    "office.autoexec_execute",       # MacroRaptor: auto-run AND write/execute
    "office.remote_template",        # template fetched from a remote host
    "office.vba_stomping",           # p-code and visible source disagree
    "office.embedded_executable",    # an .exe/script packaged in the document
    "office.dde_command",            # a DDE field that runs a command
    "office.rtf_exploit",            # an OLE class with a known parser exploit
    "pdf.launch",                    # a PDF action that starts a program
    "pdf.embedded_executable",       # an .exe/script attached to the PDF
    "pdf.name_obfuscation",          # hex-escaped PDF names (/J#61vaScript)
    "script.defence_tamper",         # turns off or weakens security software
    "script.reflective_load",        # loads code straight into memory
    "script.credential_access",      # reads stored credentials
    "script.embedded_program",       # a Windows program inside the encoded text
    "script.mass_encryption",        # encrypts files in bulk
    "script.keylog",
    "script.exfiltration",
    "script.encoded_source",         # Microsoft Script Encoder: unreadable on purpose
})
# Combinations decisive enough for a malicious verdict on their own. These
# are the standard maldoc criteria: an auto-run macro that executes and also
# reaches the network or hides its strings, or a DDE field that runs a command.
_DECISIVE_COMBINATIONS = (
    # Observed in a live detonation (simulated events carry no weight, so they
    # never reach this test): the running sample encrypted the seeded files -
    # headers destroyed, the ransomware engine's weighted score over its alert
    # threshold - or destroyed decoys no legitimate program touches.
    (frozenset({"dynamic.ransomwarebehaviour"}),
     "ransomware behaviour observed in the sandbox: the running sample encrypted files "
     "(their headers destroyed) in the analysis VM"),
    (frozenset({"dynamic.decoyfiletouched"}),
     "decoy files, which no legitimate program touches, destroyed by the running sample "
     "in the analysis VM"),
    (frozenset({"office.autoexec_execute", "office.network"}),
     "an auto-run macro that executes code and reaches the network"),
    (frozenset({"office.autoexec_execute", "office.obfuscation"}),
     "an auto-run macro that executes code and hides its strings"),
    (frozenset({"office.dde_command"}),
     "a DDE field that launches a command interpreter"),
    (frozenset({"office.rtf_exploit"}),
     "an embedded object that exploits a known Office parser vulnerability"),
    (frozenset({"pdf.js_exploit"}),
     "JavaScript that calls a PDF reader API with a public exploit"),
    (frozenset({"pdf.heap_spray"}),
     "JavaScript that heap-sprays memory, the set-up step of a reader exploit"),
    (frozenset({"pdf.launch_command"}),
     "a launch action that runs a command interpreter"),
    (frozenset({"pdf.autoaction", "pdf.js_obfuscation"}),
     "obfuscated JavaScript that runs automatically when the PDF opens"),
    (frozenset({"script.scan_bypass"}),
     "code that switches off Windows' antimalware scanning of scripts"),
    (frozenset({"script.recovery_tamper"}),
     "commands that destroy backups or recovery options"),
    (frozenset({"script.remote_shell"}),
     "a command shell connected to a remote host"),
    (frozenset({"script.download_execute", "script.obfuscation"}),
     "a concealed downloader that runs what it fetches"),
    (frozenset({"script.download_execute", "script.hidden_window"}),
     "a downloader that runs what it fetches in a hidden window"),
    (frozenset({"script.download_execute", "script.defence_tamper"}),
     "a downloader that weakens security software first"),
    (frozenset({"script.reflective_load", "script.obfuscation"}),
     "concealed code loaded straight into memory"),
    (frozenset({"script.embedded_program", "script.reflective_load"}),
     "a hidden Windows program loaded straight into memory"),
    (frozenset({"script.embedded_program", "script.obfuscation"}),
     "a hidden Windows program carried inside the script"),
    (frozenset({"script.mass_encryption", "script.exfiltration"}),
     "bulk file encryption together with data exfiltration"),
    # Emerging (2025-26). An AI shell assistant also runs model-written
    # commands, so that alone is only suspicious; hiding the prompts or
    # sending data out is what LAMEHUG / PROMPTSTEAL does and an assistant
    # does not.
    (frozenset({"script.llm_runtime", "script.execute", "script.obfuscation"}),
     "commands written by an AI model from hidden prompts, then run (LLM-enabled malware)"),
    (frozenset({"script.llm_runtime", "script.exfiltration"}),
     "an AI model asked for commands, with the results sent out (LLM-enabled malware)"),
    (frozenset({"script.clickfix"}),
     "a ClickFix lure that makes the user paste and run a command"),
)
# Document and script findings that make a file suspicious - worth an analyst's look -
# though not proof of malice: legitimate templates do carry AutoOpen macros.
# These follow oleid's risk ratings and common maldoc triage practice.
_SUSPICIOUS_COMBINATIONS = (
    (frozenset({"office.autoexec", "office.vba_macros"}),
     "a VBA macro that runs automatically (on open, close or a click)"),
    (frozenset({"office.xlm_macros"}),
     "Excel 4.0 (XLM) macros, which modern legitimate workbooks almost never use"),
    (frozenset({"office.macro_execute"}),
     "a macro that can launch programs or commands"),
    (frozenset({"office.network"}),
     "a macro that downloads or connects to the network"),
    (frozenset({"office.external_object"}),
     "an object whose content is fetched from an external location on open"),
    (frozenset({"pdf.autoaction"}),
     "an action that runs automatically when the PDF opens"),
    (frozenset({"pdf.js_obfuscation"}),
     "JavaScript that decodes or evaluates hidden code"),
    (frozenset({"pdf.export_launch"}),
     "JavaScript that extracts an attachment and opens it"),
    (frozenset({"script.download_execute"}),
     "a script that runs what it downloads"),
    (frozenset({"script.encoded_command"}),
     "an encoded PowerShell command"),
    (frozenset({"script.obfuscation", "script.execute"}),
     "a script that hides its text and runs it"),
    (frozenset({"script.persistence", "script.hidden_window"}),
     "a hidden program that starts again after a restart"),
    (frozenset({"script.persistence", "script.download"}),
     "a downloader that starts again after a restart"),
    (frozenset({"script.scheduled_task", "script.hidden_window"}),
     "a hidden scheduled task"),
    (frozenset({"pdf.flash"}),
     "embedded Flash, which inside a PDF is almost only an exploit vector"),
    (frozenset({"dynamic.llmreplyexecuted"}),
     "a program that ran an AI model's reply as a command in the analysis VM"),
    (frozenset({"llm.asks_for_code"}),
     "prompts asking an AI service for code or commands"),
    (frozenset({"script.llm_runtime"}),
     "a script that asks an AI language model to write commands or code for it"),
)
# Tools that read the same data count once: LIEF and pefile both parse the
# PE headers and import table.
_SOURCE_FAMILY = {"lief": "pe-structure", "pefile": "pe-structure"}
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}


def corroborated_behaviour(evidence_items: list) -> dict:
    """Malicious-intent behaviour that independent tools agree on.

    A technique counts when at least two independent tools report it with
    weight, at medium severity or above, and at least one of them at high or
    above. Sub-techniques are pooled under their parent (T1055.002 and T1055
    are the same behaviour seen at different precision).
    """
    techniques: dict[str, dict] = {}
    self_evident: list[str] = []
    present: set[str] = set()
    for item in evidence_items:
        if _get(item, "direction") != "supporting" or \
                float(_get(item, "weight", 0.0) or 0.0) <= 0.0:
            continue
        severity = _SEVERITY_RANK.get(_get(item, "severity", "informational"), 0)
        key = str(_get(item, "key", "")).removeprefix("payload.")
        present.add(key)
        if key in _SELF_EVIDENT_KEYS and severity >= 3:
            self_evident.append(key)
        technique = str(_get(item, "attack_technique") or "").split(".")[0]
        if severity < 2 or technique not in _INTENT_TECHNIQUES:
            continue
        tool = str(_get(item, "source_tool", "") or "")
        entry = techniques.setdefault(technique, {"sources": set(), "top": 0, "observed": False})
        entry["observed"] |= _get(item, "source_component") == "dynamic"
        entry["sources"].add(_SOURCE_FAMILY.get(tool, tool))
        entry["top"] = max(entry["top"], severity)

    confirmed = {technique: sorted(entry["sources"])
                 for technique, entry in sorted(techniques.items())
                 if len(entry["sources"]) >= 2 and entry["top"] >= 3}
    return {
        "techniques": confirmed,
        # Was any of it seen happening in the VM, or only read from the file?
        "observed": any(entry["observed"] for t, entry in techniques.items() if t in confirmed),
        "high_impact": sorted(t for t in confirmed if t in _HIGH_IMPACT_TECHNIQUES),
        "self_evident": sorted(set(self_evident)),
        "decisive": [label for keys, label in _DECISIVE_COMBINATIONS if keys <= present],
        "suspicious": [label for keys, label in _SUSPICIOUS_COMBINATIONS if keys <= present],
        # The document is encrypted with a password MalSight does not have, so
        # its contents were never inspected.
        "uninspected": _uninspected_reason(evidence_items),
    }


def _uninspected_reason(evidence_items: list) -> str:
    """Why a document's contents were never read, or "" when they were."""
    for item in evidence_items:
        key, value = _get(item, "key"), _get(item, "value")
        if key in ("office.encrypted", "pdf.encrypted") and value == "unknown password":
            return ("The document is encrypted with a password MalSight does not know, so "
                    "its macros, scripts and objects could not be read. Supply the password "
                    "(or open it in an isolated VM) to analyse it.")
        if key == "pdf.malformed":
            return ("The PDF is too damaged to parse; only a keyword scan of its bytes was "
                    "possible, so its objects and scripts were never read.")
    return ""


def _apply_corroboration(behaviour: dict, verdict: str, confidence: float,
                         rationale: str, result: CorrelationResult,
                         breakdown: dict) -> tuple:
    """Raise the verdict to what corroborated behaviour establishes.

    * Any confirmed intent behaviour, or a concealed indicator, makes a file at
      least suspicious - whatever the model says about its structure.
    * Two or more confirmed behaviours including one with direct harm
      (ransom-style encryption, injection, keylogging, credential theft) make
      it malicious.

    The threat score is raised to the floor of the new band, and the
    breakdown records that it was, so the number and the verdict agree.
    """
    confirmed = behaviour["techniques"]
    # Say plainly when a rule overrules the weighted score, so the reasoning
    # reads as two steps rather than as a contradiction.
    overruled = " On the weighted score alone the verdict would be {0}.".format(verdict)
    described = ", ".join("{0} ({1})".format(t, " + ".join(s)) for t, s in confirmed.items())

    if verdict != Verdict.MALICIOUS and behaviour.get("decisive"):
        floor, verdict, confidence = 55.0, Verdict.MALICIOUS, max(confidence, 0.8)
        rationale += overruled + (" However, the file contains {0}. That combination is decisive on its own, "
                      "so the verdict is malicious.").format(
                          "; and ".join(behaviour["decisive"]))
    elif verdict != Verdict.MALICIOUS and len(confirmed) >= 2 \
            and behaviour["high_impact"] and behaviour.get("trusted_publisher") \
            and not behaviour.get("observed"):
        # Administration and security tools can do what malware does: Sysmon
        # was called malicious (audit F-08). What the code is able to do, in an
        # unchanged file from a verified publisher that the model also calls
        # benign, deserves a look but does not prove intent. Behaviour seen in
        # the VM still does.
        floor, verdict, confidence = 40.0, Verdict.SUSPICIOUS, max(confidence, 0.6)
        rationale += overruled + (" Independent tools agree on {0}, so it is at least suspicious. It is not called "
                      "malicious, because the file is unchanged since a verified publisher signed it, "
                      "the model scores it as benign, and none of this was seen happening.").format(
                          described)
    elif verdict != Verdict.MALICIOUS and len(confirmed) >= 2 and behaviour["high_impact"]:
        floor, verdict, confidence = 55.0, Verdict.MALICIOUS, max(confidence, 0.75)
        rationale += overruled + (" However, independent tools agree on {0} malicious behaviours, including "
                      "{1}: {2}. Confirmed behaviour of this kind is decisive on its "
                      "own, so the verdict is malicious whatever the structural model "
                      "estimated.").format(len(confirmed), ", ".join(behaviour["high_impact"]),
                                           described)
    elif verdict in (Verdict.BENIGN, Verdict.UNKNOWN) and \
            (confirmed or behaviour["self_evident"]):
        floor, verdict, confidence = 40.0, Verdict.SUSPICIOUS, max(confidence, 0.6)
        rationale += overruled + (" Raised to suspicious: {0}. The structural model cannot see what "
                      "the code does, so it does not overrule behaviour that tools "
                      "observed.").format(
            "independent tools agree on " + described if confirmed else
            "the file shows behaviour that is evidence on its own ({0})".format(
                ", ".join(behaviour["self_evident"])))
    elif verdict in (Verdict.BENIGN, Verdict.UNKNOWN) and behaviour.get("suspicious"):
        floor, verdict, confidence = 40.0, Verdict.SUSPICIOUS, max(confidence, 0.6)
        rationale += overruled + (" Raised to suspicious: the file contains {0}. That is active "
                      "content an analyst should review before the file is trusted, "
                      "though legitimate files occasionally carry it too.").format(
                          "; and ".join(behaviour["suspicious"]))
    elif verdict == Verdict.BENIGN and behaviour.get("uninspected"):
        verdict, confidence = Verdict.UNKNOWN, 0.3
        rationale += (" " + behaviour["uninspected"] + " The absence of findings is "
                      "therefore not a clean result.")
        return verdict, confidence, rationale
    else:
        return verdict, confidence, rationale

    if result.threat_score < floor:
        breakdown["corroboration_floor"] = {"before": result.threat_score, "after": floor}
        result.threat_score = floor
        result.severity = severity_for(floor)
    return verdict, round(confidence, 4), rationale


# --------------------------------------------------------------------------
def infer_family(evidence_items: list, result: CorrelationResult) -> tuple:
    """Best-effort family class (version 1, kept for comparison and tests).

    Superseded in ``correlate`` by ``malsight.intel.classifier``, which keeps
    category and family apart and scores them; this function is no longer on
    the analysis path."""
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

    # Community rules (YARA-Forge) carry no family field, but a malware rule's
    # name says what class it detects: DITEKSHEN_MALWARE_Win_Umbralstealer is
    # an information stealer. That is more specific than a capability guess,
    # which called Umbral a "Remote access trojan" because it sends data out.
    named = _class_from_community_rule(evidence_items)
    if named:
        return named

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

    # A TCP client is ordinary context and carries no weight, so on its own it
    # is not counted above. Together with a public IPv4 address written into
    # the binary it is a fixed command channel (ATT&CK T1095), and that does
    # decide what kind of tool the sample is.
    if _has_tcp_client(evidence_items) and any(
            indicator.ioc_type == "ipv4" and _is_public_ip(indicator.value)
            for indicator in result.indicators):
        markers.add("T1095")

    marker_blob = " ".join(markers)

    best = None
    for label, required, supporting, description in _FAMILY_PROFILES:
        if not all(any(alt in marker_blob or any(alt in m for m in markers)
                       for alt in req.split("|"))
                   for req in required):
            continue
        hits = sum(1 for s in supporting
                   if any(alt in marker_blob for alt in s.split("|")))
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


#: Class words in a community malware rule's name, checked against each "_"
#: separated part of the name (a part may end with the word, as in
#: "umbralstealer"). Only rules whose name marks them as malware rules count.
_RULE_NAME_CLASSES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Ransomware", ("ransomware", "ransom")),
    ("Information stealer", ("infostealer", "stealer", "grabber")),
    ("Keylogger / spyware", ("keylogger",)),
    ("Cryptocurrency clipper", ("clipper",)),
    ("Remote access trojan", ("rat",)),
    ("Loader / dropper", ("loader", "dropper", "downloader")),
)


#: Name parts that say where a rule applies, not which family it detects.
_RULE_NAME_NOISE = frozenset({
    "win", "windows", "pwsh", "ps1", "vbs", "js", "msil", "net", "multi", "unk",
    "unknown", "generic", "family", "malware", "the", "a", "an",
})
_CLASS_WORDS = frozenset(w for _l, words in _RULE_NAME_CLASSES for w in words) | {
    "trojan", "backdoor", "worm", "virus", "malware"}
_DETECTS_RE = re.compile(r"^\s*Detects\s+([A-Za-z][A-Za-z0-9.\-]{2,40})")


def _rule_class(words: list) -> str | None:
    """Class named by any of ``words`` (original case kept for "RAT")."""
    for label, class_words in _RULE_NAME_CLASSES:
        for word in words:
            low = word.lower()
            # "rat" only as a whole word, or as an upper-case suffix after a
            # lower-case letter ("ArrowRAT", "VenomRAT"): "generator" is no RAT.
            if any(low == w or (len(w) > 3 and low.endswith(w)) for w in class_words):
                return label
            if label == "Remote access trojan" and re.search(r"[a-z]RAT$", word):
                return label
    return None


def _strip_class_suffix(word: str) -> str:
    low = word.lower()
    for _label, class_words in _RULE_NAME_CLASSES:
        for w in class_words:
            if len(w) > 3 and low.endswith(w) and len(low) - len(w) >= 3:
                return word[: len(word) - len(w)]
    return word


def _family_from_rule(name_parts: list, described: str) -> str | None:
    """Family name from the rule's description ("Detects Akira Ransomware")
    or, failing that, from a rule name with exactly one family part."""
    match = _DETECTS_RE.match(described or "")
    if match:
        word = match.group(1).rstrip(".")
        if word.lower() not in _RULE_NAME_NOISE | _CLASS_WORDS:
            return word
    # A part that is only a class word ("ransomware", "infostealer") names no
    # family; "umbralstealer" does, once the class suffix is taken off.
    candidates = [p for p in name_parts
                  if p not in _RULE_NAME_NOISE and p not in _CLASS_WORDS]
    if len(candidates) == 1 and len(candidates[0]) >= 3:
        word = _strip_class_suffix(candidates[0])
        return word[:1].upper() + word[1:]
    return None


def _class_from_community_rule(evidence_items: list) -> tuple | None:
    for item in evidence_items:
        context = _get(item, "context", {}) or {}
        if not isinstance(context, dict) or _get(item, "category") != "signature":
            continue
        if not str(context.get("namespace", "")).startswith("community"):
            continue
        if _get(item, "direction") != "supporting" or \
                float(_get(item, "weight", 0.0) or 0.0) <= 0.0:
            continue
        rule = str(context.get("rule", ""))
        parts = [p for p in rule.lower().split("_") if p]
        if "malware" not in parts:
            continue
        name_parts = parts[parts.index("malware") + 1:]
        # The evidence text starts with the rule's own description, e.g.
        # "Detects Akira Ransomware Windows. Matched 11 string pattern(s)."
        described = str(_get(item, "description", "") or "").split(" Matched ")[0]
        label = _rule_class(name_parts) or _rule_class(re.findall(r"[A-Za-z]+", described))
        if not label:
            continue
        family = _family_from_rule(name_parts, described)
        shown = "{0} ({1})".format(family, label) if family else label
        quoted = " (\"{0}\")".format(described.rstrip(".")) if described else ""
        return shown, (
            "Named by the community YARA rule '{0}'{1}, a rule written for one "
            "malware family{2}, which marks it as '{3}'. A rule for a named family "
            "is more specific than a capability profile."
        ).format(rule, quoted,
                 " ({0})".format(family) if family else "", label)
    return None


_TCP_CLIENT_NAMESPACES = ("communication/tcp/client", "communication/socket/tcp",
                          "communication/c2/socket")


def _has_tcp_client(evidence_items: list) -> bool:
    """capa found code that connects out over TCP (native or fallback rules)."""
    for item in evidence_items:
        context = _get(item, "context", {}) or {}
        namespace = str(context.get("namespace", "")) if isinstance(context, dict) else ""
        if namespace.startswith(_TCP_CLIENT_NAMESPACES):
            return True
    return False


def _is_public_ip(value: str) -> bool:
    import ipaddress

    try:
        return ipaddress.ip_address(str(value).strip()).is_global
    except ValueError:
        return False


def _get(item, attribute: str, default=None):
    if isinstance(item, dict):
        return item.get(attribute, default)
    return getattr(item, attribute, default)
