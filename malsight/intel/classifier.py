"""Evidence-based malware classification: category and family, kept apart.

The verdict (malicious / suspicious / benign / unknown) is decided by the
correlation engine and is not changed here. This module answers the next
two questions about a file already judged a threat:

* **Category** - what kind of malware is it? Decided by the rules in
  ``rules/classification/categories.yaml`` over the indicators in
  ``indicators.yaml``. Each indicator is one underlying behaviour and counts
  once, at the most reliable source that reported it, so the same strings
  seen by YARA and capa are not two confirmations.
* **Family** - which malware is it? Decided only from family-specific
  evidence: a signature written for one family (community YARA rules,
  registered in ``taxonomy.yaml``) or a verified threat-intelligence record.
  Capabilities never name a family: credential theft says "information
  stealer", not "RedLine". When the family evidence is thin or conflicting
  the family is reported as Unknown and the candidates are listed.

Source reliability (factor applied to an indicator's weight):
    observed in the VM 1.0 > signature (YARA) 0.9 > capability (capa) 0.8
    > threat intel 0.7 > file structure / strings 0.6.
Projected dynamic events (the no-execution backend) count 0: they are
predictions, never observations, and are listed separately.
"""
from __future__ import annotations

import csv
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml

from malsight.config import settings
from malsight.core.logging_conf import get_logger

log = get_logger("malsight.intel.classifier")

ENGINE_VERSION = "1.0"

LAYER_FACTOR = {"observed": 1.0, "signature": 0.9, "capability": 0.8,
                "intel": 0.7, "structure": 0.6, "projected": 0.0}
LAYER_LABEL = {"observed": "Behaviour observed in the VM", "signature": "YARA signatures",
               "capability": "capa capabilities", "intel": "Threat intelligence",
               "structure": "Static structure and strings", "projected": "Projected (not run)"}

BANDS = ("insufficient_evidence", "low", "moderate", "high")
HIGH_SCORE, MODERATE_SCORE, HIGH_LAYERS = 6.0, 3.0, 2
FAMILY_SIGNATURE_WEIGHT = 4.0

_CLASS_TO_CATEGORY = {
    "Ransomware": "ransomware", "Information stealer": "information_stealer",
    "Remote access trojan": "rat", "Keylogger / spyware": "keylogger",
    "Loader / dropper": "loader", "Cryptocurrency clipper": "information_stealer",
}


# ==========================================================================
# rule loading
# ==========================================================================
@dataclass(frozen=True)
class RuleSet:
    categories: dict
    families: list
    non_family_markers: frozenset
    indicators: dict
    contradictions: dict
    rules: list
    intel: dict


def rules_dir() -> Path:
    return settings.RULES_DIR / "classification"


@lru_cache(maxsize=4)
def load_rules(directory: str | None = None) -> RuleSet:
    base = Path(directory) if directory else rules_dir()
    taxonomy = yaml.safe_load((base / "taxonomy.yaml").read_text(encoding="utf-8"))
    indicators = yaml.safe_load((base / "indicators.yaml").read_text(encoding="utf-8"))
    categories = yaml.safe_load((base / "categories.yaml").read_text(encoding="utf-8"))
    intel: dict = {}
    intel_path = base / "intel_hashes.tsv"
    if intel_path.exists():
        with intel_path.open(encoding="utf-8") as handle:
            for row in csv.reader((ln for ln in handle if ln.strip() and not ln.startswith("#")),
                                  delimiter="\t"):
                if len(row) >= 3:
                    intel[row[0].strip().lower()] = {"family": row[1].strip(),
                                                     "source": row[2].strip()}
    ruleset = RuleSet(
        categories=taxonomy["categories"],
        families=taxonomy["families"],
        non_family_markers=frozenset(taxonomy.get("non_family_markers", [])),
        indicators=indicators["indicators"],
        contradictions=indicators.get("contradictions", {}),
        rules=categories["rules"],
        intel=intel,
    )
    _validate(ruleset)
    return ruleset


def _validate(rs: RuleSet) -> None:
    """Fail loudly on a broken rule file: a typo must not silently disable a rule."""
    known = set(rs.indicators) | set(rs.contradictions) | {"family_signature"}
    ids = set()
    for rule in rs.rules:
        if rule["id"] in ids:
            raise ValueError("duplicate classification rule id " + rule["id"])
        ids.add(rule["id"])
        if rule["category"] not in rs.categories:
            raise ValueError("{0}: unknown category {1}".format(rule["id"], rule["category"]))
        names = [n for group in rule["require"] for n in group]
        names += rule.get("support", []) + rule.get("contradict", [])
        unknown = sorted(set(names) - known)
        if unknown:
            raise ValueError("{0}: unknown indicators {1}".format(rule["id"], unknown))
    for family in rs.families:
        if family["category"] not in rs.categories:
            raise ValueError("family {0}: unknown category".format(family["id"]))


# ==========================================================================
# evidence access
# ==========================================================================
def _get(item, attribute: str, default=None):
    if isinstance(item, dict):
        return item.get(attribute, default)
    return getattr(item, attribute, default)


def _context(item) -> dict:
    context = _get(item, "context", {}) or {}
    return context if isinstance(context, dict) else {}


def _counts(item) -> bool:
    """Only evidence that counted toward the verdict may classify."""
    return (_get(item, "direction") == "supporting"
            and float(_get(item, "weight", 0.0) or 0.0) > 0.0)


def layer_of(item) -> str:
    component = str(_get(item, "source_component", "static") or "static")
    if component == "dynamic-simulated":
        return "projected"
    if component == "dynamic":
        return "observed"
    tool = str(_get(item, "source_tool", "") or "")
    if tool == "yara":
        return "signature"
    if tool == "capa":
        return "capability"
    if tool in ("reputation", "similarity", "intel"):
        return "intel"
    return "structure"


def _attack_matches(technique: str | None, wanted: list) -> bool:
    if not technique:
        return False
    return any(technique == w or technique.startswith(w + ".") for w in wanted)


def matches(item, spec: dict) -> bool:
    """Does one evidence item match one indicator's ``match`` block?"""
    cond = spec.get("match", {})
    context = _context(item)
    namespace = str(context.get("namespace", "") or "")
    key = str(_get(item, "key", "") or "")
    value = str(_get(item, "value", "") or "")
    hit = False
    if cond.get("capa") and namespace and _get(item, "source_tool") != "yara":
        hit = any(namespace == p.rstrip("/") or namespace.startswith(p.rstrip("/") + "/")
                  or (p.endswith("/") and namespace.startswith(p)) for p in cond["capa"])
    if not hit and cond.get("yara") and _get(item, "source_tool") == "yara":
        rule = str(context.get("rule", "") or key.replace("yara.", "", 1))
        hit = any(re.search(p, rule) for p in cond["yara"])
    if not hit and cond.get("key"):
        hit = any(re.search(p, key) for p in cond["key"])
    if not hit and cond.get("attack"):
        hit = _attack_matches(_get(item, "attack_technique"), cond["attack"])
    if not hit and cond.get("category"):
        hit = str(_get(item, "category", "")) in cond["category"]
    if not hit and cond.get("value"):
        hit = any(re.search(p, value) for p in cond["value"])
    if hit and cond.get("require_value"):
        hit = any(re.search(p, value) for p in cond["require_value"])
    return hit


def _evidence_ref(item) -> str:
    return str(_get(item, "evidence_id", "") or _get(item, "key", ""))


# ==========================================================================
# family attribution
# ==========================================================================
@dataclass
class FamilyCandidate:
    family_id: str
    name: str
    category: str | None
    registered: bool
    how: str                                 # registry | description | rule-name | intel
    rules: list = field(default_factory=list)
    sources: set = field(default_factory=set)   # independent rule authors
    intel: list = field(default_factory=list)
    items: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"family": self.name, "family_id": self.family_id,
                "category": self.category, "registered": self.registered,
                "matched_by": self.how, "rules": sorted(self.rules),
                "independent_sources": sorted(self.sources),
                "threat_intel": self.intel}


_DETECTS = re.compile(r"^\s*Detects\s+([A-Za-z][A-Za-z0-9.\-]{2,40})")


def _alias_family(tokens: list, rs: RuleSet) -> dict | None:
    best, best_len = None, 0
    for family in rs.families:
        for alias in family["aliases"]:
            alias = alias.lower()
            for token in tokens:
                if token == alias or (len(alias) >= 4 and token.startswith(alias)):
                    if len(alias) > best_len:
                        best, best_len = family, len(alias)
    return best


def _signature_family(item, rs: RuleSet) -> tuple | None:
    """(family dict or None, name, category, how) for a family-specific rule."""
    if _get(item, "category") != "signature" or _get(item, "source_tool") != "yara":
        return None
    context = _context(item)
    rule = str(context.get("rule", "") or "")
    namespace = str(context.get("namespace", "") or "")
    tokens = [t for t in rule.lower().split("_") if t]
    if not tokens or any(t in rs.non_family_markers for t in tokens):
        return None
    tags = {str(t).lower() for t in (context.get("tags") or [])}
    if tags & {"packer", "protector"}:
        return None
    described = str(_get(item, "description", "") or "").split(" Matched ")[0]
    detects = _DETECTS.match(described)

    family = None
    if namespace.startswith("community"):
        family = _alias_family(tokens[1:], rs)
        if family is None and detects:
            family = _alias_family([detects.group(1).lower()], rs)
    declared = context.get("family")
    if family is None and declared and declared not in ("unknown", "Unknown packer/crypter"):
        family = _alias_family([str(declared).lower().replace(" ", "")], rs)
        if family is None:
            return None, str(declared), None, "rule-name"
    if family is not None:
        return family, family["name"], family["category"], "registry"
    if not namespace.startswith("community") or "malware" not in tokens:
        return None
    # An unregistered family: name and class from the rule's own words.
    from malsight.intel.correlation import _family_from_rule, _rule_class
    name_parts = tokens[tokens.index("malware") + 1:]
    label = _rule_class(name_parts) or _rule_class(re.findall(r"[A-Za-z]+", described))
    name = _family_from_rule(name_parts, described)
    if not name:
        return None
    return None, name, _CLASS_TO_CATEGORY.get(label or ""), (
        "description" if detects else "rule-name")


def family_candidates(evidence_items: list, rs: RuleSet, sha256: str = "") -> list:
    found: dict[str, FamilyCandidate] = {}
    for item in evidence_items:
        if not _counts(item):
            continue
        hit = _signature_family(item, rs)
        if not hit:
            continue
        family, name, category, how = hit
        family_id = family["id"] if family else re.sub(r"[^a-z0-9]", "", name.lower())
        cand = found.setdefault(family_id, FamilyCandidate(
            family_id, name, category, family is not None, how))
        rule = str(_context(item).get("rule", ""))
        cand.rules.append(rule)
        cand.sources.add(rule.split("_")[0].lower() if "_" in rule else "malsight")
        cand.items.append(item)
    record = rs.intel.get((sha256 or "").lower())
    if record:
        family = _alias_family([record["family"].lower().replace(" ", "")], rs)
        family_id = family["id"] if family else record["family"].lower()
        cand = found.setdefault(family_id, FamilyCandidate(
            family_id, family["name"] if family else record["family"],
            family["category"] if family else None, family is not None, "intel"))
        cand.intel.append(record["source"])
    return sorted(found.values(),
                  key=lambda c: (len(c.sources) + (1 if c.sources and c.intel else 0),
                                 c.registered, len(c.rules)), reverse=True)


def decide_family(candidates: list) -> tuple:
    """(candidate or None, band, explanation) under the family policy."""
    if not candidates:
        return None, "insufficient_evidence", "No family-specific signature matched."
    top = candidates[0]
    strength = len(top.sources) + (1 if top.sources and top.intel else 0)
    if not top.sources:
        return None, "low", ("Only a threat-intelligence label names '{0}'; a label alone "
                             "does not establish a family.").format(top.name)
    rivals = [c for c in candidates[1:] if c.sources]
    rival_strength = max((len(c.sources) for c in rivals), default=0)
    if rival_strength >= strength:
        return None, "low", ("Family signatures disagree ({0}) with equal support; "
                             "no family is reported.").format(
            ", ".join(c.name for c in [top] + rivals))
    if strength >= 2:
        band = "high"
    elif top.registered or top.how == "description":
        band = "moderate"
    else:
        band = "low"
    note = ""
    if rivals:
        band = BANDS[max(1, BANDS.index(band) - 1)]
        note = " A weaker rule also matched {0}, so confidence is lowered.".format(
            ", ".join(c.name for c in rivals))
    sources = len(top.sources)
    why = ("{0} family-specific rule(s) from {1} independent source(s) name {2}{3}.{4}").format(
        len(top.rules), sources, top.name,
        " and threat intelligence agrees" if top.intel else "", note)
    return (top if band in ("moderate", "high") else None), band, why


# ==========================================================================
# category rules
# ==========================================================================
@dataclass
class RuleOutcome:
    rule: dict
    band: str
    score: float = 0.0
    contra: float = 0.0
    layers: set = field(default_factory=set)
    matched: dict = field(default_factory=dict)   # indicator -> (layer, items)
    contradicted: dict = field(default_factory=dict)

    @property
    def net(self) -> float:
        return round(self.score - self.contra, 2)

    def to_dict(self) -> dict:
        return {"id": self.rule["id"], "version": self.rule.get("version", 1),
                "name": self.rule["name"], "category": self.rule["category"],
                "confidence": self.band, "score": round(self.score, 2),
                "contradiction": round(self.contra, 2), "net": self.net,
                "layers": sorted(self.layers),
                "indicators": sorted(self.matched)}


def _band(net: float, layers: int) -> str:
    if net >= HIGH_SCORE and layers >= HIGH_LAYERS:
        return "high"
    if net >= MODERATE_SCORE:
        return "moderate"
    return "low" if net > 0 else "insufficient_evidence"


def evaluate_rule(rule: dict, usable: list, all_items: list, rs: RuleSet,
                  family_items: dict) -> RuleOutcome:
    wanted = list(dict.fromkeys([n for g in rule["require"] for n in g]
                                + rule.get("support", [])))
    # Greedy, strongest indicator first: an evidence item backs one indicator only.
    order = sorted(wanted, key=lambda n: -(FAMILY_SIGNATURE_WEIGHT if n == "family_signature"
                                          else rs.indicators[n]["weight"]))
    used: set = set()
    outcome = RuleOutcome(rule, "insufficient_evidence")
    for name in order:
        if name == "family_signature":
            items = [i for i in family_items.get(rule["category"], []) if id(i) not in used]
            weight = FAMILY_SIGNATURE_WEIGHT
            observed_only = False
        else:
            spec = rs.indicators[name]
            weight = float(spec["weight"])
            observed_only = bool(spec.get("observed"))
            items = [i for i in usable if id(i) not in used and matches(i, spec)]
        if observed_only:
            items = [i for i in items if layer_of(i) == "observed"]
        if not items:
            continue
        best = max(items, key=lambda i: LAYER_FACTOR[layer_of(i)])
        layer = layer_of(best)
        outcome.matched[name] = (layer, items)
        outcome.score += weight * LAYER_FACTOR[layer]
        outcome.layers.add(layer)
        used.update(id(i) for i in items)

    for group in rule["require"]:
        if not any(n in outcome.matched for n in group):
            outcome.band = "insufficient_evidence"
            return outcome
    if rule.get("min_distinct"):
        required = {n for g in rule["require"] for n in g}
        if len(required & set(outcome.matched)) < int(rule["min_distinct"]):
            outcome.band = "insufficient_evidence"
            return outcome

    checks = dict(rs.contradictions)
    for name in rule.get("contradict", []):
        checks[name] = rs.contradictions.get(name) or rs.indicators[name]
    for name, spec in checks.items():
        hits = [i for i in all_items if matches(i, spec)]
        if hits and name not in outcome.matched:
            outcome.contradicted[name] = hits
            outcome.contra += float(spec["weight"])
    outcome.band = _band(outcome.net, len(outcome.layers))
    return outcome


# ==========================================================================
# result
# ==========================================================================
@dataclass
class ClassificationResult:
    verdict: str
    status: str     # classified | unknown_malware | unclassified (suspicious) | not_classified
    category_id: str | None = None
    category: str | None = None
    category_confidence: str = "insufficient_evidence"
    category_score: float = 0.0
    family_id: str | None = None
    family: str = "Unknown"
    family_confidence: str = "insufficient_evidence"
    family_reason: str = ""
    methods: list = field(default_factory=list)
    supporting: list = field(default_factory=list)
    contradictory: list = field(default_factory=list)
    attack: list = field(default_factory=list)
    matched_rules: list = field(default_factory=list)
    secondary: list = field(default_factory=list)
    candidates: list = field(default_factory=list)
    not_counted: list = field(default_factory=list)
    ml: dict = field(default_factory=dict)
    reason: str = ""
    sha256: str = ""
    file_type: str = ""

    @property
    def display_label(self) -> str | None:
        if self.status in ("not_classified", "unclassified"):
            return None
        if self.family_id or (self.family and self.family != "Unknown"):
            return "{0} ({1})".format(self.family, self.category)[:96]
        return self.category

    def to_dict(self) -> dict:
        return {
            "engine_version": ENGINE_VERSION,
            "sample_sha256": self.sha256, "file_type": self.file_type,
            "verdict": self.verdict, "status": self.status,
            "malware_category": self.category, "category_id": self.category_id,
            "category_confidence": self.category_confidence,
            "category_score": round(self.category_score, 2),
            "malware_family": self.family, "family_id": self.family_id,
            "family_confidence": self.family_confidence,
            "family_reason": self.family_reason,
            "display_label": self.display_label,
            "classification_method": self.methods,
            "supporting_evidence": self.supporting,
            "contradictory_evidence": self.contradictory,
            "mitre_attack": self.attack,
            "matched_rules": self.matched_rules,
            "secondary_categories": self.secondary,
            "family_candidates": self.candidates,
            "not_counted": self.not_counted,
            "machine_learning": self.ml,
            "classification_reason": self.reason,
        }


def _ml_summary(classification) -> dict:
    if classification is None:
        return {"applicable": False,
                "note": "No model prediction (the model covers Windows PE files only)."}
    return {"applicable": True,
            "model": getattr(classification, "model_name", ""),
            "source": getattr(classification, "model_source", ""),
            "probability_malicious": round(float(getattr(
                classification, "calibrated_probability", 0.0) or 0.0), 4),
            "label": getattr(classification, "label", ""),
            "note": ("Binary malicious/benign score; it informs the verdict, "
                     "not the category or family.")}


def classify(evidence_items: list, *, verdict: str, classification=None,
             sha256: str = "", file_type: str = "",
             rules: RuleSet | None = None) -> ClassificationResult:
    """Classify one analysed file. Never raises: any failure (a broken rule
    file, an unexpected evidence record) is logged and returned as a
    "not classified" result, so the investigation itself always completes."""
    try:
        return _classify(evidence_items, verdict=verdict, classification=classification,
                         sha256=sha256, file_type=file_type, rules=rules)
    except Exception as exc:  # noqa: BLE001 - the label must never fail the run
        log.exception("Classification failed; run continues unclassified",
                      extra={"sha256": sha256, "error": str(exc)})
        failed = ClassificationResult(verdict=verdict, status="not_classified",
                                      sha256=sha256, file_type=file_type)
        failed.reason = ("Malware classification could not be completed ({0}); the "
                         "verdict and evidence are unaffected.").format(type(exc).__name__)
        return failed


def _classify(evidence_items: list, *, verdict: str, classification=None,
              sha256: str = "", file_type: str = "",
              rules: RuleSet | None = None) -> ClassificationResult:
    result = ClassificationResult(verdict=verdict, status="not_classified",
                                  sha256=sha256, file_type=file_type,
                                  ml=_ml_summary(classification))
    try:
        rs = rules or load_rules()
    except Exception as exc:  # noqa: BLE001 - degrade, and say so
        log.error("Classification rules failed to load", extra={"error": str(exc)})
        result.reason = "Classification rules could not be loaded: {0}".format(exc)
        return result

    items = list(evidence_items)
    usable = [i for i in items if _counts(i) and layer_of(i) != "projected"]
    projected = [i for i in items if _counts(i) and layer_of(i) == "projected"]
    result.not_counted = [{"evidence": _evidence_ref(i), "description": str(
        _get(i, "description", ""))[:160], "why": "projected by the no-execution backend, "
        "not observed"} for i in projected[:20]]

    candidates = family_candidates(usable, rs, sha256)
    result.candidates = [c.to_dict() for c in candidates]
    family_items: dict = {}
    for cand in candidates:
        if cand.category and cand.items:
            family_items.setdefault(cand.category, []).extend(cand.items)

    outcomes = [evaluate_rule(r, usable, items, rs, family_items) for r in rs.rules]
    fired = [o for o in outcomes if o.band != "insufficient_evidence"]
    result.matched_rules = [o.to_dict() for o in sorted(
        fired, key=lambda o: (BANDS.index(o.band), o.net), reverse=True)]

    if verdict not in ("malicious", "suspicious", "unknown"):
        result.reason = ("The verdict is {0}; MalSight assigns a malware category only to "
                         "files it judges a threat.").format(verdict)
        if fired:
            result.reason += " Capability rules that would fire: {0}.".format(
                ", ".join(o.rule["id"] for o in fired[:5]))
        return result

    chosen_family, family_band, family_why = decide_family(candidates)
    specific = [o for o in fired if o.rule.get("priority", "specific") != "fallback"]
    pool = specific or [o for o in fired if o.rule.get("priority") == "fallback"]
    pool.sort(key=lambda o: (BANDS.index(o.band), o.net), reverse=True)

    chosen = pool[0] if pool else None
    family_led = False
    if chosen_family is not None and chosen_family.category:
        # A family-specific signature is the most specific evidence there is:
        # its established category wins over a capability-based ranking.
        own = next((o for o in pool if o.rule["category"] == chosen_family.category), None)
        if own is not None and own is not chosen:
            chosen, family_led = own, True

    if chosen is None and verdict != "malicious":
        # "Unknown malware" asserts malware; a suspicious file with no rule
        # behind a category stays unclassified.
        result.status = "unclassified"
        result.reason = ("Judged {0}, and no classification rule found enough evidence for "
                         "a category; left unclassified rather than called malware.").format(verdict)
    elif chosen is None:
        result.status = "unknown_malware"
        result.category_id, result.category = "unknown", rs.categories["unknown"]["name"]
        result.reason = ("Judged {0}, but no classification rule found enough evidence for a "
                         "specific category; reported as Unknown malware rather than "
                         "guessed.").format(verdict)
    else:
        result.status = "classified"
        result.category_id = chosen.rule["category"]
        result.category = rs.categories[result.category_id]["name"]
        result.category_confidence = chosen.band
        result.category_score = chosen.net
        if verdict == "unknown" and chosen.band in ("moderate", "high"):
            result.category_confidence = "low"
        result.secondary = [{"category": rs.categories[o.rule["category"]]["name"],
                             "rule": o.rule["id"], "confidence": o.band, "net": o.net}
                            for o in pool if o is not chosen and o.band in ("moderate", "high")]
        for name, (layer, hits) in sorted(chosen.matched.items(),
                                          key=lambda kv: -LAYER_FACTOR[kv[1][0]]):
            spec = ({"description": "{0} family signature".format(result.category)}
                    if name == "family_signature" else rs.indicators[name])
            result.supporting.append({
                "indicator": name, "description": spec["description"],
                "layer": LAYER_LABEL[layer], "tools": sorted({str(_get(h, "source_tool", ""))
                                                             for h in hits}),
                "evidence": [_evidence_ref(h) for h in hits[:6]],
                "attack": sorted({_get(h, "attack_technique") for h in hits
                                  if _get(h, "attack_technique")}),
            })
        for name, hits in chosen.contradicted.items():
            spec = rs.contradictions.get(name) or rs.indicators[name]
            result.contradictory.append({"indicator": name, "description": spec["description"],
                                         "weight": spec["weight"],
                                         "evidence": [_evidence_ref(h) for h in hits[:4]]})
        result.attack = sorted({a for s in result.supporting for a in s["attack"]})
        result.methods = sorted({s["layer"] for s in result.supporting})

    # ---- family ------------------------------------------------------------
    result.family_confidence = family_band
    result.family_reason = family_why
    if chosen_family is not None and verdict in ("malicious", "suspicious"):
        if result.category_id == chosen_family.category or chosen_family.category is None:
            result.family, result.family_id = chosen_family.name, chosen_family.family_id
            if chosen_family.category is None and result.category_id in (None, "unknown"):
                result.category_id, result.category = "other", rs.categories["other"]["name"]
                result.status = "classified"
        else:
            result.family_confidence = "low"
            result.family_reason += (" Its known category ({0}) does not match the category "
                                     "the evidence supports, so it is not reported.").format(
                rs.categories.get(chosen_family.category, {}).get("name", "?"))
    elif chosen_family is not None:
        result.family_confidence = "low"
        result.family_reason += " Families are reported only for malicious or suspicious files."

    result.reason = _reason(result, chosen, family_led, rs) if chosen else result.reason
    return result


def _reason(result: ClassificationResult, chosen: RuleOutcome, family_led: bool,
            rs: RuleSet) -> str:
    parts = []
    names = [s["description"].split(" (")[0].lower() for s in result.supporting[:4]]
    parts.append("{0} ({1} confidence, rule {2}): {3} indicator(s) from {4} evidence "
                 "layer(s) - {5}.".format(
                     result.category, result.category_confidence.replace("_", " "),
                     chosen.rule["id"], len(chosen.matched), len(chosen.layers),
                     "; ".join(names)))
    if result.contradictory:
        parts.append("Contradicting evidence lowered the score: {0}.".format(
            "; ".join(c["description"].split(" (")[0].lower() for c in result.contradictory)))
    if family_led:
        parts.append("The category follows the family signature, which is more specific "
                     "than the capability ranking.")
    if result.family_id:
        parts.append("Family: {0} ({1} confidence). {2}".format(
            result.family, result.family_confidence, result.family_reason))
    else:
        parts.append("Family: Unknown. {0}".format(result.family_reason))
    if result.not_counted:
        parts.append("{0} projected behaviour(s) were not counted as observations.".format(
            len(result.not_counted)))
    return " ".join(parts)
