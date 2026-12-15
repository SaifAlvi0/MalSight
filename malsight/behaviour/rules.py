"""YAML rule engine: loader with validation, evaluator, deduplication."""
from __future__ import annotations

import operator
import re
from pathlib import Path

import yaml

from malsight.behaviour.features import INDICATORS, WINDOWS
from malsight.behaviour.telemetry import KINDS

RULES_DIR = Path(__file__).resolve().parents[2] / "rules" / "ransomware"
REQUIRED = ("id", "name", "description", "conditions", "required_telemetry", "severity", "mitre",
            "false_positives", "evidence", "response", "dedup")
SEVERITIES = ("low", "medium", "high", "critical")
_OPS = {">=": operator.ge, ">": operator.gt, "<=": operator.le, "<": operator.lt, "==": operator.eq}
_REF = re.compile(r"^\$\{(\w+)\}$")


class RuleError(ValueError):
    """A rule file is wrong; the message names the file and the problem."""


def load_thresholds(path: Path | None = None) -> dict:
    return yaml.safe_load((path or RULES_DIR / "thresholds.yaml").read_text(encoding="utf-8"))


def _known_features() -> set:
    from malsight.behaviour.features import WindowView
    return set(WindowView([], []).features(0.0, 5))


def _seconds(value) -> float:
    return float(str(value).rstrip("s"))


def _resolve(value, thresholds: dict, where: str):
    match = _REF.match(value) if isinstance(value, str) else None
    if not match:
        return value
    if match.group(1) not in thresholds:
        raise RuleError("{0}: unknown threshold {1}".format(where, value))
    return thresholds[match.group(1)]


def validate(rule: dict, thresholds: dict, where: str = "rule") -> dict:
    missing = [k for k in REQUIRED if k not in (rule or {})]
    if missing:
        raise RuleError("{0}: missing required field(s): {1}".format(where, ", ".join(missing)))
    if rule["severity"] not in SEVERITIES:
        raise RuleError("{0}: severity must be one of {1}".format(where, ", ".join(SEVERITIES)))
    unknown = [k for k in rule["required_telemetry"] if k not in KINDS]
    if unknown:
        raise RuleError("{0}: unknown telemetry {1}".format(where, ", ".join(unknown)))
    if not set(rule["conditions"]) or set(rule["conditions"]) - {"all", "any", "not"}:
        raise RuleError("{0}: conditions must use all / any / not".format(where))
    features = _known_features()
    compiled = {}
    for group, terms in rule["conditions"].items():
        compiled[group] = []
        for term in terms:
            term = {k: _resolve(v, thresholds, where) for k, v in term.items()}
            if "feature" in term:
                if term["feature"] not in features:
                    raise RuleError("{0}: unknown feature {1}".format(where, term["feature"]))
                if term.get("op") not in _OPS or "value" not in term:
                    raise RuleError("{0}: a feature needs op and value".format(where))
                term["window"] = int(_seconds(term.get("window", 30)))
                if term["window"] not in WINDOWS:
                    raise RuleError("{0}: window must be one of {1}".format(where, WINDOWS))
            elif "indicator" in term or "sequence" in term:
                for name in term.get("sequence") or [term["indicator"]]:
                    if name not in INDICATORS:
                        raise RuleError("{0}: unknown indicator {1}".format(where, name))
            else:
                raise RuleError("{0}: unknown condition {1}".format(where, sorted(term)))
            compiled[group].append(term)
    return {**rule, "_conditions": compiled, "_suppress": _seconds(rule["dedup"]["suppress_for"])}


def load_rules(directory: Path | None = None, thresholds: dict | None = None) -> list[dict]:
    directory = directory or RULES_DIR
    thresholds = thresholds if thresholds is not None else load_thresholds()
    rules = [validate(yaml.safe_load(p.read_text(encoding="utf-8")), thresholds, p.name)
             for p in sorted(directory.glob("rdx-*.yml"))]
    ids = [r["id"] for r in rules]
    if len(set(ids)) != len(ids):
        raise RuleError("duplicate rule id")
    return rules


class RuleEngine:
    """Evaluates every rule against the state at each step. ``state`` gives
    ``features`` per window, the current ``indicators`` (name -> {count, ids})
    and ``first_seen`` (indicator -> time), which is what sequences need."""

    def __init__(self, rules: list[dict], collected: set) -> None:
        self.not_evaluable = [
            {"rule": r["id"], "name": r["name"],
             "missing": sorted(set(r["required_telemetry"]) - collected)}
            for r in rules if set(r["required_telemetry"]) - collected]
        skip = {n["rule"] for n in self.not_evaluable}
        self.rules = [r for r in rules if r["id"] not in skip]
        self.alerts: list[dict] = []
        self._open: dict = {}

    def _term(self, term: dict, state: dict) -> tuple:
        if "feature" in term:
            value = state["features"][term["window"]][term["feature"]]
            return _OPS[term["op"]](value, term["value"]), {term["feature"]: value}, []
        if "indicator" in term:
            hit = state["indicators"].get(term["indicator"])
            ok = bool(hit) and hit["count"] >= term.get("min_count", 1)
            return ok, {term["indicator"]: hit["count"]} if ok else {}, hit["ids"] if ok else []
        times = [state["first_seen"].get(name) for name in term["sequence"]]
        ok = None not in times and times == sorted(times) \
            and times[-1] - times[0] <= _seconds(term.get("within", 60))
        ids = [i for name in term["sequence"]
               for i in (state["indicators"].get(name) or {"ids": []})["ids"][:20]] if ok else []
        return ok, {" then ".join(term["sequence"]): 1} if ok else {}, ids

    def step(self, now: float, state: dict, root: str) -> list[dict]:
        """Evaluate at ``now``; returns the alerts that are new."""
        new = []
        for rule in self.rules:
            groups = rule["_conditions"]
            values, ids, results = {}, [], {}
            for group, terms in groups.items():
                outcome = []
                for term in terms:
                    ok, seen, evidence = self._term(term, state)
                    outcome.append(ok)
                    if group != "not":
                        values.update(seen)
                        ids.extend(evidence)
                results[group] = outcome
            if not (all(results.get("all", [True])) and any(results.get("any", [True]))
                    and not any(results.get("not", []))):
                continue
            key = (rule["id"], root)
            alert = self._open.get(key)
            if alert and now - alert["time"] < rule["_suppress"]:
                alert["hit_count"] += 1
                alert["last"] = now
                alert["values"] = values
                alert["event_ids"] = sorted(set(alert["event_ids"]) | set(ids))[:200]
                continue
            alert = {"rule": rule["id"], "name": rule["name"], "severity": rule["severity"],
                     "description": " ".join(rule["description"].split()), "mitre": rule["mitre"],
                     "false_positives": rule["false_positives"],
                     "response": " ".join(rule["response"].split()), "time": now, "last": now,
                     "hit_count": 1, "values": values, "event_ids": sorted(set(ids))[:200],
                     "process_guid": root}
            self._open[key] = alert
            self.alerts.append(alert)
            new.append(alert)
        return new
