"""
MalSight :: a small Sigma rule matcher.

MalSight's detections are also published as Sigma rules (``rules/sigma``), the
portable format SIEMs convert into their own queries (Splunk, Elastic, Wazuh,
Sentinel). This module evaluates the subset of Sigma those rules use, so the
rules can be tested against the same events MalSight's engines see:

* field modifiers ``contains``, ``contains|all``, ``startswith``,
  ``endswith`` and plain equality (case-insensitive, as in Sigma);
* a selection is a map (all fields must match), a field's list means "any";
* conditions ``1 of them``, ``all of them``, ``<name>``, and ``a and b`` /
  ``a or b`` / ``not a`` over selection names.

It is not a full Sigma implementation (no aggregation, no regex modifier).
"""
from __future__ import annotations

from pathlib import Path

import yaml

RULES_DIR = Path(__file__).resolve().parents[2] / "rules" / "sigma"


def load_rules(directory: Path = RULES_DIR) -> list[dict]:
    rules = []
    for path in sorted(directory.glob("*.yml")):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        rule["_file"] = path.name
        rules.append(rule)
    return rules


def _field_matches(value, spec: str, wanted) -> bool:
    name, *modifiers = spec.split("|")
    text = str(value or "").lower()
    options = wanted if isinstance(wanted, list) else [wanted]
    options = [str(o).lower() for o in options]
    if "contains" in modifiers:
        test = lambda o: o in text  # noqa: E731
    elif "startswith" in modifiers:
        test = lambda o: text.startswith(o)  # noqa: E731
    elif "endswith" in modifiers:
        test = lambda o: text.endswith(o)  # noqa: E731
    else:
        test = lambda o: text == o  # noqa: E731
    return all(map(test, options)) if "all" in modifiers else any(map(test, options))


def _selection_matches(selection: dict, event: dict) -> bool:
    for spec, wanted in selection.items():
        field = spec.split("|", 1)[0]
        if not _field_matches(event.get(field), spec, wanted):
            return False
    return True


def matches(rule: dict, event: dict) -> bool:
    """Does ``event`` (a dict of Sigma field names, e.g. ``CommandLine``,
    ``TargetFilename``) satisfy the rule's detection?"""
    detection = dict(rule["detection"])
    condition = str(detection.pop("condition")).strip()
    hits = {name: _selection_matches(sel, event) for name, sel in detection.items()}
    if condition == "1 of them":
        return any(hits.values())
    if condition == "all of them":
        return all(hits.values())
    tokens = condition.replace("(", " ( ").replace(")", " ) ").split()
    expression = " ".join(
        t if t in ("and", "or", "not", "(", ")") else str(hits.get(t, False)) for t in tokens)
    return bool(eval(expression, {"__builtins__": {}}, {}))  # noqa: S307 - tokens are True/False/and/or/not only


def match_all(event: dict, rules: list[dict] | None = None) -> list[str]:
    """Titles of the rules ``event`` matches."""
    return [r["title"] for r in (rules if rules is not None else load_rules())
            if matches(r, event)]
