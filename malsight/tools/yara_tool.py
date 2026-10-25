"""
MalSight :: Component 5 - YARA / YARA-X signature matching.

Three execution paths, preferred in this order:

1. ``yara-python`` (libyara in-process) - compiles the generated built-in rule
   file plus any analyst rules in ``rules/yara/``.
2. The ``yara`` CLI, if the library is absent but the binary is on PATH.
3. MalSight's internal matcher, which evaluates the same rule declarations
   from :mod:`malsight.tools.yara_rules` directly in Python.

Because the ``.yar`` file is generated from those declarations, paths 1-3 agree
on the built-in rules by construction.  Only path 1 and 2 can evaluate
analyst-authored ``.yar`` files; when the fallback runs and such files exist,
it says so explicitly rather than quietly skipping them.
"""
from __future__ import annotations

import re
import time
from pathlib import Path

from malsight.config import settings
from malsight.core.exceptions import ToolError
from malsight.core.exec_guard import probe, resolve, run_tool
from malsight.core.logging_conf import get_logger
from malsight.db.models import ToolImplementation
from malsight.tools.base import (
    Direction,
    StaticTool,
    StaticToolResult,
    ToolContext,
    evidence,
    register,
)
from malsight.tools.yara_rules import RULES, rule_index, write_rule_file

log = get_logger("malsight.tools.yara")

try:  # pragma: no cover - optional dependency
    import yara as yara_lib

    _YARA_LIB = True
    _YARA_VERSION = getattr(yara_lib, "YARA_VERSION", "unknown")
except Exception:  # noqa: BLE001
    yara_lib = None
    _YARA_LIB = False
    _YARA_VERSION = None

BUILTIN_RULE_FILENAME = "malsight_builtin.yar"


def generated_rule_path():
    """Where the generated built-in rule file is written.

    Under ``data/`` because it is regenerated on every run and must be
    writable; ``rules/`` holds operator-authored rules and is legitimately
    read-only in a hardened deployment.
    """
    return settings.DATA_DIR / "generated" / BUILTIN_RULE_FILENAME


class YaraTool(StaticTool):
    name = "yara"
    label = "YARA / YARA-X"
    component = "static"
    description = "Signature matching against built-in and analyst-authored rules."
    cost = 2

    def __init__(self) -> None:
        self._compiled = None
        self._compiled_mtime = 0.0

    def implementation(self) -> str:
        if _YARA_LIB:
            return ToolImplementation.LIBRARY
        if probe("yara", settings.YARA_PATH) or probe("yr", settings.YARA_PATH):
            return ToolImplementation.NATIVE
        return ToolImplementation.FALLBACK

    # ------------------------------------------------------------------
    def analyze(self, ctx: ToolContext) -> StaticToolResult:
        rule_dir = settings.RULES_DIR / "yara"
        user_rules = sorted(
            p for p in rule_dir.glob("*.yar") if p.name != BUILTIN_RULE_FILENAME
        )

        # The generated rule file is a build artefact, not configuration, so it
        # belongs in the data directory - never in the operator's rules
        # directory, which is routinely mounted read-only (the shipped
        # docker-compose does exactly that). Writing it there made YARA fail
        # outright in a container and silently cost every run its signature
        # evidence.
        builtin_path = None
        try:
            builtin_path = write_rule_file(generated_rule_path())
        except OSError as exc:
            log.warning("Could not write the generated rule file; using the "
                        "in-process matcher instead",
                        extra={"path": str(generated_rule_path()), "error": str(exc)})

        implementation = self.implementation()
        try:
            if builtin_path is not None:
                if implementation == ToolImplementation.LIBRARY:
                    return self._run_library(ctx, builtin_path, user_rules)
                if implementation == ToolImplementation.NATIVE:
                    return self._run_cli(ctx, builtin_path, user_rules)
        except ToolError as exc:
            result = self._run_fallback(ctx, user_rules)
            result.summary["native_error"] = str(exc)
            result.summary["native_error_detail"] = getattr(exc, "detail", None)
            return result
        return self._run_fallback(ctx, user_rules)

    # ------------------------------------------------------------------
    def _run_library(self, ctx: ToolContext, builtin: Path, user_rules: list):
        started = time.perf_counter()
        own_exports = _own_exports(ctx)
        imported = _imported_names(ctx)
        sources = {"malsight_builtin": str(builtin)}
        compile_errors = []
        for path in user_rules:
            sources["user_{0}".format(path.stem)] = str(path)

        try:
            compiled = yara_lib.compile(filepaths=sources)
        except Exception as exc:  # noqa: BLE001 - a bad analyst rule must not kill the run
            compile_errors.append(str(exc))
            log.warning("YARA compilation failed with user rules; retrying built-ins only",
                        extra={"error": str(exc)})
            compiled = yara_lib.compile(filepaths={"malsight_builtin": str(builtin)})

        matches = compiled.match(data=ctx.data, timeout=60)

        result = StaticToolResult(
            tool=self.name,
            implementation=ToolImplementation.LIBRARY,
            version="yara-python {0}".format(_YARA_VERSION),
        )

        index = rule_index()
        normalised = []
        for match in matches:
            meta = dict(getattr(match, "meta", {}) or {})
            strings_hit = _library_string_hits(match)
            rule = index.get(match.rule)
            item = _match_evidence(
                match.rule, meta, strings_hit, rule, self.name,
                ToolImplementation.LIBRARY,
                namespace=getattr(match, "namespace", ""),
                own_exports=own_exports, imported=imported,
            )
            normalised.append({
                "rule": match.rule,
                "namespace": getattr(match, "namespace", ""),
                "tags": list(getattr(match, "tags", []) or []),
                "meta": meta,
                "matched_strings": strings_hit[:20],
                "match_count": len(strings_hit),
                "corroborating": bool(item["context"].get("corroborating")),
            })
            result.add(item)

        self._emit_summary(result, normalised, len(RULES), len(user_rules), compile_errors)
        result.duration_ms = int((time.perf_counter() - started) * 1000)
        return result

    # ------------------------------------------------------------------
    def _run_cli(self, ctx: ToolContext, builtin: Path, user_rules: list):
        own_exports = _own_exports(ctx)
        imported = _imported_names(ctx)
        binary = "yara" if probe("yara", settings.YARA_PATH) else "yr"
        resolution = resolve(binary, settings.YARA_PATH)
        normalised = []

        with ctx.materialize(suffix=".bin") as sample_path:
            outcome = run_tool(
                binary,
                ["-s", "-w", str(builtin), str(sample_path)],
                explicit_path=settings.YARA_PATH,
                path_args=(2, 3),
            )

        result = StaticToolResult(
            tool=self.name,
            implementation=ToolImplementation.NATIVE,
            version=binary,
            binary_path=resolution.path,
            duration_ms=outcome.duration_ms,
            returncode=outcome.returncode,
            argv=outcome.argv,
        )

        index = rule_index()
        current: dict | None = None
        for line in (outcome.stdout or "").splitlines():
            if not line.strip():
                continue
            if not line.startswith("0x"):
                rule_name = line.split()[0].split("[")[0]
                current = {"rule": rule_name, "matched_strings": []}
                normalised.append(current)
            elif current is not None:
                current["matched_strings"].append(line.strip()[:200])

        for entry in normalised:
            rule = index.get(entry["rule"])
            meta = {
                "description": rule.description if rule else "",
                "severity": rule.severity if rule else "medium",
                "weight": rule.weight if rule else 1.5,
                "attack_technique": rule.technique if rule else None,
                "family": rule.family if rule else None,
            }
            entry["match_count"] = len(entry["matched_strings"])
            item = _match_evidence(
                entry["rule"], meta, entry["matched_strings"], rule,
                self.name, ToolImplementation.NATIVE,
                own_exports=own_exports, imported=imported,
            )
            entry["corroborating"] = bool(item["context"].get("corroborating"))
            result.add(item)

        self._emit_summary(result, normalised, len(RULES), len(user_rules), [])
        return result

    # ------------------------------------------------------------------
    def _run_fallback(self, ctx: ToolContext, user_rules: list):
        started = time.perf_counter()
        own_exports = _own_exports(ctx)
        imported = _imported_names(ctx)
        result = StaticToolResult(
            tool=self.name,
            implementation=ToolImplementation.FALLBACK,
            version="malsight-yara/1.0",
        )

        normalised = []
        for rule in RULES:
            hits = _evaluate_rule(rule, ctx.data)
            if hits is None:
                continue
            meta = {
                "description": rule.description,
                "severity": rule.severity,
                "weight": rule.weight,
                "attack_technique": rule.technique,
                "family": rule.family,
            }
            item = _match_evidence(
                rule.name, meta, hits, rule, self.name, ToolImplementation.FALLBACK,
                own_exports=own_exports, imported=imported,
            )
            normalised.append({
                "rule": rule.name,
                "tags": list(rule.tags),
                "meta": meta,
                "matched_strings": hits[:20],
                "match_count": len(hits),
                "corroborating": bool(item["context"].get("corroborating")),
            })
            result.add(item)

        if user_rules:
            result.add(evidence(
                "tooling", "yara.user_rules_skipped", len(user_rules),
                description=(
                    "{0} analyst-authored rule file(s) in rules/yara/ were not "
                    "evaluated: the fallback matcher understands MalSight's own rule "
                    "declarations, not arbitrary YARA syntax. Install yara-python to "
                    "run them: {1}"
                ).format(len(user_rules), ", ".join(p.name for p in user_rules[:6])),
                confidence=1.0, weight=0.0, direction=Direction.NEUTRAL,
                severity="low",
                source_tool=self.name, implementation=ToolImplementation.FALLBACK,
            ))

        self._emit_summary(result, normalised, len(RULES), len(user_rules), [])
        result.duration_ms = int((time.perf_counter() - started) * 1000)
        return result

    # ------------------------------------------------------------------
    def _emit_summary(self, result: StaticToolResult, matches: list,
                      builtin_count: int, user_file_count: int,
                      compile_errors: list) -> None:
        independent = [m for m in matches if not m.get("corroborating")]
        result.summary = {
            "backend": result.implementation,
            "builtin_rule_count": builtin_count,
            "user_rule_files": user_file_count,
            "match_count": len(independent),
            # Feature engineering reads "matches": only signatures that add
            # information beyond the import table belong there.
            "matches": independent,
            "corroborating_matches": [m for m in matches if m.get("corroborating")],
            "compile_errors": compile_errors,
        }
        if not matches:
            result.add(evidence(
                "signature", "yara.no_match", 0,
                description=(
                    "No YARA rule matched. The built-in set covers packers, injection, "
                    "ransomware, credential theft, anti-analysis and common C2 patterns, "
                    "so a clean result meaningfully narrows the space - though it never "
                    "rules out a novel or heavily obfuscated sample."
                ),
                confidence=0.7, weight=0.9, direction=Direction.CONTRADICTORY,
                source_tool=self.name, implementation=result.implementation,
            ))


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def _library_string_hits(match) -> list:
    """Normalise yara-python's match.strings across 4.2 and 4.3+ shapes."""
    hits: list[str] = []
    raw = getattr(match, "strings", []) or []
    for item in raw:
        if hasattr(item, "instances"):           # yara-python >= 4.3
            identifier = getattr(item, "identifier", "$")
            for instance in item.instances[:8]:
                payload = bytes(getattr(instance, "matched_data", b""))[:48]
                hits.append("{0} @0x{1:X}: {2}".format(
                    identifier, getattr(instance, "offset", 0),
                    payload.decode("utf-8", "replace")))
        elif isinstance(item, tuple) and len(item) == 3:   # yara-python < 4.3
            offset, identifier, payload = item
            hits.append("{0} @0x{1:X}: {2}".format(
                identifier, offset, bytes(payload)[:48].decode("utf-8", "replace")))
    return hits


def _evaluate_rule(rule, data: bytes):
    """Evaluate one declared rule against the sample. ``None`` means no match."""
    matched: list[str] = []
    matched_ids: set[str] = set()

    for item in rule.strings:
        try:
            pattern = item.compile_pattern()
        except re.error:
            continue
        found = pattern.search(data)
        if found:
            matched_ids.add(item.identifier)
            snippet = found.group(0)[:48]
            matched.append("${0} @0x{1:X}: {2}".format(
                item.identifier, found.start(),
                snippet.decode("utf-8", "replace")))

    if rule.require and not set(rule.require).issubset(matched_ids):
        return None
    if len(matched_ids) < rule.min_matches:
        return None
    return matched


def _own_exports(ctx: ToolContext) -> set:
    """Lowercased set of the names this module exports, for self-match checks."""
    from malsight.tools.pe_structure import parse_pe

    pe = ctx.remember("pe_structure", lambda: parse_pe(ctx.data))
    return {str(name).lower() for name in (getattr(pe, "exports", None) or [])}


def _imported_names(ctx: ToolContext) -> set:
    """Names in the sample's own import table."""
    from malsight.tools.pe_structure import parse_pe

    pe = ctx.remember("pe_structure", lambda: parse_pe(ctx.data))
    return {str(name) for name in (getattr(pe, "imported_api_names", None) or [])}


_API_TOKEN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{3,}$")


def _hit_text(hit: str) -> str:
    # Hits render as "$a @0xADDR: matched text".
    return hit.split(":", 1)[-1].strip() if ":" in hit else hit.strip()


def _api_hits_split(hits: list, imported: set) -> tuple:
    """Partition a rule's hits into (imported APIs, API names not imported,
    everything else). YARA text matches are substrings, so "CryptAcquireContext"
    matches the import "CryptAcquireContextW"; a suffix of up to two
    characters (A, W, Ex) is accepted."""
    in_imports, not_imported, other = [], [], []
    for hit in hits:
        text = _hit_text(hit)
        if not _API_TOKEN.match(text):
            other.append(text)
        elif any(name == text or (name.startswith(text) and len(name) - len(text) <= 2)
                 for name in imported):
            in_imports.append(text)
        else:
            not_imported.append(text)
    return in_imports, not_imported, other


def _self_export_only(hits: list, own_exports: set) -> bool:
    """Did this rule match nothing but the module's own export names?

    A DLL's export table contains the exact API names the capability rules look
    for, so a library gets flagged for providing the very functions malware
    abuses. Matching only on names the module exports is not evidence of
    behaviour, and a rule in that state is neutralised rather than reported.
    """
    if not own_exports or not hits:
        return False
    found_any = False
    for hit in hits:
        # Hits render as "$a @0xADDR: matched text".
        text = hit.split(":", 1)[-1].strip() if ":" in hit else hit.strip()
        if not text:
            continue
        found_any = True
        if text.lower() not in own_exports:
            return False
    return found_any


def _match_evidence(rule_name: str, meta: dict, hits: list, rule,
                    tool_name: str, implementation: str,
                    namespace: str = "", own_exports: set | None = None,
                    imported: set | None = None) -> dict:
    severity = str(meta.get("severity", "medium"))
    try:
        weight = float(meta.get("weight", 1.5))
    except (TypeError, ValueError):
        weight = 1.5
    description = str(meta.get("description", "")) or "YARA rule {0} matched.".format(rule_name)
    technique = meta.get("attack_technique") or (rule.technique if rule else None)
    family = meta.get("family") or (rule.family if rule else None)

    detail = "{0} Matched {1} string pattern(s).".format(description, len(hits))
    if family:
        detail += " Associated family: {0}.".format(family)
    if namespace.startswith("user_"):
        detail += " (analyst-authored rule)"

    direction = Direction.SUPPORTING
    export_artefact = _self_export_only(hits, own_exports or set())
    if export_artefact:
        weight = 0.0
        direction = Direction.NEUTRAL
        severity = "informational"
        technique = None
        detail += (" Every matched string is an export of this module itself, so "
                   "the rule fired on the API surface the binary PROVIDES rather "
                   "than on behaviour it performs. Recorded as context with no "
                   "weight.")

    # API-name rules restate what the import table already shows. When every
    # matched string is an API this module imports, import analysis (LIEF's
    # API-chain evidence) has counted the capability once; counting it again
    # here is how certutil.exe - which legitimately imports download and
    # crypto APIs - reached "malicious". Such a hit is kept as corroboration
    # with no weight. API names present only as *strings* are different: the
    # function is resolved at runtime, out of the import table's sight, which
    # is a deliberate evasion step, so the rule keeps its full weight.
    corroborating = False
    if not export_artefact and imported is not None and not namespace.startswith("user_"):
        in_imports, not_imported, other = _api_hits_split(hits, imported)
        if in_imports and not not_imported and not other:
            corroborating = True
            weight = 0.0
            direction = Direction.NEUTRAL
            severity = "informational"
            technique = None
            detail += (" Every matched string is an API this binary imports, which "
                       "the import analysis has already weighed; recorded as "
                       "corroboration so the capability is not counted twice.")
        elif not_imported:
            detail += (" {0} API name(s) appear as strings but are not imported "
                       "({1}) - resolved at runtime, outside the import table."
                       ).format(len(not_imported), ", ".join(sorted(set(not_imported))[:6]))

    return evidence(
        "signature", "yara.{0}".format(rule_name), rule_name,
        description=detail,
        confidence=0.85,
        weight=weight,
        direction=direction,
        severity=severity,
        attack_technique=technique,
        context={
            "rule": rule_name,
            "namespace": namespace,
            "family": family,
            "tags": list(rule.tags) if rule else [],
            "matched_strings": hits[:20],
            "corroborating": corroborating,
        },
        source_tool=tool_name,
        implementation=implementation,
    )


register(YaraTool())
