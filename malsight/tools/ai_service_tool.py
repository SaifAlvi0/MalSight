"""
MalSight :: AI-service finder.

LLM-enabled malware carries a question instead of a payload: the address of an
AI service and a prompt that asks for commands or code (PromptLock, LAMEHUG).
This tool runs the extractor of the AI engine
(``malsight/llm_engine/llmlab/extractor``) over the file and over
the strings earlier tools recovered, so endpoints hidden in a decoded layer
are seen too. Its result also tells the sandbox which AI services to imitate
(:mod:`malsight.dynamic.llm_lab`).

Talking to an AI model is ordinary: chat clients and editors do it. So
addresses, model names and keys are recorded as facts with no weight. What
counts is the combination of an AI service and an embedded prompt asking for
code or commands, and that alone makes a file suspicious, never malicious.
"""
from __future__ import annotations

import re
import sys
import time
from pathlib import Path

from malsight.tools.base import (
    Direction,
    StaticTool,
    StaticToolResult,
    ToolContext,
    ToolImplementation,
    evidence,
    register,
)

VENDOR = Path(__file__).resolve().parents[1] / "llm_engine"
RULES = VENDOR / "rules" / "llm_hints.yar"

# The full extraction reads every string of the file, so it only runs when one
# of these is present at all (ASCII or UTF-16).
_MARKERS = (
    "api.openai.com", ".openai.azure.com", "api.anthropic.com", "generativelanguage.googleapis.com",
    "api.groq.com", "api.mistral.ai", "api.together.xyz", "openrouter.ai", "api.cohere.",
    "api.deepseek.com", "huggingface.co", "api.x.ai", "api.perplexity.ai", "chat/completions",
    "/v1/completions", "/v1/messages", "/v1/responses", "/api/generate", "/api/chat", "/v1beta/models",
    ":11434", "ollama",
)
# The extractor knows GPT, Claude and Gemini names; these are the open models that
# run on a local or rented server, the kind PromptLock uses (gpt-oss:20b).
_OPEN_MODELS = re.compile(
    r"(?<![A-Za-z0-9])(?:gpt-oss(?::\d+b)?|(?:code)?llama-?[234](?:\.\d)?(?::[a-z0-9.-]+)?"
    r"|qwen\d(?:\.\d)?(?:-[a-z0-9-]+)?(?::[a-z0-9.-]+)?|(?:mistral|mixtral|codestral)(?::[a-z0-9.-]+|-\d+b[a-z0-9.-]*)"
    r"|deepseek-(?:r1|v3|coder|chat)(?::[a-z0-9.-]+)?|phi-?[34](?::[a-z0-9.-]+)?|gemma-?[23](?::[a-z0-9.-]+)?)"
    r"(?![A-Za-z0-9])", re.IGNORECASE)
_ASKS_FOR_CODE = re.compile(
    r"(?:generate|write|create|produce|return|respond with|reply with|output|provide|give me)\b[^.\n]{0,80}"
    r"\b(?:code|scripts?|commands?|powershell|bash|shell|lua|vbscript|payload)\b"
    r"|\b(?:code|command|script) generator\b|obfuscat\w+|evade\s+(?:antivirus|detection|av)\b", re.IGNORECASE)


def _extractor():
    """The engine's extractor. It imports itself as ``llmlab``."""
    if str(VENDOR) not in sys.path:
        sys.path.append(str(VENDOR))
    from llmlab.extractor import extract
    return extract


def has_marker(data: bytes, strings) -> bool:
    low = data.lower()
    for marker in _MARKERS:
        if marker.encode() in low or marker.encode("utf-16-le") in low:
            return True
    text = "\n".join(strings).lower()
    return any(marker in text for marker in _MARKERS)


def extract(data: bytes, filename: str, strings=()) -> dict:
    """The extractor's report for the file, merged with one for recovered strings."""
    module = _extractor()
    reports = [module.analyze(data, filename, str(RULES))]
    if strings:
        joined = "\n".join(strings).encode("utf-8", "replace")[:16 * 1024 * 1024]
        reports.append(module.analyze(joined, filename, str(RULES)))

    def merged(key, name):
        out = {}
        for report in reports:
            for item in report[key]:
                out.setdefault(name(item), item)
        return list(out.values())

    hosts = merged("hostnames", lambda h: h["value"])
    paths = sorted({p for r in reports for p in r["endpoint_paths"]})
    text = data.decode("latin-1") + "\n" + data.decode("utf-16-le", "ignore") + "\n" + "\n".join(strings)
    models = {m for r in reports for m in r["model_hints"]}
    models |= {m.group(0).lower() for m in _OPEN_MODELS.finditer(text)}
    prompts = merged("prompt_candidates", lambda p: p["sha256"])
    ai_path = re.compile("|".join(re.escape(p) for p, _ in module.ENDPOINT_PROVIDERS), re.IGNORECASE)
    urls = [u["value"] for u in merged("urls", lambda u: u["value"]) if ai_path.search(u["value"])]
    return {
        "ai_hosts": sorted(h["value"] for h in hosts if h.get("provider")),
        "providers": merged("providers", lambda p: p["provider"]),
        "endpoint_paths": paths, "ai_urls": sorted(urls)[:20],
        "ollama": bool(re.search(r":11434|\bollama\b", text, re.IGNORECASE)),
        "models": sorted(models)[:20],
        "prompts": [{"text": p["text"], "asks_for_code": bool(_ASKS_FOR_CODE.search(p["text"]))}
                    for p in prompts],
        "keys": merged("key_patterns", lambda k: k["sha256"]),
        # Public addresses in a file that also names an AI service: PromptLock keeps
        # its server's address apart from the path. Version numbers can look alike.
        "addresses": sorted({i["value"] for r in reports for i in r["ips"]
                             if i["category"] == "global" and ":" not in i["value"]
                             and not i["value"].endswith(".0")})[:8],
        "pinning": sorted({p for r in reports for p in r["pinning_hints"]})[:10],
        "yara": sorted({m["rule"] for r in reports for m in r["yara"]["matches"]}),
        "extractor_version": reports[0]["extractor_version"],
    }


class AiServiceTool(StaticTool):
    name = "ai_service"
    label = "AI-service finder"
    component = "static"
    description = ("Finds AI services, model names, API keys and prompts inside the file: "
                   "the signs of malware that asks an AI model for its commands.")
    cost = 1

    def implementation(self) -> str:
        return ToolImplementation.LIBRARY

    def analyze(self, ctx: ToolContext) -> StaticToolResult:
        started = time.perf_counter()
        result = StaticToolResult(tool=self.name, implementation=self.implementation(), version="malsight-ai-service/1.0")
        harvest = ctx.cache.get("string_harvest")
        strings = list(harvest.values) if harvest else []
        if not has_marker(ctx.data, strings):
            result.summary = {"ai_service": False}
            return result
        found = extract(ctx.data, ctx.sample_id, strings)
        asking = [p for p in found["prompts"] if p["asks_for_code"]]
        endpoint = bool(found["ai_hosts"] or found["endpoint_paths"] or found["ollama"])
        result.summary = {"ai_service": endpoint, **found}
        if not endpoint:
            return result

        def add(key, value, text, *, weight=0.0, severity="informational", technique=None, confidence=0.7):
            result.add(evidence(
                "ai_service", key, value[:190], description=text, confidence=confidence, weight=weight,
                direction=Direction.SUPPORTING if weight else Direction.NEUTRAL, severity=severity,
                attack_technique=technique, source_tool=self.name, implementation=result.implementation))

        where = ", ".join([*found["ai_urls"][:3], *found["ai_hosts"][:5]] or found["endpoint_paths"][:4] or ["Ollama"])
        add("llm.endpoint", where,
            "The file names an AI service: {0}.{1} Ordinary AI software does this too, so it is recorded "
            "as a fact and adds no weight.".format(
                where, " Models: {0}.".format(", ".join(found["models"][:6])) if found["models"] else ""))
        if asking:
            example = " ".join(asking[0]["text"].split())[:220]
            # The script tool weighs the same pattern in scripts; do not count it twice.
            add("llm.asks_for_code", example,
                "The file carries {0} prompt{1} asking an AI model for code or commands, for example: "
                "\"{2}\". Together with an AI service in the same file this is how LLM-enabled malware gets "
                "its instructions while it runs. An AI coding tool can look the same.".format(
                    len(asking), "" if len(asking) == 1 else "s", example),
                weight=0.5 if ctx.variant.startswith("script") else 1.5, severity="medium", technique="T1059")
        elif found["prompts"]:
            add("llm.prompt", " ".join(found["prompts"][0]["text"].split()),
                "The file carries {0} text(s) that read like prompts for an AI model; none asks for code "
                "or commands.".format(len(found["prompts"])))
        if found["keys"]:
            kinds = ", ".join(sorted({"{0} ({1})".format(k["kind"], k["redacted"]) for k in found["keys"]}))
            add("llm.api_key", kinds, "The file contains {0} value(s) shaped like an AI service key: {1}. "
                "Only the first characters are kept.".format(len(found["keys"]), kinds))
        if found["pinning"]:
            add("llm.pinning", ", ".join(found["pinning"]),
                "The file brings its own certificate list or pins a certificate, so it may refuse the "
                "sandbox's stand-in AI service.")
        result.duration_ms = int((time.perf_counter() - started) * 1000)
        return result


register(AiServiceTool())
