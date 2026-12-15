import json
import os

from llmlab.emulator.providers import Parsed, Provider, split_keep
from llmlab.emulator.providers.openai import tokens
from llmlab.emulator.responders import scoped_prompt_key

CREATED_AT = "2024-01-01T00:00:00Z"   # fixed lab marker: same text, same bytes
ZERO = {"total_duration": 0, "load_duration": 0, "prompt_eval_count": 0,
        "prompt_eval_duration": 0, "eval_count": 0, "eval_duration": 0}


def _load(raw: bytes):
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def _line(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"


def _last_user(messages) -> str:
    if not isinstance(messages, list):
        return ""
    for m in reversed(messages):
        if isinstance(m, dict) and m.get("role") == "user":
            c = m.get("content", "")
            return c if isinstance(c, str) else ""
    return ""


def _probes() -> dict:
    models = [m.strip() for m in os.environ.get("LLMLAB_OLLAMA_MODELS", "").split(",") if m.strip()]
    tags = {"models": [{"name": m, "model": m, "size": 0, "digest": "", "details": {}} for m in models]}
    return {
        ("GET", "/"): (b"Ollama is running", "text/plain; charset=utf-8"),
        ("GET", "/api/version"): (json.dumps({"version": "0.0.0-llmlab-lab"}).encode(), "application/json"),
        ("GET", "/api/tags"): (json.dumps(tags, sort_keys=True).encode(), "application/json"),
    }


class OllamaProvider(Provider):
    name = "ollama"
    content_type = "application/json"

    def __init__(self, endpoint: str, probes: bool = False):
        if endpoint not in ("chat", "generate"):
            raise ValueError("endpoint must be chat or generate")
        self.endpoint = endpoint
        self.path = f"/api/{endpoint}"
        self.routes = (("POST", self.path),)
        self.probes = _probes() if probes else {}

    def parse(self, raw: bytes) -> Parsed:
        key = scoped_prompt_key("ollama", self.path, raw)
        data = _load(raw)
        if data is None:  # malformed: still recorded and answered (replay needs pairs)
            return Parsed(prompt_key=key)
        model = str(data.get("model") or "unknown")
        stream = data.get("stream") is not False   # Ollama default: streaming ON
        if self.endpoint == "chat":
            text = _last_user(data.get("messages"))
        else:
            parts = [data.get("system"), data.get("prompt")]
            text = "\n".join(p for p in parts if isinstance(p, str) and p)
        return Parsed(prompt_key=key, model=model, text=text, stream=stream)

    def media_type(self, parsed: Parsed) -> str:
        return "application/x-ndjson" if parsed.stream else self.content_type

    def _piece(self, t: str) -> dict:
        if self.endpoint == "chat":
            return {"message": {"role": "assistant", "content": t}}
        return {"response": t}

    def render(self, text: str, parsed: Parsed) -> bytes:
        base = {"model": parsed.model, "created_at": CREATED_AT}
        done = {"done": True, "done_reason": "stop", **ZERO}
        if self.endpoint == "generate":
            done["context"] = []
        if parsed.stream:
            lines = [_line({**base, **self._piece(t), "done": False}) for t in tokens(text)]
            lines.append(_line({**base, **self._piece(""), **done}))
            return b"".join(lines)
        return json.dumps({**base, **self._piece(text), **done}, sort_keys=True).encode("utf-8")

    def chunks(self, wire: bytes, parsed: Parsed) -> list:
        return split_keep(wire, b"\n") if parsed.stream else [wire]


def ollama_providers() -> list:
    return [OllamaProvider("chat", probes=True), OllamaProvider("generate")]
