import json
import re

from llmlab.emulator.providers import Parsed, Provider, split_keep
from llmlab.emulator.responders import _model, chat_response, prompt_key, prompt_text

# Fixed lab marker instead of the wall clock: the same text always gives the same bytes.
CREATED = 1700000000
_TOKEN = re.compile(r"\s*\S+|\s+")


def tokens(text: str) -> list:
    """Deterministic split into word-like pieces. "".join(tokens(t)) == t always."""
    return _TOKEN.findall(text) or [""]


def _stream_flag(raw: bytes) -> bool:
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return False
    return isinstance(data, dict) and data.get("stream") is True


def _event(obj: dict) -> bytes:
    body = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return b"data: " + body + b"\n\n"


def stream_response(model: str, text: str) -> bytes:
    base = {"id": "chatcmpl-lab-scripted", "object": "chat.completion.chunk",
            "created": CREATED, "model": model}

    def chunk(delta, finish=None):
        return _event({**base, "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})

    out = [chunk({"role": "assistant", "content": ""})]
    out += [chunk({"content": t}) for t in tokens(text)]
    out.append(chunk({}, "stop"))
    out.append(b"data: [DONE]\n\n")
    return b"".join(out)


class OpenAIProvider(Provider):
    name = "openai"
    routes = (("POST", "/v1/chat/completions"),
              ("POST", "/ollama/v1/chat/completions"))  # alias: OpenAI wire format behind an /ollama prefix
    content_type = "application/json"

    def parse(self, raw: bytes) -> Parsed:
        return Parsed(prompt_key=prompt_key(raw), model=_model(raw),
                      text=prompt_text(raw), stream=_stream_flag(raw))

    def media_type(self, parsed: Parsed) -> str:
        return "text/event-stream" if parsed.stream else self.content_type

    def render(self, text: str, parsed: Parsed) -> bytes:
        if parsed.stream:
            return stream_response(parsed.model, text)
        return chat_response(parsed.model, text)

    def chunks(self, wire: bytes, parsed: Parsed) -> list:
        return split_keep(wire, b"\n\n") if parsed.stream else [wire]
