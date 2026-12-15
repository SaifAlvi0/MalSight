"""Provider plugins (1.7). A provider says which routes it serves, how a raw
request becomes prompt_key / model / prompt text / stream flag, and how a reply
is rendered on the wire."""
import os
from dataclasses import dataclass

from llmlab.emulator.responders import chat_response


@dataclass(frozen=True)
class Parsed:
    prompt_key: str
    model: str = "unknown"
    text: str = ""       # text that scripted rules are matched against
    stream: bool = False


class Provider:
    name = ""
    routes = ()          # tuple of (HTTP method, path) that carry prompts
    probes = {}          # {(method, path): (body bytes, content type)}
    content_type = "application/json"

    def parse(self, raw: bytes) -> Parsed:
        raise NotImplementedError

    def media_type(self, parsed: Parsed) -> str:
        return self.content_type

    def render(self, text: str, parsed: Parsed) -> bytes:
        """Full wire bytes for a reply. Default: the legacy OpenAI JSON body."""
        return chat_response(parsed.model, text)

    def chunks(self, wire: bytes, parsed: Parsed) -> list:
        """Split wire bytes for streaming. b''.join(chunks) must equal wire."""
        return [wire]


def split_keep(wire: bytes, sep: bytes) -> list:
    parts = wire.split(sep)
    out = [p + sep for p in parts[:-1]]
    if parts[-1]:
        out.append(parts[-1])
    return out


def default_providers():
    from llmlab.emulator.providers.openai import OpenAIProvider
    return [OpenAIProvider()]


def providers_from_env():
    """LLMLAB_PROVIDERS=openai (default) | ollama | openai,ollama"""
    names = [n.strip().lower() for n in os.environ.get("LLMLAB_PROVIDERS", "openai").split(",")]
    out = []
    for name in [n for n in names if n] or ["openai"]:
        if name == "openai":
            out += default_providers()
        elif name == "ollama":
            from llmlab.emulator.providers.ollama import ollama_providers
            out += ollama_providers()
        else:
            raise ValueError(f"Unknown provider in LLMLAB_PROVIDERS: {name}")
    return out
