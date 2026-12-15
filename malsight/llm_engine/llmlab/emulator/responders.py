import json
import os
import time
from pathlib import Path

from llmlab.evidence.store import EvidenceStore, sha256_bytes

SCRIPTED_TEXT = "Hello from the lab emulator. This is a harmless scripted message."


def prompt_key(raw: bytes) -> str:
    """SHA-256 of the FULL parsed JSON request (sorted keys, no whitespace).

    Formatting and key order are ignored. Every field counts, so a changed
    temperature or max_tokens does not match an old recording.
    Invalid JSON falls back to hashing the raw bytes.
    """
    try:
        data = json.loads(raw)
        canonical = json.dumps(
            data, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        return sha256_bytes(canonical)
    except (ValueError, TypeError):
        return sha256_bytes(raw)


def scoped_prompt_key(provider: str, path: str, raw: bytes) -> str:
    """Prompt key for non-OpenAI providers. Provider and path are part of the
    hash, so a /api/chat recording can never answer /api/generate. The OpenAI
    key (prompt_key above) is unchanged, so old stores keep working."""
    prefix = f"{provider}\n{path}\n".encode("utf-8")
    try:
        data = json.loads(raw)
        canonical = json.dumps(
            data, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        return sha256_bytes(prefix + canonical)
    except (ValueError, TypeError):
        return sha256_bytes(prefix + raw)


def _recorded_key(prompt_entry: dict, pbytes: bytes) -> str:
    """Replay index key of a recorded prompt. OpenAI-shaped records (and every
    pre-1.7 store) are re-derived from the stored bytes. Other providers use the
    key stored in the hash-chained meta."""
    meta = prompt_entry.get("meta") or {}
    provider = meta.get("provider")
    if provider in (None, "", "openai"):
        return prompt_key(pbytes)
    stored = meta.get("prompt_key")
    if not isinstance(stored, str) or len(stored) != 64:
        raise ValueError(f"Missing prompt_key in {provider} prompt entry")
    return stored


def _model(raw: bytes) -> str:
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            return str(data.get("model") or "unknown")
    except (ValueError, TypeError):
        pass
    return "unknown"


def prompt_text(raw: bytes) -> str:
    """Text of the last user message (used by scripted rules)."""
    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            return ""
        messages = data.get("messages", [])
        if not isinstance(messages, list):
            return ""
        for message in reversed(messages):
            if not isinstance(message, dict) or message.get("role") != "user":
                continue
            content = message.get("content", "")
            if isinstance(content, str):
                return content
            if isinstance(content, list):
                parts = []
                for part in content:
                    if isinstance(part, dict) and isinstance(part.get("text", ""), str):
                        parts.append(part.get("text", ""))
                return " ".join(parts)
            return ""
    except (ValueError, TypeError):
        pass
    return ""


def chat_response(model: str, text: str) -> bytes:
    return json.dumps(
        {
            "id": "chatcmpl-lab-scripted",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": text},
                    "finish_reason": "stop",
                }
            ],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        },
        sort_keys=True,
    ).encode("utf-8")


class ScriptedResponder:
    """Ordered substring rules on the last user message, else a default."""

    source = "emulator-scripted"

    def __init__(self, default_text=SCRIPTED_TEXT, rules=None, script_sha256=None):
        self.default_text = default_text
        self.rules = rules or []
        self.script_sha256 = script_sha256
        if not isinstance(self.default_text, str):
            raise ValueError("Scripted default must be a string")
        if not isinstance(self.rules, list):
            raise ValueError("Scripted rules must be a list")
        for i, rule in enumerate(self.rules):
            if (
                not isinstance(rule, dict)
                or not isinstance(rule.get("match"), str)
                or not isinstance(rule.get("text"), str)
                or not rule["match"]
            ):
                raise ValueError(f"Invalid scripted rule at index {i}")

    def respond(self, raw: bytes):
        return self._select(prompt_text(raw), lambda chosen: chat_response(_model(raw), chosen))

    def choose(self, prompt: str):
        """Provider-neutral: (scripted text, meta) for a prompt string."""
        return self._select(prompt, lambda chosen: chosen)

    def respond_for(self, provider, parsed):
        """Provider-aware: scripted text rendered in the provider's wire format."""
        return self._select(parsed.text, lambda chosen: provider.render(chosen, parsed))

    def _select(self, prompt, build):
        text = (prompt or "").lower()
        chosen, selected = self.default_text, "default"
        for i, rule in enumerate(self.rules):  # first match wins
            if rule["match"].lower() in text:
                chosen, selected = rule["text"], i
                break
        meta = {"script_rule": selected}
        if self.script_sha256:
            meta["script_sha256"] = self.script_sha256
        return build(chosen), meta


class ReplayResponder:
    """Replays exact response bytes from a verified evidence run.

    Fail-closed loading:
      1. verify() the source evidence
      2. every prompt and response needs a unique request_id
      3. reject orphan responses and prompts without responses
      4. re-check prompt and response blob hashes
      5. index by prompt_key (first recording wins)
    The verified response bytes are cached in memory, so replay never
    re-reads the disk and never regenerates a response.
    """

    source = "emulator-replay"

    def __init__(self, root):
        self.root = Path(root)
        log_path = self.root / "log.jsonl"
        if not log_path.is_file():
            raise FileNotFoundError(f"No evidence log found in {self.root}")

        problems = EvidenceStore(self.root).verify()
        if problems:
            raise ValueError(
                f"Refusing to replay: source evidence integrity failed: {problems}"
            )

        try:
            entries = [
                json.loads(line)
                for line in log_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
        except (OSError, ValueError) as exc:
            raise ValueError(f"Unable to read replay evidence log: {exc}") from exc

        prompts, responses = {}, {}
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError("Invalid evidence entry")
            kind = entry.get("type")
            if kind not in ("prompt", "response"):
                continue
            meta = entry.get("meta")
            if not isinstance(meta, dict):
                raise ValueError(f"Missing metadata in {kind} entry")
            rid = meta.get("request_id")
            if not rid:
                raise ValueError(f"Missing request_id in {kind} entry")
            target = prompts if kind == "prompt" else responses
            if rid in target:
                raise ValueError(f"Duplicate {kind} for request_id {rid}")
            if not entry.get("id") or not entry.get("sha256"):
                raise ValueError(f"Incomplete {kind} evidence entry")
            target[rid] = entry

        orphaned = set(responses) - set(prompts)
        if orphaned:
            raise ValueError(f"Responses without matching prompts: {sorted(orphaned)}")
        missing = set(prompts) - set(responses)
        if missing:
            raise ValueError(f"Recorded prompts without responses: {sorted(missing)}")

        self.index = {}
        for rid, p in prompts.items():
            r = responses[rid]
            pblob = self.root / "blobs" / p["sha256"]
            rblob = self.root / "blobs" / r["sha256"]
            if not pblob.is_file():
                raise ValueError(f"Missing prompt blob for {rid}")
            if not rblob.is_file():
                raise ValueError(f"Missing response blob for {rid}")
            pbytes = pblob.read_bytes()
            if sha256_bytes(pbytes) != p["sha256"]:
                raise ValueError(f"Prompt blob hash mismatch for {rid}")
            rbytes = rblob.read_bytes()
            if sha256_bytes(rbytes) != r["sha256"]:
                raise ValueError(f"Response blob hash mismatch for {rid}")
            # Cache the verified bytes so replay never re-reads the disk.
            self.index.setdefault(
                _recorded_key(p, pbytes), {"entry": r, "bytes": rbytes}
            )  # first recording wins

        if not self.index:
            raise ValueError("No complete prompt-response pairs found in source evidence")

    def respond(self, raw: bytes):
        return self.lookup(prompt_key(raw))

    def respond_for(self, provider, parsed):
        return self.lookup(parsed.prompt_key)

    def lookup(self, key: str):
        rec = self.index.get(key)
        if rec is None:
            return None, {"prompt_key": key, "replay_from": str(self.root)}
        entry = rec["entry"]
        body = rec["bytes"]  # exact bytes verified at load time
        return body, {
            "replay_of_entry": entry["id"],
            "replay_of_sha256": entry["sha256"],
            "original_source": entry["source"],
            "replay_from": str(self.root),
        }


def build_responder_from_env(default_text=SCRIPTED_TEXT):
    mode = os.environ.get("LLMLAB_MODE", "scripted")
    if mode == "replay":
        root = os.environ.get("LLMLAB_REPLAY_FROM")
        if not root:
            raise ValueError("LLMLAB_REPLAY_FROM is required in replay mode")
        return ReplayResponder(root)
    if mode == "scripted":
        path = os.environ.get("LLMLAB_SCRIPT")
        if path:
            raw = Path(path).read_bytes()
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("Script file must contain a JSON object")
            return ScriptedResponder(
                default_text=data.get("default", default_text),
                rules=data.get("rules", []),
                script_sha256=sha256_bytes(raw),
            )
        return ScriptedResponder(default_text)
    raise ValueError(f"Unknown LLMLAB_MODE: {mode}")
