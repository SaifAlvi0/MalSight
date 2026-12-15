"""Assistant text from a recorded provider response (1.7b).
Understands: OpenAI JSON, OpenAI SSE, Ollama chat/generate JSON and NDJSON.
Raises ValueError when no text can be recognised (never returns a guess)."""
import json


def _piece(obj):
    if not isinstance(obj, dict):
        return None
    choices = obj.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        c = choices[0]
        for k in ("message", "delta"):
            m = c.get(k)
            if isinstance(m, dict):
                v = m.get("content")
                return v if isinstance(v, str) else ""
        return c["text"] if isinstance(c.get("text"), str) else None
    m = obj.get("message")
    if isinstance(m, dict) and "content" in m:
        v = m["content"]
        return v if isinstance(v, str) else ""
    if isinstance(obj.get("response"), str):
        return obj["response"]
    return None


def response_text(raw) -> str:
    s = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else str(raw)
    s = s.strip()
    if not s:
        raise ValueError("empty response")
    try:
        whole = json.loads(s)
    except ValueError:
        whole = None
    else:
        piece = _piece(whole)
        if piece is None:
            raise ValueError("unrecognised response shape")
        return piece
    parts, seen = [], False
    for line in s.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            line = line[5:].strip()
        if not line or line == "[DONE]":
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        piece = _piece(obj)
        if piece is not None:
            seen = True
            parts.append(piece)
    if not seen:
        raise ValueError("no response text found")
    return "".join(parts)
