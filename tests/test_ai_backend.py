"""Claude backend request/response handling, with the SDK client stubbed."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from malsight.ai import investigator as inv

anthropic = pytest.importorskip("anthropic")


class _FakeMessages:
    def __init__(self, response):
        self.response = response
        self.kwargs = None

    def create(self, **kwargs):
        self.kwargs = kwargs
        return self.response


def _install(monkeypatch, response):
    messages = _FakeMessages(response)
    fake_client = SimpleNamespace(beta=SimpleNamespace(messages=messages))
    monkeypatch.setattr(anthropic, "Anthropic", lambda **kw: fake_client)
    monkeypatch.setattr(inv.settings, "ANTHROPIC_API_KEY", "test-key-not-real")
    return messages


def _ctx():
    return SimpleNamespace(
        sample_id="MS-2026-AAAAA", filename="x.exe", size=1, sha256="0" * 64,
        file_format="pe", variant="pe-exe", evidence_items=[], assessment=None,
        classification=None, correlation=None, dynamic_report=None,
        tool_implementations={}, native_ratio=0.0,
    )


def _response(stop_reason="end_turn", text=None):
    content = [SimpleNamespace(type="thinking", thinking="")]
    if text is not None:
        content.append(SimpleNamespace(type="text", text=text))
    return SimpleNamespace(stop_reason=stop_reason, content=content,
                           stop_details=SimpleNamespace(category="cyber"))


def test_request_uses_structured_output_and_fallbacks(monkeypatch):
    body = {"insights": [{"kind": "summary", "title": "t", "body": "b",
                          "confidence": 0.8, "grounded_in": []}]}
    messages = _install(monkeypatch, _response(text=json.dumps(body)))
    result = inv.AnthropicInvestigator()._call_api(_ctx())

    assert result == body
    sent = messages.kwargs
    assert sent["model"] == inv.settings.ANTHROPIC_MODEL
    assert sent["fallbacks"] == "default"
    assert "server-side-fallback-2026-07-01" in sent["betas"]
    assert sent["output_config"]["format"]["type"] == "json_schema"
    assert sent["output_config"]["format"]["schema"] is inv.INSIGHT_SCHEMA
    assert "temperature" not in sent and "thinking" not in sent


def test_refusal_is_reported_not_parsed(monkeypatch):
    _install(monkeypatch, _response(stop_reason="refusal"))
    with pytest.raises(RuntimeError, match="declined.*cyber"):
        inv.AnthropicInvestigator()._call_api(_ctx())


def test_truncation_is_reported(monkeypatch):
    _install(monkeypatch, _response(stop_reason="max_tokens", text='{"insights": ['))
    with pytest.raises(RuntimeError, match="MALSIGHT_AI_MAX_TOKENS"):
        inv.AnthropicInvestigator()._call_api(_ctx())


def test_schema_is_strict():
    item = inv.INSIGHT_SCHEMA["properties"]["insights"]["items"]
    assert item["additionalProperties"] is False
    assert set(item["required"]) == set(item["properties"])
