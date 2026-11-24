"""Static unpacking, Go/Rust-aware strings, and indicator hygiene.

Regression for a real UPX-packed Go stealer: analysed as a stub it scored
"suspicious" with three junk domains; unpacked it is malicious with 16
techniques. These tests cover the parts that need no native tools.
"""
from __future__ import annotations

from malsight.intel.ioc import extract_from_strings
from malsight.tools.base import ToolContext
from malsight.tools.floss_tool import _compiled_language
from malsight.tools.unpack_tool import UnpackTool, upx_markers


def _ctx(data: bytes, sections=()) -> ToolContext:
    ctx = ToolContext(sample_id="MS-2026-TEST1", data=data, identification=None)
    ctx.cache["pe_structure"] = type("PE", (), {"sections": [type("S", (), {"name": n})()
                                                             for n in sections]})()
    return ctx


def test_upx_markers():
    assert upx_markers(_ctx(b"MZ" + b"\x00" * 100, sections=(".text", ".data"))) == []
    assert upx_markers(_ctx(b"MZ" + b"\x00" * 64, sections=("UPX0", "UPX1"))) == ["sections UPX0, UPX1"]
    assert "'UPX!' header" in upx_markers(_ctx(b"MZ" + b"\x00" * 900 + b"UPX!" + b"\x00" * 64))


def test_unpacked_file_is_left_alone():
    result = UnpackTool().analyze(_ctx(b"MZ" + b"\x00" * 100, sections=(".text",)))
    assert result.summary == {"packed": False} and not result.evidence


def test_packed_file_without_upx_is_reported_not_hidden(monkeypatch):
    # Fixed here rather than probed at import: a busy machine can time the probe out.
    monkeypatch.setattr("malsight.tools.unpack_tool.probe", lambda *a, **k: None)
    result = UnpackTool().analyze(_ctx(b"MZ" + b"\x00" * 100, sections=("UPX0", "UPX1")))
    assert result.summary["packed"] and not result.summary["unpacked"]
    assert result.evidence[0]["key"] == "unpack.unavailable"


def test_language_detection():
    assert _compiled_language(b"junk \xff Go buildinf: more") == "go"
    assert _compiled_language(b"Go build ID: \"abc\"") == "go"
    assert _compiled_language(b"/rustc/90b35a6239c3d8bdabc530a6a0816f7ff89a0aaf/") == "rust"
    assert _compiled_language(b"MZ plain C program") is None


def _found(*strings):
    return {(i.ioc_type, i.value) for i in extract_from_strings(list(strings))
            if not i.known_benign}


def test_random_bytes_in_compressed_data_are_not_domains():
    assert _found("g.lb 6.by d.ke") == set()


def test_code_identifiers_are_not_domains():
    assert _found("runtime.link json.name quic.stream atomic.storei64.atomic.store") == set()


def test_url_without_a_real_host_is_skipped():
    assert _found("https://checkingMemory") == set()


def test_real_indicators_survive():
    found = _found("beacon https://update.malsight-c2.example/gate", "fallback evil-c2.top",
                   "short link http://t.co/x")
    assert ("url", "https://update.malsight-c2.example/gate") in found
    assert ("domain", "evil-c2.top") in found
    assert ("domain", "t.co") in found          # short, but inside a URL


def test_go_toolchain_hosts_are_known_benign():
    assert _found("see https://go.dev/issue/66821 and golang.org/x/net") == set()
