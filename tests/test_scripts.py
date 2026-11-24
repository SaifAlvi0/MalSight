"""Script pipeline: identification, routing, layer decoding, behaviour and triage.
The scripts are tests/script_corpus/build.py's inert set, built in memory."""
from __future__ import annotations

import importlib.util
import time
from pathlib import Path

import pytest

from malsight.ingest.magic import identify
from malsight.intel.correlation import corroborated_behaviour
from malsight.router import analysis_router
from malsight.tools import script_tool
from malsight.tools.base import ToolContext, get_tool

_spec = importlib.util.spec_from_file_location("script_build", Path(__file__).parent / "script_corpus" / "build.py")
build = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build)
FILES = build.files()


def _run(name, data=None):
    data = FILES[name] if data is None else data
    ident = identify(data, "." + name.rsplit(".", 1)[1])
    decision = analysis_router.route(ident)
    assert decision.accepted, decision.reason
    result = get_tool("script").run(ToolContext(sample_id="MS-TEST-SCR", data=data, identification=ident,
                                                variant=decision.variant, in_memory=True))
    assert result.status == "completed", result.error
    return decision, result, {e["key"] for e in result.evidence}


@pytest.mark.parametrize("name, variant", [
    ("c_backup.ps1", "script-powershell"), ("c_minified.js", "script-javascript"), ("c_clean.vbs", "script-vbscript"),
    ("c_clean.bat", "script-batch"), ("s_hta.hta", "script-hta"), ("s_utf16.ps1", "script-powershell")])
def test_scripts_route_to_the_script_pipeline(name, variant):
    decision, _result, _keys = _run(name)
    assert decision.variant == variant and decision.pipeline.name == "script"
    assert not {"lief", "capa", "floss", "ghidra"} & set(decision.tool_plan)


def test_binary_content_is_not_a_script():
    noise = bytes((i * 131 + 7) % 251 for i in range(6000))
    assert identify(noise, ".ps1").file_format != "script"
    assert identify(b"MZ" + b"\0" * 400, ".js").file_format != "script"


@pytest.mark.parametrize("name", ["c_backup.ps1", "c_comment_only.ps1", "c_clean.vbs", "c_clean.bat", "c_minified.js"])
def test_clean_scripts_raise_nothing(name):
    _decision, result, keys = _run(name)
    assert "script.no_hostile_behaviour" in keys
    found = corroborated_behaviour(result.evidence)
    assert not (found["decisive"] or found["self_evident"] or found["suspicious"])


@pytest.mark.parametrize("name", ["s_encoded.ps1", "s_ticks.ps1", "s_nested.ps1", "s_format.ps1", "s_carets.bat"])
def test_concealed_downloaders_are_decisive(name):
    _decision, result, keys = _run(name)
    assert {"script.download_execute", "script.obfuscation"} <= keys
    assert corroborated_behaviour(result.evidence)["decisive"]


def test_a_plain_installer_is_suspicious_not_malicious():
    _decision, result, _keys = _run("c_installer.ps1")
    found = corroborated_behaviour(result.evidence)
    assert found["suspicious"] and not found["decisive"]


def test_embedded_program_is_hashed_not_written():
    _decision, result, keys = _run("s_embedded.ps1")
    assert "script.embedded_program" in keys and len(result.summary["payloads"][0]["sha256"]) == 64
    assert corroborated_behaviour(result.evidence)["decisive"]


def test_ordinary_powershell_escapes_are_not_obfuscation():
    body = b'Write-Host "a`nb`tc"\r\nWrite-Host "$script:MSG`Text $script:MSG`Help $script:MSG`Say $x`Yes $y`More"\r\n' * 5
    _decision, _result, keys = _run("x.ps1", body)
    assert "script.obfuscation" not in keys


@pytest.mark.parametrize("text, hidden", [
    ("eval(unescape('%61%6c%65%72%74%28%31%29'))", "alert(1)"),
    ('var s="\\x57\\x53\\x63\\x72\\x69\\x70\\x74";', "WScript"),
    ("eval(String.fromCharCode(97,108,101,114,116,40,39,104,105,39,41))", "alert('hi')"),
])
def test_javascript_escapes_decode(text, hidden):
    layers, _payloads = script_tool.decode_layers(text, "javascript")
    assert any(hidden in layer for _m, _d, layer in layers)


@pytest.mark.parametrize("filler", ["'a'+", "VirtualAlloc ", "Net.Sockets.TCPClient ", "AesManaged ", "`a", "Chr(65)&", "%41",
                                    "(1,2,", "{0}", "A", "powershell -w "])
def test_hostile_input_cannot_stall_the_analysis(filler):
    data = (filler * (400_000 // len(filler))).encode()
    started = time.perf_counter()
    _run("x.ps1", data)
    _run("x.js", data)
    assert time.perf_counter() - started < 25


def test_decoding_is_bounded():
    text = "x"
    import base64
    for _ in range(40):
        text = "$a='" + base64.b64encode(("run this: " + text + " ;").encode()).decode() + "'"
        if len(text) > 200_000:
            break
    layers, _ = script_tool.decode_layers(text, "powershell")
    assert len(layers) <= script_tool.MAX_LAYERS and max(d for _m, d, _t in layers) <= script_tool.MAX_DEPTH
