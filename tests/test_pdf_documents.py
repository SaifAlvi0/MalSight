"""PDF pipeline: identification, routing, the pdf tool's detections and the
PDF triage rules. The PDFs are tests/pdf_corpus/build.py's crafted set, built
in memory (no network). The full set, with real-world pdf.js documents, is
exercised by tests/pdf_corpus/evaluate.py.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("pypdf")

from malsight.ingest.magic import identify  # noqa: E402
from malsight.intel import correlation  # noqa: E402
from malsight.router import analysis_router  # noqa: E402
from malsight.tools.base import ToolContext, get_tool  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "pdf_build", Path(__file__).parent / "pdf_corpus" / "build.py")
pdf_build = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pdf_build)
CRAFTED = pdf_build.crafted()


def _run(data: bytes):
    ident = identify(data, ".pdf")
    decision = analysis_router.route(ident)
    assert decision.accepted, decision.reason
    result = get_tool("pdf").run(ToolContext(sample_id="MS-TEST-PDF", data=data,
                                             identification=ident, variant=decision.variant,
                                             in_memory=True))
    assert result.status == "completed", result.error
    return result, {e["key"] for e in result.evidence}


def test_pdf_routes_to_the_pdf_pipeline_without_pe_tools():
    decision = analysis_router.route(identify(CRAFTED["p_clean.pdf"], ".pdf"))
    assert decision.pipeline.name == "pdf"
    assert not {"lief", "pefile", "capa", "floss", "ghidra", "unpack"} & set(decision.tool_plan)


def test_header_after_junk_is_still_a_pdf_and_is_flagged():
    ident = identify(CRAFTED["p_header_offset.pdf"], ".pdf")
    assert ident.file_format == "pdf" and any("offset" in w for w in ident.warnings)
    _result, keys = _run(CRAFTED["p_header_offset.pdf"])
    assert "pdf.header_offset" in keys


def test_clean_pdf_and_plain_link_have_no_active_content():
    for name in ("p_clean.pdf", "p_link.pdf", "p_embedded_txt.pdf"):
        _result, keys = _run(CRAFTED[name])
        assert "pdf.no_active_content" in keys, name


def test_form_calculation_script_is_not_an_automatic_action():
    _result, keys = _run(CRAFTED["p_js_form.pdf"])
    assert "pdf.javascript" in keys and "pdf.autoaction" not in keys


@pytest.mark.parametrize("name, wanted", [
    ("p_js_openaction.pdf", {"pdf.javascript", "pdf.autoaction"}),
    ("p_js_exploit.pdf", {"pdf.js_exploit", "pdf.autoaction"}),
    ("p_heap_spray.pdf", {"pdf.heap_spray"}),
    ("p_js_obfuscated.pdf", {"pdf.js_obfuscation", "pdf.autoaction"}),
    ("p_launch_cmd.pdf", {"pdf.launch_command", "pdf.autoaction"}),
    ("p_launch_app.pdf", {"pdf.launch", "pdf.autoaction"}),
    ("p_embedded_exe.pdf", {"pdf.embedded_executable"}),
    ("p_name_obfuscated.pdf", {"pdf.name_obfuscation", "pdf.autoaction"}),
    ("p_objstm_js.pdf", {"pdf.javascript", "pdf.autoaction"}),
    ("p_submit_form.pdf", {"pdf.submit_form"}),
    ("p_encrypted_empty.pdf", {"pdf.encrypted", "pdf.javascript", "pdf.autoaction"}),
])
def test_each_technique_is_detected(name, wanted):
    _result, keys = _run(CRAFTED[name])
    assert wanted <= keys, sorted(keys)
    assert "pdf.no_active_content" not in keys


def test_javascript_hidden_in_an_object_stream_is_invisible_to_a_byte_scan():
    result, _keys = _run(CRAFTED["p_objstm_js.pdf"])
    assert "/JavaScript" not in result.summary["keywords"]       # the byte scan is blind
    assert result.summary["javascript"]                            # the object walk is not


def test_unknown_password_is_recorded_not_guessed():
    result, keys = _run(CRAFTED["p_encrypted_unknown.pdf"])
    assert "pdf.encrypted" in keys and "pdf.no_active_content" not in keys
    assert result.summary["decrypted"] is None


def test_unparseable_pdf_does_not_claim_to_be_clean():
    noise = bytes((i * 131 + 7) % 251 for i in range(6000))
    _result, keys = _run(b"%PDF-1.7\n" + noise)
    assert "pdf.malformed" in keys and "pdf.no_active_content" not in keys


# ---- triage ----------------------------------------------------------------
def _verdict(name: str) -> str:
    result, _keys = _run(CRAFTED[name])
    evidence = result.evidence
    supporting = sum(e["weight"] for e in evidence if e["direction"] == "supporting")
    contradictory = sum(e["weight"] for e in evidence if e["direction"] == "contradictory")
    assessment = SimpleNamespace(supporting_weight=supporting,
                                 contradictory_weight=contradictory,
                                 sufficiency_score=0.7, top_supporting=[])
    return correlation.correlate(evidence_items=evidence, string_values=[], dynamic_events=[],
                                 classification=None, assessment=assessment,
                                 native_ratio=1.0).verdict


@pytest.mark.parametrize("name, verdict", [
    ("p_clean.pdf", "benign"),
    ("p_js_form.pdf", "benign"),
    ("p_js_openaction.pdf", "suspicious"),
    ("p_embedded_exe.pdf", "suspicious"),
    ("p_js_exploit.pdf", "malicious"),
    ("p_heap_spray.pdf", "malicious"),
    ("p_js_obfuscated.pdf", "malicious"),
    ("p_launch_cmd.pdf", "malicious"),
    ("p_encrypted_unknown.pdf", "unknown"),
])
def test_triage_verdicts(name, verdict):
    assert _verdict(name) == verdict
