"""Office document pipeline: identification, routing, the oletools tool, the
document triage rules and the document-aware evidence assessment.

The documents are built in memory from tests/doc_corpus/build.py's crafted
set (no network, nothing written to disk). The full oletools test files are
exercised by the acceptance test, tests/doc_corpus/evaluate.py.
"""
from __future__ import annotations

import importlib.util
import io
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("oletools")

from malsight.assessment.evaluator import assess  # noqa: E402
from malsight.ingest.magic import identify  # noqa: E402
from malsight.intel import correlation  # noqa: E402
from malsight.router import analysis_router  # noqa: E402
from malsight.tools.base import ToolContext, get_tool  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "doc_build", Path(__file__).parent / "doc_corpus" / "build.py")
doc_build = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(doc_build)
CRAFTED = doc_build.crafted()


def _xlm_workbook(auto_open: bool = True) -> bytes:
    """Minimal .xlsm whose only code is an Excel 4.0 macro sheet."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("[Content_Types].xml",
                    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/'
                    'content-types"><Override PartName="/xl/workbook.xml" ContentType='
                    '"application/vnd.ms-excel.sheet.macroEnabled.main+xml"/></Types>')
        zf.writestr("xl/workbook.xml",
                    '<workbook><definedNames>{0}</definedNames></workbook>'.format(
                        '<definedName name="_xlnm.Auto_Open">Macro1!$A$1</definedName>'
                        if auto_open else ""))
        zf.writestr("xl/macrosheets/sheet1.xml",
                    '<xm:macrosheet><c><f>ALERT("MalSight test")</f></c>'
                    '<c><f>HALT()</f></c></xm:macrosheet>')
    return buffer.getvalue()


def _run(name: str, data: bytes):
    ident = identify(data, "." + name.rsplit(".", 1)[-1])
    decision = analysis_router.route(ident)
    assert decision.accepted, decision.reason
    ctx = ToolContext(sample_id="MS-TEST-DOC", data=data, identification=ident,
                      variant=decision.variant, in_memory=True)
    result = get_tool("oletools").run(ctx)
    assert result.status == "completed", result.error
    return ident, decision, result, {e["key"] for e in result.evidence}


# ---- identification and routing --------------------------------------------
def test_ooxml_is_identified_and_routed_to_the_office_pipeline():
    ident, decision, _result, _keys = _run("c.docx", CRAFTED["c_clean.docx"])
    assert ident.file_format == "ooxml"
    assert decision.pipeline.name == "office"
    assert not {"lief", "pefile", "capa", "floss", "ghidra", "unpack"} & set(decision.tool_plan)


def test_a_plain_zip_is_not_an_office_document():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("notes.txt", "x" * 400)
    assert identify(buffer.getvalue(), ".docx").file_format != "ooxml"


def test_rtf_is_identified():
    assert identify(b"{\\rtf1\\ansi " + b"Hello " * 100 + b"}", ".rtf").file_format == "rtf"


# ---- the oletools tool -----------------------------------------------------
def test_clean_document_has_no_active_content():
    _ident, _decision, result, keys = _run("c.docx", CRAFTED["c_clean.docx"])
    assert keys == {"office.inspected", "office.no_active_content"}
    clean = next(e for e in result.evidence if e["key"] == "office.no_active_content")
    assert clean["direction"] == "contradictory" and clean["weight"] > 0


def test_dde_field_running_a_command_is_detected():
    _ident, _decision, _result, keys = _run("c.docx", CRAFTED["c_dde_command.docx"])
    assert "office.dde_command" in keys
    assert "office.no_active_content" not in keys


def test_remote_template_injection_is_detected():
    _ident, _decision, result, keys = _run("c.docx", CRAFTED["c_remote_template.docx"])
    assert "office.remote_template" in keys
    hit = next(e for e in result.evidence if e["key"] == "office.remote_template")
    assert hit["attack_technique"] == "T1221"
    assert "templates.malsight-test.example" in hit["value"]


def test_excel4_macro_sheet_in_ooxml_is_detected():
    """olevba does not see XLM in .xlsm; the macro-sheet scan does."""
    _ident, _decision, result, keys = _run("w.xlsm", _xlm_workbook())
    assert {"office.xlm_macros", "office.autoexec"} <= keys
    assert result.summary["macro_sheets"] == ["xl/macrosheets/sheet1.xml"]


def test_excel4_macro_sheet_without_auto_open_is_not_autoexec():
    _ident, _decision, _result, keys = _run("w.xlsm", _xlm_workbook(auto_open=False))
    assert "office.xlm_macros" in keys and "office.autoexec" not in keys


def test_cmd_slash_c_counts_as_a_command():
    from malsight.tools.office_tool import _EXECUTE

    assert _EXECUTE.search("cmd /c calc.exe")
    assert _EXECUTE.search('DDEAUTO c:\\windows\\system32\\cmd.exe "/k calc.exe"')
    assert not _EXECUTE.search("Quarterly summary of commands issued")


# ---- triage rules ----------------------------------------------------------
def _doc_ev(key, severity="high", weight=2.0, value="x", technique=None):
    return {"source_tool": "oletools", "attack_technique": technique, "severity": severity,
            "weight": weight, "direction": "supporting", "key": key, "value": value,
            "category": "document", "confidence": 0.85, "context": {}}


def _correlate(evidence):
    supporting = sum(e["weight"] for e in evidence if e["direction"] == "supporting")
    assessment = SimpleNamespace(supporting_weight=supporting, contradictory_weight=0.0,
                                 sufficiency_score=0.7, top_supporting=[])
    return correlation.correlate(evidence_items=evidence, string_values=[], dynamic_events=[],
                                 classification=None, assessment=assessment, native_ratio=1.0)


def test_auto_run_macro_is_suspicious_not_malicious():
    result = _correlate([_doc_ev("office.vba_macros", "low", 0.6),
                         _doc_ev("office.autoexec", technique="T1204.002")])
    assert result.verdict == "suspicious" and result.threat_score >= 40


def test_macros_without_a_trigger_stay_benign():
    result = _correlate([_doc_ev("office.vba_macros", "low", 0.6)])
    assert result.verdict == "benign"


def test_dde_command_is_decisive():
    result = _correlate([_doc_ev("office.dde_command", "critical", 3.0, technique="T1559.002")])
    assert result.verdict == "malicious" and result.threat_score >= 55


def test_undecryptable_document_is_unknown_not_benign():
    result = _correlate([_doc_ev("office.encrypted", "medium", 1.4, "unknown password",
                                 technique="T1027")])
    assert result.verdict == "unknown"
    assert "password" in result.rationale


# ---- document-aware assessment ---------------------------------------------
def test_assessment_does_not_ask_for_pe_tools_on_a_document():
    evidence = [{"key": "office.inspected", "category": "document", "direction": "neutral",
                 "weight": 0.0, "confidence": 0.85, "value": "Word document"}]
    result = assess(evidence, variant="office-ooxml", tools_run={"oletools", "yara"})
    tools = {m.tool for m in result.missing}
    assert not {"lief", "capa", "floss", "ghidra", "dynamic"} & tools
    assert result.recommendation != "request_dynamic"
    assert result.coverage["expected_total"] == 1 and result.coverage["covered"] == 1


def test_pe_assessment_is_unchanged():
    result = assess([], variant="pe-exe", tools_run=set())
    assert result.coverage["expected_total"] == 8
    assert "ghidra" in {m.tool for m in result.missing}
