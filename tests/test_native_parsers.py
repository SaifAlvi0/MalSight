"""Native tool output parsing.

The real binaries are exercised in the Docker image; these tests pin the
parsers to the documented output shapes of capa 9, Detect It Easy 3 and
FLOSS 3 so a format change is caught without the tools installed.
"""
from __future__ import annotations

import json
from contextlib import contextmanager
from pathlib import Path

import pytest

from malsight.core.exceptions import ToolInvocationError
from malsight.core.exec_guard import ToolResolution, ToolResult
from malsight.db.models import ToolImplementation
from malsight.ingest.magic import identify
from malsight.tools import capa_tool, die_tool, floss_tool
from malsight.tools.base import ToolContext
from tests.make_fixtures import build_pe, fixtures


def _ctx() -> ToolContext:
    spec = next(s for s in fixtures() if s.filename == "benign_tool.exe")
    data = build_pe(spec)
    ctx = ToolContext(sample_id="MS-2026-TEST1", data=data,
                      identification=identify(data, ".exe"))

    @contextmanager
    def fake_materialize(suffix=".vir"):
        yield Path("/tmp/sample" + suffix)

    ctx.materialize = fake_materialize  # no vault needed for a parser test
    return ctx


def _patch(monkeypatch, module, stdout: str, returncode: int = 0, stderr: str = ""):
    monkeypatch.setattr(module, "resolve", lambda *a, **k: ToolResolution(
        "tool", True, "/opt/tools/bin/tool", "path"))
    monkeypatch.setattr(module, "run_tool", lambda name, args, **k: ToolResult(
        name=name, argv=list(args), returncode=returncode, stdout=stdout,
        stderr=stderr, duration_ms=5))


# --------------------------------------------------------------------------
CAPA_V9 = {
    "meta": {"version": "9.4.0"},
    "rules": {
        "create process on Windows": {
            "meta": {
                "name": "create process on Windows",
                "namespace": "host-interaction/process/create",
                "scopes": {"static": "basic block", "dynamic": "call"},
                "attack": [], "lib": False,
                "mbc": [{"parts": ["Process", "Create Process"], "objective": "Process",
                         "behavior": "Create Process", "method": "", "id": "C0017"}],
            },
            "matches": [[{"type": "absolute", "value": 4198400}, {"success": True}],
                        [{"type": "absolute", "value": 4198912}, {"success": True}]],
        },
        "inject thread": {
            "meta": {
                "name": "inject thread",
                "namespace": "host-interaction/process/inject",
                "scopes": {"static": "function", "dynamic": "span of calls"},
                "attack": [{"parts": ["Defense Evasion", "Process Injection"],
                            "tactic": "Defense Evasion", "technique": "Process Injection",
                            "subtechnique": "", "id": "T1055"}],
                "mbc": [], "lib": False,
            },
            "matches": [[{"type": "absolute", "value": 4200000}, {"success": True}]],
        },
        "contain loop": {
            "meta": {"name": "contain loop", "namespace": "", "lib": True,
                     "scopes": {"static": "function"}, "attack": [], "mbc": []},
            "matches": [[{"type": "absolute", "value": 4198400}, {"success": True}]],
        },
    },
}


class TestCapaParser:
    def test_v9_result_document(self, monkeypatch):
        _patch(monkeypatch, capa_tool, json.dumps(CAPA_V9))
        result = capa_tool.CapaTool()._run_native(_ctx())

        assert result.implementation == ToolImplementation.NATIVE
        names = {c["name"]: c for c in result.summary["capabilities"]}
        assert set(names) == {"create process on Windows", "inject thread"}  # lib rule dropped
        assert names["inject thread"]["attack"] == "T1055"
        assert names["create process on Windows"]["scope"] == "basic block"
        assert names["create process on Windows"]["match_count"] == 2
        injection = next(e for e in result.evidence if e["key"] == "capa.inject thread")
        assert injection["attack_technique"] == "T1055"
        assert injection["context"]["addresses"] == ["0x401640"]

    def test_ordinary_capabilities_are_context_not_evidence(self, monkeypatch):
        """notepad.exe matches ~30 capa rules (write file, set registry value,
        open clipboard...). Counting those as malicious scored it 50/100."""
        _patch(monkeypatch, capa_tool, json.dumps(CAPA_V9))
        result = capa_tool.CapaTool()._run_native(_ctx())
        by_key = {e["key"]: e for e in result.evidence}
        ordinary = by_key["capa.create process on Windows"]
        assert ordinary["weight"] == 0 and ordinary["direction"] == "neutral"
        injection = by_key["capa.inject thread"]
        assert injection["weight"] > 0 and injection["direction"] == "supporting"

    def test_combined_weight_is_capped(self, monkeypatch):
        rules = {
            "rule {0}".format(i): {
                "meta": {"name": "rule {0}".format(i), "namespace": "persistence/registry/run",
                         "scopes": {"static": "function"}, "attack": [], "mbc": [],
                         "lib": False},
                "matches": [[{"type": "absolute", "value": 4096 + i}, {}]],
            } for i in range(12)}
        _patch(monkeypatch, capa_tool, json.dumps({"rules": rules}))
        result = capa_tool.CapaTool()._run_native(_ctx())
        total = sum(e["weight"] for e in result.evidence if e["weight"] > 0)
        assert total == pytest.approx(capa_tool._NATIVE_WEIGHT_CEILING, rel=0.01)

    def _capture(self, monkeypatch):
        seen = {}
        monkeypatch.setattr(capa_tool, "resolve", lambda *a, **k: ToolResolution(
            "capa", True, "/opt/tools/bin/capa", "path"))

        def fake_run(name, args, **kwargs):
            seen["argv"], seen["path_args"] = list(args), kwargs.get("path_args")
            return ToolResult(name=name, argv=list(args), returncode=0,
                              stdout=json.dumps(CAPA_V9), stderr="", duration_ms=5)
        monkeypatch.setattr(capa_tool, "run_tool", fake_run)
        return seen

    def test_small_binary_gets_full_disassembly(self, monkeypatch):
        seen = self._capture(monkeypatch)
        result = capa_tool.CapaTool()._run_native(_ctx())
        assert seen["argv"][0] == "-j" and "-b" not in seen["argv"]
        assert result.summary["file_scope_only"] is False

    def test_large_binary_runs_at_file_scope_and_says_so(self, monkeypatch):
        """A 10 MB Go trojan made capa hit its 15-minute budget; above the
        size limit the pefile backend answers in seconds, and the report must
        say function-level capabilities were not analysed."""
        seen = self._capture(monkeypatch)
        monkeypatch.setattr(capa_tool.settings, "CAPA_FULL_ANALYSIS_MAX_MB", 0)
        result = capa_tool.CapaTool()._run_native(_ctx())
        assert seen["argv"][:2] == ["-b", "pefile"]
        assert seen["path_args"] == (len(seen["argv"]) - 1,)
        assert result.summary["file_scope_only"] is True
        notice = next(e for e in result.evidence if e["key"] == "capa.file_scope_only")
        assert notice["weight"] == 0
        # The capabilities themselves are still reported.
        assert any(e["key"] == "capa.inject thread" for e in result.evidence)

    def test_pe_parsing_is_context_and_string_references_are_halved(self, monkeypatch):
        def rule(name, namespace):
            return {"meta": {"name": name, "namespace": namespace, "lib": False,
                             "scopes": {"static": "function"}, "attack": [], "mbc": []},
                    "matches": [[{"type": "absolute", "value": 4096}, {}]]}

        doc = {"rules": {
            "parse PE header": rule("parse PE header", "load-code/pe"),
            "reference anti-VM strings targeting Xen":
                rule("reference anti-VM strings targeting Xen", "anti-analysis/anti-vm/vm-detection"),
            "check for sandbox via CPUID": rule("check for sandbox via CPUID",
                                               "anti-analysis/anti-vm/vm-detection"),
        }}
        _patch(monkeypatch, capa_tool, json.dumps(doc))
        by_key = {e["key"]: e for e in capa_tool.CapaTool()._run_native(_ctx()).evidence}
        assert by_key["capa.parse PE header"]["weight"] == 0
        behaviour = by_key["capa.check for sandbox via CPUID"]["weight"]
        mention = by_key["capa.reference anti-VM strings targeting Xen"]["weight"]
        assert mention == pytest.approx(behaviour / 2)

    def test_failure_raises_so_the_fallback_answers(self, monkeypatch):
        _patch(monkeypatch, capa_tool, "", returncode=1, stderr="unsupported file type")
        with pytest.raises(ToolInvocationError):
            capa_tool.CapaTool()._run_native(_ctx())


# --------------------------------------------------------------------------
DIE_V3 = {
    "detects": [{
        "filetype": "PE32",
        "parentfilepart": "Header",
        "values": [
            {"info": "", "name": "Microsoft Visual C/C++", "string": "Compiler: ...",
             "type": "Compiler", "version": "19.36.33030"},
            {"info": "", "name": "UPX", "string": "Packer: UPX(4.24)[NRV,brute]",
             "type": "Packer", "version": "4.24"},
            {"info": "", "name": "Generic", "string": "(Heur)Protector: Generic",
             "type": "(Heur)Protector", "version": ""},
        ],
    }],
}


class TestDieParser:
    def test_nested_v3_detects(self, monkeypatch):
        monkeypatch.setattr(die_tool, "probe", lambda name, path="": name == "diec")
        _patch(monkeypatch, die_tool, json.dumps(DIE_V3))
        result = die_tool.DetectItEasyTool()._run_native(_ctx())

        rows = result.summary["detections"]
        assert [r["name"] for r in rows] == ["Microsoft Visual C/C++", "UPX", "Generic"]
        assert rows[2]["heuristic"] is True
        packer = [e for e in result.evidence if e["key"] == "die.packer"]
        assert packer and packer[0]["value"] == "UPX 4.24"
        protector = [e for e in result.evidence if e["key"] == "die.protector"]
        assert protector and protector[0]["confidence"] < 0.9      # heuristic hit

    def test_unknown_row_is_not_a_detection(self):
        # Verbatim from diec 3.21 on an unrecognised binary.
        rows = die_tool._flatten_detects([{
            "filetype": "PE64", "info": "", "offset": "0", "parentfilepart": "Header",
            "size": "23040",
            "values": [{"info": "", "name": "Unknown", "string": "Unknown: Unknown",
                        "type": "Unknown", "version": ""}]}])
        assert rows == []

    def test_lowercase_types_from_diec_321(self):
        rows = die_tool._flatten_detects([{"filetype": "PE64", "values": [
            {"name": "Microsoft Linker", "type": "linker", "version": "14.38.33145"},
            {"name": "Records", "type": "debug data", "version": ""}]}])
        assert [r["type"] for r in rows] == ["compiler", "debug data"]

    def test_legacy_flat_detects_still_parse(self):
        rows = die_tool._flatten_detects([{"type": "Packer", "name": "UPX", "version": "3.96"}])
        assert rows[0]["type"] == "packer" and rows[0]["name"] == "UPX"


# --------------------------------------------------------------------------
class TestGhidraScript:
    """The Java post-script is generated from a Python string, so every
    backslash is escaped twice. Ghidra rejected an earlier version with
    "unclosed character literal"; pin the exact Java text."""

    def test_java_escapes_survive_python(self):
        from malsight.tools.ghidra_tool import _POST_SCRIPT, _SCRIPT_CLASS

        assert "public class {0} extends GhidraScript".format(_SCRIPT_CLASS) in _POST_SCRIPT
        assert "if (c == '\"' || c == '\\\\') { b.append('\\\\').append(c); }" in _POST_SCRIPT
        assert 'String.format("\\\\u%04x", (int) c)' in _POST_SCRIPT
        assert 'new StringBuilder("\\"")' in _POST_SCRIPT
        # Java treats \u as a unicode escape anywhere in source when preceded
        # by an even number of backslashes - make sure none slipped in.
        import re
        assert not re.search(r'(?<!\\)(\\\\)*\\u(?![0-9a-fA-F]{4})', _POST_SCRIPT)


# --------------------------------------------------------------------------
FLOSS_V3 = {
    "metadata": {"version": "3.1.1"},
    "strings": {
        "static_strings": [],
        "stack_strings": [{"function": 4198400, "string": "cmd.exe /c whoami",
                           "encoding": "ASCII", "program_counter": 4198500,
                           "stack_pointer": 1, "original_stack_pointer": 2,
                           "offset": 16, "frame_offset": 32}],
        "tight_strings": [],
        "decoded_strings": [{"address": 4210688, "address_type": "GLOBAL",
                             "string": "http://example.invalid/payload",
                             "encoding": "ASCII", "decoded_at": 4198600,
                             "decoding_routine": 4198700}],
    },
}


class TestFlossParser:
    def test_v3_strings(self, monkeypatch):
        _patch(monkeypatch, floss_tool, json.dumps(FLOSS_V3))
        result = floss_tool.FlossTool()._run_native(_ctx())
        assert result.summary["stack_count"] == 1
        assert result.summary["decoded_count"] == 1
        assert result.summary["static_count"] > 0          # filled from the fallback

    def test_failure_raises(self, monkeypatch):
        _patch(monkeypatch, floss_tool, "", returncode=2)
        with pytest.raises(ToolInvocationError):
            floss_tool.FlossTool()._run_native(_ctx())


# --------------------------------------------------------------------------
class TestFamilyAttribution:
    def test_zero_weight_context_cannot_name_a_family(self):
        """crypt32.dll was labelled "Ransomware" from an imported crypto API
        that carried no weight. Only evidence that counted may name a family."""
        from malsight.intel.correlation import CorrelationResult, infer_family

        context_only = [{"key": "import.api.CryptEncrypt", "category": "import",
                         "direction": "neutral", "weight": 0.0,
                         "attack_technique": "T1486", "context": {}}]
        family, _ = infer_family(context_only, CorrelationResult())
        assert family is None

        counted = [dict(context_only[0], direction="supporting", weight=2.0)]
        family, _ = infer_family(counted, CorrelationResult())
        assert family == "Ransomware"
