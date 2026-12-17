"""
MalSight :: pipeline tests.

Covers identification, routing, the static tool contract, feature engineering,
assessment and the detection outcome on the synthetic fixtures.

The last of those is the one that matters most: it pins the behaviour that an
ordinary Windows system binary is not reported as malicious, which is the
failure mode that makes an analysis platform useless in practice.
"""
from __future__ import annotations

import os
import random
from pathlib import Path

import pytest

from malsight.config import settings
from malsight.core import exec_guard
from malsight.core.exceptions import UnsupportedFileTypeError
from malsight.core.hashing import (
    compute_hashset,
    shannon_entropy,
    ssdeep_compare,
    tlsh_distance,
)
from malsight.ingest.magic import identify
from malsight.ingest.pipeline import extract_extension, validate_upload
from malsight.router import analysis_router
from malsight.tools import base as tool_base
from malsight.tools.pe_structure import parse_pe

FIXTURE_DIR = Path(__file__).resolve().parent.parent / "samples"
# Real, signed Microsoft binaries used as false-positive regression guards.
# On Windows they are read from System32. Elsewhere (Linux, CI) point
# MALSIGHT_WIN_SYSTEM32 at a folder holding copies of notepad.exe,
# kernel32.dll, advapi32.dll and ws2_32.dll; without them these tests skip.
WIN_SYSTEM32 = Path(os.environ.get("MALSIGHT_WIN_SYSTEM32", r"C:\Windows\System32"))
SYSTEM_BINARY = WIN_SYSTEM32 / "notepad.exe"


def _fixture(name: str) -> bytes:
    path = FIXTURE_DIR / name
    if not path.is_file():
        pytest.skip("fixtures not generated; run: python tests/make_fixtures.py")
    return path.read_bytes()


# ==========================================================================
class TestIdentification:
    def test_identifies_a_pe(self):
        ident = identify(_fixture("benign_tool.exe"), ".exe")
        assert ident.is_pe
        assert ident.file_format == "pe"
        assert ident.architecture == "x86-64"
        assert ident.shape == "executable"

    def test_identifies_non_pe_content(self):
        assert identify(b"%PDF-1.7\n" + b"x" * 200, ".pdf").file_format == "pdf"
        assert identify(b"\x7fELF" + b"\x00" * 200, "").file_format == "elf"
        assert identify(b"PK\x03\x04" + b"\x00" * 200, "").file_format == "zip"

    def test_flags_extension_content_mismatch(self):
        """A PDF wearing a .exe extension must be called out, not accepted."""
        ident = identify(b"%PDF-1.7\n" + b"x" * 200, ".exe")
        assert not ident.is_pe
        assert any("Extension" in w for w in ident.warnings)

    def test_never_raises_on_hostile_input(self):
        for payload in (b"", b"MZ", b"MZ" + b"\xff" * 64,
                        b"MZ" + b"\x00" * 60 + b"\xff\xff\xff\xff",
                        bytes(range(256)) * 4):
            identify(payload, ".exe")      # must not raise


class TestValidation:
    def test_accepted_extensions(self):
        for ext in (".exe", ".dll", ".sys", ".scr", ".cpl"):
            assert validate_upload("sample" + ext, 4096) == ext

    def test_every_file_type_the_analysers_read_can_be_uploaded(self):
        # The script analyser reads HTML lure pages and Python; .ocx/.pyd are
        # DLLs. An analyser that the upload check never lets a file reach is
        # dead code (found in the Dec 2026 audit: .html/.py were rejected).
        from malsight.ingest.magic import SCRIPT_LANGUAGES
        for ext in list(SCRIPT_LANGUAGES) + [".ocx", ".pyd"]:
            assert validate_upload("sample" + ext, 4096) == ext

    def test_rejects_unknown_extension(self):
        with pytest.raises(UnsupportedFileTypeError):
            validate_upload("notes.txt", 4096)

    def test_rejects_linux_and_android_files(self):
        for name in ("dropper.elf", "lib.so", "app.apk"):
            with pytest.raises(UnsupportedFileTypeError) as info:
                validate_upload(name, 4096)
            assert "not an accepted file type" in str(info.value)

    def test_rejects_oversize_and_tiny(self):
        from malsight.core.exceptions import FileTooLargeError, MalformedSampleError

        with pytest.raises(FileTooLargeError):
            validate_upload("big.exe", 10 ** 12)
        with pytest.raises(MalformedSampleError):
            validate_upload("tiny.exe", 8)

    def test_extension_comes_from_the_sanitized_name(self):
        assert extract_extension(r"..\..\evil.exe") == ".exe"
        assert extract_extension("archive.tar.gz") == ".gz"


class TestRouting:
    def test_pe_is_accepted(self):
        decision = analysis_router.route(identify(_fixture("benign_tool.exe"), ".exe"))
        assert decision.accepted
        assert decision.pipeline.name == "pe"
        assert "lief" in decision.tool_plan

    def test_linux_executable_is_rejected(self):
        decision = analysis_router.route(identify(b"\x7fELF\x02\x01\x01" + b"\x00" * 200, ".elf"))
        assert not decision.accepted and decision.pipeline is None
        assert "No pipeline handles" in decision.reason

    def test_documents_are_routed_to_their_pipelines(self):
        assert analysis_router.route(identify(b"%PDF-1.7\n" + b"x" * 200, ".pdf")).pipeline.name \
            == "pdf"
        assert analysis_router.route(identify(b"{\\rtf1 " + b"x" * 200, ".rtf")).pipeline.name \
            == "office"

    def test_driver_gets_its_own_variant(self):
        ident = identify(_fixture("benign_tool.exe"), ".exe")
        ident.shape = "driver"
        ident.subsystem = "NATIVE"
        assert analysis_router.route(ident).variant == "pe-driver"


class TestPeParser:
    def test_parses_a_fixture(self):
        pe = parse_pe(_fixture("injector_sim.exe"))
        assert pe.parsed
        assert pe.sections
        assert pe.import_count > 0
        assert "CreateRemoteThread" in pe.imported_api_names
        assert pe.imphash

    def test_detects_packer_sections(self):
        pe = parse_pe(_fixture("packed_dropper.exe"))
        assert any(i["family"] == "UPX" for i in pe.packer_indicators)
        assert max(s.entropy for s in pe.sections) > 7.0

    @pytest.mark.parametrize("payload", [
        b"", b"MZ", b"MZ" + b"\x00" * 1000,
        b"MZ" + b"\x00" * 60 + b"\xff\xff\xff\x7f" + b"\x00" * 100,
        bytes(range(256)) * 20,
    ])
    def test_never_raises_on_malformed_input(self, payload):
        parse_pe(payload)          # must not raise


class TestHashing:
    def test_digests_are_stable(self):
        data = _fixture("benign_tool.exe")
        first, second = compute_hashset(data), compute_hashset(data)
        assert first.sha256 == second.sha256
        assert first.tlsh == second.tlsh
        assert first.ssdeep == second.ssdeep

    def test_entropy_bounds(self):
        assert shannon_entropy(b"") == 0.0
        assert shannon_entropy(b"\x00" * 4096) == 0.0
        assert shannon_entropy(bytes(range(256)) * 16) > 7.9

    def test_similar_inputs_cluster(self):
        base = _fixture("benign_tool.exe")
        near = base + b"appended tail bytes" * 8
        far = _fixture("ransomware_sim.exe")

        a, b, c = (compute_hashset(x) for x in (base, near, far))
        if a.ssdeep and b.ssdeep:
            assert ssdeep_compare(a.ssdeep, b.ssdeep) > ssdeep_compare(a.ssdeep, c.ssdeep)

        # The synthetic fixtures are 3 KB of mostly identical generator output,
        # which real TLSH rightly scores as near-equal; use files with real
        # content variation: an edited copy against an unrelated file.
        rng = random.Random(11)
        original = bytes(rng.randrange(256) for _ in range(40_000))
        edited = original[:20_000] + b"patched in a few bytes" + original[20_022:]
        unrelated = bytes(rng.randrange(256) for _ in range(40_000))
        a, b, c = (compute_hashset(x) for x in (original, edited, unrelated))
        assert tlsh_distance(a.tlsh, b.tlsh) < 30 < tlsh_distance(a.tlsh, c.tlsh)


# ==========================================================================
class TestToolLayer:
    @pytest.mark.parametrize("name", ["die", "lief", "pefile", "yara",
                                      "floss", "capa", "ghidra"])
    def test_every_tool_runs_and_declares_provenance(self, name):
        from malsight.core.security import vault

        data = _fixture("injector_sim.exe")
        # Native tools read the sample through the vault, exactly as in a real
        # run, so it has to be sealed there first.
        vault.store("MS-2026-TEST1", data)
        ctx = tool_base.ToolContext(
            sample_id="MS-2026-TEST1", data=data,
            identification=identify(data, ".exe"), variant="pe-exe",
        )
        try:
            result = tool_base.get_tool(name).run(ctx)
        finally:
            vault.delete("MS-2026-TEST1")

        assert result.status in ("completed", "skipped")
        assert result.implementation in ("native", "library", "fallback")
        for item in result.evidence:
            assert item["category"]
            assert 0.0 <= item["confidence"] <= 1.0
            assert item["direction"] in ("supporting", "contradictory", "neutral")

    def test_a_raising_tool_is_contained(self):
        """Rule 1 of the tool contract: never raise into the agent."""
        class Exploding(tool_base.StaticTool):
            name = "exploding"

            def analyze(self, ctx):
                raise RuntimeError("boom")

        data = _fixture("benign_tool.exe")
        ctx = tool_base.ToolContext(sample_id="MS-2026-TEST1", data=data,
                                    identification=identify(data, ".exe"))
        result = Exploding().run(ctx)
        assert result.status == "failed"
        assert "boom" in result.error


# ==========================================================================
class TestDetectionOutcomes:
    """The behaviour that actually matters."""

    @pytest.fixture(autouse=True)
    def _internal_parsers_only(self, monkeypatch):
        # These fixtures are never sealed into the vault, and native tools read
        # the sample from the vault, so pin the internal parsers: the outcome
        # must not depend on which tools this machine happens to have.
        monkeypatch.setattr(settings, "ALLOW_EXTERNAL_TOOLS", False)
        exec_guard.clear_resolution_cache()
        yield
        exec_guard.clear_resolution_cache()

    @staticmethod
    def _analyse(data: bytes):
        from malsight.assessment.evaluator import assess
        from malsight.features.engineering import FeatureInput, build_features
        from malsight.intel import correlation
        from malsight.ml.classifier import get_classifier

        ident = identify(data, ".exe")
        decision = analysis_router.route(ident)
        hashes = compute_hashset(data)
        pe = parse_pe(data)

        ctx = tool_base.ToolContext(
            sample_id="MS-2026-TEST1", data=data, identification=ident,
            variant=decision.variant,
            hashes={"tlsh": hashes.tlsh, "ssdeep": hashes.ssdeep,
                    "tlsh_impl": hashes.tlsh_impl,
                    "ssdeep_impl": hashes.ssdeep_impl},
        )
        evidence, summaries, impls = [], {}, {}
        for name in ("die", "lief", "pefile", "yara", "floss", "capa", "ghidra"):
            result = tool_base.get_tool(name).run(ctx)
            evidence.extend(result.evidence)
            summaries[name] = result.summary
            impls[name] = result.implementation

        harvest = ctx.cache.get("string_harvest")
        strings = harvest.values if harvest else []
        features = build_features(FeatureInput(
            size=len(data), entropy=hashes.entropy,
            chi_square=hashes.extra.get("chi_square", 0.0), pe=pe,
            tool_summaries=summaries, tool_implementations=impls,
            evidence_items=evidence, string_values=strings,
        ))
        classifier = get_classifier()
        classifier.ensure_ready()
        prediction = classifier.predict(features.values)
        assessment = assess(evidence, variant=decision.variant,
                            tools_run=set(summaries))
        return correlation.correlate(
            evidence_items=evidence, string_values=strings, dynamic_events=[],
            classification=prediction, assessment=assessment,
            native_ratio=features.groups["_coverage"]["native_ratio"],
        )

    @pytest.mark.parametrize("fixture,expected,min_score", [
        ("injector_sim.exe", ("malicious", "suspicious"), 55),
        ("ransomware_sim.exe", ("malicious", "suspicious"), 55),
        ("stealer_sim.exe", ("malicious", "suspicious"), 55),
    ])
    def test_malicious_fixtures_are_flagged(self, fixture, expected, min_score):
        result = self._analyse(_fixture(fixture))
        assert result.verdict in expected
        assert result.threat_score >= min_score

    def test_benign_fixture_is_not_flagged(self):
        result = self._analyse(_fixture("benign_tool.exe"))
        assert result.verdict == "benign"
        assert result.threat_score < 30

    @pytest.mark.skipif(not SYSTEM_BINARY.is_file(),
                        reason="Windows system binary not available")
    def test_a_real_system_binary_is_not_flagged(self):
        """Regression guard for the false-positive class that would make the
        platform unusable: notepad.exe is unsigned at the PE level, imports
        anti-debug and discovery APIs, and has a nonsense reproducible-build
        timestamp. None of that is malicious."""
        result = self._analyse(SYSTEM_BINARY.read_bytes())
        assert result.verdict in ("benign", "unknown")
        assert result.threat_score < 45

    def test_family_attribution_is_specific(self):
        assert self._analyse(_fixture("ransomware_sim.exe")).malware_family == "Ransomware"
        assert self._analyse(_fixture("stealer_sim.exe")).malware_family \
            == "Information stealer"

    def test_packers_are_not_reported_as_malware_families(self):
        """UPX is what a sample is wrapped in, not what it is."""
        result = self._analyse(_fixture("packed_dropper.exe"))
        assert result.malware_family not in ("UPX", "Themida", "VMProtect")

    def test_benign_verdicts_carry_no_family_attribution(self):
        result = self._analyse(_fixture("benign_tool.exe"))
        assert result.verdict == "benign"
        assert result.malware_family is None


SYSTEM_DLLS = [WIN_SYSTEM32 / name for name in ("kernel32.dll", "advapi32.dll", "ws2_32.dll")]


class TestApiProviderFalsePositive:
    """A library that *publishes* an API surface must not be read as *using* it.

    ``kernel32.dll`` imports 1292 names and exports 1697, with 857 in both: it
    forwards ``CreateRemoteThread``, ``VirtualAllocEx`` and ``QueueUserAPC``
    because forwarding is its job. Before this was handled it scored 75/100
    "malicious - process injector", which would make the platform unusable on
    any estate containing Windows.
    """

    @pytest.mark.skipif(not SYSTEM_DLLS[0].is_file(),
                        reason="Windows system DLLs not available")
    def test_forwarded_imports_are_excluded_from_capability(self):
        from malsight.tools.api_intel import capability_api_names

        pe = parse_pe(SYSTEM_DLLS[0].read_bytes())
        behavioural, meta = capability_api_names(pe)

        assert meta["is_api_provider"] is True
        assert meta["forwarded"] > 100
        assert len(behavioural) == meta["behavioural"]
        # The headline injection primitives are forwarded, not used.
        for api in ("CreateRemoteThread", "VirtualAllocEx", "QueueUserAPC"):
            assert api in pe.exports
            assert api not in behavioural

    @pytest.mark.skipif(not SYSTEM_DLLS[0].is_file(),
                        reason="Windows system DLLs not available")
    def test_api_provider_detection(self):
        from malsight.tools.api_intel import api_surface_profile

        assert api_surface_profile(parse_pe(SYSTEM_DLLS[0].read_bytes()))["is_api_provider"]
        # A small program must not be mistaken for a library.
        assert not api_surface_profile(
            parse_pe(_fixture("injector_sim.exe")))["is_api_provider"]

    @pytest.mark.parametrize("dll", SYSTEM_DLLS, ids=lambda p: p.name)
    def test_system_dlls_are_not_flagged(self, dll):
        if not dll.is_file():
            pytest.skip("{0} not available".format(dll.name))
        result = TestDetectionOutcomes._analyse(dll.read_bytes())
        assert result.verdict in ("benign", "unknown"), (
            "{0} scored {1} at {2:.1f} - an API-providing system library is "
            "being read as malicious".format(dll.name, result.verdict,
                                             result.threat_score)
        )
        assert result.threat_score < 45
