"""A .NET assembly's one-function import table is not a packer sign.

Every .NET executable imports exactly mscoree.dll!_CorExeMain (the CLR loader);
its real dependencies are in the metadata. Found while evaluating the benign
control of the dynamic lab (ms_benign_backup.exe, compiled with csc).
"""
from __future__ import annotations

from pathlib import Path

import pytest

from malsight.tools.pe_structure import parse_pe
from malsight.tools.structural_evidence import structural_evidence

LAB = Path(__file__).resolve().parents[1] / "data" / "dynamic_lab"
SAMPLES = Path(__file__).resolve().parents[1] / "samples"


@pytest.mark.skipif(not (LAB / "ms_benign_backup.exe").is_file(),
                    reason="build the dynamic lab first (training/lab/build_dynamic_lab.py)")
def test_dotnet_assembly_is_not_flagged_for_minimal_imports():
    pe = parse_pe((LAB / "ms_benign_backup.exe").read_bytes())
    assert pe.is_dotnet and pe.import_count == 1
    assert not any(p["signal"] == "minimal_imports" for p in pe.packer_indicators)
    assert not any(e["key"] == "pe.minimal_imports" for e in structural_evidence(pe, "lief", "native"))


def test_native_binary_with_few_imports_is_still_flagged():
    native = SAMPLES / "packed_dropper.exe"
    if not native.is_file():
        pytest.skip("samples/packed_dropper.exe not built (python tests/make_fixtures.py)")
    pe = parse_pe(native.read_bytes())
    if pe.is_dotnet or not (0 < pe.import_count <= 10):
        pytest.skip("fixture does not have a small native import table")
    assert any(p["signal"] == "minimal_imports" for p in pe.packer_indicators)
