"""Native tools run under a memory ceiling on POSIX hosts (exec_guard).

FLOSS used 27 GB in 28 s on a PE with a corrupted section table before the
kernel killed it; without a ceiling one such upload can starve the database
and the web app. These tests pin how the ceiling is applied.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys

import pytest

from malsight.config import settings
from malsight.core import exec_guard


@pytest.fixture()
def prlimit(monkeypatch):
    monkeypatch.setattr(exec_guard.shutil, "which",
                        lambda name: "/usr/bin/prlimit" if name == "prlimit" else None)
    monkeypatch.setattr(settings, "TOOL_MEMORY_LIMIT_MB", 6144)


def test_tool_is_wrapped_in_prlimit(prlimit):
    argv = exec_guard._memory_limited("floss", ["/opt/tools/bin/floss", "-j", "/tmp/x"])
    assert argv == ["/usr/bin/prlimit", "--as={0}".format(6144 * 1024 * 1024), "--",
                    "/opt/tools/bin/floss", "-j", "/tmp/x"]


def test_ghidra_is_exempt(prlimit):
    """The JVM reserves address space up front and caps its own heap."""
    argv = ["/opt/ghidra/support/analyzeHeadless", "/tmp/p", "x"]
    assert exec_guard._memory_limited("analyzeHeadless", argv) == argv


def test_vmrun_is_exempt(prlimit):
    # vmrun starts the VM process, which maps the guest's RAM; under the ceiling
    # VMware cancels the start ("The operation was canceled").
    argv = ["/home/u/vmware-fix/vmrun", "-T", "ws", "start", "/vm/win10.vmx", "nogui"]
    assert exec_guard._memory_limited("vmrun", argv) == argv


def test_other_tools_keep_the_ceiling_next_to_vmrun(prlimit):
    assert exec_guard._memory_limited("yara", ["yara", "r", "f"])[0] == "/usr/bin/prlimit"


def test_zero_disables_the_ceiling(prlimit, monkeypatch):
    monkeypatch.setattr(settings, "TOOL_MEMORY_LIMIT_MB", 0)
    assert exec_guard._memory_limited("capa", ["capa", "f"]) == ["capa", "f"]


def test_without_prlimit_the_tool_still_runs(monkeypatch):
    monkeypatch.setattr(exec_guard.shutil, "which", lambda name: None)
    monkeypatch.setattr(settings, "TOOL_MEMORY_LIMIT_MB", 6144)
    assert exec_guard._memory_limited("capa", ["capa", "f"]) == ["capa", "f"]


@pytest.mark.skipif(os.name == "nt" or not shutil.which("prlimit"),
                    reason="prlimit is a Linux (util-linux) command")
def test_the_ceiling_really_stops_a_runaway_allocation():
    """End to end: a process asking for 2 GB under a 512 MB ceiling fails."""
    hog = [sys.executable, "-c", "b = bytearray(2 * 1024 ** 3)"]
    limited = subprocess.run(["prlimit", "--as={0}".format(512 * 1024 * 1024), "--", *hog],
                             capture_output=True, timeout=60)
    assert limited.returncode != 0
    assert b"MemoryError" in limited.stderr
