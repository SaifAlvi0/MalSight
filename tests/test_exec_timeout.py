"""A tool that outlives its budget is killed with everything it started.

Regression: analyzeHeadless.bat starts java.exe; killing only the batch file
left Java running and holding the output pipes, so a 600 s budget turned into
a 3.5-hour analysis.
"""
from __future__ import annotations

import os
import stat
import time

import pytest

from malsight.core import exec_guard
from malsight.core.exceptions import ToolTimeoutError


@pytest.fixture()
def launcher(tmp_path, monkeypatch):
    """A script that starts a long-running child, like analyzeHeadless does."""
    if os.name == "nt":
        script = tmp_path / "analyzeHeadless.bat"
        script.write_text("@echo off\r\nping -n 120 127.0.0.1 > nul\r\n", encoding="ascii")
    else:
        script = tmp_path / "analyzeHeadless"
        script.write_text("#!/bin/sh\nsleep 120\n", encoding="ascii")
        script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setattr(exec_guard, "resolve", lambda name, path="", **_: exec_guard.ToolResolution(
        name, True, str(script), "explicit", None))
    return script


def test_timeout_kills_the_whole_process_tree(launcher):
    started = time.monotonic()
    with pytest.raises(ToolTimeoutError):
        exec_guard.run_tool(launcher.name, [], timeout=2)
    assert time.monotonic() - started < 30
