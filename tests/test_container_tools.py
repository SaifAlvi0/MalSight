"""Containerised tool execution (capa / FLOSS from the MalSight image on hosts
that cannot run them natively). No Docker is needed: the runtime check is
replaced, and only the command that would be run is inspected."""
from __future__ import annotations

import pytest

from malsight.config import settings
from malsight.core import exec_guard
from malsight.core.exceptions import ToolInvocationError


@pytest.fixture()
def container(monkeypatch):
    monkeypatch.setattr(settings, "TOOL_CONTAINER_IMAGE", "malsight:1.0")
    monkeypatch.setattr(settings, "CONTAINER_TOOLS", frozenset({"capa", "floss"}))
    monkeypatch.setattr(exec_guard, "container_runtime",
                        lambda **_: (True, "docker", ""))
    monkeypatch.setattr(exec_guard, "_resolve_on_host", lambda name, path: exec_guard.ToolResolution(
        name, False, None, "missing", "Not found on PATH"))
    exec_guard.clear_resolution_cache()
    yield
    exec_guard.clear_resolution_cache()


def test_missing_tool_resolves_to_the_container(container):
    found = exec_guard.resolve("capa")
    assert found.available and found.source == "container"
    assert found.path == "malsight:1.0:/opt/tools/bin/capa"


def test_tools_not_listed_stay_on_the_host(container):
    assert not exec_guard.resolve("diec").available


def test_detect_it_easy_can_run_from_the_container(container, monkeypatch):
    """Ubuntu 26.04 has no Qt 5 for DIE's Linux build; the image carries it."""
    monkeypatch.setattr(settings, "CONTAINER_TOOLS", frozenset({"capa", "floss", "diec"}))
    exec_guard.clear_resolution_cache()
    found = exec_guard.resolve("diec")
    assert found.available and found.source == "container"
    assert found.path == "malsight:1.0:/usr/bin/diec"


def test_reason_given_when_docker_is_unavailable(container, monkeypatch):
    monkeypatch.setattr(exec_guard, "container_runtime",
                        lambda **_: (False, None, "Docker is not running"))
    found = exec_guard.resolve("floss")
    assert not found.available
    assert "Docker is not running" in found.reason


def test_container_command_is_locked_down(container, tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    argv, shown, name = exec_guard._container_argv("capa", ["-j", str(sample)], {1})

    joined = " ".join(argv)
    for flag in ("--rm", "--network none", "--read-only", "--cap-drop ALL",
                 "--security-opt no-new-privileges", "--pids-limit"):
        assert flag in joined
    assert "type=bind,source={0},target=/work/arg1.bin,readonly".format(sample.resolve()) in argv
    assert argv[argv.index("--entrypoint") + 1] == "/opt/tools/bin/capa"
    assert argv[-3:] == ["malsight:1.0", "-j", "/work/arg1.bin"]
    assert shown == ["-j", "/work/arg1.bin"]
    assert name.startswith("malsight-tool-capa-")


def test_only_input_files_can_be_mounted(container, tmp_path):
    with pytest.raises(ToolInvocationError):
        exec_guard._container_argv("floss", [str(tmp_path)], {0})


def test_disabled_without_an_image(monkeypatch):
    monkeypatch.setattr(settings, "TOOL_CONTAINER_IMAGE", "")
    exec_guard._container_state["checked"] = None
    usable, _, reason = exec_guard.container_runtime(refresh=True)
    assert not usable and "MALSIGHT_TOOL_CONTAINER_IMAGE" in reason
