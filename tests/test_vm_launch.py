"""Where the sample runs in the analysis VM (launch from the user's Temp)."""
from pathlib import Path
from types import SimpleNamespace

import pytest

from malsight.config import settings
from malsight.core.exceptions import ToolError
from malsight.dynamic import vmware


@pytest.mark.parametrize("filename, expected", [
    ("db28d5d2a0e2b0320748a4f68156463642ab59671a3c8f7266c23fdffe186ac1.exe",
     "db28d5d2a0e2b0320748a4f68156463642ab59671a3c8f7266c23fdffe186ac1.exe"),
    ("Invoice March.exe", "Invoice_March.exe"),
    ("payload.dll", "payload.exe"),            # the rundll32 copy; the DLL sits beside it
    ("svchost.exe", "MS-1.exe"),               # never Windows' own names
    ("..\\..\\evil.exe", "evil.exe"),          # no path, only the name
    ("", "MS-1.exe"),
    ("???.exe", "MS-1.exe"),
])
def test_launch_name(filename, expected):
    assert vmware.launch_name(filename, "MS-1") == expected


class FakeVm:
    def __init__(self, answer="C:\\Users\\PC\\AppData\\Local\\Temp", fail=False):
        self.answer, self.fail, self.ran = answer, fail, []

    def copy_in(self, host, guest):
        pass

    def run(self, *args, **kwargs):
        if self.fail:
            raise ToolError("vmrun failed")
        self.ran.append(args)

    def copy_out(self, guest, host):
        Path(host).write_text(self.answer + " \r\n")


def _ctx():
    return SimpleNamespace(filename="db28d5d2.exe", sample_id="MS-1")


def test_runs_from_the_users_temp_folder(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "VM_LAUNCH_FROM_TEMP", True)
    report = SimpleNamespace(artifacts={})
    path = vmware._launch_path(FakeVm(), str(tmp_path), _ctx(), "C:\\malsight\\MS-1.exe", report)
    assert path == "C:\\Users\\PC\\AppData\\Local\\Temp\\db28d5d2.exe"
    assert report.artifacts["launch_path"] == path
    # The %-variables travel in a script file, not on vmrun's command line.
    assert "%LOCALAPPDATA%" in (tmp_path / "temp_path.cmd").read_text()


@pytest.mark.parametrize("vm", [FakeVm(fail=True), FakeVm(answer="%LOCALAPPDATA%\\Temp"),
                                FakeVm(answer="C:\\Windows\\System32")])
def test_any_problem_keeps_the_old_location(tmp_path, monkeypatch, vm):
    monkeypatch.setattr(settings, "VM_LAUNCH_FROM_TEMP", True)
    report = SimpleNamespace(artifacts={})
    assert vmware._launch_path(vm, str(tmp_path), _ctx(), "C:\\malsight\\MS-1.exe",
                               report) == "C:\\malsight\\MS-1.exe"


def test_the_setting_turns_it_off(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "VM_LAUNCH_FROM_TEMP", False)
    vm = FakeVm()
    assert vmware._launch_path(vm, str(tmp_path), _ctx(), "C:\\malsight\\MS-1.exe",
                               SimpleNamespace(artifacts={})) == "C:\\malsight\\MS-1.exe"
    assert vm.ran == []


def test_the_process_tree_follows_the_temp_path():
    xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
           "<EventID>1</EventID><TimeCreated SystemTime='2026-12-20T10:00:00.000Z'/></System>"
           "<EventData><Data Name='ProcessGuid'>{g1}</Data><Data Name='ProcessId'>1</Data>"
           "<Data Name='Image'>C:\\Users\\PC\\AppData\\Local\\Temp\\db28d5d2.exe</Data>"
           "<Data Name='CommandLine'>x</Data><Data Name='ParentProcessGuid'>{p}</Data>"
           "</EventData></Event>")
    events, stats = vmware.sysmon_to_events([xml], "C:\\Users\\PC\\AppData\\Local\\Temp\\db28d5d2.exe")
    assert stats["tree_processes"] == 1
