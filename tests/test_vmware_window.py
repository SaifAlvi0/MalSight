"""The check that decides whether the VMware Workstation window must be opened."""
from malsight.dynamic.vmware import _workstation_running

UI = b"/usr/lib/vmware/bin/vmware"


def _proc(root, pid, *argv):
    folder = root / str(pid)
    folder.mkdir()
    (folder / "cmdline").write_bytes(b"\0".join(argv) + b"\0")


def test_open_window_is_recognised(tmp_path):
    _proc(tmp_path, 100, UI)
    assert _workstation_running(tmp_path)


def test_reload_helper_of_a_revert_is_not_the_window(tmp_path):
    _proc(tmp_path, 100, UI, b"--reload", b"/vm/Windows 10 x64.vmx", b"--display=:0.0")
    assert not _workstation_running(tmp_path)
    _proc(tmp_path, 101, UI)
    assert _workstation_running(tmp_path)


def test_other_vmware_programs_are_not_the_window(tmp_path):
    _proc(tmp_path, 100, UI + b"-vmx", b"/vm/Windows 10 x64.vmx")
    _proc(tmp_path, 101, b"/usr/bin/vmware-usbarbitrator")
    assert not _workstation_running(tmp_path)
