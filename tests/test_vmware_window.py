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


def test_one_detonation_at_a_time(monkeypatch):
    """Two analyses may run together; only one may use the VM."""
    import threading
    import time

    from malsight.dynamic import sandbox, vmware
    from malsight.dynamic.sandbox import DetonationContext, VMwareBackend

    inside, overlap = [], []

    def fake_detonate(ctx, report):
        if inside:
            overlap.append(ctx.sample_id)
        inside.append(ctx.sample_id)
        time.sleep(0.2)
        inside.remove(ctx.sample_id)

    monkeypatch.setattr(vmware, "detonate", fake_detonate)
    monkeypatch.setattr(VMwareBackend, "available", lambda self: (True, ""))
    backend = VMwareBackend()

    def run(name):
        backend.detonate(DetonationContext(sample_id=name, sha256="0" * 64, filename=name,
                                           file_format="pe", variant="pe-exe",
                                           approved_by="test"))
    threads = [threading.Thread(target=run, args=(n,)) for n in ("a", "b")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert overlap == []
    assert sandbox._VM_LOCK.acquire(blocking=False)
    sandbox._VM_LOCK.release()


def test_dll_launch_picks_an_entry_point():
    from types import SimpleNamespace

    from malsight.dynamic.vmware import dll_launch

    def ctx(name, exports):
        return SimpleNamespace(filename=name, exports=exports)
    path = "C:\\malsight\\S.dll"
    assert dll_launch(ctx("x.dll", ["foo", "DllRegisterServer"]), path)[0] == '"{0}",DllRegisterServer'.format(path)
    assert dll_launch(ctx("x.dll", ["_hidden", "Encrypt"]), path)[0] == '"{0}",Encrypt'.format(path)
    # An export name that could break the launcher script is never used.
    assert dll_launch(ctx("x.dll", ["a&calc"]), path)[0] == '"{0}",#1'.format(path)
    args, how = dll_launch(ctx("x.dll", []), path)
    assert args.endswith(",#1") and "DllMain" in how
    cpl = "C:\\malsight\\S.cpl"
    assert dll_launch(ctx("panel.cpl", ["CPlApplet"]), cpl)[0] == 'shell32.dll,Control_RunDLL "{0}"'.format(cpl)


def test_drivers_are_not_run(monkeypatch):
    import pytest

    from malsight.core.exceptions import MalSightError
    from malsight.dynamic.sandbox import DetonationContext, VMwareBackend

    monkeypatch.setattr(VMwareBackend, "available", lambda self: (True, ""))
    ctx = DetonationContext(sample_id="d", sha256="0" * 64, filename="d.sys", file_format="pe",
                            variant="pe-driver", approved_by="test")
    with pytest.raises(MalSightError, match="Drivers"):
        VMwareBackend().detonate(ctx)


def test_vm_process_is_found_only_for_this_vmx(tmp_path):
    from malsight.dynamic.vmware import Vmrun
    _proc(tmp_path, 200, b"/usr/lib/vmware/bin/vmware-vmx", b"-s", b"/vm/Windows 10 x64.vmx")
    _proc(tmp_path, 201, b"/usr/lib/vmware/bin/vmware-vmx", b"/vm/other.vmx")
    _proc(tmp_path, 202, UI, b"/vm/Windows 10 x64.vmx")
    assert Vmrun("/vm/Windows 10 x64.vmx")._vm_pids(tmp_path) == [200]


def test_stop_ends_the_vm_when_vmrun_leaves_it_running(monkeypatch):
    """20 Dec 2026: with the host disk full, 'vmrun stop hard' answered
    'blocked waiting for a user operation' and the infected VM kept running."""
    from malsight.dynamic.vmware import Vmrun
    vm = Vmrun("/vm/Windows 10 x64.vmx")
    calls = []
    monkeypatch.setattr(vm, "_call", lambda *a, **k: calls.append(a))
    alive = {"pids": [200]}
    monkeypatch.setattr(vm, "_vm_pids", lambda: alive["pids"])
    monkeypatch.setattr(vm, "force_off", lambda: calls.append(("force_off",)) or alive.update(pids=[]))
    vm.stop()
    assert ("stop", "hard") in calls and ("force_off",) in calls
    calls.clear()
    vm.stop()                      # already off: no forced kill
    assert ("force_off",) not in calls


def test_detonation_refused_when_vm_disk_is_nearly_full(monkeypatch, tmp_path):
    import shutil
    import pytest
    from malsight.core.exceptions import MalSightError
    from malsight.dynamic import vmware
    usage = shutil.disk_usage(tmp_path)
    monkeypatch.setattr(vmware.shutil, "disk_usage", lambda p: usage._replace(free=400_000))
    with pytest.raises(MalSightError, match="free"):
        vmware.check_vm_disk(str(tmp_path / "vm.vmx"))
    monkeypatch.setattr(vmware.shutil, "disk_usage", lambda p: usage._replace(free=40e9))
    vmware.check_vm_disk(str(tmp_path / "vm.vmx"))
