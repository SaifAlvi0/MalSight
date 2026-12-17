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
