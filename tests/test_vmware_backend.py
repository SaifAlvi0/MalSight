"""VMware detonation: isolation preflight, Sysmon parsing, and the run sequence.

No VM is touched: vmrun is replaced by a recorder. What is being proved is the
safety behaviour - an unisolated VM is refused, and the VM is reverted after
every run, including runs that fail half-way.
"""
from __future__ import annotations

import pytest

from malsight.core.exceptions import ApprovalRequiredError, MalSightError
from malsight.dynamic import sandbox, vmware

ISOLATED = """
.encoding = "UTF-8"
ethernet0.present = "TRUE"
ethernet0.connectionType = "custom"
ethernet0.vnet = "VMnet3"
isolation.tools.hgfs.disable = "TRUE"
isolation.tools.copy.disable = "TRUE"
isolation.tools.paste.disable = "TRUE"
isolation.tools.dnd.disable = "TRUE"
"""

# The shape of the Windows 10 VM found on the development host.
UNSAFE = """
ethernet0.present = "TRUE"
ethernet0.connectionType = "nat"
ethernet1.present = "TRUE"
ethernet1.connectionType = "custom"
ethernet1.vnet = "VMnet3"
sharedFolder0.enabled = "TRUE"
"""


def _vmx(tmp_path, text, name="vm.vmx"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


# --------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _no_desktop(monkeypatch):
    """Never open the real VMware Workstation window from a test."""
    monkeypatch.setattr(vmware.settings, "VMWARE_OPEN_WINDOW", False)


class TestIsolationPreflight:
    def test_isolated_vm_passes(self, tmp_path):
        report = vmware.inspect_vmx(_vmx(tmp_path, ISOLATED), host_adapters=set())
        assert report.ok, report.problems

    def test_nat_shared_folders_and_clipboard_are_all_reported(self, tmp_path):
        report = vmware.inspect_vmx(_vmx(tmp_path, UNSAFE), host_adapters=set())
        text = " ".join(report.problems)
        assert not report.ok
        assert "ethernet0 is NAT" in text
        assert "sharedfolder0.enabled" in text
        for label in ("shared folders", "copy", "paste", "drag and drop"):
            assert label in text

    def test_bridged_default_and_vmnet8_are_refused(self, tmp_path):
        bridged = ISOLATED.replace('ethernet0.connectionType = "custom"\n', "")
        assert not vmware.inspect_vmx(_vmx(tmp_path, bridged, "a.vmx"), host_adapters=set()).ok
        nat_vnet = ISOLATED.replace("VMnet3", "VMnet8")
        assert not vmware.inspect_vmx(_vmx(tmp_path, nat_vnet, "b.vmx"), host_adapters=set()).ok

    def test_host_adapter_on_the_analysis_network_is_refused(self, tmp_path):
        report = vmware.inspect_vmx(_vmx(tmp_path, ISOLATED), host_adapters={"vmnet3"})
        assert not report.ok
        assert "virtual adapter on vmnet3" in report.problems[0]

    def test_host_adapter_is_only_checked_for_the_adapters_own_network(self, tmp_path):
        # vmnet1 (host-only) has a host adapter, but this VM's only NIC is on
        # vmnet3 - the vmnet1 adapter is irrelevant and must not be reported.
        report = vmware.inspect_vmx(_vmx(tmp_path, ISOLATED), host_adapters={"vmnet1"})
        assert report.ok, report.problems

    def test_hardening_plan_produces_an_isolated_vm(self, tmp_path):
        path = _vmx(tmp_path, UNSAFE)
        new_text, changes = vmware.plan_hardening(path)
        assert "disconnect ethernet0 (nat)" in changes
        hardened = _vmx(tmp_path, new_text, "hardened.vmx")
        report = vmware.inspect_vmx(hardened, host_adapters=set())
        assert report.ok, report.problems
        assert path.read_text(encoding="utf-8") == UNSAFE        # planning writes nothing

    def test_missing_file(self, tmp_path):
        assert not vmware.inspect_vmx(tmp_path / "nope.vmx").ok


# --------------------------------------------------------------------------
NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def _record(event_id, ts, **data):
    fields = "".join('<Data Name="{0}">{1}</Data>'.format(k, v) for k, v in data.items())
    return ('<Event xmlns="{0}"><System><EventID>{1}</EventID>'
            '<TimeCreated SystemTime="{2}"/></System><EventData>{3}</EventData></Event>'
            ).format(NS, event_id, ts, fields)


SAMPLE = "C:\\malsight\\MS-2026-AAAAA.exe"


def _sysmon_log():
    return [
        # unrelated OS noise - must be dropped
        _record(1, "2026-10-26T10:00:00.0000001Z", ProcessGuid="{os}", Image="C:\\Windows\\svchost.exe",
                CommandLine="svchost.exe -k netsvcs", ParentProcessGuid="{x}", ProcessId="88"),
        _record(1, "2026-10-26T10:00:01.0000000Z", ProcessGuid="{s}", Image=SAMPLE,
                CommandLine=SAMPLE, ParentProcessGuid="{explorer}", ProcessId="100"),
        _record(1, "2026-10-26T10:00:02.5000000Z", ProcessGuid="{c}", Image="C:\\Windows\\System32\\cmd.exe",
                CommandLine="cmd /c vssadmin delete shadows /all /quiet", ParentProcessGuid="{s}",
                ProcessId="101"),
        _record(13, "2026-10-26T10:00:03.0000000Z", ProcessGuid="{s}", Image=SAMPLE,
                TargetObject="HKU\\S-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\upd"),
        _record(10, "2026-10-26T10:00:04.0000000Z", SourceProcessGuid="{s}", SourceImage=SAMPLE,
                TargetImage="C:\\Windows\\System32\\lsass.exe", GrantedAccess="0x1010"),
        _record(22, "2026-10-26T10:00:05.0000000Z", ProcessGuid="{s}", Image=SAMPLE,
                QueryName="c2.example.invalid"),
        _record(3, "2026-10-26T10:00:06.0000000Z", ProcessGuid="{s}", Image=SAMPLE,
                DestinationIp="192.168.100.2", DestinationPort="443", Protocol="tcp"),
        _record(13, "2026-10-26T10:00:07.0000000Z", ProcessGuid="{os}", Image="C:\\Windows\\svchost.exe",
                TargetObject="HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\legit"),
    ]


class TestSysmonParsing:
    def test_only_the_sample_process_tree_is_kept(self):
        events, stats = vmware.sysmon_to_events(_sysmon_log(), SAMPLE)
        assert stats["tree_processes"] == 2
        assert all(e["process"].lower() != "svchost.exe" for e in events)

    def test_severities_and_operations(self):
        events, _ = vmware.sysmon_to_events(_sysmon_log(), SAMPLE)
        by_op = {}
        for event in events:
            by_op.setdefault(event["operation"], []).append(event)
        shadow = [e for e in by_op["ProcessCreate"] if "vssadmin" in e["target"]]
        assert shadow and shadow[0]["severity"] == "critical"
        assert by_op["RegistryValueSet"][0]["severity"] == "high"          # Run key
        assert by_op["ProcessAccess"][0]["severity"] == "critical"         # lsass
        assert by_op["DnsQuery"][0]["target"] == "c2.example.invalid"
        assert all(e["detail"]["observed"] for e in events)
        assert by_op["NetworkConnect"][0]["offset_ms"] == 5000

    def test_mass_file_modification_is_summarised(self):
        log = [_record(1, "2026-10-26T10:00:00Z", ProcessGuid="{s}", Image=SAMPLE,
                       CommandLine=SAMPLE, ParentProcessGuid="{p}")]
        log += [_record(11, "2026-10-26T10:00:01Z", ProcessGuid="{s}", Image=SAMPLE,
                        TargetFilename="C:\\Users\\a\\Documents\\f{0}.docx.locked".format(i))
                for i in range(vmware.MASS_FILE_THRESHOLD + 5)]
        events, stats = vmware.sysmon_to_events(log, SAMPLE)
        assert stats["file_writes"] == vmware.MASS_FILE_THRESHOLD + 5
        assert any(e["operation"] == "MassFileModification" and e["severity"] == "critical"
                   for e in events)
        assert sum(1 for e in events if e["operation"] == "FileCreate") <= 40   # not flooded

    # -- processes the sample starts through a Windows launcher -----------
    @staticmethod
    def _indirect_log(*extra):
        start = [_record(1, "2026-10-26T10:00:01Z", ProcessGuid="{s}", Image=SAMPLE,
                         CommandLine=SAMPLE, ParentProcessGuid="{explorer}", ProcessId="100")]
        return start + list(extra)

    @staticmethod
    def _linked(events):
        return {e["target"]: e["detail"].get("linked_via") for e in events
                if e["operation"] == "ProcessCreate" and e["detail"].get("linked_via")}

    def test_a_scheduled_task_the_sample_created_is_linked(self):
        payload = "C:\\Users\\PC\\AppData\\Roaming\\upd.exe"
        log = self._indirect_log(
            _record(1, "2026-10-26T10:00:02Z", ProcessGuid="{t}", Image="C:\\Windows\\System32\\schtasks.exe",
                    CommandLine='schtasks /create /tn upd /tr "{0}" /sc onlogon'.format(payload),
                    ParentProcessGuid="{s}"),
            _record(1, "2026-10-26T10:00:09Z", ProcessGuid="{u}", Image=payload, CommandLine=payload,
                    ParentProcessGuid="{svc}", ParentImage="C:\\Windows\\System32\\svchost.exe"))
        events, stats = vmware.sysmon_to_events(log, SAMPLE)
        assert stats["indirect_processes"] == 1
        assert "svchost.exe" in self._linked(events)[payload]

    def test_a_service_the_sample_installed_is_linked(self):
        binary = "C:\\ProgramData\\svcx.exe"
        log = self._indirect_log(
            _record(1, "2026-10-26T10:00:02Z", ProcessGuid="{c}", Image="C:\\Windows\\System32\\sc.exe",
                    CommandLine="sc create svcx binPath= {0} start= auto".format(binary), ParentProcessGuid="{s}"),
            _record(1, "2026-10-26T10:00:04Z", ProcessGuid="{v}", Image=binary, CommandLine=binary,
                    ParentProcessGuid="{services}", ParentImage="C:\\Windows\\System32\\services.exe"))
        events, _ = vmware.sysmon_to_events(log, SAMPLE)
        assert "services.exe" in self._linked(events)[binary]

    def test_a_program_the_sample_dropped_is_linked_whoever_starts_it(self):
        dropped = "C:\\Users\\PC\\AppData\\Local\\Temp\\stage2.exe"
        log = self._indirect_log(
            _record(11, "2026-10-26T10:00:02Z", ProcessGuid="{s}", Image=SAMPLE, TargetFilename=dropped),
            _record(1, "2026-10-26T10:00:05Z", ProcessGuid="{d}", Image=dropped, CommandLine=dropped,
                    ParentProcessGuid="{explorer}", ParentImage="C:\\Windows\\explorer.exe"))
        events, _ = vmware.sysmon_to_events(log, SAMPLE)
        assert "wrote" in self._linked(events)[dropped]

    def test_shadow_copy_deletion_through_wmi_is_linked_and_critical(self):
        command = "vssadmin delete shadows /all /quiet"
        log = self._indirect_log(
            _record(1, "2026-10-26T10:00:03Z", ProcessGuid="{w}", Image="C:\\Windows\\System32\\vssadmin.exe",
                    CommandLine=command, ParentProcessGuid="{wmi}",
                    ParentImage="C:\\Windows\\System32\\wbem\\WmiPrvSE.exe"))
        events, _ = vmware.sysmon_to_events(log, SAMPLE)
        linked = [e for e in events if e["target"] == command]
        assert linked and linked[0]["severity"] == "critical" and "WMI" in linked[0]["detail"]["linked_via"]
        from malsight.agent.orchestrator import _behavioural_evidence
        items = _behavioural_evidence(sandbox.DynamicReport(backend="vmware", simulated=False, events=events))
        shadow = [i for i in items if i["attack_technique"] == "T1490"]
        assert shadow and "Linked to the sample" in shadow[0]["description"]

    def test_windows_own_activity_is_not_linked(self):
        log = [
            # before the sample: even a recovery command is not the sample's
            _record(1, "2026-10-26T10:00:00Z", ProcessGuid="{early}", Image="C:\\Windows\\System32\\vssadmin.exe",
                    CommandLine="vssadmin delete shadows /all", ParentProcessGuid="{wmi}",
                    ParentImage="C:\\Windows\\System32\\wbem\\WmiPrvSE.exe"),
        ] + self._indirect_log(
            _record(1, "2026-10-26T10:00:05Z", ProcessGuid="{uso}", Image="C:\\Windows\\System32\\UsoClient.exe",
                    CommandLine="usoclient.exe StartScan", ParentProcessGuid="{svc}",
                    ParentImage="C:\\Windows\\System32\\svchost.exe"),
            _record(1, "2026-10-26T10:00:06Z", ProcessGuid="{sc}", Image="C:\\Windows\\System32\\sc.exe",
                    CommandLine="sc start pushtoinstall registration", ParentProcessGuid="{svc}",
                    ParentImage="C:\\Windows\\System32\\svchost.exe"),
            _record(1, "2026-10-26T10:00:07Z", ProcessGuid="{wq}", Image="C:\\Windows\\System32\\wbem\\WMIC.exe",
                    CommandLine="wmic os get caption", ParentProcessGuid="{wmi}",
                    ParentImage="C:\\Windows\\System32\\wbem\\WmiPrvSE.exe"))
        events, stats = vmware.sysmon_to_events(log, SAMPLE)
        assert stats["indirect_processes"] == 0 and stats["tree_processes"] == 1
        assert not self._linked(events)

    def test_observed_events_become_weighted_evidence(self):
        from malsight.agent.orchestrator import _behavioural_evidence

        events, _ = vmware.sysmon_to_events(_sysmon_log(), SAMPLE)
        report = sandbox.DynamicReport(backend="vmware", simulated=False, events=events)
        items = _behavioural_evidence(report)
        assert items and all(i["weight"] > 0 and i["direction"] == "supporting" for i in items)
        assert {i["attack_technique"] for i in items} >= {"T1547.001", "T1003.001", "T1490"}


# --------------------------------------------------------------------------
class _RecordingVmrun:
    calls: list = []
    fail_on: str | None = None

    def __init__(self, vmx, user="", password=""):
        self.vmx = vmx

    def _rec(self, name, *args):
        type(self).calls.append((name,) + args)
        if name == type(self).fail_on:
            raise MalSightError("simulated failure in " + name)

    def list_snapshots(self):
        return ["clean-baseline"]

    def revert(self, snapshot): self._rec("revert", snapshot)
    def start(self): self._rec("start")
    def stop(self): self._rec("stop")
    def wait_for_tools(self, timeout=300): self._rec("wait_for_tools")
    def mkdir(self, path, **_): self._rec("mkdir", path)
    def copy_in(self, host, guest): self._rec("copy_in", guest)
    def copy_out(self, guest, host): self._rec("copy_out", guest)

    def run(self, program, *args, wait=True, timeout=300):
        self._rec("run", program, *args)


@pytest.fixture()
def configured(tmp_path, monkeypatch):
    from contextlib import contextmanager
    from pathlib import Path

    vmx = _vmx(tmp_path, ISOLATED)
    monkeypatch.setattr(vmware.settings, "VMWARE_VMX_PATH", str(vmx))
    monkeypatch.setattr(vmware.settings, "VMWARE_GUEST_USER", "analyst")
    monkeypatch.setattr(vmware.settings, "VMWARE_GUEST_PASSWORD", "not-a-real-password")
    monkeypatch.setattr(vmware.settings, "DYNAMIC_TIMEOUT_SECONDS", 0)
    monkeypatch.setattr(vmware, "host_vmnet_adapters", lambda: set())
    monkeypatch.setattr(vmware, "Vmrun", _RecordingVmrun)
    monkeypatch.setattr(vmware, "records_from_evtx", lambda path: _sysmon_log())
    _RecordingVmrun.calls = []
    _RecordingVmrun.fail_on = None

    from malsight.core import security

    @contextmanager
    def fake_materialize(sample_id, suffix=".vir"):
        yield Path(tmp_path / "sample.bin")

    monkeypatch.setattr(security.vault, "materialize", fake_materialize)
    return vmx


def _ctx(approved="analyst (ticket 7)"):
    return sandbox.DetonationContext(sample_id="MS-2026-AAAAA", sha256="0" * 64,
                                     filename="x.exe", file_format="pe", variant="pe-exe",
                                     approved_by=approved)


class TestDetonationSequence:
    def test_full_run_observes_and_reverts(self, configured):
        report = sandbox.DynamicReport(backend="vmware", simulated=False)
        vmware.detonate(_ctx(), report)
        names = [c[0] for c in _RecordingVmrun.calls]
        assert names[0] == "revert" and names[-1] == "revert"          # before and after
        assert names.index("copy_in") < names.index("copy_out")
        assert report.reverted is True
        assert any(e["operation"] == "ProcessAccess" for e in report.events)
        assert report.artifacts["isolation"]["ok"] is True

    def test_failure_mid_run_still_reverts(self, configured):
        _RecordingVmrun.fail_on = "copy_in"
        report = sandbox.DynamicReport(backend="vmware", simulated=False)
        with pytest.raises(MalSightError):
            vmware.detonate(_ctx(), report)
        names = [c[0] for c in _RecordingVmrun.calls]
        assert names[-2:] == ["stop", "revert"]
        assert report.reverted is True

    def test_a_guest_that_freezes_mid_run_is_run_again(self, configured, monkeypatch):
        """Seen live on 15 Dec 2026: the VM answered at boot and froze later."""
        runs = []
        original = vmware._detonate_once

        def freezes_once(*args):
            runs.append(1)
            if len(runs) == 1:
                args[3].reverted = True
                args[3].events.append({"operation": "half a run"})
                raise vmware.GuestLost("the guest stopped answering")
            return original(*args)
        monkeypatch.setattr(vmware, "_detonate_once", freezes_once)
        report = sandbox.DynamicReport(backend="vmware", simulated=False)
        vmware.detonate(_ctx(), report)
        assert len(runs) == 2 and report.artifacts["run_restarts"] == 1
        assert not any(e["operation"] == "half a run" for e in report.events)

    def test_a_guest_that_keeps_freezing_is_an_error_not_a_result(self, configured, monkeypatch):
        def frozen(*args):
            args[3].reverted = True
            raise vmware.GuestLost("the guest stopped answering")
        monkeypatch.setattr(vmware, "_detonate_once", frozen)
        with pytest.raises(MalSightError, match="stopped answering"):
            vmware.detonate(_ctx(), sandbox.DynamicReport(backend="vmware", simulated=False))

    def test_unisolated_vm_is_refused_before_anything_runs(self, configured):
        configured.write_text(UNSAFE, encoding="utf-8")
        with pytest.raises(MalSightError, match="not isolated"):
            vmware.detonate(_ctx(), sandbox.DynamicReport(backend="vmware", simulated=False))
        assert _RecordingVmrun.calls == []

    def test_backend_requires_approval(self, configured, monkeypatch):
        monkeypatch.setattr(sandbox.settings, "DYNAMIC_REQUIRE_APPROVAL", True)
        monkeypatch.setattr(sandbox.VMwareBackend, "available", lambda self: (True, ""))
        with pytest.raises(ApprovalRequiredError):
            sandbox.VMwareBackend().detonate(_ctx(approved=None))
        assert _RecordingVmrun.calls == []
