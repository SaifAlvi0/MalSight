"""
MalSight :: Component 11 - VMware Workstation detonation.

Runs a sample inside an isolated Windows VM through ``vmrun`` and turns the
guest's Sysmon log into **observed** behavioural evidence.

Safety model - every gate must pass, every run, or nothing is executed:

1. **Isolation preflight** (:func:`inspect_vmx`). The VM's ``.vmx`` is read on
   the host and the run is refused if any network adapter is NAT or bridged,
   if shared folders are possible, if clipboard / drag-and-drop are not
   disabled, or if a host virtual adapter sits on the analysis network. These
   are the routes by which malware in a guest reaches the internet, the host's
   files or the host's network stack.
2. **Clean snapshot** must exist; the VM is reverted to it before *and*
   after every run, the second time in a ``finally`` block so a crash, a
   timeout or a tool error can never leave an infected VM running.
3. **Recorded human approval** per sample (``MALSIGHT_DYNAMIC_REQUIRE_APPROVAL``).
4. Guest credentials come from ``.env`` (``MALSIGHT_VM_USER`` /
   ``MALSIGHT_VM_PASSWORD``), never from the request, and are redacted from
   every log line.

MalSight must run **on the Windows host** for this backend (``vmrun`` drives
VMware Workstation locally); the Docker deployment cannot reach the
hypervisor and keeps the projection backend.

Guest requirements (prepared once, then snapshotted as ``clean-baseline``):
VMware Tools, Sysmon with a configuration that logs process, network, file,
registry and DNS events, automatic logon of the analysis account, Defender
disabled inside the guest only, and the guest's only network adapter on an
isolated host-only/custom segment (optionally with an INetSim/FakeNet sink).
"""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath

from malsight.config import settings
from malsight.core.exceptions import MalSightError, ToolError
from malsight.dynamic import guest_fim
from malsight.core.logging_conf import get_logger

log = get_logger("malsight.dynamic.vmware")

GUEST_DIR = "C:\\malsight"
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
_EVENT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

# VMware's default virtual networks: vmnet0 is bridged, vmnet8 is NAT.
_ROUTED_VNETS = {"vmnet0", "vmnet8"}
_REQUIRED_ISOLATION = (
    ("isolation.tools.hgfs.disable", "shared folders"),
    ("isolation.tools.copy.disable", "guest-to-host copy"),
    ("isolation.tools.paste.disable", "host-to-guest paste"),
    ("isolation.tools.dnd.disable", "drag and drop"),
)


# ==========================================================================
# 1. Isolation preflight
# ==========================================================================
@dataclass
class IsolationReport:
    vmx: str
    problems: list = field(default_factory=list)     # any problem blocks detonation
    warnings: list = field(default_factory=list)
    adapters: list = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems

    def to_dict(self) -> dict:
        return {"vmx": self.vmx, "ok": self.ok, "problems": self.problems,
                "warnings": self.warnings, "adapters": self.adapters}


def read_vmx(path: str | Path) -> dict:
    """Parse a .vmx (``key = "value"`` lines) into a lowercase-keyed dict."""
    values: dict[str, str] = {}
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip().lower()] = value.strip().strip('"')
    return values


def inspect_vmx(path: str | Path, *, host_adapters: set | None = None) -> IsolationReport:
    """Decide whether this VM is isolated enough to execute live malware in."""
    report = IsolationReport(vmx=str(path))
    try:
        vmx = read_vmx(path)
    except OSError as exc:
        report.problems.append("cannot read the .vmx: {0}".format(exc))
        return report

    adapter_ids = sorted({m.group(1) for key in vmx
                          for m in [re.match(r"^ethernet(\d+)\.present$", key)] if m})
    for index in adapter_ids:
        prefix = "ethernet{0}.".format(index)
        if vmx.get(prefix + "present", "false").lower() != "true":
            continue
        kind = vmx.get(prefix + "connectiontype", "bridged").lower()
        vnet = vmx.get(prefix + "vnet", "").lower()
        report.adapters.append({"adapter": "ethernet" + index, "type": kind, "vnet": vnet})
        if kind in ("nat", "bridged"):
            report.problems.append(
                "ethernet{0} is {1}: malware would reach the internet and your "
                "local network. Remove it or move it to an isolated host-only "
                "/ custom network.".format(index, kind.upper()))
        elif kind == "custom" and (not vnet or vnet in _ROUTED_VNETS):
            report.problems.append(
                "ethernet{0} uses {1}, which is VMware's default {2} network.".format(
                    index, vnet or "an unspecified vnet",
                    "NAT" if vnet == "vmnet8" else "bridged"))
        elif kind not in ("custom", "hostonly"):
            report.problems.append("ethernet{0} has an unknown connection type '{1}'"
                                   .format(index, kind))
        # NAT and bridged are already refused above; for an isolated segment the
        # remaining escape is a host virtual adapter on the same network.
        net_name = vnet if kind == "custom" else ("vmnet1" if kind == "hostonly" else "")
        if net_name and host_adapters and net_name in host_adapters:
            report.problems.append(
                "this computer has a virtual adapter on {0}, so malware in the guest "
                "could reach this computer over the network. Disable 'Connect a host "
                "virtual adapter' for {0} in the Virtual Network Editor.".format(net_name))

    for key in vmx:
        if re.match(r"^sharedfolder\d+\.enabled$", key) and vmx[key].lower() == "true":
            report.problems.append("{0} is enabled: a shared folder exposes host "
                                   "files to the guest".format(key))
    for key, label in _REQUIRED_ISOLATION:
        if vmx.get(key, "false").lower() != "true":
            report.problems.append('{0} is not disabled (add {1} = "TRUE")'.format(label, key))

    if vmx.get("usb.present", "false").lower() == "true":
        report.warnings.append("a USB controller is attached; disconnect any USB "
                               "devices from the VM before detonating")
    if vmx.get("serial0.present", "false").lower() == "true":
        report.warnings.append("a serial port is attached")
    return report


def host_vmnet_adapters() -> set:
    """Names of VMnets this Windows host has a virtual adapter on (e.g. vmnet1)."""
    if os.name != "nt":
        return set()
    try:
        completed = subprocess.run(  # noqa: S603 - fixed argv
            ["netsh", "interface", "show", "interface"],
            shell=False, capture_output=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return set()
    text = completed.stdout.decode("utf-8", "replace")
    return {m.group(1).lower() for m in re.finditer(r"VMware Network Adapter (VMnet\d+)", text)}


def plan_hardening(path: str | Path) -> tuple:
    """Work out the .vmx edits that make a VM pass :func:`inspect_vmx`.

    Returns ``(new_text, changes)``. Nothing is written here. NAT and bridged
    adapters are disconnected (``present = "FALSE"``) rather than deleted, so
    the original configuration is one edit away; if that leaves the VM with no
    adapter at all, the first one is moved to ``custom_vnet``.
    """
    lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    vmx = read_vmx(path)
    changes: list[str] = []
    overrides: dict[str, str] = {}

    adapters = sorted({m.group(1) for key in vmx
                       for m in [re.match(r"^ethernet(\d+)\.present$", key)] if m})
    kept = []
    for index in adapters:
        prefix = "ethernet{0}.".format(index)
        if vmx.get(prefix + "present", "false").lower() != "true":
            continue
        kind = vmx.get(prefix + "connectiontype", "bridged").lower()
        vnet = vmx.get(prefix + "vnet", "").lower()
        routed = kind in ("nat", "bridged") or (kind == "custom" and vnet in _ROUTED_VNETS)
        if routed:
            overrides[prefix + "present"] = "FALSE"
            changes.append("disconnect ethernet{0} ({1})".format(index, kind))
        else:
            kept.append(index)
    for key in vmx:
        if re.match(r"^sharedfolder\d+\.enabled$", key) and vmx[key].lower() == "true":
            overrides[key] = "FALSE"
            changes.append("disable {0}".format(key))
    for key, label in _REQUIRED_ISOLATION:
        if vmx.get(key, "false").lower() != "true":
            overrides[key] = "TRUE"
            changes.append("disable {0}".format(label))

    out, seen = [], set()
    for line in lines:
        key = line.split("=", 1)[0].strip().lower() if "=" in line else ""
        if key in overrides:
            out.append('{0} = "{1}"'.format(line.split("=", 1)[0].strip(), overrides[key]))
            seen.add(key)
        else:
            out.append(line)
    for key, value in overrides.items():
        if key not in seen:
            out.append('{0} = "{1}"'.format(key, value))
    if not kept:
        changes.append("no isolated adapter remains - attach one to a host-only/custom "
                       "network with no host adapter in the VMware Virtual Network Editor")
    return "\n".join(out) + "\n", changes


# ==========================================================================
# 2. vmrun driver
# ==========================================================================
class Vmrun:
    """Thin wrapper around ``vmrun -T ws``; every call goes through exec_guard."""

    def __init__(self, vmx: str, user: str = "", password: str = "") -> None:
        self.vmx = vmx
        self.user = user
        self.password = password

    def _call(self, command: str, *args: str, guest: bool = False, timeout: int = 300,
              check: bool = True, leaves_child_running: bool = False):
        from malsight.core.exec_guard import run_tool

        argv = ["-T", "ws"]
        secret = ()
        if guest:
            argv += ["-gu", self.user, "-gp", self.password]
            secret = (5,)                       # index of the password in argv
        argv += [command, self.vmx, *args]
        return run_tool(
            "vmrun", argv, explicit_path=settings.VMWARE_VMRUN_PATH,
            path_args=tuple(range(len(argv))), secret_args=secret,
            timeout=timeout, check=check, leaves_child_running=leaves_child_running,
        )

    def list_snapshots(self) -> list:
        out = self._call("listSnapshots", check=False)
        return [line.strip() for line in (out.stdout or "").splitlines()[1:] if line.strip()]

    def revert(self, snapshot: str, attempts: int = 6, pause: float = 5.0) -> None:
        # Straight after a hard stop the VM process may still hold its lock
        # files, and vmrun then refuses the revert; a few seconds later it works.
        for attempt in range(1, attempts + 1):
            try:
                self._call("revertToSnapshot", snapshot, timeout=600)
                return
            except ToolError:
                if attempt == attempts:
                    raise
                time.sleep(pause)

    def start(self) -> None:
        # vmrun exits once the VM runs; the VM process keeps its output handles.
        self._call("start", "nogui", timeout=600, leaves_child_running=True)

    def stop(self) -> None:
        self._call("stop", "hard", timeout=300, check=False)

    def wait_for_tools(self, timeout: int = 300) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            state = (self._call("checkToolsState", check=False).stdout or "").strip().lower()
            if state == "running":
                return
            time.sleep(5)
        raise MalSightError("VMware Tools did not start in the guest within {0}s".format(timeout))

    def mkdir(self, guest_path: str) -> None:
        self._call("createDirectoryInGuest", guest_path, guest=True, check=False)

    def copy_in(self, host_path: str, guest_path: str) -> None:
        self._call("copyFileFromHostToGuest", host_path, guest_path, guest=True)

    def copy_out(self, guest_path: str, host_path: str) -> None:
        self._call("copyFileFromGuestToHost", guest_path, host_path, guest=True)

    def run(self, program: str, *args: str, wait: bool = True, timeout: int = 300):
        flags = [] if wait else ["-noWait", "-interactive"]
        return self._call("runProgramInGuest", *flags, program, *args, guest=True,
                          timeout=timeout, check=False)


# ==========================================================================
# 3. Sysmon -> events
# ==========================================================================
_SUSPICIOUS_COMMANDS = (
    (r"vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|"
     r"bcdedit(\.exe)?.*recoveryenabled\s+no|wbadmin(\.exe)?\s+delete", "critical"),
    (r"schtasks(\.exe)?\s+/create|sc(\.exe)?\s+create", "high"),
    (r"powershell(\.exe)?.*(-enc|-encodedcommand|downloadstring|iex)", "high"),
    (r"reg(\.exe)?\s+add.*\\run", "high"),
    (r"certutil(\.exe)?.*-urlcache|bitsadmin(\.exe)?\s+/transfer|mshta(\.exe)?\s+http", "high"),
    (r"net(\.exe)?\s+(user|localgroup)\s+.*\s+/add", "high"),
)
_RUN_KEY = re.compile(r"\\(currentversion\\run|currentversion\\runonce|winlogon\\shell)",
                      re.IGNORECASE)
_STARTUP = re.compile(r"\\start menu\\programs\\startup\\", re.IGNORECASE)
_EXECUTABLE_DROP = re.compile(r"\.(exe|dll|sys|scr|ps1|vbs|js|bat|cmd|hta)$", re.IGNORECASE)
MASS_FILE_THRESHOLD = 150


def records_from_evtx(path: str | Path) -> list:
    """XML strings of every record in an exported .evtx."""
    from Evtx.Evtx import Evtx

    with Evtx(str(path)) as log_file:
        return [record.xml() for record in log_file.records()]


def _record_fields(xml_text: str) -> tuple:
    root = ET.fromstring(xml_text)
    system = root.find(_EVENT_NS + "System")
    event_id = int(system.findtext(_EVENT_NS + "EventID", "0")) if system is not None else 0
    created = ""
    if system is not None:
        tc = system.find(_EVENT_NS + "TimeCreated")
        created = tc.get("SystemTime", "") if tc is not None else ""
    data = {}
    event_data = root.find(_EVENT_NS + "EventData")
    if event_data is not None:
        for item in event_data.findall(_EVENT_NS + "Data"):
            data[item.get("Name", "")] = (item.text or "").strip()
    return event_id, created, data


def sysmon_to_events(xml_records: list, sample_image: str) -> tuple:
    """Keep only the sample's process tree and normalise to DynamicReport events.

    Returns ``(events, stats)``. Everything the OS did on its own while the
    sample ran is discarded: only processes whose ancestry leads back to the
    sample, and the events those processes caused, are kept.
    """
    parsed = []
    for xml_text in xml_records:
        try:
            parsed.append(_record_fields(xml_text))
        except ET.ParseError:
            continue
    parsed.sort(key=lambda r: r[1])

    sample_name = PureWindowsPath(sample_image).name.lower()
    tree: set[str] = set()
    for event_id, _ts, data in parsed:
        if event_id != 1:
            continue
        image = data.get("Image", "").lower()
        if image.endswith("\\" + sample_name) or data.get("ParentProcessGuid") in tree:
            tree.add(data.get("ProcessGuid", ""))

    events, file_writes, file_deletes = [], 0, 0
    # Timeline offsets count from the moment the sample itself started, not
    # from whatever the OS happened to log first.
    first_ts = next((ts for event_id, ts, data in parsed
                     if event_id == 1 and data.get("ProcessGuid") in tree),
                    parsed[0][1] if parsed else "")
    for event_id, ts, data in parsed:
        guid = data.get("ProcessGuid") or data.get("SourceProcessGuid", "")
        if guid not in tree:
            continue
        process = PureWindowsPath(data.get("Image") or data.get("SourceImage", "")).name
        pid = _int(data.get("ProcessId") or data.get("SourceProcessId"))
        base = {"source": "sysmon", "event_code": str(event_id), "process": process,
                "pid": pid, "result": "SUCCESS", "offset_ms": _offset_ms(first_ts, ts),
                "detail": {"observed": True, "utc": ts}}

        if event_id == 1:
            command = data.get("CommandLine", "")
            severity = "low" if process.lower() == sample_name else "medium"
            for pattern, level in _SUSPICIOUS_COMMANDS:
                if re.search(pattern, command, re.IGNORECASE):
                    severity = level
                    break
            events.append({**base, "category": "process", "operation": "ProcessCreate",
                           "target": command or data.get("Image", ""), "severity": severity})
        elif event_id == 3:
            host = data.get("DestinationHostname") or data.get("DestinationIp", "")
            target = "{0}:{1}".format(host, data.get("DestinationPort", ""))
            events.append({**base, "category": "network", "operation": "NetworkConnect",
                           "target": target, "severity": "medium",
                           "detail": {**base["detail"], "ip": data.get("DestinationIp"),
                                      "protocol": data.get("Protocol")}})
        elif event_id == 8:
            events.append({**base, "category": "process", "operation": "CreateRemoteThread",
                           "target": data.get("TargetImage", ""), "severity": "critical"})
        elif event_id == 10:
            target = data.get("TargetImage", "")
            if target.lower().endswith("\\lsass.exe"):
                events.append({**base, "category": "process", "operation": "ProcessAccess",
                               "target": target, "severity": "critical",
                               "detail": {**base["detail"],
                                          "granted_access": data.get("GrantedAccess")}})
        elif event_id == 11:
            file_writes += 1
            path = data.get("TargetFilename", "")
            severity = ("high" if _STARTUP.search(path) else
                        "medium" if _EXECUTABLE_DROP.search(path) else "low")
            if severity != "low" or file_writes <= 40:
                events.append({**base, "category": "file", "operation": "FileCreate",
                               "target": path, "severity": severity})
        elif event_id in (12, 13, 14):
            key = data.get("TargetObject", "")
            operation = "RegistryValueSet" if event_id == 13 else "RegistryKeyChange"
            severity = "high" if _RUN_KEY.search(key) else ("medium" if event_id == 13 else "low")
            events.append({**base, "category": "registry", "operation": operation,
                           "target": key, "severity": severity})
        elif event_id == 22:
            events.append({**base, "category": "network", "operation": "DnsQuery",
                           "target": data.get("QueryName", ""), "severity": "medium"})
        elif event_id in (23, 26):
            file_deletes += 1
        elif event_id == 25:
            events.append({**base, "category": "process", "operation": "ProcessTampering",
                           "target": data.get("Image", ""), "severity": "critical"})

    # Hundreds of file writes or deletes in a couple of minutes is the
    # signature of encryption-for-impact, whatever the individual paths are.
    if file_writes + file_deletes >= MASS_FILE_THRESHOLD:
        events.append({"source": "sysmon", "event_code": "11/23", "category": "file",
                       "process": sample_name, "pid": None, "result": "SUCCESS",
                       "offset_ms": 0, "operation": "MassFileModification",
                       "target": "{0} files written, {1} deleted".format(file_writes, file_deletes),
                       "severity": "critical",
                       "detail": {"observed": True, "writes": file_writes,
                                  "deletes": file_deletes}})
    stats = {"records": len(parsed), "tree_processes": len(tree),
             "kept_events": len(events), "file_writes": file_writes,
             "file_deletes": file_deletes}
    return events, stats


def _int(value) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _offset_ms(first: str, current: str) -> int:
    import datetime as dt

    def parse(value: str):
        value = value.replace("Z", "+00:00")
        if "." in value:        # Sysmon writes 7 fractional digits; Python takes 6
            head, _, tail = value.partition(".")
            frac, sep, zone = tail.partition("+")
            value = "{0}.{1}{2}{3}".format(head, frac[:6], sep, zone)
        return dt.datetime.fromisoformat(value)

    try:
        return max(0, int((parse(current) - parse(first)).total_seconds() * 1000))
    except (ValueError, TypeError):
        return 0


# ==========================================================================
# 4. File integrity monitoring and ransomware detection in the guest
# ==========================================================================
_POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"


def _guest_ps(vm, script: str, *args: str, timeout: int = 300):
    return vm.run(_POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                  "-File", "{0}\\{1}".format(GUEST_DIR, script), *args, timeout=timeout)


def _guest_fim_scan(vm, workdir: str, name: str):
    """Run the guest scan and bring its result back as a GuestScan."""
    guest_out = "{0}\\{1}".format(GUEST_DIR, name)
    result = _guest_ps(vm, guest_fim.SCAN_SCRIPT, "-Out", guest_out)
    code = getattr(result, "returncode", 0)
    if code != 0:
        raise MalSightError("FIM scan failed in the guest (exit {0}): {1}".format(
            code, (getattr(result, "stdout", "") or "")[-300:]))
    host_out = Path(workdir) / name
    vm.copy_out(guest_out, str(host_out))
    return guest_fim.parse_scan(host_out.read_text(encoding="utf-8", errors="replace"))


def _guest_fim_prepare(vm, workdir: str, report):
    """Seed the lab and take the baseline. Returns the baseline scan, or None
    when FIM could not run (the detonation then continues without it)."""
    if not settings.DYNAMIC_GUEST_FIM:
        return None
    try:
        lab = Path(workdir) / guest_fim.LAB_ARCHIVE
        lab.write_bytes(guest_fim.build_lab_archive())
        for name, text in ((guest_fim.SEED_SCRIPT, guest_fim.SEED_PS1),
                           (guest_fim.SCAN_SCRIPT, guest_fim.SCAN_PS1)):
            (Path(workdir) / name).write_text(text, encoding="utf-8")
            vm.copy_in(str(Path(workdir) / name), "{0}\\{1}".format(GUEST_DIR, name))
        guest_lab = "{0}\\{1}".format(GUEST_DIR, guest_fim.LAB_ARCHIVE)
        vm.copy_in(str(lab), guest_lab)
        seeded = _guest_ps(vm, guest_fim.SEED_SCRIPT, "-Archive", guest_lab)
        if getattr(seeded, "returncode", 0) != 0:
            raise MalSightError("seeding the lab failed (exit {0})".format(seeded.returncode))
        baseline = _guest_fim_scan(vm, workdir, guest_fim.SCAN_BEFORE)
        report.artifacts["fim_lab"] = guest_fim.lab_manifest()
        report.artifacts["fim_baseline_files"] = len(baseline.files)
        return baseline
    except (ToolError, MalSightError, OSError) as exc:
        report.artifacts["fim_error"] = "FIM baseline failed: {0}".format(exc)
        log.warning("Guest FIM baseline failed", extra={"error": str(exc)})
        return None


def _guest_fim_analyse(before, after, sysmon_events: list, report) -> None:
    """Compare the scans, replay them with the sample's command lines through
    the ransomware engine, and add the results to the report."""
    commands, started = [], None
    for event in sysmon_events:
        if event.get("operation") != "ProcessCreate":
            continue
        ts = guest_fim.utc_to_epoch((event.get("detail") or {}).get("utc", ""))
        if ts is None:
            continue
        started = ts if started is None else min(started, ts)
        commands.append((ts, str(event.get("target", ""))))
    result = guest_fim.analyse(before, after, commands=commands, sample_started=started)
    report.events.extend(result.dynamic_events)
    report.artifacts["fim"] = result.summary
    report.artifacts["ransomware"] = result.ransomware
    log.info("Guest FIM analysed", extra={
        "changes": len(result.events), "ransomware": result.ransomware["detected"],
        "score": result.ransomware["score"]})


# ==========================================================================
# 5. The detonation itself
# ==========================================================================
def _boot(vm, snapshot: str, report, attempts: int = 2) -> None:
    """Revert, start and wait for VMware Tools; if the guest does not come up
    (seen once: Windows hung after resuming the memory snapshot), power it
    off, revert and try again before giving up."""
    for attempt in range(1, attempts + 1):
        vm.revert(snapshot)
        vm.start()
        try:
            vm.wait_for_tools(timeout=180)
            if attempt > 1:
                report.artifacts["boot_retries"] = attempt - 1
            return
        except MalSightError:
            if attempt == attempts:
                raise
            log.warning("Guest did not come up; reverting and booting again",
                        extra={"attempt": attempt})
            vm.stop()

def detonate(ctx, report) -> None:
    """Run one detonation, filling ``report`` (a DynamicReport) in place."""
    from malsight.core.security import vault

    isolation = inspect_vmx(settings.VMWARE_VMX_PATH, host_adapters=host_vmnet_adapters())
    report.artifacts["isolation"] = isolation.to_dict()
    if not isolation.ok:
        raise MalSightError(
            "Detonation refused - the VM is not isolated: " + "; ".join(isolation.problems))

    vm = Vmrun(settings.VMWARE_VMX_PATH, settings.VMWARE_GUEST_USER,
               settings.VMWARE_GUEST_PASSWORD)
    snapshot = settings.VMWARE_SNAPSHOT
    if snapshot not in vm.list_snapshots():
        raise MalSightError("The VM has no snapshot named '{0}'. Prepare the guest, then "
                            "take that snapshot.".format(snapshot))

    report.vm_name = PureWindowsPath(settings.VMWARE_VMX_PATH).stem
    report.snapshot = snapshot
    guest_sample = "{0}\\{1}.exe".format(GUEST_DIR, ctx.sample_id)
    guest_log = "{0}\\sysmon.evtx".format(GUEST_DIR)
    started = time.monotonic()

    with tempfile.TemporaryDirectory(prefix="malsight_vm_") as workdir:
        host_log = str(Path(workdir) / "sysmon.evtx")
        try:
            _boot(vm, snapshot, report)
            # Clear what the snapshot recorded before the sample existed, so the
            # export holds only this run.
            vm.run("C:\\Windows\\System32\\wevtutil.exe", "cl", SYSMON_CHANNEL)
            vm.mkdir(GUEST_DIR)
            # File integrity monitoring: seed the lab and take the baseline
            # before the sample exists in the guest.
            fim_ready = _guest_fim_prepare(vm, workdir, report)
            with vault.materialize(ctx.sample_id, suffix=".bin") as host_sample:
                vm.copy_in(str(host_sample), guest_sample)
            vm.run(guest_sample, wait=False)
            time.sleep(settings.DYNAMIC_TIMEOUT_SECONDS)
            fim_after = _guest_fim_scan(vm, workdir, guest_fim.SCAN_AFTER) if fim_ready else None
            vm.run("C:\\Windows\\System32\\wevtutil.exe", "epl", SYSMON_CHANNEL, guest_log)
            vm.copy_out(guest_log, host_log)
            records = records_from_evtx(host_log)
            events, stats = sysmon_to_events(records, guest_sample)
            report.events.extend(events)
            report.artifacts["sysmon"] = stats
            if fim_ready and fim_after is not None:
                _guest_fim_analyse(fim_ready, fim_after, events, report)
            if not stats["records"]:
                report.artifacts["warning"] = (
                    "The Sysmon log was empty. Is Sysmon installed and running in the "
                    "'{0}' snapshot?".format(snapshot))
            elif not stats["tree_processes"]:
                report.artifacts["warning"] = (
                    "Sysmon logged no process for the sample. It may have failed to "
                    "start (blocked, wrong architecture, missing dependency) or "
                    "exited before logging.")
        finally:
            # Unconditionally: whatever happened above, the infected VM goes away.
            try:
                vm.stop()
                vm.revert(snapshot)
                report.reverted = True
            except (ToolError, MalSightError) as exc:
                report.reverted = False
                report.artifacts["revert_error"] = str(exc)
                log.error("FAILED TO REVERT THE ANALYSIS VM - revert it manually now",
                          extra={"vmx": settings.VMWARE_VMX_PATH, "error": str(exc)})
            report.execution_seconds = int(time.monotonic() - started)
