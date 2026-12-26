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

import contextlib
import gzip
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath

from malsight.config import settings
from malsight.core.commands import log_clearing, normalise, recovery_inhibition
from malsight.core.exceptions import MalSightError, ToolError
from malsight.dynamic import guest_fim, llm_lab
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


NET_INTERFACES = Path("/sys/class/net")


def host_vmnet_adapters() -> set:
    """Names of VMnets this host has a virtual adapter on (e.g. vmnet1)."""
    if os.name != "nt":
        # Linux: one network interface per host adapter, named after the VMnet.
        try:
            return {p.name for p in NET_INTERFACES.iterdir() if re.fullmatch(r"vmnet\d+", p.name)}
        except OSError:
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
        result = run_tool(
            "vmrun", argv, explicit_path=settings.VMWARE_VMRUN_PATH,
            path_args=tuple(range(len(argv))), secret_args=secret,
            timeout=timeout, check=False, leaves_child_running=leaves_child_running,
        )
        if check and result.returncode != 0:
            # vmrun reports its errors on stdout ("Error: The file is already in use").
            raise ToolError("vmrun {0} failed ({1}): {2}".format(
                command, result.returncode,
                (result.stdout or result.stderr or "no message").strip()[-300:]))
        return result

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
            except ToolError as exc:
                log.info("vmrun refused, trying again: %s", exc)
                if attempt == attempts:
                    raise
                time.sleep(pause)

    def start(self, attempts: int = 4, pause: float = 5.0) -> None:
        ensure_workstation_window()
        # vmrun exits once the VM runs; the VM process keeps its output handles.
        # Right after a revert - most often when the VM is also open in the
        # VMware window, which reloads it - the first start can be refused.
        for attempt in range(1, attempts + 1):
            try:
                self._call("start", "nogui", timeout=600, leaves_child_running=True)
                return
            except ToolError as exc:
                log.info("vmrun refused, trying again: %s", exc)
                if attempt == attempts:
                    raise
                time.sleep(pause)

    def stop(self) -> None:
        try:
            self._call("stop", "hard", timeout=15, check=False)
        except ToolError:
            pass                       # a frozen guest can make even a hard stop hang
        # vmrun can also answer a stop with an error and leave the VM running,
        # e.g. "blocked waiting for a user operation" when the host disk is
        # full (measured 20 Dec 2026: the sample kept writing until the disk
        # filled). Whatever vmrun said, the VM's process must be gone.
        if self._vm_pids():
            self.force_off()

    def _vm_pids(self, proc: Path = Path("/proc")) -> list:
        pids = []
        for entry in proc.glob("[0-9]*/cmdline"):
            try:
                argv = entry.read_bytes().split(b"\0")
            except OSError:
                continue
            if argv[0].endswith(b"/vmware-vmx") and self.vmx.encode() in argv:
                pids.append(int(entry.parent.name))
        return pids

    def force_off(self) -> None:
        """End the VM's own process (and only that one) when it ignores a stop.
        The disk state does not matter: a revert always follows."""
        for pid in self._vm_pids():
            log.warning("The VM ignored the stop; ending its process", extra={"pid": pid})
            with contextlib.suppress(OSError):
                os.kill(pid, signal.SIGKILL)
            time.sleep(2)

    def wait_for_tools(self, timeout: int = 300) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            state = (self._call("checkToolsState", check=False).stdout or "").strip().lower()
            if state == "running":
                return
            time.sleep(5)
        raise MalSightError("VMware Tools did not start in the guest within {0}s".format(timeout))

    def mkdir(self, guest_path: str, timeout: int = 60) -> None:
        self._call("createDirectoryInGuest", guest_path, guest=True, check=False, timeout=timeout)

    def alive(self) -> bool:
        """Does the guest still carry out a trivial request?"""
        try:
            result = self._call("fileExistsInGuest", "C:\\Windows\\explorer.exe", guest=True,
                                check=False, timeout=15)
        except ToolError:
            return False
        return result.returncode == 0

    def copy_in(self, host_path: str, guest_path: str) -> None:
        self._call("copyFileFromHostToGuest", host_path, guest_path, guest=True, timeout=90)

    def copy_out(self, guest_path: str, host_path: str) -> None:
        self._call("copyFileFromGuestToHost", guest_path, host_path, guest=True, timeout=90)

    def start_service(self, program: str, *args: str) -> None:
        """Start a guest program in the background with the account's full
        rights (no ``-interactive``, which would use the desktop's token)."""
        self._call("runProgramInGuest", "-noWait", program, *args, guest=True, timeout=60)

    def run(self, program: str, *args: str, wait: bool = True, timeout: int = 60):
        flags = [] if wait else ["-noWait", "-interactive"]
        return self._call("runProgramInGuest", *flags, program, *args, guest=True,
                          timeout=timeout, check=False)


# ==========================================================================
# 3. Sysmon -> events
# ==========================================================================
_SUSPICIOUS_COMMANDS = (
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


def sysmon_records(xml_records: list) -> list:
    """Sysmon's process, registry, DNS and connection records in the form the
    behaviour engine joins with the collector's events (by process GUID)."""
    out = []
    for xml_text in xml_records:
        try:
            event_id, created, data = _record_fields(xml_text)
        except ET.ParseError:
            continue
        ts = guest_fim.utc_to_epoch(data.get("UtcTime") or created)
        if ts is None or event_id not in (1, 3, 13, 22):
            continue
        row = {"ts": ts, "pid": _int(data.get("ProcessId")) or 0, "guid": data.get("ProcessGuid", "")}
        if event_id == 1:
            row.update(kind="process", ppid=_int(data.get("ParentProcessId")) or 0,
                       parent_guid=data.get("ParentProcessGuid", ""), image=data.get("Image", ""),
                       command=data.get("CommandLine", ""), user=data.get("User", ""),
                       integrity=data.get("IntegrityLevel", ""))
        elif event_id == 3:
            row.update(kind="connect", port=_int(data.get("DestinationPort")),
                       target=data.get("DestinationHostname") or data.get("DestinationIp", ""))
        elif event_id == 13:
            row.update(kind="registry", target=data.get("TargetObject", ""))
        else:
            row.update(kind="dns", target=data.get("QueryName", ""))
        out.append(row)
    return out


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
    tree, links = sample_tree(parsed, sample_name)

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
            if recovery_inhibition(command):
                severity = "critical"
            elif log_clearing(command):
                severity = "high"
            else:
                plain = normalise(command)
                for pattern, level in _SUSPICIOUS_COMMANDS:
                    if re.search(pattern, plain, re.IGNORECASE):
                        severity = level
                        break
            event = {**base, "category": "process", "operation": "ProcessCreate",
                     "target": command or data.get("Image", ""), "severity": severity}
            if guid in links:
                event["detail"] = {**base["detail"], "linked_via": links[guid],
                                   "parent": PureWindowsPath(data.get("ParentImage", "")).name}
            events.append(event)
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
             "indirect_processes": len(links),
             "kept_events": len(events), "file_writes": file_writes,
             "file_deletes": file_deletes}
    return events, stats


# Processes Windows starts on someone else's behalf: a child of one of these
# has the launcher, not the sample, as its parent.
_LAUNCHERS = {"wmiprvse.exe", "svchost.exe", "services.exe", "taskeng.exe", "taskhostw.exe"}
_GENERIC_IMAGES = {"cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "regsvr32.exe",
                   "mshta.exe", "wscript.exe", "cscript.exe", "conhost.exe"}


def _plain(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").replace('"', "").replace("'", "")).strip().lower()


def sample_tree(parsed: list, sample_name: str) -> tuple:
    """The sample's processes: ``(guids, links)``.

    A process belongs to the sample when its ancestry leads back to it. Some
    processes the sample causes have a Windows launcher as their parent
    instead: a scheduled task (svchost / taskeng), a service (services.exe),
    or WMI (WmiPrvSE.exe, e.g. Win32_Process.Create or Win32_ShadowCopy).
    Those are linked only on specific evidence, never on timing alone:

    - **dropped**: the process runs a file a sample process wrote (Sysmon 11);
    - **named**: its launcher is a Windows launcher and a sample process's
      command line named it (``schtasks /tr``, ``sc create binPath=``,
      ``wmic process call create``);
    - **wmi recovery**: WmiPrvSE started a backup-destroying command
      (T1490) while the sample was running.

    ``links`` maps each linked process GUID to the reason, shown in the report.
    """
    tree: set[str] = set()
    links: dict[str, str] = {}
    dropped: set[str] = set()
    commands: list[str] = []
    started = False
    for event_id, _ts, data in parsed:
        guid = data.get("ProcessGuid", "")
        if event_id == 11 and guid in tree:
            dropped.add(data.get("TargetFilename", "").lower())
            continue
        if event_id != 1:
            continue
        image = data.get("Image", "")
        if image.lower().endswith("\\" + sample_name) or data.get("ParentProcessGuid") in tree:
            tree.add(guid)
            started = True
            commands.append(_plain(data.get("CommandLine", "")))
            continue
        if not started:
            continue
        name = PureWindowsPath(image).name.lower()
        parent = PureWindowsPath(data.get("ParentImage", "")).name.lower()
        command = data.get("CommandLine", "")
        reason = None
        if image.lower() in dropped:
            reason = "runs {0}, a file the sample wrote".format(PureWindowsPath(image).name)
        elif parent in _LAUNCHERS:
            wanted = [_plain(image)]
            if name not in _GENERIC_IMAGES:
                wanted.append(name)
            args = _plain(command)
            if len(args) >= 12:
                wanted.append(args)
            if any(w and w in c for w in wanted for c in commands):
                reason = "started by {0} because a sample process asked for it".format(parent)
            elif parent == "wmiprvse.exe" and recovery_inhibition(command):
                reason = "backup-destroying command started through WMI while the sample ran"
        if reason:
            tree.add(guid)
            links[guid] = reason
            commands.append(_plain(command))
    return tree, links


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


def _guest_ps(vm, script: str, *args: str, timeout: int = 90):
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


COLLECTOR_SOURCE = Path(__file__).with_name("guest") / "malsight_etw.cs"
_CMD = "C:\\Windows\\System32\\cmd.exe"
# Compiled in the guest with Windows' own C# compiler, then left running; the
# script returns once the trace is really on, so nothing the sample does is missed.
_DEFENDER_OFF = r"""@echo off
cd /d C:\malsight
del /q defender.txt 2>nul
powershell -NoProfile -Command "Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction SilentlyContinue; for($i=0;$i -lt 10 -and (Get-MpComputerStatus).RealTimeProtectionEnabled;$i++){Start-Sleep -Milliseconds 500}; (Get-MpComputerStatus).RealTimeProtectionEnabled" > defender.tmp 2>&1
ren defender.tmp defender.txt
"""
_COLLECTOR_START = r"""@echo off
cd /d C:\malsight
del /q etw.* collector.txt 2>nul
for /l %%i in (1,1,40) do (
  if exist defender.txt goto ready
  ping -n 2 127.0.0.1 >nul
)
:ready
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /optimize /unsafe /out:malsight_etw.exe malsight_etw.cs > collector.txt 2>&1
if errorlevel 1 exit /b 5
exit /b 0
"""
_COLLECTOR_READY = r"""@echo off
cd /d C:\malsight
for /l %%i in (1,1,20) do (
  if exist etw.jsonl.ready exit /b 0
  ping -n 2 127.0.0.1 >nul
)
exit /b 6
"""
_COLLECTOR_STOP = r"""@echo off
cd /d C:\malsight
echo stop> etw.stop
for /l %%i in (1,1,30) do (
  if exist etw.jsonl.done exit /b 0
  ping -n 2 127.0.0.1 >nul
)
exit /b 7
"""


def _defender_off(vm, workdir: str) -> None:
    """Switch Defender's real-time scan off in the guest, in the background
    while the lab is prepared. Windows turns it back on by itself after a
    while - also in a snapshot - and it would delete the sample."""
    if not settings.DYNAMIC_GUEST_ETW:
        return
    try:
        (Path(workdir) / "defender.cmd").write_bytes(_DEFENDER_OFF.replace("\n", "\r\n").encode("ascii"))
        vm.copy_in(str(Path(workdir) / "defender.cmd"), GUEST_DIR + "\\defender.cmd")
        vm.start_service(_CMD, "/c", GUEST_DIR + "\\defender.cmd")
    except (ToolError, MalSightError, OSError, AttributeError) as exc:
        log.warning("Could not change Defender in the guest", extra={"error": str(exc)})


def _collector_start(vm, workdir: str, report) -> bool:
    """Compile and start the ETW collector. False when it could not start: the
    run continues without it."""
    if not settings.DYNAMIC_GUEST_ETW:
        return False
    try:
        vm.copy_in(str(COLLECTOR_SOURCE), GUEST_DIR + "\\malsight_etw.cs")
        for name, text in (("etw_start.cmd", _COLLECTOR_START), ("etw_ready.cmd", _COLLECTOR_READY),
                           ("etw_stop.cmd", _COLLECTOR_STOP)):
            (Path(workdir) / name).write_bytes(text.replace("\n", "\r\n").encode("ascii"))
            vm.copy_in(str(Path(workdir) / name), "{0}\\{1}".format(GUEST_DIR, name))
        limit = settings.DYNAMIC_TIMEOUT_SECONDS + 180
        code = getattr(vm.run(_CMD, "/c", GUEST_DIR + "\\etw_start.cmd", timeout=120), "returncode", 0)
        if code == 0:
            # Its own guest program, not a child of the script: VMware ends a
            # program's children together with it.
            vm.start_service(GUEST_DIR + "\\malsight_etw.exe", GUEST_DIR + "\\etw.jsonl",
                             GUEST_DIR + "\\etw.stop", str(limit))
            code = getattr(vm.run(_CMD, "/c", GUEST_DIR + "\\etw_ready.cmd", timeout=60), "returncode", 0)
        status = Path(workdir) / "defender.txt"
        vm.copy_out(GUEST_DIR + "\\defender.txt", str(status))
        on = "true" in status.read_text(errors="replace").lower()
        report.artifacts["guest_defender"] = "on" if on else "off"
        if on:
            report.artifacts["warning"] = (
                "Microsoft Defender is active inside the guest and may remove the sample. Turn "
                "off Tamper Protection in the VM and take the snapshot again.")
        if code != 0:
            raise MalSightError("the collector did not start (exit {0})".format(code))
        return True
    except (ToolError, MalSightError, OSError) as exc:
        report.artifacts["behaviour_error"] = str(exc)
        log.warning("Guest collector not available", extra={"error": str(exc)})
        return False


def _collector_stop(vm, workdir: str, report) -> list | None:
    from malsight.behaviour import telemetry

    try:
        vm.run(_CMD, "/c", GUEST_DIR + "\\etw_stop.cmd", timeout=120)
        host = Path(workdir) / "etw.jsonl"
        vm.copy_out(GUEST_DIR + "\\etw.jsonl", str(host))
        return telemetry.parse_collector(host.read_text(encoding="utf-8", errors="replace"))
    except (ToolError, MalSightError, OSError) as exc:
        report.artifacts["behaviour_error"] = str(exc)
        log.warning("Guest collector output not available", extra={"error": str(exc)})
        return None


def _behaviour_analyse(collected: list, sysmon_xml: list, before, guest_sample: str, report) -> None:
    """Rules, risk score and verdict from the kernel telemetry."""
    from malsight import behaviour
    from malsight.behaviour import telemetry

    try:
        sysmon = sysmon_records(sysmon_xml)
        run = telemetry.build(collected, sysmon, guest_sample)
        decoys = {path for path, record in before.files.items() if record.decoy}
        result = behaviour.analyse(run, before.files, decoys)
    except Exception as exc:  # noqa: BLE001 - the detonation's other results must survive
        report.artifacts["behaviour_error"] = "{0}: {1}".format(type(exc).__name__, exc)
        log.exception("Behaviour engine failed")
        return
    report.artifacts["behaviour"] = result
    if settings.DYNAMIC_KEEP_RECORDING:
        folder = Path(settings.DATA_DIR) / "recordings"
        folder.mkdir(parents=True, exist_ok=True)
        name = "{0}_{1}.json.gz".format(PureWindowsPath(guest_sample).stem, time.strftime("%Y%m%d-%H%M%S"))
        with gzip.open(folder / name, "wt", encoding="utf-8") as handle:
            json.dump({"sample": guest_sample, "collector": collected, "sysmon": sysmon,
                       "decoys": sorted(decoys),
                       "baseline": [r.to_dict() for r in before.files.values()]}, handle)
        result["recording"] = name
    already = any(e.get("operation") == "RansomwareBehaviour" for e in report.events)
    for alert in result["alerts"]:
        report.events.append({
            "source": "behaviour", "event_code": alert["rule"], "category": "other",
            "process": PureWindowsPath(guest_sample).name, "pid": None, "result": "SUCCESS",
            "offset_ms": max(0, int(alert["time"] * 1000)), "operation": "RuleAlert",
            "target": "{0} {1}".format(alert["rule"], alert["name"]),
            # The verdict below carries the weight; the rules explain it.
            "severity": "informational",
            "detail": {"observed": True, "attack_technique": alert["mitre"][0],
                       "hit_count": alert["hit_count"], "rule_severity": alert["severity"]}})
    if result["verdict"] == "Ransomware" and not already:
        report.events.append({
            "source": "behaviour", "event_code": "verdict", "category": "file",
            "process": PureWindowsPath(guest_sample).name, "pid": None, "result": "SUCCESS",
            "offset_ms": int(1000 * (result["timing"]["verdict_s"] or 0)),
            "operation": "RansomwareBehaviour", "target": result["summary"][:200],
            "severity": "critical", "detail": {"observed": True, "attack_technique": "T1486"}})
    log.info("Behaviour analysed", extra={"verdict": result["verdict"], "score": result["score"],
                                          "alerts": len(result["alerts"])})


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
    try:
        report.monitor_relay = guest_fim.monitor_relay(before, result, commands)
    except Exception as exc:  # noqa: BLE001 - the Monitor copy must never break a run
        log.warning("Monitor relay not prepared: %s", exc)
    log.info("Guest FIM analysed", extra={
        "changes": len(result.events), "ransomware": result.ransomware["detected"],
        "score": result.ransomware["score"]})


def _llm_analyse(vm, vault, workdir: str, result, records: list, collected, ctx, guest_sample: str, report) -> None:
    """Link the AI prompts and replies to what the sample did."""
    try:
        owners = llm_lab.read_owners(result / "owners.jsonl")
        pids = {r["pid"] for r in sysmon_records(records) if r["kind"] == "process"}
        files = llm_lab.hash_files(vm, workdir, llm_lab.written_files(collected, pids))
        bundle = llm_lab.build_bundle(records, collected, owners, files, guest_sample)
        case_id = "{0}_{1}".format(ctx.sample_id[:40], time.strftime("%Y%m%d-%H%M%S"))
        with vault.materialize(ctx.sample_id, suffix=".bin") as sample:
            llm_lab.analyse(result, bundle, case_id, owners, report, guest_sample, sample)
    except Exception as exc:  # noqa: BLE001 - the detonation's other results must survive
        report.artifacts["llm"].update(status="failed", error="{0}: {1}".format(type(exc).__name__, exc))
        log.exception("LLM analysis failed")


# ==========================================================================
# 5. The detonation itself
# ==========================================================================
VMWARE_UI = Path("/usr/bin/vmware")


def ensure_workstation_window() -> bool:
    """On Linux, open the VMware Workstation window when it is not running.

    Measured on the Ubuntu host (15 Dec 2026): VMs started by ``vmrun`` froze a
    second after resuming in 20 of 20 starts without the Workstation program
    running, and only now and then (2 in about 45) with it. The VM sends its messages to that program
    (``msgs=ui``) and appears to wait for it. The VM's own tab must stay
    closed there, see :func:`locked_by`. Returns whether it is running."""
    if os.name == "nt" or not VMWARE_UI.exists() or not settings.VMWARE_OPEN_WINDOW:
        return False
    if _workstation_running():
        return True
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        log.warning("VMware Workstation is not open and there is no desktop to open it on; "
                    "the VM may freeze")
        return False
    for _ in range(3):
        log.info("Opening VMware Workstation (VMs freeze without it)")
        subprocess.Popen([str(VMWARE_UI)], stdin=subprocess.DEVNULL,  # noqa: S603 - fixed path
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        time.sleep(8)
        # It exits again when an earlier window is still shutting down.
        if _workstation_running():
            return True
    return False


def _workstation_running(proc: Path = Path("/proc")) -> bool:
    """Is the Workstation window open? Every vmrun revert also starts a
    short-lived ``vmware --reload <vmx>`` of the same program; that is not the
    window, and counting it left the window closed (measured 16 Dec 2026)."""
    for entry in proc.glob("[0-9]*/cmdline"):
        with contextlib.suppress(OSError):
            argv = entry.read_bytes().split(b"\0")
            if argv[0].endswith(b"/lib/vmware/bin/vmware") and b"--reload" not in argv:
                return True
    return False


def locked_by(vmx: str) -> str | None:
    """Name of another live program that has locked the VM's settings file -
    in practice the VMware Workstation window with the VM's tab open. vmrun
    then refuses every revert with "The file is already in use"."""
    try:
        for entry in Path(vmx + ".lck").glob("M*.lck"):
            match = re.search(rb"(\d+)-\d+\(([^)]+)\)", entry.read_bytes())
            if match and match.group(2) != b"vmrun" \
                    and Path("/proc", match.group(1).decode()).exists():
                return match.group(2).decode(errors="replace")
    except OSError:
        pass
    return None


BOOT_SECONDS = 25            # a healthy resume answers in 5-7 s


def _boot(vm, snapshot: str, report, attempts: int = 4) -> None:
    """Revert, start and wait for VMware Tools. About one resume in ten of the
    memory snapshot freezes Windows (it sends a heartbeat, then nothing), so a
    guest that does not answer quickly is powered off, reverted and started
    again."""
    for attempt in range(1, attempts + 1):
        try:
            vm.revert(snapshot)
        except ToolError as exc:
            if locked_by(settings.VMWARE_VMX_PATH):
                raise MalSightError("VMware Workstation is holding the VM. Close the VM's tab there "
                                    "(keep the window open) and start the analysis again.") from exc
            raise
        vm.start()
        try:
            vm.wait_for_tools(timeout=BOOT_SECONDS)
            vm.mkdir(GUEST_DIR, timeout=20)        # the guest really executes commands
            if attempt > 1:
                report.artifacts["boot_retries"] = attempt - 1
            return
        except MalSightError:                      # ToolError (a hung command) included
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
    # A guest that freezes in the middle of a run is reverted and the whole run
    # repeated: a half-observed sample must not be reported as observed.
    for attempt in range(1, RUN_ATTEMPTS + 1):
        try:
            _detonate_once(vm, vault, ctx, report, snapshot, guest_sample, guest_log)
            return
        except GuestLost as exc:
            if attempt == RUN_ATTEMPTS or not report.reverted:
                raise
            log.warning("The guest froze during the run; starting the run again: %s", exc)
            report.events.clear()
            report.artifacts = {"isolation": isolation.to_dict(), "run_restarts": attempt}


RUN_ATTEMPTS = 3


class GuestLost(MalSightError):
    """The guest stopped answering during a run."""


def _require_guest(vm) -> None:
    """Raise :class:`GuestLost` when the guest no longer executes commands."""
    if not getattr(vm, "alive", lambda: True)():
        raise GuestLost("the guest stopped answering")


#: Entry points tried for a DLL, in this order, before its first export.
DLL_ENTRIES = ("DllRegisterServer", "DllInstall", "Start", "start", "Run", "run", "Main",
               "main", "Execute", "execute", "Init", "ServiceMain", "DllUnregisterServer")


def dll_launch(ctx, dll_path: str) -> tuple[str, str]:
    """rundll32's arguments and a description. A DLL has no start of its own:
    Windows' rundll32 loads it (its DllMain runs then) and calls one export.
    A .cpl goes through the Control Panel loader, as a double-click would.
    The arguments contain a comma, which SC-2 does not let through vmrun, so
    they are written into a launcher script in the guest."""
    if ctx.filename.lower().endswith(".cpl"):
        return ('shell32.dll,Control_RunDLL "{0}"'.format(dll_path),
                "Control Panel file opened with rundll32 shell32.dll,Control_RunDLL")
    names = [e for e in (getattr(ctx, "exports", None) or [])
             if e and re.fullmatch(r"[A-Za-z0-9_@?$.]{1,120}", e)]
    entry = next((e for e in DLL_ENTRIES if e in names), None) \
        or next((e for e in names if not e.startswith("_")), None) or "#1"
    how = ("export " + entry) if entry != "#1" else "ordinal #1 (no named export; DllMain runs on load)"
    return ('"{0}",{1}'.format(dll_path, entry), "DLL loaded with rundll32, calling " + how)


#: Names a sample must not run under: the Sysmon and behaviour views find the
#: sample's process by its file name, and these belong to Windows itself.
_SYSTEM_NAMES = frozenset({
    "svchost.exe", "explorer.exe", "lsass.exe", "csrss.exe", "services.exe", "winlogon.exe",
    "wininit.exe", "smss.exe", "spoolsv.exe", "rundll32.exe", "regsvr32.exe", "cmd.exe",
    "powershell.exe", "conhost.exe", "dllhost.exe", "taskhostw.exe", "sihost.exe",
    "wmiprvse.exe", "mshta.exe", "wscript.exe", "cscript.exe", "notepad.exe", "msiexec.exe",
    "searchindexer.exe", "runtimebroker.exe", "ctfmon.exe", "fontdrvhost.exe", "dwm.exe",
    "vmtoolsd.exe", "sysmon.exe", "sysmon64.exe", "malsight_etw.exe", "wevtutil.exe",
})


def launch_name(filename: str, sample_id: str) -> str:
    """The file name the sample runs under in the guest: its own (as submitted),
    reduced to safe characters, always ending in .exe. Falls back to the sample
    id when nothing usable is left or the name is one of Windows' own."""
    stem = PureWindowsPath(str(filename or "")).name
    stem = re.sub(r"\.[A-Za-z0-9]{1,5}$", "", stem)
    stem = re.sub(r"[^A-Za-z0-9._-]", "_", stem).strip("._ ")[:80]
    name = (stem or sample_id) + ".exe"
    if name.lower() in _SYSTEM_NAMES or not stem:
        name = sample_id + ".exe"
    return name


def _launch_path(vm, workdir: str, ctx, default: str, report) -> str:
    """Where the sample runs: the guest user's own Temp folder, as when a user
    opens an executable from an archive (where ANY.RUN starts samples too).
    MalSight's C:\\malsight\\<id>.exe is an unusual folder and an obviously
    renamed file, and malware that checks its own path or name quits there
    (measured 20 Dec 2026: db28d5d2 exited after 0.02 s). Any failure keeps
    the old location, so a run is never lost to this step."""
    if not settings.VM_LAUNCH_FROM_TEMP:
        return default
    try:
        probe = GUEST_DIR + "\\temp_path.txt"
        # %LOCALAPPDATA% is always the long form; %TEMP% may be an 8.3 name.
        script = Path(workdir) / "temp_path.cmd"
        script.write_text("@echo off\r\n>\"{0}\" echo %LOCALAPPDATA%\\Temp\r\n".format(probe))
        vm.copy_in(str(script), GUEST_DIR + "\\temp_path.cmd")
        vm.run(_CMD, "/c", GUEST_DIR + "\\temp_path.cmd", timeout=30)
        host = Path(workdir) / "temp_path.txt"
        vm.copy_out(probe, str(host))
        folder = host.read_text(encoding="utf-8", errors="replace").strip()
        if not re.fullmatch(r"[A-Za-z]:\\[^\r\n%<>|\"*?]{1,200}\\Temp", folder):
            raise MalSightError("unexpected Temp folder: {0!r}".format(folder[:80]))
        path = folder + "\\" + launch_name(getattr(ctx, "filename", ""), ctx.sample_id)
        report.artifacts["launch_path"] = path
        return path
    except (ToolError, MalSightError, OSError) as exc:
        log.warning("Could not find the guest's Temp folder; running from %s: %s", GUEST_DIR, exc)
        report.artifacts["launch_path"] = default
        return default


MIN_FREE_GB = 8     # the VM's change disk grows with what the sample writes


def check_vm_disk(vmx: str, min_free_gb: float = MIN_FREE_GB) -> None:
    """Refuse to detonate when the disk holding the VM is nearly full.

    Measured 20 Dec 2026: with the VM's drive full, vmrun could neither stop
    nor revert the VM (it waited for a dialog), so the infected guest stayed up.
    """
    free = shutil.disk_usage(Path(vmx).parent).free / 1e9
    if free < min_free_gb:
        raise MalSightError("Only {0:.1f} GB is free on the drive that holds the analysis VM; "
                            "free at least {1} GB before running samples.".format(free, min_free_gb))


def _export_sysmon(vm, guest_log: str, host_log: str, report, *, others: bool) -> list:
    """Sysmon's records, or none when the log cannot be read any more.

    Seven of 55 real samples (19-20 Dec 2026) left the log unreadable, and
    everything else the run had recorded was thrown away with it. The other
    recorders are independent, so their results are kept, and the missing log
    is reported as an event of its own. With nothing else recorded the run has
    failed, as before.
    """
    try:
        vm.run("C:\\Windows\\System32\\wevtutil.exe", "epl", SYSMON_CHANNEL, guest_log)
        vm.copy_out(guest_log, host_log)
        return records_from_evtx(host_log)
    except Exception as exc:  # noqa: BLE001 - a damaged .evtx raises many kinds
        if not others:
            raise exc if isinstance(exc, (ToolError, MalSightError)) else MalSightError(
                "The Sysmon log could not be read: {0}".format(exc)) from exc
        _require_guest(vm)
        report.artifacts["sysmon_error"] = str(exc)[:200]
        report.events.append({
            "source": "malsight", "event_code": "log", "category": "process",
            "process": None, "pid": None, "result": "UNAVAILABLE", "offset_ms": 0,
            "operation": "EventLogUnavailable", "severity": "medium",
            "target": "The Sysmon log could not be read after the sample ran",
            "detail": {"observed": True}})
        return []


def _detonate_once(vm, vault, ctx, report, snapshot: str, guest_sample: str, guest_log: str) -> None:
    check_vm_disk(vm.vmx)
    started = time.monotonic()

    with tempfile.TemporaryDirectory(prefix="malsight_vm_") as workdir:
        host_log = str(Path(workdir) / "sysmon.evtx")
        try:
            _boot(vm, snapshot, report)
            # Clear what the snapshot recorded before the sample existed, so the
            # export holds only this run.
            vm.run("C:\\Windows\\System32\\wevtutil.exe", "cl", SYSMON_CHANNEL)
            vm.mkdir(GUEST_DIR)
            guest_sample = _launch_path(vm, workdir, ctx, guest_sample, report)
            # File integrity monitoring: seed the lab and take the baseline
            # before the sample exists in the guest.
            _defender_off(vm, workdir)
            # The AI emulator edits the guest's hosts file, so it comes before
            # the file baseline: the change must not look like the sample's.
            ai = llm_lab.start(vm, workdir, ctx, report)
            fim_ready = _guest_fim_prepare(vm, workdir, report)
            tracing = _collector_start(vm, workdir, report) if fim_ready else False
            if not (fim_ready and tracing):
                _require_guest(vm)          # did that fail, or is the guest gone?
            if getattr(ctx, "variant", "") == "pe-dll":
                # rundll32 is copied under the sample's run name, so every
                # process-tree view (Sysmon, behaviour engine, AI lab) roots at it.
                suffix = ".cpl" if ctx.filename.lower().endswith(".cpl") else ".dll"
                dll_path = guest_sample[:-4] + suffix
                with vault.materialize(ctx.sample_id, suffix=".bin") as host_sample:
                    vm.copy_in(str(host_sample), dll_path)
                args, how = dll_launch(ctx, dll_path)
                launcher = Path(workdir) / "launch.cmd"
                launcher.write_text("@echo off\r\ncopy /y C:\\Windows\\System32\\rundll32.exe "
                                    "\"{0}\" >nul\r\nstart \"\" \"{0}\" {1}\r\n".format(guest_sample, args))
                vm.copy_in(str(launcher), GUEST_DIR + "\\launch.cmd")
                report.artifacts["launch"] = how
                vm.run(_CMD, "/c", GUEST_DIR + "\\launch.cmd", wait=False)
            else:
                with vault.materialize(ctx.sample_id, suffix=".bin") as host_sample:
                    vm.copy_in(str(host_sample), guest_sample)
                vm.run(guest_sample, wait=False)
            time.sleep(settings.DYNAMIC_TIMEOUT_SECONDS)
            collected = _collector_stop(vm, workdir, report) if tracing else None
            if not collected:
                _require_guest(vm)
            ai_result = llm_lab.stop(vm, workdir, report) if ai else None
            fim_after = _guest_fim_scan(vm, workdir, guest_fim.SCAN_AFTER) if fim_ready else None
            records = _export_sysmon(vm, guest_log, host_log, report,
                                     others=bool(collected) or fim_after is not None)
            events, stats = sysmon_to_events(records, guest_sample)
            report.events.extend(events)
            report.artifacts["sysmon"] = stats
            if fim_ready and fim_after is not None:
                _guest_fim_analyse(fim_ready, fim_after, events, report)
            if collected:
                _behaviour_analyse(collected, records, fim_ready, guest_sample, report)
            if ai_result:
                _llm_analyse(vm, vault, workdir, ai_result, records, collected, ctx, guest_sample, report)
            if report.artifacts.get("sysmon_error"):
                report.artifacts["warning"] = (
                    "The Sysmon log could not be read after the run ({0}). The file scan and the "
                    "file-event collector still count.").format(report.artifacts["sysmon_error"])
            elif not stats["records"]:
                report.artifacts["warning"] = (
                    "The Sysmon log was empty. Is Sysmon installed and running in the "
                    "'{0}' snapshot?".format(snapshot))
            elif not stats["tree_processes"]:
                report.artifacts["warning"] = (
                    "Sysmon logged no process for the sample. It may have failed to "
                    "start (blocked, wrong architecture, missing dependency) or "
                    "exited before logging.")
        except (ToolError, MalSightError) as exc:
            if isinstance(exc, GuestLost):
                raise
            _require_guest(vm)
            raise
        finally:
            # Unconditionally: whatever happened above, the infected VM goes away.
            try:
                vm.stop()
                vm.revert(snapshot)
                report.reverted = True
            except (ToolError, MalSightError) as exc:
                # Not reverted: at least make sure the infected VM is not left running.
                with contextlib.suppress(Exception):
                    vm.force_off()
                report.reverted = False
                report.artifacts["revert_error"] = str(exc)
                log.error("FAILED TO REVERT THE ANALYSIS VM - revert it manually now",
                          extra={"vmx": settings.VMWARE_VMX_PATH, "error": str(exc)})
            report.execution_seconds = int(time.monotonic() - started)
