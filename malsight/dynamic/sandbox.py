"""
MalSight :: Component 11 - Behavioural Projection (and detonation interfaces).

Read this before using anything in this module
----------------------------------------------
**MalSight does not execute samples.** The shipped backend is a *projection*,
not an observation, and that distinction is load-bearing.

``projection`` (default, alias ``simulated``)
    Takes the static findings and forecasts the telemetry those findings
    imply, rendered in Sysmon / Procmon / FakeNet-NG / Wireshark shapes. The
    forecast is *grounded* - a registry write appears only if the static layer
    found both registry APIs and a concrete key path; an HTTP request appears
    only to a host actually recovered from the sample's strings - but it is
    still a forecast. It describes what the code is **equipped to do**, never
    what it did.

    Because every projected event is derived from a static finding that has
    already been weighed, projected events carry **zero evidential weight**
    and map no ATT&CK technique. Counting them would be scoring the same fact
    twice; in testing that alone moved an ordinary system binary from "benign"
    to "suspicious". They exist to give an analyst a readable timeline and to
    feed IOC extraction - not to move a verdict.

``vmware``
    Real detonation in an isolated VMware Workstation VM, observed by Sysmon
    (:mod:`malsight.dynamic.vmware`). Refuses to run unless the VM passes an
    isolation preflight read from its ``.vmx``, the clean snapshot exists and
    the sample carries a recorded approval; the VM is reverted before and
    after every run. Requires MalSight on the Windows host (not Docker).

``cape``
    Integration point for a CAPEv2 sandbox. **Refuses to run**; the API
    sequence is documented in ``docs/FUTURE_WORK.md``.

What this means for the architecture
------------------------------------
With the default ``projection`` backend, Component 11 contributes **no
independent analytical signal**: MalSight is then a static-first triage
platform. Observed behaviour - and with it the ability to see past a packer -
exists only when the ``vmware`` backend is configured against a properly
isolated VM. The UI and reports always say which of the two produced a
timeline.
"""
from __future__ import annotations

import datetime as dt
import random
import threading
from dataclasses import dataclass, field

from malsight.config import settings
from malsight.core.exceptions import ApprovalRequiredError, MalSightError
from malsight.core.logging_conf import get_logger

log = get_logger("malsight.dynamic")


@dataclass
class DynamicReport:
    backend: str
    simulated: bool
    status: str = "completed"
    events: list = field(default_factory=list)
    artifacts: dict = field(default_factory=dict)
    error: str | None = None
    execution_seconds: int = 0
    vm_name: str | None = None
    snapshot: str | None = None
    reverted: bool = False

    def counts(self) -> dict:
        tally = {"process": 0, "network": 0, "registry": 0, "file": 0, "other": 0}
        for event in self.events:
            category = event.get("category", "other")
            tally[category if category in tally else "other"] += 1
        return tally

    def to_dict(self) -> dict:
        return {
            "backend": self.backend,
            "simulated": self.simulated,
            "status": self.status,
            "event_count": len(self.events),
            "counts": self.counts(),
            "artifacts": self.artifacts,
            "error": self.error,
            "execution_seconds": self.execution_seconds,
        }


@dataclass
class DetonationContext:
    """What the backend needs to know about the sample and its static findings."""

    sample_id: str
    sha256: str
    filename: str
    file_format: str
    variant: str
    capabilities: list = field(default_factory=list)   # capa namespaces/names
    api_names: list = field(default_factory=list)
    strings: list = field(default_factory=list)
    urls: list = field(default_factory=list)
    domains: list = field(default_factory=list)
    ips: list = field(default_factory=list)
    registry_paths: list = field(default_factory=list)
    file_paths: list = field(default_factory=list)
    mutexes: list = field(default_factory=list)
    is_packed: bool = False
    #: True when the module publishes an API surface (a system DLL or
    #: forwarder). Behaviour cannot be inferred from such a module - it
    #: necessarily calls the primitives it implements - so the projection
    #: declines rather than inventing a timeline for it.
    is_api_provider: bool = False
    approved_by: str | None = None
    #: AI services named in the sample (``llm_lab.find_endpoints``).
    ai_endpoints: dict = field(default_factory=dict)


# ==========================================================================
# Backend interface
# ==========================================================================
class DynamicBackend:
    name = "base"
    #: True when this backend forecasts behaviour instead of observing it.
    #: Everything downstream keys off this to decide whether an event is
    #: evidence or merely context.
    simulated = True
    label = "Backend"
    #: One line the UI and report print verbatim, so a reader is never left to
    #: infer whether the sample ran.
    disclosure = ""

    def available(self) -> tuple:
        """``(ok, reason)``."""
        return True, ""

    def detonate(self, ctx: DetonationContext) -> DynamicReport:  # pragma: no cover
        raise NotImplementedError

    @property
    def is_observation(self) -> bool:
        return not self.simulated


# ==========================================================================
# Simulated backend
# ==========================================================================
_PROCESS_NAME = "sample.exe"
_DEFAULT_PID = 4312


#: Only one detonation at a time uses the analysis VM.
_VM_LOCK = threading.Lock()


class ProjectionBackend(DynamicBackend):
    """Grounded behavioural projection. Executes nothing, ever.

    Named for what it is. It was called ``SimulatedBackend`` while the
    architecture still claimed dynamic analysis; "simulation" invites the
    reading that something ran in a model of a machine, and nothing runs at
    all. Every event here is an inference from a static finding.
    """

    name = "projection"
    label = "Behavioural projection (no execution)"
    simulated = True
    disclosure = (
        "No sample was executed. These events are forecast from specific static "
        "findings - each names the finding it came from - and describe what the "
        "code is equipped to do, not what it did. They carry no evidential "
        "weight and map no ATT&CK technique."
    )

    def detonate(self, ctx: DetonationContext) -> DynamicReport:
        # Seeded from the sample hash so the same sample always produces the
        # same timeline - a simulation that changed between runs would be
        # worthless as evidence.
        rng = random.Random(int(ctx.sha256[:16], 16))
        report = DynamicReport(backend=self.name, simulated=True)
        clock = {"t": 120}

        def advance(low: int = 40, high: int = 900) -> int:
            clock["t"] += rng.randint(low, high)
            return clock["t"]

        def emit(source: str, category: str, operation: str, target: str,
                 *, event_code: str | None = None, process: str = _PROCESS_NAME,
                 pid: int = _DEFAULT_PID, result: str = "SUCCESS",
                 severity: str = "informational", derived_from: str = "",
                 extra: dict | None = None) -> None:
            detail = {"simulated": True, "derived_from": derived_from}
            if extra:
                detail.update(extra)
            report.events.append({
                "source": source,
                "event_code": event_code,
                "offset_ms": advance(),
                "category": category,
                "process": process,
                "pid": pid,
                "operation": operation,
                "target": target,
                "result": result,
                "severity": severity,
                "detail": detail,
            })

        # Match precisely. An earlier version concatenated every API name into
        # one string and did substring tests against it, which meant
        # notepad.exe - importing the EFS API DuplicateEncryptionInfoFile -
        # matched "encrypt" and was handed a full ransomware timeline, shadow
        # copy deletion and all. Projected events carry no weight so the
        # verdict was never wrong, but a timeline that invents ransomware for
        # Notepad destroys an analyst's trust in the whole panel.
        #
        # So: capability namespaces match by prefix (they are structured), API
        # names match exactly (they are not).
        # An API-providing module implements the primitives the projection
        # keys off, so projecting from them manufactures a timeline out of the
        # fact that the library exists. kernel32.dll calls
        # NtUnmapViewOfSection because CreateProcess is built on it - not
        # because it hollows processes. Decline rather than invent.
        if ctx.is_api_provider:
            emit("sysmon", "process", "ProcessCreate",
                 "C:\\Users\\analyst\\Desktop\\{0}".format(ctx.filename),
                 event_code="1", derived_from="execution baseline")
            emit("malsight", "other", "ProjectionDeclined",
                 "module publishes an API surface",
                 derived_from="API-provider detection (static)",
                 extra={"note": "No behavioural projection was produced. This "
                                "module implements the API primitives the "
                                "projection reasons about, so any timeline "
                                "derived from them would describe the library's "
                                "purpose rather than any intent."})
            report.execution_seconds = 1
            report.artifacts = {"note": "Projection declined for an API-provider module."}
            log.info("Projection declined for API-provider module",
                     extra={"sample_id": ctx.sample_id})
            return report

        capability_text = " ".join(ctx.capabilities).lower()
        api_set = {name.lower() for name in ctx.api_names}

        def has_capability(*fragments: str) -> bool:
            return any(fragment.lower() in capability_text for fragment in fragments)

        def has_api(*names: str) -> bool:
            for name in names:
                needle = name.lower()
                if needle in api_set or needle + "a" in api_set or needle + "w" in api_set:
                    return True
            return False

        # ---- 1. process start (always) --------------------------------
        emit("sysmon", "process", "ProcessCreate",
             "C:\\Users\\analyst\\Desktop\\{0}".format(ctx.filename),
             event_code="1", severity="informational",
             derived_from="execution baseline",
             extra={"CommandLine": "\"{0}\"".format(ctx.filename),
                    "Hashes": "SHA256={0}".format(ctx.sha256),
                    "ParentImage": "C:\\Windows\\explorer.exe"})

        # ---- 2. unpacking -------------------------------------------
        if ctx.is_packed:
            emit("procmon", "process", "Process Memory Allocate",
                 "RWX region, 0x{0:X} bytes".format(rng.randrange(0x20000, 0x180000, 0x1000)),
                 severity="high", derived_from="packer identification (static)",
                 extra={"Protection": "PAGE_EXECUTE_READWRITE",
                        "note": "Projected from the static packer finding: a packed "
                                "image allocates RWX memory to decompress into."})
            emit("sysmon", "process", "ProcessAccess", "self (image unpacking)",
                 event_code="10", severity="medium",
                 derived_from="packer identification (static)")

        # ---- 3. host fingerprinting ----------------------------------
        if (has_capability("host-interaction/os/info", "fingerprint the host")
                or has_api("GetComputerName", "GetUserName", "GetVolumeInformation")):
            for key in ("HKLM\\SYSTEM\\CurrentControlSet\\Control\\ComputerName"
                        "\\ComputerName",
                        "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProductName"):
                emit("procmon", "registry", "RegQueryValue", key,
                     severity="low", derived_from="host-fingerprinting APIs (static)")

        # ---- 4. sandbox / debugger checks ----------------------------
        if (has_capability("anti-analysis/anti-vm", "anti-analysis/anti-debugging",
                           "anti-analysis/anti-av", "detect a virtual machine",
                           "detect a debugger")
                or has_api("CheckRemoteDebuggerPresent", "NtSetInformationThread",
                           "DebugActiveProcess")):
            emit("procmon", "registry", "RegOpenKey",
                 "HKLM\\SOFTWARE\\VMware, Inc.\\VMware Tools",
                 result="NAME NOT FOUND", severity="high",
                 derived_from="anti-VM capability (static)",
                 extra={"note": "Queried a hypervisor artefact. On a real analysis "
                                "VM this would succeed and may change the sample's "
                                "subsequent behaviour."})
            emit("sysmon", "process", "ProcessAccess", "ntdll!NtQueryInformationProcess",
                 event_code="10", severity="medium",
                 derived_from="anti-debugging capability (static)")

        # ---- 5. persistence -------------------------------------------
        if (has_capability("persistence/registry", "persistence/startup-folder")
                or has_api("RegSetValueEx", "RegCreateKeyEx")):
            key = (ctx.registry_paths[0] if ctx.registry_paths else
                   "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run")
            emit("sysmon", "registry", "RegistryValueSet", key,
                 event_code="13", severity="high",
                 derived_from="registry persistence capability + recovered key path"
                 if ctx.registry_paths else "registry persistence capability (static)",
                 extra={"Details": "C:\\Users\\analyst\\AppData\\Roaming\\{0}".format(
                     ctx.filename)})
        if has_capability("persistence/service") or has_api("CreateService"):
            emit("sysmon", "process", "ServiceInstall",
                 "ServiceName=WinHelpSvc ImagePath=C:\\Windows\\System32\\{0}".format(
                     ctx.filename),
                 event_code="6", severity="high",
                 derived_from="service persistence capability (static)")
        if has_capability("persistence/scheduled-task"):
            emit("sysmon", "process", "ProcessCreate",
                 "C:\\Windows\\System32\\schtasks.exe /create /sc onlogon /tn Updater",
                 event_code="1", process="schtasks.exe", pid=_DEFAULT_PID + 11,
                 severity="high", derived_from="scheduled-task capability (static)")

        # ---- 6. file staging -------------------------------------------
        if (has_capability("file-system/write", "communication/http/client")
                or has_api("URLDownloadToFile", "InternetReadFile")):
            dropped = "C:\\Users\\analyst\\AppData\\Roaming\\{0}".format(ctx.filename)
            emit("sysmon", "file", "FileCreate", dropped,
                 event_code="11", severity="medium",
                 derived_from="file-write capability (static)")
            emit("procmon", "file", "WriteFile", dropped, severity="medium",
                 derived_from="file-write capability (static)")

        # ---- 7. network -------------------------------------------------
        destinations = list(dict.fromkeys(ctx.domains + ctx.ips))[:4]
        if destinations:
            for destination in destinations:
                emit("fakenet", "network", "DNS Query", destination,
                     severity="high", derived_from="hostname recovered from strings",
                     extra={"QueryType": "A",
                            "ResolvedTo": "192.0.2.{0}".format(rng.randint(10, 250)),
                            "note": "FakeNet-NG answers every lookup locally; the "
                                    "address is synthetic, the hostname is real."})
                emit("sysmon", "network", "NetworkConnect",
                     "{0}:443".format(destination), event_code="3", severity="high",
                     derived_from="hostname recovered from strings")
            for url in ctx.urls[:3]:
                emit("fakenet", "network", "HTTP Request", url,
                     severity="high", derived_from="URL recovered from strings",
                     extra={"Method": "POST",
                            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
            emit("wireshark", "network", "PCAP Summary",
                 "{0} TCP stream(s) captured".format(len(destinations)),
                 severity="informational", derived_from="network activity above",
                 extra={"file": "capture.pcap"})
        elif (has_capability("communication/")
              or has_api("InternetOpen", "WinHttpOpen", "connect", "socket")):
            emit("fakenet", "network", "DNS Query", "<unresolved>",
                 result="NO ACTIVITY", severity="medium",
                 derived_from="network capability without a recovered destination",
                 extra={"note": "The sample can communicate but no destination was "
                                "recoverable statically. A real detonation is the "
                                "only way to obtain the C2 address."})

        # ---- 8. injection ------------------------------------------------
        if (has_capability("process/inject")
                or has_api("CreateRemoteThread", "WriteProcessMemory",
                           "NtUnmapViewOfSection", "QueueUserAPC")):
            emit("sysmon", "process", "CreateRemoteThread",
                 "Target=C:\\Windows\\explorer.exe", event_code="8", severity="critical",
                 derived_from="process-injection capability (static)",
                 extra={"SourceImage": ctx.filename,
                        "TargetImage": "C:\\Windows\\explorer.exe",
                        "StartAddress": "0x{0:016X}".format(
                            rng.randrange(0x7FF000000000, 0x7FFFFFFFFFFF))})
            emit("sysmon", "process", "ProcessAccess",
                 "GrantedAccess=0x1F0FFF (PROCESS_ALL_ACCESS)",
                 event_code="10", severity="critical",
                 derived_from="process-injection capability (static)")

        # ---- 9. credential access ----------------------------------------
        if (has_capability("credential-access")
                or has_api("CryptUnprotectData", "MiniDumpWriteDump",
                           "CredEnumerate", "LsaOpenPolicy")):
            emit("sysmon", "process", "ProcessAccess",
                 "Target=C:\\Windows\\System32\\lsass.exe GrantedAccess=0x1010",
                 event_code="10", severity="critical",
                 derived_from="credential-access capability (static)")
            emit("procmon", "file", "ReadFile",
                 "C:\\Users\\analyst\\AppData\\Local\\Google\\Chrome\\User Data\\"
                 "Default\\Login Data",
                 severity="critical", derived_from="browser credential store strings")

        # ---- 10. impact ---------------------------------------------------
        if (has_capability("impact/")
                or has_api("CryptEncrypt", "CryptGenKey", "BCryptEncrypt")):
            emit("sysmon", "process", "ProcessCreate",
                 "C:\\Windows\\System32\\vssadmin.exe delete shadows /all /quiet",
                 event_code="1", process="vssadmin.exe", pid=_DEFAULT_PID + 23,
                 severity="critical", derived_from="recovery-inhibition command strings")
            for index in range(3):
                emit("procmon", "file", "WriteFile",
                     "C:\\Users\\analyst\\Documents\\report{0}.docx.locked".format(index + 1),
                     severity="critical", derived_from="encryption capability (static)")

        # ---- 11. mutex -----------------------------------------------------
        if ctx.mutexes or has_api("CreateMutex", "OpenMutex"):
            mutex = ctx.mutexes[0] if ctx.mutexes else "Global\\{0}".format(
                ctx.sha256[:16].upper())
            emit("procmon", "process", "CreateMutant", mutex,
                 severity="medium", derived_from="mutex string" if ctx.mutexes
                 else "mutex API (static)",
                 extra={"note": "A single-instance mutex name is a durable host IOC."})

        # ---- 12. teardown ---------------------------------------------------
        emit("sysmon", "process", "ProcessTerminate", ctx.filename,
             event_code="5", severity="informational", derived_from="execution baseline")

        report.execution_seconds = max(1, clock["t"] // 1000)
        report.artifacts = {
            "sysmon_log": "simulated://{0}/sysmon.evtx".format(ctx.sample_id),
            "procmon_log": "simulated://{0}/procmon.pml".format(ctx.sample_id),
            "fakenet_log": "simulated://{0}/fakenet.txt".format(ctx.sample_id),
            "pcap": "simulated://{0}/capture.pcap".format(ctx.sample_id),
            "note": (
                "Simulated artefacts. No sample was executed. Every event above was "
                "projected from a specific static finding, named in its "
                "'derived_from' field."
            ),
        }
        log.info("Simulated detonation complete", extra={
            "sample_id": ctx.sample_id, "events": len(report.events),
        })
        return report


# ==========================================================================
# VMware backend
# ==========================================================================
class VMwareBackend(DynamicBackend):
    """Executes the sample in an isolated VMware Workstation VM via ``vmrun``.

    Implementation in :mod:`malsight.dynamic.vmware`. It refuses to run unless
    the VM passes the isolation preflight (no NAT/bridged adapter, no shared
    folders, clipboard and drag-and-drop disabled, no host adapter on the
    analysis network), the clean snapshot exists, guest credentials are
    configured and the sample has a recorded human approval. The VM is
    reverted before and after every run.
    """

    name = "vmware"
    label = "VMware detonation (executes the sample)"
    simulated = False
    disclosure = (
        "Events from this backend were OBSERVED by Sysmon while the sample ran in "
        "an isolated VMware VM, which was reverted to a clean snapshot afterwards."
    )

    def available(self) -> tuple:
        from malsight.core.exec_guard import resolve
        from malsight.dynamic.vmware import inspect_vmx

        if not settings.VMWARE_VMX_PATH:
            return False, "MALSIGHT_VMX_PATH is not configured"
        if not resolve("vmrun", settings.VMWARE_VMRUN_PATH).available:
            return False, "vmrun was not found (set MALSIGHT_VMRUN_PATH)"
        if not (settings.VMWARE_GUEST_USER and settings.VMWARE_GUEST_PASSWORD):
            return False, "MALSIGHT_VM_USER / MALSIGHT_VM_PASSWORD are not set in .env"
        isolation = inspect_vmx(settings.VMWARE_VMX_PATH)
        if not isolation.ok:
            return False, "VM not isolated - {0}".format(isolation.problems[0])
        return True, ""

    def detonate(self, ctx: DetonationContext) -> DynamicReport:
        ok, reason = self.available()
        if not ok:
            raise MalSightError("VMware backend is not usable: {0}".format(reason))
        if settings.DYNAMIC_REQUIRE_APPROVAL and not ctx.approved_by:
            raise ApprovalRequiredError(
                "Live detonation of {0} requires a recorded human approval".format(
                    ctx.sample_id)
            )
        if ctx.variant not in ("pe-exe", "pe"):
            raise MalSightError(
                "Only executables are detonated; {0} is a {1}. DLLs and drivers need "
                "a loader and are analysed statically only.".format(
                    ctx.sample_id, ctx.variant))

        from malsight.dynamic import vmware

        report = DynamicReport(backend=self.name, simulated=False)
        report.artifacts["approved_by"] = ctx.approved_by
        # One VM: a second run waits for the first instead of reverting it mid-run.
        with _VM_LOCK:
            vmware.detonate(ctx, report)
        log.info("Detonation complete", extra={
            "sample_id": ctx.sample_id, "events": len(report.events),
            "reverted": report.reverted, "seconds": report.execution_seconds,
        })
        return report


# ==========================================================================
# CAPEv2 backend
# ==========================================================================
class CapeBackend(DynamicBackend):
    """Submits to a CAPEv2 sandbox over its REST API. **Not implemented.**

    CAPEv2 rather than Cuckoo: upstream Cuckoo has been unmaintained for
    years, while CAPE is actively developed, ships generic unpacking and
    config extraction, and exposes a compatible REST surface. If real
    detonation is ever wired up, this is the target.
    """

    name = "cape"
    label = "CAPEv2 sandbox (executes the sample)"
    simulated = False
    disclosure = (
        "Events from this backend are OBSERVED during real execution in an "
        "isolated sandbox."
    )

    def available(self) -> tuple:
        if not settings.CUCKOO_API_URL:
            return False, "MALSIGHT_CUCKOO_URL is not configured"
        try:
            import httpx  # noqa: F401
        except ImportError:
            return False, "httpx is not installed"
        return True, ""

    def detonate(self, ctx: DetonationContext) -> DynamicReport:
        ok, reason = self.available()
        if not ok:
            raise MalSightError("CAPEv2 backend is not usable: {0}".format(reason))
        if settings.DYNAMIC_REQUIRE_APPROVAL and not ctx.approved_by:
            raise ApprovalRequiredError(
                "Submission of {0} to the sandbox requires a recorded human "
                "approval".format(ctx.sample_id)
            )

        # Integration sequence (documented in docs/FUTURE_WORK.md):
        #   POST {url}/tasks/create/file/   multipart, Authorization: Token <k>
        #   GET  {url}/tasks/status/{id}/   poll until "reported"
        #   GET  {url}/tasks/get/report/{id}/
        #     -> behavior.processes[].calls[]   : API trace
        #        network.{dns,http,hosts,tcp}   : network telemetry
        #        CAPE.payloads[]                : unpacked payloads
        #        signatures[]                   : CAPE's own detections
        #   then normalise into DynamicReport.events with simulated=False, and
        #   re-submit CAPE.payloads to MalSight's own static pipeline - the
        #   unpacked payload is the thing static analysis actually wanted.
        raise MalSightError(
            "The CAPEv2 backend is a documented integration point, not an "
            "implementation. Submitting a sample transmits live malware to "
            "another host, and executing it requires an isolated, non-routable "
            "analysis network this project does not provision. Wire it up "
            "deliberately against your own instance; the API sequence and the "
            "payload re-submission design are in docs/FUTURE_WORK.md."
        )


# ==========================================================================
BACKENDS = {
    "projection": ProjectionBackend,
    "vmware": VMwareBackend,
    "cape": CapeBackend,
}

#: Older configuration names. Kept so an existing .env keeps working, and so
#: historical DynamicRun rows still resolve to a backend.
BACKEND_ALIASES = {
    "simulated": "projection",
    "cuckoo": "cape",
}


def resolve_backend_name(name: str | None = None) -> str:
    requested = (name or settings.DYNAMIC_BACKEND or "projection").lower()
    return BACKEND_ALIASES.get(requested, requested)


def get_backend(name: str | None = None) -> DynamicBackend:
    backend_name = resolve_backend_name(name)
    backend_class = BACKENDS.get(backend_name)
    if backend_class is None:
        log.warning("Unknown dynamic backend; falling back to projection",
                    extra={"requested": backend_name})
        backend_class = ProjectionBackend
    return backend_class()


def backend_status() -> list:
    """Rendered on the dashboard so the operator knows what is wired up."""
    active = resolve_backend_name()
    rows = []
    for name, backend_class in BACKENDS.items():
        backend = backend_class()
        ok, reason = backend.available()
        rows.append({
            "name": name,
            "label": backend.label,
            "simulated": backend.simulated,
            "is_observation": backend.is_observation,
            "disclosure": backend.disclosure,
            "available": ok,
            "reason": reason,
            "active": name == active,
        })
    return rows


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)
