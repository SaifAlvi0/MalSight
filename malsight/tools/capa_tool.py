"""
MalSight :: Component 5 - capa (capability detection).

Native path
-----------
``capa -j`` from Mandiant, which matches a large community rule set against
disassembled functions and reports capabilities with ATT&CK and MBC mappings.

Fallback path
-------------
A capability engine that follows capa's model - namespaced capabilities, each
mapped to ATT&CK and MBC - but matches against features MalSight already has:
the import table, recovered strings (including de-obfuscated ones), and PE
structure.  It reasons over *combinations*, which is what separates a
capability from a single suspicious import.

What the fallback cannot do is reason per-function: capa says "this capability
lives in ``sub_401250``", and that function-level attribution needs real
disassembly.  Capabilities reported by the fallback are therefore
file-scoped, and the evidence says so.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass

from malsight.config import settings
from malsight.core.exceptions import ToolError, ToolInvocationError
from malsight.core.exec_guard import probe, resolve, run_tool
from malsight.db.models import ToolImplementation
from malsight.tools.api_intel import (
    api_surface_profile,
    capability_api_names,
    lookup,
)
from malsight.tools.base import (
    Direction,
    StaticTool,
    StaticToolResult,
    ToolContext,
    evidence,
    register,
)
from malsight.tools.pe_structure import PEStructure, parse_pe
from malsight.tools.strings_extract import harvest


# ==========================================================================
# Capability rule model
# ==========================================================================
@dataclass
class CapabilityRule:
    name: str
    namespace: str
    description: str
    weight: float
    severity: str = "medium"
    attack: str | None = None            # ATT&CK technique id
    tactic: str | None = None
    mbc: str | None = None               # Malware Behavior Catalog id
    apis: tuple = ()                     # API names to look for
    min_apis: int = 1
    strings: tuple = ()                  # regex patterns over recovered strings
    min_strings: int = 0
    structural: tuple = ()               # names of structural predicates
    requires_all_groups: bool = False    # AND the api/string/structural groups
    # At least one of these must be imported, on top of ``apis``: the API that
    # makes the technique what its name says (hollowing without an unmap is
    # not hollowing).
    required_apis: tuple = ()

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "namespace": self.namespace,
            "description": self.description,
            "attack": self.attack,
            "tactic": self.tactic,
            "mbc": self.mbc,
            "severity": self.severity,
        }


def _r(**kwargs) -> CapabilityRule:
    return CapabilityRule(**kwargs)


CAPABILITY_RULES: tuple[CapabilityRule, ...] = (
    _r(name="inject code into another process",
       namespace="host-interaction/process/inject",
       description="Allocates memory in a remote process, writes to it and starts execution there.",
       weight=3.4, severity="critical", attack="T1055.002", tactic="Defense Evasion",
       mbc="B0009.001",
       apis=("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "OpenProcess"),
       min_apis=3),
    _r(name="hollow a process",
       namespace="host-interaction/process/inject",
       description="Unmaps the image of a suspended process and substitutes its own code.",
       weight=3.8, severity="critical", attack="T1055.012", tactic="Defense Evasion",
       mbc="B0009.002",
       apis=("NtUnmapViewOfSection", "ZwUnmapViewOfSection", "SetThreadContext",
             "ResumeThread", "GetThreadContext"),
       required_apis=("NtUnmapViewOfSection", "ZwUnmapViewOfSection"),
       min_apis=3),
    # The same thread primitives without an unmap: execution is redirected,
    # but nothing shows the original image being replaced. Crash reporters,
    # debuggers and media players suspend and read threads too (Firefox's
    # crashhelper, mscordbi, vlc); what they do not do is allocate memory in
    # another process to point the thread at, so that is required.
    _r(name="hijack a thread's execution",
       namespace="host-interaction/process/inject",
       description=("Allocates memory in another process, rewrites a thread's register "
                    "context to point at it and resumes the thread - redirecting its "
                    "execution to injected code."),
       weight=3.0, severity="high", attack="T1055.003", tactic="Defense Evasion",
       apis=("GetThreadContext", "SetThreadContext", "ResumeThread", "SuspendThread",
             "Wow64SetThreadContext"),
       required_apis=("VirtualAllocEx", "VirtualAllocExNuma", "NtAllocateVirtualMemory",
                      "NtMapViewOfSection", "ZwMapViewOfSection"),
       min_apis=3),
    _r(name="inject via APC queue",
       namespace="host-interaction/process/inject",
       description="Queues an asynchronous procedure call to execute code in another thread.",
       weight=3.2, severity="critical", attack="T1055.004", tactic="Defense Evasion",
       apis=("QueueUserAPC", "NtQueueApcThread", "OpenThread", "NtAlertResumeThread"),
       min_apis=2),
    _r(name="enumerate processes",
       namespace="host-interaction/process/list",
       description="Walks the process list, typically to select an injection target.",
       weight=1.4, severity="low", attack="T1057", tactic="Discovery",
       apis=("CreateToolhelp32Snapshot", "Process32First", "Process32Next",
             "EnumProcesses", "NtQuerySystemInformation"),
       min_apis=2),
    # TerminateProcess alone is CRT abort-path boilerplate present in every
    # MSVC binary. Killing *named* processes via taskkill is the real signal,
    # so both groups are required.
    _r(name="terminate other processes",
       namespace="host-interaction/process/terminate",
       description="Kills other processes - often security products or file-locking applications.",
       weight=1.6, severity="medium", attack="T1562.001", tactic="Defense Evasion",
       apis=("TerminateProcess", "NtTerminateProcess", "OpenProcess"),
       strings=(r"taskkill\s+/f", r"net\s+stop\s+\w"),
       min_apis=2, min_strings=1, requires_all_groups=True),

    _r(name="persist via registry run key",
       namespace="persistence/registry/run",
       description="Writes an autorun value so the binary executes at every logon.",
       weight=2.8, severity="high", attack="T1547.001", tactic="Persistence",
       mbc="F0012",
       apis=("RegCreateKeyEx", "RegSetValueEx", "RegOpenKeyEx"),
       strings=(r"CurrentVersion\\\\Run", r"CurrentVersion\\\\RunOnce",
                r"Winlogon\\\\Shell"),
       min_apis=1, min_strings=1, requires_all_groups=True),
    _r(name="persist via windows service",
       namespace="persistence/service",
       description="Installs a service, gaining both persistence and SYSTEM privileges.",
       weight=3.0, severity="high", attack="T1543.003", tactic="Persistence",
       mbc="F0011",
       apis=("OpenSCManager", "CreateService", "StartService", "ChangeServiceConfig"),
       min_apis=2),
    _r(name="persist via scheduled task",
       namespace="persistence/scheduled-task",
       description="Registers a scheduled task to re-execute on a trigger.",
       weight=2.4, severity="high", attack="T1053.005", tactic="Persistence",
       strings=(r"schtasks.{0,40}/create", r"taskschd\.dll", r"ITaskService"),
       min_strings=1),
    _r(name="persist via startup folder",
       namespace="persistence/startup-folder",
       description="Drops a file into a Startup directory.",
       weight=2.2, severity="medium", attack="T1547.001", tactic="Persistence",
       strings=(r"Start Menu\\\\Programs\\\\Startup", r"CSIDL_STARTUP",
                r"shell:startup"),
       min_strings=1),

    # IsDebuggerPresent and OutputDebugString ship in the MSVC CRT and appear
    # in ordinary applications (notepad.exe imports both). Two of them together
    # is still not a decision to evade analysis; the deliberate APIs are.
    _r(name="detect a debugger",
       namespace="anti-analysis/anti-debugging",
       description="Checks whether a debugger is attached before continuing.",
       weight=2.2, severity="medium", attack="T1622", tactic="Defense Evasion",
       mbc="B0001",
       apis=("CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
             "NtSetInformationThread", "DebugActiveProcess", "IsDebuggerPresent",
             "OutputDebugString"),
       min_apis=3),
    _r(name="hide a thread from a debugger",
       namespace="anti-analysis/anti-debugging",
       description="Uses ThreadHideFromDebugger so breakpoints stop reaching the thread.",
       weight=2.8, severity="high", attack="T1622", tactic="Defense Evasion",
       apis=("NtSetInformationThread",), min_apis=1),
    _r(name="detect a virtual machine",
       namespace="anti-analysis/anti-vm",
       description="Looks for hypervisor artefacts to avoid executing inside a sandbox.",
       weight=2.6, severity="high", attack="T1497.001", tactic="Defense Evasion",
       mbc="B0009",
       strings=(r"VMware", r"VBoxGuest", r"VIRTUALBOX", r"QEMU", r"SbieDll",
                r"vmtoolsd", r"Virtual(?:Box| Machine)",
                # Guest-addition files a program checks for by name.
                r"vbox(?:mrxnp|hook|tray|service|ogl|disp|sf|mouse|video)\b",
                r"\bvm(?:GuestLib|hgfs|mouse|usbmouse|x_svga|rawdsk|memctl|3dgl|tray)\b"),
       min_strings=2),
    _r(name="detect analysis tooling",
       namespace="anti-analysis/anti-av",
       description="Searches for debuggers, sniffers and process monitors on the host.",
       weight=2.8, severity="high", attack="T1518.001", tactic="Discovery",
       strings=(r"ollydbg", r"x64dbg", r"windbg", r"wireshark", r"procmon",
                r"processhacker", r"idaq", r"fiddler", r"tcpview"),
       min_strings=2),
    _r(name="delay execution",
       namespace="anti-analysis/anti-behavioral-analysis",
       description="Sleeps or stalls, commonly to outlast an automated sandbox's run window.",
       weight=1.2, severity="low", attack="T1497.003", tactic="Defense Evasion",
       apis=("Sleep", "SleepEx", "NtDelayExecution", "WaitForSingleObject",
             "QueryPerformanceCounter"),
       min_apis=2),
    # Any application that renders text or formats dates calls these. Only a
    # broad sweep of locale APIs suggests geofencing rather than localisation,
    # and even then the weight is modest.
    _r(name="check the keyboard layout or locale",
       namespace="anti-analysis/anti-behavioral-analysis",
       description="Enumerates locale and keyboard settings; used for geofencing "
                   "when combined with early-exit behaviour, but also by any "
                   "localised application.",
       weight=1.2, severity="low", attack="T1614.001", tactic="Discovery",
       apis=("GetKeyboardLayout", "GetKeyboardLayoutList", "GetUserDefaultLangID",
             "GetSystemDefaultUILanguage", "GetUserDefaultLocaleName"),
       min_apis=3),

    _r(name="log keystrokes",
       namespace="collection/keylog",
       description="Captures keystrokes, with the active window recorded alongside them.",
       weight=3.2, severity="critical", attack="T1056.001", tactic="Collection",
       mbc="F0002",
       apis=("GetAsyncKeyState", "GetKeyboardState", "SetWindowsHookEx",
             "RegisterRawInputDevices", "GetForegroundWindow"),
       min_apis=2),
    _r(name="capture the screen",
       namespace="collection/screenshot",
       description="Takes screenshots of the victim's desktop.",
       weight=2.6, severity="high", attack="T1113", tactic="Collection",
       mbc="E1113",
       apis=("BitBlt", "GetDC", "CreateCompatibleBitmap", "CreateCompatibleDC",
             "GetDIBits"),
       min_apis=3),
    _r(name="read the clipboard",
       namespace="collection/clipboard",
       description="Reads clipboard contents - used by stealers and crypto clippers.",
       weight=2.0, severity="medium", attack="T1115", tactic="Collection",
       apis=("OpenClipboard", "GetClipboardData", "SetClipboardData"),
       min_apis=2),
    _r(name="steal browser credentials",
       namespace="collection/credential-access",
       description="Reaches into browser credential stores and DPAPI-protected secrets.",
       weight=3.4, severity="critical", attack="T1555.003", tactic="Credential Access",
       mbc="E1555",
       apis=("CryptUnprotectData",),
       strings=(r"Login Data", r"logins\.json", r"signons\.sqlite",
                r"Local State", r"cookies\.sqlite", r"Web Data"),
       min_apis=0, min_strings=1),
    _r(name="dump process memory",
       namespace="collection/credential-access",
       description="Writes a full memory dump of a process - the LSASS credential-theft method.",
       weight=3.6, severity="critical", attack="T1003.001", tactic="Credential Access",
       apis=("MiniDumpWriteDump",),
       strings=(r"lsass", r"dbghelp"),
       min_apis=1),

    _r(name="encrypt data",
       namespace="impact/encrypt",
       description="Generates keys and encrypts data in bulk.",
       weight=2.8, severity="high", attack="T1486", tactic="Impact",
       mbc="F0004",
       apis=("CryptEncrypt", "CryptGenKey", "CryptAcquireContext",
             "BCryptEncrypt", "BCryptGenerateSymmetricKey", "CryptGenRandom"),
       min_apis=3),
    _r(name="inhibit system recovery",
       namespace="impact/inhibit-recovery",
       description="Deletes shadow copies and backup catalogs so the victim cannot roll back.",
       weight=4.0, severity="critical", attack="T1490", tactic="Impact",
       mbc="F0014",
       strings=(r"vssadmin", r"delete\s+shadows", r"wbadmin", r"bcdedit",
                r"shadowcopy\s+delete", r"recoveryenabled\s+no"),
       min_strings=2),
    _r(name="enumerate files recursively",
       namespace="host-interaction/file-system/files/list",
       description="Walks the filesystem - benign in a search tool, a precursor to encryption in ransomware.",
       weight=1.0, severity="low", attack="T1083", tactic="Discovery",
       apis=("FindFirstFile", "FindNextFile", "FindClose"),
       min_apis=2),
    _r(name="write to a file",
       namespace="host-interaction/file-system/write",
       description="Creates or writes files on disk.",
       weight=0.6, severity="informational", attack=None, tactic=None,
       apis=("CreateFile", "WriteFile", "SetFilePointer"),
       min_apis=2),
    _r(name="timestomp a file",
       namespace="defense-evasion/timestomp",
       description="Alters file timestamps to blend into the filesystem.",
       weight=2.4, severity="high", attack="T1070.006", tactic="Defense Evasion",
       mbc="F0005",
       apis=("SetFileTime", "NtSetInformationFile"), min_apis=1),
    _r(name="self-delete",
       namespace="defense-evasion/self-delete",
       description="Removes its own file after execution, destroying the primary artefact.",
       weight=2.6, severity="high", attack="T1070.004", tactic="Defense Evasion",
       apis=("MoveFileEx", "DeleteFile"),
       strings=(r"cmd(?:\.exe)?\s*/c\s+del", r"ping\s+127\.0\.0\.1.{0,30}del"),
       min_apis=1, min_strings=1, requires_all_groups=True),

    _r(name="download a file",
       namespace="communication/http/client",
       description="Retrieves remote content over HTTP.",
       weight=2.2, severity="high", attack="T1105", tactic="Command and Control",
       mbc="B0030",
       apis=("URLDownloadToFile", "InternetReadFile", "InternetOpenUrl",
             "WinHttpReadData", "HttpSendRequest"),
       min_apis=1),
    _r(name="act as an HTTP C2 client",
       namespace="communication/c2",
       description="Sends structured requests to a remote controller.",
       weight=2.4, severity="high", attack="T1071.001", tactic="Command and Control",
       apis=("HttpOpenRequest", "HttpSendRequest", "InternetConnect", "WinHttpConnect"),
       strings=(r"User-Agent:", r"POST /", r"Content-Type:"),
       min_apis=1, min_strings=1, requires_all_groups=True),
    _r(name="listen for inbound connections",
       namespace="communication/socket/listen",
       description="Opens a listening socket - backdoor behaviour.",
       weight=2.8, severity="high", attack="T1571", tactic="Command and Control",
       apis=("bind", "listen", "accept", "WSAAccept"), min_apis=2),
    # A raw TCP client is ordinary; one with a hard-coded public IPv4 address
    # is a fixed command channel that needs no DNS and no HTTP library.
    # The address pattern skips version numbers (1.0.0.0, 6.1.7600.16385),
    # loopback, the unspecified address and certificate OIDs (2.5.4.3, which
    # crypto libraries carry as text: OIDs always start with 0, 1 or 2).
    _r(name="talk to a hard-coded address over a raw socket",
       namespace="communication/c2/socket",
       description=("Opens a raw TCP connection to an IP address written into the "
                    "binary - a fixed command channel outside HTTP."),
       weight=2.2, severity="medium", attack="T1095", tactic="Command and Control",
       apis=("socket", "connect", "send", "recv", "WSAStartup", "WSASend", "WSARecv"),
       strings=(r"(?<![\w.])(?!127\.|[012]\.)(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d?)"
                r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){2}"
                r"\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d?)(?![\w.])",),
       min_apis=3, min_strings=1, requires_all_groups=True),
    _r(name="resolve APIs at runtime",
       namespace="linking/runtime-linking",
       description="Resolves imports dynamically, keeping capabilities out of the import table.",
       weight=1.8, severity="medium", attack="T1027", tactic="Defense Evasion",
       mbc="B0032",
       apis=("LoadLibrary", "GetProcAddress", "LdrLoadDll", "LdrGetProcedureAddress"),
       min_apis=2),
    _r(name="allocate and execute memory",
       namespace="host-interaction/process/memory",
       description="Makes a freshly written memory region executable - how unpackers and loaders run a payload.",
       weight=2.4, severity="high", attack="T1055", tactic="Defense Evasion",
       apis=("VirtualAlloc", "VirtualProtect", "HeapAlloc", "NtProtectVirtualMemory"),
       min_apis=2),
    _r(name="elevate privileges via token manipulation",
       namespace="privilege-escalation/token",
       description="Enables or steals privileges held by another security context.",
       weight=2.8, severity="high", attack="T1134.001", tactic="Privilege Escalation",
       apis=("OpenProcessToken", "AdjustTokenPrivileges", "LookupPrivilegeValue",
             "DuplicateTokenEx", "ImpersonateLoggedOnUser"),
       min_apis=2),
    _r(name="fingerprint the host",
       namespace="host-interaction/os/info",
       description="Collects host identity details, typically for victim tracking.",
       weight=1.2, severity="low", attack="T1082", tactic="Discovery",
       apis=("GetComputerName", "GetUserName", "GetVolumeInformation",
             "GetSystemInfo", "GetAdaptersInfo"),
       min_apis=3),
    _r(name="load a kernel driver",
       namespace="privilege-escalation/driver",
       description="Loads a driver - the bring-your-own-vulnerable-driver route to kernel execution.",
       weight=3.4, severity="critical", attack="T1543.003", tactic="Privilege Escalation",
       apis=("NtLoadDriver", "ZwLoadDriver"),
       strings=(r"\\\\Registry\\\\Machine\\\\System\\\\CurrentControlSet\\\\Services",),
       min_apis=1),
    _r(name="execute via the command shell",
       namespace="execution/shell",
       description="Runs commands through cmd.exe or PowerShell.",
       weight=2.0, severity="medium", attack="T1059", tactic="Execution",
       apis=("CreateProcess", "ShellExecute", "WinExec", "system"),
       strings=(r"cmd(?:\.exe)?\s*/c", r"powershell(?:\.exe)?"),
       min_apis=1, min_strings=1, requires_all_groups=True),
    _r(name="contain an embedded PE payload",
       namespace="defense-evasion/embedded-payload",
       description="Carries a second executable inside itself.",
       weight=2.8, severity="high", attack="T1027.009", tactic="Defense Evasion",
       structural=("embedded_pe",)),
    _r(name="unpack itself at runtime",
       namespace="anti-analysis/packer",
       description="Ships compressed or encrypted code that is expanded in memory before execution.",
       weight=2.6, severity="high", attack="T1027.002", tactic="Defense Evasion",
       mbc="B0002",
       structural=("packed_sections", "wx_section", "minimal_imports")),
    # TLS callbacks are also how the MinGW, Rust and MSVC runtimes initialise
    # thread-local storage, so on their own they are a weak signal.
    _r(name="execute code before the entry point",
       namespace="anti-analysis/anti-debugging",
       description="Registers TLS callbacks, which run before a debugger's entry-point breakpoint.",
       weight=0.6, severity="low", attack=None, tactic=None,
       structural=("tls_callbacks",)),
)


# ==========================================================================
# Tool
# ==========================================================================
class CapaTool(StaticTool):
    name = "capa"
    label = "capa"
    component = "static"
    description = "Capability detection mapped to MITRE ATT&CK and MBC."
    cost = 3

    def implementation(self) -> str:
        return (ToolImplementation.NATIVE
                if probe("capa", settings.CAPA_PATH)
                else ToolImplementation.FALLBACK)

    def analyze(self, ctx: ToolContext) -> StaticToolResult:
        if self.implementation() == ToolImplementation.NATIVE and self._file_scope_only(ctx):
            # capa 9's pefile backend only extracts file features and raises
            # NotImplementedError on the standard (function-scope) rule set, so a
            # native run above the size limit can never succeed. Say so instead.
            result = self._run_fallback(ctx)
            result.summary["native_skipped"] = (
                "File over {0} MB: capa's full analysis would exceed the time budget and its "
                "file-scope (pefile) backend cannot evaluate the standard rule set (capa 9: "
                "NotImplementedError), so MalSight's capa-style rules were used.").format(
                settings.CAPA_FULL_ANALYSIS_MAX_MB)
            return result
        if self.implementation() == ToolImplementation.NATIVE:
            try:
                return self._run_native(ctx)
            except ToolError as exc:
                result = self._run_fallback(ctx)
                result.summary["native_error"] = str(exc)
                result.summary["native_error_detail"] = getattr(exc, "detail", None)
                return result
        return self._run_fallback(ctx)

    @staticmethod
    def _file_scope_only(ctx: ToolContext) -> bool:
        pe = ctx.remember("pe_structure", lambda: parse_pe(ctx.data))
        limit = settings.CAPA_FULL_ANALYSIS_MAX_MB * 1024 * 1024
        return ctx.size > limit and not getattr(pe, "is_dotnet", False)

    # ------------------------------------------------------------------
    def _run_native(self, ctx: ToolContext) -> StaticToolResult:
        resolution = resolve("capa", settings.CAPA_PATH)
        # capa's default (vivisect) backend disassembles every function. On a
        # large Go / Rust / Delphi binary that takes longer than the tool
        # budget, and the analyst would wait 15 minutes for a timeout. Above
        # the size limit capa runs with its pefile backend instead: the same
        # capa rules, evaluated at file scope only (imports, strings,
        # sections), which finishes in seconds. .NET keeps capa's own
        # dotnet backend, which is fast at any size.
        pe = ctx.remember("pe_structure", lambda: parse_pe(ctx.data))
        limit = settings.CAPA_FULL_ANALYSIS_MAX_MB * 1024 * 1024
        file_scope_only = (ctx.size > limit and not getattr(pe, "is_dotnet", False))
        with ctx.materialize(suffix=".bin") as path:
            argv = (["-b", "pefile", "-j", str(path)] if file_scope_only
                    else ["-j", str(path)])
            outcome = run_tool(
                "capa", argv,
                explicit_path=settings.CAPA_PATH, path_args=(len(argv) - 1,),
                timeout=settings.CAPA_TIMEOUT_SECONDS,
                # capa's result document lists every match location; on a large
                # binary it runs to tens of MB and must not be cut mid-JSON.
                capture_limit=96 * 1024 * 1024,
            )
        if not outcome.ok or not (outcome.stdout or "").strip():
            # Unsupported format, corrupt file, missing rules: let the fallback
            # answer rather than recording "no capabilities" as a finding.
            raise ToolInvocationError(
                "capa exited with status {0}".format(outcome.returncode),
                detail={"stderr": (outcome.stderr or "")[-2000:]},
            )

        result = StaticToolResult(
            tool=self.name,
            implementation=ToolImplementation.NATIVE,
            version="capa",
            binary_path=resolution.path,
            duration_ms=outcome.duration_ms,
            returncode=outcome.returncode,
            argv=outcome.argv,
        )

        try:
            payload = json.loads(outcome.stdout or "{}")
        except json.JSONDecodeError:
            result.status = "failed"
            result.error = "capa emitted non-JSON output"
            return result

        capabilities = []
        for rule_name, rule_payload in (payload.get("rules") or {}).items():
            meta = rule_payload.get("meta", {}) or {}
            namespace = meta.get("namespace", "") or ""
            # Library and internal rules are building blocks other rules
            # compose ("contain loop", "calculate modulo"); they are not
            # capabilities an analyst would report.
            if meta.get("lib") or namespace.startswith("internal"):
                continue
            attack_entries = meta.get("attack", []) or []
            technique = None
            tactic = None
            if attack_entries:
                first = attack_entries[0]
                technique = (first.get("id") if isinstance(first, dict) else None)
                tactic = (first.get("tactic") if isinstance(first, dict) else None)
            mbc_entries = meta.get("mbc", []) or []
            mbc = (mbc_entries[0].get("id") if mbc_entries and isinstance(mbc_entries[0], dict)
                   else None)
            scope = meta.get("scopes", meta.get("scope", "file"))
            if isinstance(scope, dict):           # capa >= 7: {"static": .., "dynamic": ..}
                scope = scope.get("static") or scope.get("dynamic") or "file"
            matches = rule_payload.get("matches") or []
            addresses = [_capa_address(m) for m in list(matches)[:8]]

            weight = _native_weight(namespace)
            # Rules named "reference ... strings" match text, not behaviour:
            # a binary that *mentions* VirtualBox has not *checked* for it.
            if rule_name.lower().startswith("reference "):
                weight = round(weight * 0.5, 3)
            # Precursors filed under an intent namespace but produced by
            # ordinary runtimes: see _PRECURSOR_RULES.
            if rule_name in _PRECURSOR_RULES:
                weight = 0.0

            capabilities.append({
                "name": rule_name, "namespace": namespace, "attack": technique,
                "tactic": tactic, "mbc": mbc, "scope": str(scope),
                "match_count": len(matches),
            })
            result.add(evidence(
                "capability", "capa.{0}".format(rule_name), rule_name,
                description="capa: {0}{1}{2}".format(
                    rule_name,
                    " [{0}]".format(namespace) if namespace else "",
                    ". Matched at {0} location(s).".format(len(addresses)) if addresses else "."),
                confidence=0.9,
                weight=weight,
                direction=Direction.SUPPORTING if weight > 0 else Direction.NEUTRAL,
                severity=_severity_for(namespace) if weight > 0 else "informational",
                attack_technique=technique,
                context={"namespace": namespace, "mbc": mbc, "tactic": tactic,
                         "scope": str(scope), "addresses": [str(a) for a in addresses]},
                source_tool=self.name, implementation=ToolImplementation.NATIVE,
            ))

        weighted = [e for e in result.evidence if e.get("weight", 0) > 0]
        total = sum(e["weight"] for e in weighted)
        if total > _NATIVE_WEIGHT_CEILING:
            scale = _NATIVE_WEIGHT_CEILING / total
            for item in weighted:
                item["weight"] = round(item["weight"] * scale, 3)
                item.setdefault("context", {})["weight_scaled"] = round(scale, 3)

        if file_scope_only:
            result.add(evidence(
                "tooling", "capa.file_scope_only", "file-scoped",
                description=("The sample is {0:.1f} MB, above the {1} MB limit for capa's "
                             "full disassembly, so capa ran its rules at file scope only "
                             "(imports, strings, sections). Function-level capabilities "
                             "are not reported for this sample.").format(
                    ctx.size / 1048576, settings.CAPA_FULL_ANALYSIS_MAX_MB),
                confidence=1.0, weight=0.0, direction=Direction.NEUTRAL,
                severity="informational",
                source_tool=self.name, implementation=ToolImplementation.NATIVE,
            ))

        result.summary = {
            "backend": "capa (pefile, file scope)" if file_scope_only else "capa",
            "file_scope_only": file_scope_only,
            "capability_count": len(capabilities),
            "weighted_capability_count": len(weighted),
            "capabilities": capabilities,
        }
        return result

    # ------------------------------------------------------------------
    def _run_fallback(self, ctx: ToolContext) -> StaticToolResult:
        started = time.perf_counter()
        pe: PEStructure = ctx.remember("pe_structure", lambda: parse_pe(ctx.data))
        found = ctx.remember("string_harvest", lambda: harvest(ctx.data, pe))

        behavioural, surface_meta = capability_api_names(pe)
        api_names = set(behavioural)

        # Dynamically-resolved APIs show up as strings, not imports. Including
        # them is what lets the fallback see through GetProcAddress-style
        # resolution, which is the whole point of the technique.
        #
        # But a module's own export names are strings too, and those are names
        # it *provides*, not names it calls. Without this exclusion every
        # system DLL reads as having every capability it exports.
        surface = api_surface_profile(pe)
        own_exports = {name.lower() for name in surface["export_names"]}

        string_values = found.values
        for value in string_values:
            if not (4 < len(value) < 48):
                continue
            if value.lower() in own_exports:
                continue
            if lookup(value) is not None:
                api_names.add(value)

        blob = "\n".join(string_values)
        structural = _structural_facts(pe, ctx.data)

        result = StaticToolResult(
            tool=self.name,
            implementation=ToolImplementation.FALLBACK,
            version="malsight-capa/1.0",
        )

        # A module that publishes an API surface implements the very behaviours
        # these rules describe, so its capability matches are context, not
        # accusation. Without this a stock system DLL reads as an injector.
        provider = surface_meta["is_api_provider"]
        provider_note = (
            " Recorded as context: this module publishes an API surface, so it "
            "necessarily touches the primitives this capability is built from."
        ) if provider else ""

        capabilities = []
        for rule in CAPABILITY_RULES:
            match = _evaluate(rule, api_names, blob, structural)
            if match is None:
                continue
            capabilities.append({
                "name": rule.name, "namespace": rule.namespace,
                "attack": rule.attack, "tactic": rule.tactic, "mbc": rule.mbc,
                "scope": "file", "evidence": match,
            })
            result.add(evidence(
                "capability", "capa.{0}".format(rule.name.replace(" ", "_")), rule.name,
                description="{0} Supporting features: {1}.{2}".format(
                    rule.description, "; ".join(match[:6]), provider_note),
                confidence=0.8,
                weight=0.0 if provider else rule.weight,
                direction=Direction.NEUTRAL if provider else Direction.SUPPORTING,
                severity="informational" if provider else rule.severity,
                attack_technique=None if provider else rule.attack,
                context={"namespace": rule.namespace, "mbc": rule.mbc,
                         "tactic": rule.tactic, "scope": "file", "features": match,
                         "api_provider": provider},
                source_tool=self.name, implementation=ToolImplementation.FALLBACK,
            ))

        result.add(evidence(
            "tooling", "capa.fallback_notice", "file-scoped",
            description=(
                "capa is not installed. MalSight matched {0} of its own capability "
                "rules against the import table, recovered strings and PE structure. "
                "Capabilities are file-scoped: without disassembly they cannot be "
                "attributed to individual functions the way capa does."
            ).format(len(CAPABILITY_RULES)),
            confidence=1.0, weight=0.0, direction=Direction.NEUTRAL,
            source_tool=self.name, implementation=ToolImplementation.FALLBACK,
        ))

        result.summary = {
            "backend": "malsight-fallback",
            "rules_evaluated": len(CAPABILITY_RULES),
            "capability_count": len(capabilities),
            "capabilities": capabilities,
            "structural_facts": structural,
            "resolved_api_names": len(api_names),
            "api_surface": {k: v for k, v in surface.items() if k != "export_names"},
        }
        result.duration_ms = int((time.perf_counter() - started) * 1000)
        return result


# --------------------------------------------------------------------------
def _structural_facts(pe: PEStructure, data: bytes) -> dict:
    """Structural predicates the capability rules can reference."""
    packed = [s.name for s in pe.sections if s.entropy >= 7.2 and s.raw_size >= 2048]
    wx = [s.name for s in pe.sections if s.write_execute]

    # An embedded PE: an "MZ" past offset 0 whose e_lfanew points at a "PE\0\0".
    embedded = []
    position = data.find(b"MZ", 2)
    while position != -1 and len(embedded) < 8:
        if position + 0x40 < len(data):
            offset = int.from_bytes(data[position + 0x3C:position + 0x40], "little")
            candidate = position + offset
            if 0 < offset < 0x10000 and candidate + 4 <= len(data) \
                    and data[candidate:candidate + 4] == b"PE\x00\x00":
                embedded.append(position)
        position = data.find(b"MZ", position + 1)

    return {
        "packed_sections": packed,
        "wx_section": wx,
        "minimal_imports": pe.import_count <= 10,
        "tls_callbacks": pe.tls_callbacks,
        "embedded_pe": embedded,
        "high_overlay": pe.overlay_size > 0 and pe.overlay_entropy >= 7.0,
    }


def _evaluate(rule: CapabilityRule, api_names: set, blob: str,
              structural: dict) -> list | None:
    """Return the matched features, or ``None`` when the rule does not fire."""
    matched: list[str] = []
    groups_required = 0
    groups_satisfied = 0

    if rule.required_apis:
        lowered = {name.lower() for name in api_names}
        if not any(api.lower() in lowered for api in rule.required_apis):
            return None

    if rule.apis:
        groups_required += 1
        hits = []
        lowered = {name.lower() for name in api_names}
        for api in rule.apis:
            needle = api.lower()
            if needle in lowered or needle + "a" in lowered or needle + "w" in lowered:
                hits.append(api)
        if len(hits) >= max(rule.min_apis, 1):
            groups_satisfied += 1
            matched.extend("api:{0}".format(h) for h in hits)
        elif rule.min_apis == 0:
            groups_satisfied += 1
            matched.extend("api:{0}".format(h) for h in hits)

    if rule.strings:
        groups_required += 1
        hits = []
        for pattern in rule.strings:
            found = re.search(pattern, blob, re.IGNORECASE)
            if found:
                hits.append(found.group(0)[:60])
        if len(hits) >= max(rule.min_strings, 1):
            groups_satisfied += 1
            matched.extend("string:{0}".format(h) for h in hits)

    if rule.structural:
        groups_required += 1
        hits = []
        for predicate in rule.structural:
            value = structural.get(predicate)
            if value:
                hits.append("{0}={1}".format(
                    predicate,
                    value if not isinstance(value, list) else ",".join(map(str, value[:4]))))
        if hits:
            groups_satisfied += 1
            matched.extend("structure:{0}".format(h) for h in hits)

    if groups_required == 0:
        return None
    if rule.requires_all_groups:
        return matched if groups_satisfied == groups_required else None
    return matched if groups_satisfied >= 1 and matched else None


# Native capa reports *every* capability a program has, and ordinary software
# has a lot of them: stock notepad.exe matches "write file", "set registry
# value", "open clipboard", "create process" and two dozen more. Weighting all
# of those as malicious made notepad score 50/100. So only namespaces that
# describe malicious *intent* carry weight; everything else is recorded as
# neutral context (weight 0 - also kept out of the ATT&CK matrix, matching how
# MalSight treats import-only context elsewhere).
#
# (prefix, weight). First match wins, so specific prefixes come first.
_NAMESPACE_WEIGHTS = (
    ("malware-family/", 3.5),
    ("exploitation/", 3.0),
    ("host-interaction/process/inject", 3.0),
    ("impact/", 2.6),
    ("communication/c2", 2.6),
    ("collection/keylog", 2.6),
    ("credential-access/", 2.6),
    ("collection/browser", 2.4),
    ("collection/credential", 2.4),
    ("load-code/shellcode", 2.4),
    ("anti-analysis/anti-av", 2.4),
    ("anti-analysis/anti-forensic", 2.2),
    ("persistence/", 2.2),
    ("privilege-escalation/", 2.0),
    ("anti-analysis/anti-vm", 1.8),
    ("anti-analysis/anti-emulation", 1.8),
    ("anti-analysis/anti-disasm", 1.6),
    # GetTickCount / QueryPerformanceCounter timing checks dominate this
    # namespace and are ordinary in benign software; a weak signal on its own.
    ("anti-analysis/anti-debugging", 0.8),
    ("anti-analysis/obfuscation", 1.4),
    ("anti-analysis/packer", 1.4),
    ("collection/screenshot", 1.4),
    # "load-code/pe" ("parse PE header", "resolve function by parsing PE
    # exports") is deliberately absent: any tool that reads PE files - certutil
    # verifying signatures, an installer, an AV - matches it. Reflective
    # loading proper is reported under host-interaction/process/inject.
    ("collection/", 1.0),
    ("anti-analysis", 0.6),         # e.g. "reference analysis tools strings"
)

# Rules that capa files under an intent namespace but that ordinary compiler
# runtimes satisfy on their own. "allocate or change RWX memory" sits in
# host-interaction/process/inject, yet every MinGW binary matches it: the CRT's
# pseudo-relocation code calls VirtualProtect with PAGE_EXECUTE_READWRITE. It
# scored a plain word-count utility as a critical process-injection finding.
# Real injection is still reported, by "inject thread", "spawn thread to RWX
# shellcode" and the other inject rules that need the remote-process steps.
_PRECURSOR_RULES = frozenset({
    "allocate or change RWX memory",
})

# Ceiling on the combined weight native capa may contribute. Twenty modest
# capabilities are not twenty times as damning as one; past this point extra
# matches add detail to the report but no further weight to the verdict.
_NATIVE_WEIGHT_CEILING = 9.0


def _capa_address(match) -> str:
    """Render one entry of a capa rule's ``matches``.

    capa >= 7 emits ``[[address, match], ...]`` with ``address`` as
    ``{"type": "absolute", "value": 4198400}``; older versions keyed a dict by
    the address. Both shapes reach here.
    """
    address = match[0] if isinstance(match, (list, tuple)) and match else match
    if isinstance(address, dict):
        value = address.get("value")
        if isinstance(value, int):
            return hex(value)
        if isinstance(value, (list, tuple)):     # e.g. process/thread tuples
            return ":".join(hex(v) if isinstance(v, int) else str(v) for v in value)
        return str(address.get("type", "file"))
    return str(address)


def _native_weight(namespace: str) -> float:
    for prefix, weight in _NAMESPACE_WEIGHTS:
        if namespace.startswith(prefix):
            return weight
    return 0.0        # ordinary capability: context, not evidence of intent


def _severity_for(namespace: str) -> str:
    weight = _native_weight(namespace)
    if weight <= 0:
        return "informational"
    if weight >= 3.0:
        return "critical"
    if weight >= 2.2:
        return "high"
    if weight >= 1.2:
        return "medium"
    return "low"


register(CapaTool())
