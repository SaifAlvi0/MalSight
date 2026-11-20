"""
MalSight :: Windows API intelligence table.

A curated map from imported API names to what their presence *means*, shared by
the LIEF/pefile wrappers (import analysis), capa (capability matching), FLOSS
(dynamically-resolved API names recovered from strings) and Component 7
(feature engineering).

Each entry declares:

``category``   behavioural bucket, used for feature grouping and coverage
``weight``     how much the import contributes to a malicious assessment
``technique``  MITRE ATT&CK technique this API is commonly used to implement
``note``       analyst-facing explanation of why it matters

An important caveat encoded in the weights: almost every API here appears in
legitimate software.  ``CreateRemoteThread`` is used by debuggers and by
injectors alike.  Weight therefore reflects *how unusual the API is in benign
code*, and the assessment layer (Component 10) only treats a cluster of
related APIs as meaningful - never a single import.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ApiIntel:
    category: str
    weight: float
    technique: str | None
    note: str


# Categories used across the platform.
CATEGORIES = (
    "process_injection", "persistence", "anti_analysis", "privilege_escalation",
    "credential_access", "discovery", "network", "crypto", "file_manipulation",
    "registry", "service_control", "keylogging", "screen_capture", "execution",
    "defense_evasion", "dynamic_resolution", "memory_management",
)


def _i(category: str, weight: float, technique: str | None, note: str) -> ApiIntel:
    return ApiIntel(category, weight, technique, note)


API_INTEL: dict[str, ApiIntel] = {
    # ---------------- process injection ----------------
    "CreateRemoteThread": _i("process_injection", 2.2, "T1055.002",
                             "Starts a thread inside another process - the classic injection primitive."),
    "CreateRemoteThreadEx": _i("process_injection", 2.2, "T1055.002",
                               "Extended remote thread creation."),
    "WriteProcessMemory": _i("process_injection", 2.0, "T1055",
                             "Writes into another process's address space."),
    "ReadProcessMemory": _i("process_injection", 1.2, "T1055",
                            "Reads another process's memory; also used for credential theft."),
    "VirtualAllocEx": _i("process_injection", 2.0, "T1055",
                         "Allocates memory in a remote process, usually to stage a payload."),
    "VirtualProtectEx": _i("process_injection", 1.8, "T1055",
                           "Changes remote page protection, typically to make a payload executable."),
    "NtUnmapViewOfSection": _i("process_injection", 2.4, "T1055.012",
                               "Unmaps a process image - the hollowing primitive."),
    "ZwUnmapViewOfSection": _i("process_injection", 2.4, "T1055.012",
                               "Native-API process hollowing primitive."),
    "SetThreadContext": _i("process_injection", 2.1, "T1055.012",
                           "Redirects a suspended thread to attacker code."),
    "GetThreadContext": _i("process_injection", 1.5, "T1055.012",
                           "Reads thread state, paired with SetThreadContext in hollowing."),
    "QueueUserAPC": _i("process_injection", 2.2, "T1055.004",
                       "Queues an APC to run code in another thread."),
    "NtQueueApcThread": _i("process_injection", 2.3, "T1055.004",
                           "Native-API APC injection."),
    "SetWindowsHookEx": _i("process_injection", 1.9, "T1056.001",
                           "Injects a DLL into other processes via a hook; also used for keylogging."),
    "RtlCreateUserThread": _i("process_injection", 2.3, "T1055",
                              "Undocumented remote thread creation favoured by injectors."),
    "NtMapViewOfSection": _i("process_injection", 1.8, "T1055.001",
                             "Section-mapping injection."),
    "OpenProcess": _i("process_injection", 1.0, "T1055",
                      "Opens a handle to another process."),
    "Process32First": _i("discovery", 1.1, "T1057", "Enumerates running processes."),
    "Process32Next": _i("discovery", 1.1, "T1057", "Iterates the process list."),
    "CreateToolhelp32Snapshot": _i("discovery", 1.1, "T1057",
                                   "Snapshots processes/modules - the first step of target selection."),

    # ---------------- dynamic resolution / evasion ----------------
    "LoadLibraryA": _i("dynamic_resolution", 0.9, "T1129", "Loads a DLL at runtime."),
    "LoadLibraryW": _i("dynamic_resolution", 0.9, "T1129", "Loads a DLL at runtime."),
    "LoadLibraryExA": _i("dynamic_resolution", 0.9, "T1129", "Loads a DLL at runtime."),
    "LdrLoadDll": _i("dynamic_resolution", 1.8, "T1129",
                     "Native loader call that bypasses the documented LoadLibrary path."),
    "GetProcAddress": _i("dynamic_resolution", 1.0, "T1027",
                         "Resolves an API by name at runtime, hiding it from the import table."),
    "LdrGetProcedureAddress": _i("dynamic_resolution", 1.8, "T1027",
                                 "Native API resolution, evades IAT inspection."),
    "GetModuleHandleA": _i("dynamic_resolution", 0.5, None, "Looks up an already-loaded module."),
    "VirtualAlloc": _i("memory_management", 1.1, "T1055",
                       "Allocates memory; combined with VirtualProtect it stages shellcode."),
    "VirtualProtect": _i("memory_management", 1.6, "T1055",
                         "Changes page protection - RW to RX is the shellcode tell."),
    "HeapCreate": _i("memory_management", 0.4, None, "Creates a private heap."),
    "WriteFile": _i("file_manipulation", 0.4, None, "Writes to a file or pipe."),

    # ---------------- anti-analysis ----------------
    "IsDebuggerPresent": _i("anti_analysis", 1.7, "T1622",
                            "Direct debugger check."),
    "CheckRemoteDebuggerPresent": _i("anti_analysis", 1.8, "T1622",
                                     "Checks whether a debugger is attached."),
    "NtQueryInformationProcess": _i("anti_analysis", 1.6, "T1622",
                                    "Used with ProcessDebugPort/Flags to detect debuggers."),
    "OutputDebugStringA": _i("anti_analysis", 1.0, "T1622",
                             "Legacy anti-debug trick based on error-code side effects."),
    "QueryPerformanceCounter": _i("anti_analysis", 0.8, "T1497.003",
                                  "Timing check used to detect single-stepping or a sandbox."),
    "GetTickCount": _i("anti_analysis", 0.7, "T1497.003", "Coarse timing check."),
    "Sleep": _i("anti_analysis", 0.5, "T1497.003",
                "Long sleeps are used to outlast automated sandbox timeouts."),
    "SleepEx": _i("anti_analysis", 0.6, "T1497.003", "Alertable sleep, also an APC trigger."),
    "NtDelayExecution": _i("anti_analysis", 1.2, "T1497.003",
                           "Native sleep that evades user-mode sleep patching."),
    "GetSystemInfo": _i("discovery", 0.6, "T1082",
                        "CPU count is checked to spot under-provisioned sandbox VMs."),
    "GlobalMemoryStatusEx": _i("anti_analysis", 0.9, "T1497.001",
                               "Low RAM is used as a sandbox tell."),
    "FindWindowA": _i("anti_analysis", 1.1, "T1497.001",
                      "Looks for analysis-tool windows (OllyDbg, Wireshark, Process Hacker)."),
    "EnumWindows": _i("anti_analysis", 0.8, "T1010", "Enumerates windows to fingerprint the host."),
    "BlockInput": _i("defense_evasion", 1.5, "T1562",
                     "Blocks keyboard/mouse input to frustrate an analyst."),
    "NtSetInformationThread": _i("anti_analysis", 1.7, "T1562.001",
                                 "ThreadHideFromDebugger detaches the thread from a debugger."),

    # ---------------- persistence ----------------
    "RegCreateKeyExA": _i("persistence", 1.2, "T1547.001", "Creates a registry key."),
    "RegCreateKeyExW": _i("persistence", 1.2, "T1547.001", "Creates a registry key."),
    "RegSetValueExA": _i("persistence", 1.3, "T1547.001",
                         "Writes a registry value - the Run-key persistence primitive."),
    "RegSetValueExW": _i("persistence", 1.3, "T1547.001", "Writes a registry value."),
    "RegOpenKeyExA": _i("registry", 0.5, None, "Opens a registry key."),
    "RegDeleteValueA": _i("registry", 0.8, "T1112", "Deletes a registry value."),
    "RegQueryValueExA": _i("registry", 0.4, "T1012", "Reads a registry value."),
    "CreateServiceA": _i("persistence", 1.9, "T1543.003",
                         "Installs a Windows service - persistence with SYSTEM privileges."),
    "CreateServiceW": _i("persistence", 1.9, "T1543.003", "Installs a Windows service."),
    "OpenSCManagerA": _i("service_control", 1.4, "T1543.003", "Opens the service control manager."),
    "StartServiceA": _i("service_control", 1.3, "T1543.003", "Starts a service."),
    "ChangeServiceConfigA": _i("persistence", 1.6, "T1543.003", "Reconfigures an existing service."),
    "CreateFileA": _i("file_manipulation", 0.3, None, "Opens or creates a file or device."),
    "CopyFileA": _i("file_manipulation", 0.6, "T1105", "Copies a file, often into a startup path."),
    "MoveFileExA": _i("file_manipulation", 0.9, "T1070.004",
                      "MOVEFILE_DELAY_UNTIL_REBOOT is used for self-deletion."),
    "SHGetFolderPathA": _i("discovery", 0.5, "T1083", "Resolves AppData/Startup paths."),
    "GetTempPathA": _i("file_manipulation", 0.5, "T1074.001", "Locates the temp directory for staging."),

    # ---------------- execution ----------------
    "CreateProcessA": _i("execution", 1.0, "T1106", "Spawns a child process."),
    "CreateProcessW": _i("execution", 1.0, "T1106", "Spawns a child process."),
    "CreateProcessAsUserA": _i("execution", 1.6, "T1134.002",
                               "Runs a process as another user from a stolen token."),
    "ShellExecuteA": _i("execution", 1.0, "T1106", "Launches a file or URL via the shell."),
    "ShellExecuteExW": _i("execution", 1.1, "T1106", "Shell execution with elevation support."),
    "WinExec": _i("execution", 1.2, "T1106", "Legacy process launch, common in older malware."),
    "system": _i("execution", 1.3, "T1059", "CRT shell-out - runs an arbitrary command line."),
    "NtCreateUserProcess": _i("execution", 1.7, "T1106", "Native process creation."),
    "CreateThread": _i("execution", 0.4, None, "Creates a local thread."),

    # ---------------- privilege / tokens ----------------
    "AdjustTokenPrivileges": _i("privilege_escalation", 1.7, "T1134.001",
                                "Enables privileges such as SeDebugPrivilege."),
    "OpenProcessToken": _i("privilege_escalation", 1.2, "T1134", "Opens a process token."),
    "LookupPrivilegeValueA": _i("privilege_escalation", 1.3, "T1134.001",
                                "Resolves a privilege LUID, paired with AdjustTokenPrivileges."),
    "DuplicateTokenEx": _i("privilege_escalation", 1.8, "T1134.001", "Duplicates a token to impersonate."),
    "ImpersonateLoggedOnUser": _i("privilege_escalation", 1.8, "T1134.001",
                                  "Assumes another user's security context."),
    "SetTokenInformation": _i("privilege_escalation", 1.6, "T1134", "Modifies token attributes."),

    # ---------------- credential access ----------------
    "CredEnumerateA": _i("credential_access", 2.1, "T1555.004", "Enumerates the Windows Credential Manager."),
    "CredReadA": _i("credential_access", 2.1, "T1555.004", "Reads stored credentials."),
    "CryptUnprotectData": _i("credential_access", 2.0, "T1555.003",
                             "DPAPI decryption - used to recover saved browser passwords."),
    "LsaOpenPolicy": _i("credential_access", 2.2, "T1003", "Opens LSA policy - precursor to secret dumping."),
    "LsaRetrievePrivateData": _i("credential_access", 2.4, "T1003.004", "Retrieves LSA secrets."),
    "SamIConnect": _i("credential_access", 2.4, "T1003.002", "Connects to the SAM database."),
    "MiniDumpWriteDump": _i("credential_access", 2.2, "T1003.001",
                            "Dumps process memory - the LSASS credential-theft primitive."),

    # ---------------- keylogging / capture ----------------
    "GetAsyncKeyState": _i("keylogging", 2.0, "T1056.001", "Polls keyboard state - keylogger primitive."),
    "GetKeyboardState": _i("keylogging", 1.9, "T1056.001", "Reads the full keyboard state."),
    "RegisterRawInputDevices": _i("keylogging", 1.8, "T1056.001", "Raw input capture, a stealthier keylogger."),
    "GetForegroundWindow": _i("keylogging", 1.0, "T1010", "Identifies the active window to label captured keys."),
    "BitBlt": _i("screen_capture", 1.7, "T1113", "Copies screen pixels - screenshot primitive."),
    "GetDC": _i("screen_capture", 0.9, "T1113", "Acquires a device context for screen capture."),
    "CreateCompatibleBitmap": _i("screen_capture", 1.2, "T1113", "Allocates a bitmap for a screenshot."),
    "OpenClipboard": _i("credential_access", 1.4, "T1115", "Reads clipboard contents."),
    "GetClipboardData": _i("credential_access", 1.6, "T1115", "Steals clipboard data."),
    "waveInOpen": _i("screen_capture", 1.7, "T1123", "Opens an audio capture device."),

    # ---------------- network ----------------
    "InternetOpenA": _i("network", 1.0, "T1071.001", "Initialises a WinINet session."),
    "InternetOpenUrlA": _i("network", 1.3, "T1071.001", "Fetches a URL."),
    "InternetReadFile": _i("network", 1.3, "T1105", "Downloads content - second-stage retrieval."),
    "InternetConnectA": _i("network", 1.1, "T1071.001", "Opens an HTTP/FTP connection."),
    "HttpSendRequestA": _i("network", 1.2, "T1071.001", "Sends an HTTP request."),
    "HttpOpenRequestA": _i("network", 1.1, "T1071.001", "Builds an HTTP request."),
    "WinHttpOpen": _i("network", 1.0, "T1071.001", "Initialises a WinHTTP session."),
    "WinHttpSendRequest": _i("network", 1.2, "T1071.001", "Sends a WinHTTP request."),
    "URLDownloadToFileA": _i("network", 2.0, "T1105",
                             "One-call download-to-disk - a hallmark of droppers."),
    "URLDownloadToFileW": _i("network", 2.0, "T1105", "One-call download-to-disk."),
    "socket": _i("network", 0.8, "T1095", "Raw socket creation."),
    "connect": _i("network", 0.9, "T1095", "Outbound socket connection."),
    "send": _i("network", 0.7, "T1095", "Socket send."),
    "recv": _i("network", 0.7, "T1095", "Socket receive."),
    "WSAStartup": _i("network", 0.6, "T1095", "Initialises Winsock."),
    "bind": _i("network", 1.1, "T1571", "Binds a listening socket - possible backdoor."),
    "listen": _i("network", 1.3, "T1571", "Listens for inbound connections - backdoor behaviour."),
    "accept": _i("network", 1.3, "T1571", "Accepts an inbound connection."),
    "gethostbyname": _i("network", 0.8, "T1071", "Resolves a hostname."),
    "DnsQuery_A": _i("network", 1.0, "T1071.004", "Direct DNS query - possible DNS tunnelling."),
    "GetAdaptersInfo": _i("discovery", 0.8, "T1016", "Enumerates network adapters."),
    "NetUserEnum": _i("discovery", 1.3, "T1087.002", "Enumerates domain/local users."),
    "WNetAddConnection2A": _i("network", 1.5, "T1021.002", "Mounts a remote SMB share."),

    # ---------------- crypto ----------------
    "CryptEncrypt": _i("crypto", 1.6, "T1486", "Encrypts data - ransomware or C2 protection."),
    "CryptDecrypt": _i("crypto", 1.3, "T1140", "Decrypts data, often an embedded payload."),
    "CryptGenKey": _i("crypto", 1.5, "T1486", "Generates a crypto key."),
    "CryptAcquireContextA": _i("crypto", 1.0, "T1486", "Opens a CSP context."),
    "CryptHashData": _i("crypto", 0.7, None, "Hashes data."),
    "CryptGenRandom": _i("crypto", 0.8, "T1486", "Cryptographic RNG - ransomware key material."),
    "BCryptEncrypt": _i("crypto", 1.6, "T1486", "CNG encryption."),
    "BCryptGenerateSymmetricKey": _i("crypto", 1.5, "T1486", "CNG symmetric key generation."),

    # ---------------- defense evasion / impact ----------------
    "DeleteFileA": _i("defense_evasion", 0.8, "T1070.004", "Deletes a file - anti-forensics."),
    "SetFileAttributesA": _i("defense_evasion", 1.0, "T1564.001", "Hides a file."),
    "SetFileTime": _i("defense_evasion", 1.7, "T1070.006", "Timestomping."),
    "NtSetInformationFile": _i("defense_evasion", 1.2, "T1070.004", "Native file manipulation."),
    "FindFirstFileA": _i("discovery", 0.4, "T1083", "Enumerates files."),
    "FindNextFileA": _i("discovery", 0.4, "T1083", "Iterates a directory listing."),
    "GetComputerNameA": _i("discovery", 0.6, "T1082", "Reads the host name."),
    "GetUserNameA": _i("discovery", 0.6, "T1033", "Reads the current user."),
    "GetVolumeInformationA": _i("discovery", 0.9, "T1082",
                                "Volume serial is a common host-fingerprint/VM check."),
    "IsWow64Process": _i("discovery", 0.5, "T1082", "Detects a 32-on-64 environment."),
    "GetLocaleInfoA": _i("discovery", 1.1, "T1614.001",
                         "Locale checks are used to skip execution in the author's own region."),
    "GetKeyboardLayout": _i("discovery", 1.2, "T1614.001", "Keyboard-layout geofencing check."),
    "FindResourceA": _i("defense_evasion", 1.0, "T1027.009", "Locates an embedded resource payload."),
    "LockResource": _i("defense_evasion", 1.0, "T1027.009", "Maps an embedded resource payload."),
    "SizeofResource": _i("defense_evasion", 0.9, "T1027.009", "Sizes an embedded resource payload."),
    "CreateMutexA": _i("execution", 0.9, "T1480",
                       "Single-instance mutex - the name is a high-value IOC."),
    "OpenMutexA": _i("execution", 0.9, "T1480", "Checks for an existing infection marker."),
    "NetShareEnum": _i("discovery", 1.4, "T1135", "Enumerates network shares."),
    "EnumProcessModules": _i("discovery", 0.9, "T1057", "Lists modules in a process."),
    "DeviceIoControl": _i("execution", 1.2, "T1068",
                          "Driver IOCTL - the user-to-kernel bridge for a BYOVD attack."),
    "NtLoadDriver": _i("privilege_escalation", 2.3, "T1543.003", "Loads a kernel driver."),
    "SetWindowsHookExA": _i("process_injection", 1.9, "T1056.001", "Installs a system-wide hook."),
}


# Case-insensitive lookup table, with A/W suffix folding so an import of
# ``RegSetValueExW`` still matches an entry recorded as ``RegSetValueExA``.
_LOOKUP: dict[str, ApiIntel] = {}
for _name, _intel in API_INTEL.items():
    _LOOKUP[_name.lower()] = _intel
    if _name.endswith(("A", "W")) and len(_name) > 2:
        _LOOKUP.setdefault(_name[:-1].lower(), _intel)


def lookup(api_name: str) -> ApiIntel | None:
    """Resolve an API name, tolerating A/W suffixes, Nt/Zw aliasing and
    the ``_imp__`` / ``__imp_`` decoration emitted by some linkers."""
    if not api_name:
        return None
    name = api_name.strip()
    for prefix in ("__imp__", "_imp__", "__imp_", "_"):
        if name.startswith(prefix):
            name = name[len(prefix):]
            break
    name = name.split("@")[0]

    lowered = name.lower()
    if lowered in _LOOKUP:
        return _LOOKUP[lowered]
    if lowered.endswith(("a", "w")) and lowered[:-1] in _LOOKUP:
        return _LOOKUP[lowered[:-1]]
    # Nt* and Zw* are the same syscall surface.
    if lowered.startswith("zw"):
        alias = "nt" + lowered[2:]
        if alias in _LOOKUP:
            return _LOOKUP[alias]
    if lowered.startswith("nt"):
        alias = "zw" + lowered[2:]
        if alias in _LOOKUP:
            return _LOOKUP[alias]
    return None


def api_surface_profile(pe) -> dict:
    """Decide whether this module *provides* an API surface rather than using one.

    A library exports the very names that elsewhere indicate capability.
    ``kernel32.dll`` exports ``VirtualAllocEx``, ``WriteProcessMemory`` and
    ``CreateRemoteThread``; those names therefore appear in its string table,
    and any matcher that reads strings will conclude the module injects code.
    It does not - it is what injection is implemented *with*.

    Treating export names as evidence of behaviour scored a stock
    ``kernel32.dll`` at 75/100 "malicious, process injector". The fix is to
    recognise the shape: a module with a large export table whose names overlap
    heavily with the API intelligence set is an API provider, and its own
    exports must be excluded from capability matching.
    """
    exports = list(getattr(pe, "exports", None) or [])
    export_count = len(exports)
    known = [name for name in exports if lookup(name) is not None]
    overlap = len(known) / export_count if export_count else 0.0

    # Either signal alone is enough: a big export table, or a smaller one that
    # is mostly recognised capability APIs.
    is_provider = export_count >= 150 or (export_count >= 25 and overlap >= 0.35)

    return {
        "export_count": export_count,
        "known_api_exports": len(known),
        "overlap": round(overlap, 4),
        "is_api_provider": is_provider,
        "export_names": set(exports),
    }


def capability_api_names(pe) -> tuple:
    """Split a module's imports into *behaviour* and *surface*.

    A forwarder DLL imports a name from a lower layer and re-exports it
    unchanged. ``kernel32.dll`` does this 857 times: it imports
    ``CreateRemoteThread`` from ``api-ms-win-core-processthreads`` and exports
    it again, because forwarding is its entire job. Those imports describe the
    API surface the module publishes, not anything it does, and counting them
    as capability is what made a stock ``kernel32.dll`` look like an injector.

    Anything imported *and* exported is therefore treated as forwarding and
    excluded. What remains is the set the module genuinely calls.
    """
    surface = api_surface_profile(pe)
    imported = list(getattr(pe, "imported_api_names", None) or [])
    exported_lower = {name.lower() for name in surface["export_names"]}

    forwarded = [n for n in imported if n.lower() in exported_lower]
    behavioural = [n for n in imported if n.lower() not in exported_lower]

    meta = {k: v for k, v in surface.items() if k != "export_names"}
    meta.update({
        "imported": len(imported),
        "forwarded": len(forwarded),
        "behavioural": len(behavioural),
    })
    return behavioural, meta


def classify_imports(api_names) -> dict:
    """Group a list of imported APIs into behavioural categories.

    Returns ``{category: {"apis": [...], "weight": float}}`` plus an
    ``_unmatched`` bucket, which the feature layer uses as a proxy for how
    much of the import table MalSight actually understands.
    """
    buckets: dict[str, dict] = {}
    unmatched: list[str] = []

    for name in api_names:
        intel = lookup(name)
        if intel is None:
            unmatched.append(name)
            continue
        bucket = buckets.setdefault(
            intel.category, {"apis": [], "weight": 0.0, "techniques": set()}
        )
        if name not in bucket["apis"]:
            bucket["apis"].append(name)
            bucket["weight"] += intel.weight
            if intel.technique:
                bucket["techniques"].add(intel.technique)

    for bucket in buckets.values():
        bucket["techniques"] = sorted(bucket["techniques"])
        bucket["weight"] = round(bucket["weight"], 3)

    buckets["_unmatched"] = {"apis": unmatched[:200], "count": len(unmatched)}
    return buckets


# Combinations that are far more telling together than apart. Each entry is
# (required APIs, label, weight, technique, explanation).
API_COMBINATIONS: tuple[tuple[tuple, str, float, str, str], ...] = (
    (("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"),
     "Classic remote process injection", 3.5, "T1055.002",
     "Allocate, write, execute in a remote process - the textbook injection chain."),
    (("NtUnmapViewOfSection", "VirtualAllocEx", "SetThreadContext"),
     "Process hollowing", 3.8, "T1055.012",
     "Unmap the legitimate image, write a replacement and redirect the thread."),
    (("CreateToolhelp32Snapshot", "Process32First", "OpenProcess"),
     "Process targeting", 2.0, "T1057",
     "Enumerate processes then open a specific one - selecting an injection host."),
    (("FindResourceA", "LockResource", "VirtualAlloc"),
     "Embedded payload unpacking", 2.6, "T1027.009",
     "Load an embedded resource into freshly allocated memory."),
    (("GetAsyncKeyState", "GetForegroundWindow"),
     "Keylogging with window context", 2.8, "T1056.001",
     "Capture keystrokes and label them with the active application."),
    (("CryptAcquireContextA", "CryptGenKey", "CryptEncrypt"),
     "File encryption capability", 3.0, "T1486",
     "Full key-generation and encryption chain - ransomware behaviour."),
    (("URLDownloadToFileA", "ShellExecuteA"),
     "Download and execute", 3.2, "T1105",
     "Retrieve a remote file and run it - a dropper's entire job."),
    (("OpenProcessToken", "LookupPrivilegeValueA", "AdjustTokenPrivileges"),
     "Privilege enablement", 2.7, "T1134.001",
     "Enable a held-but-disabled privilege, usually SeDebugPrivilege."),
    (("IsDebuggerPresent", "QueryPerformanceCounter", "Sleep"),
     "Layered anti-analysis", 2.4, "T1622",
     "Debugger check plus timing checks plus delay - evading automated analysis."),
    (("OpenSCManagerA", "CreateServiceA", "StartServiceA"),
     "Service-based persistence", 3.0, "T1543.003",
     "Install and start a service for SYSTEM-level persistence."),
    # Weak: the MinGW CRT imports exactly these three (pseudo-relocations and
    # TLS), as do many MSVC programs, so the combination alone is no unpacker.
    (("GetProcAddress", "LoadLibraryA", "VirtualProtect"),
     "Runtime API resolution with memory remapping", 0.8, "T1027",
     "Resolve APIs dynamically and change memory protection - also what an "
     "unpacking stub does, though compiler runtimes import the same three."),
)


def match_combinations(api_names) -> list:
    """Find API chains present in the import table."""
    present = set()
    for name in api_names:
        present.add(name.lower())
        if name.lower().endswith(("a", "w")):
            present.add(name.lower()[:-1])

    hits = []
    for required, label, weight, technique, explanation in API_COMBINATIONS:
        matched = []
        for api in required:
            lowered = api.lower()
            if lowered in present or lowered.rstrip("aw") in present:
                matched.append(api)
        if len(matched) == len(required):
            hits.append({
                "label": label,
                "apis": list(required),
                "weight": weight,
                "technique": technique,
                "explanation": explanation,
                "complete": True,
            })
        elif len(matched) >= max(2, len(required) - 1):
            hits.append({
                "label": label + " (partial)",
                "apis": matched,
                "weight": weight * 0.5,
                "technique": technique,
                "explanation": explanation + " Partial match: {0} of {1} APIs present.".format(
                    len(matched), len(required)),
                "complete": False,
            })
    return hits
