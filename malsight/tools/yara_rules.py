"""
MalSight :: built-in YARA rule set, defined once in Python.

Single source of truth
----------------------
Rules are declared here as data.  Two consumers read them:

* the **native** path compiles a generated ``.yar`` file (written by
  :func:`write_rule_file`) with libyara via ``yara-python`` or the ``yara`` CLI;
* the **fallback** path evaluates the same declarations directly in Python.

Hand-maintaining a ``.yar`` file alongside a Python matcher would guarantee the
two drift apart and silently disagree.  Generating one from the other means a
rule added here is immediately live on both paths, and a sample matched by the
fallback would be matched by libyara too.

Analyst rules dropped into ``rules/yara/*.yar`` are compiled by the native path
in addition to these; the fallback cannot evaluate arbitrary YARA syntax and
says so rather than silently ignoring them.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

# --------------------------------------------------------------------------
# Rule model
# --------------------------------------------------------------------------
TEXT = "text"
HEX = "hex"
REGEX = "regex"


@dataclass
class RuleString:
    identifier: str
    kind: str
    value: str
    nocase: bool = False
    wide: bool = False
    ascii_too: bool = True

    def to_yara(self) -> str:
        modifiers = []
        if self.kind == TEXT:
            body = '"{0}"'.format(self.value.replace("\\", "\\\\").replace('"', '\\"'))
            if self.nocase:
                modifiers.append("nocase")
            if self.wide:
                modifiers.append("wide")
                if self.ascii_too:
                    modifiers.append("ascii")
        elif self.kind == HEX:
            body = "{{ {0} }}".format(self.value)
        else:
            body = "/{0}/".format(self.value)
            if self.nocase:
                modifiers.append("nocase")
        suffix = (" " + " ".join(modifiers)) if modifiers else ""
        return "        ${0} = {1}{2}".format(self.identifier, body, suffix)

    def compile_pattern(self) -> re.Pattern:
        """Compile to a bytes regex for the fallback engine."""
        flags = re.DOTALL
        if self.kind == TEXT:
            pattern = re.escape(self.value.encode("utf-8"))
            if self.nocase:
                flags |= re.IGNORECASE
            if self.wide:
                wide = re.escape(self.value.encode("utf-16le"))
                pattern = b"(?:" + pattern + b"|" + wide + b")" if self.ascii_too else wide
        elif self.kind == HEX:
            pattern = _hex_to_regex(self.value)
        else:
            pattern = self.value.encode("utf-8")
            if self.nocase:
                flags |= re.IGNORECASE
        return re.compile(pattern, flags)


def _hex_to_regex(spec: str) -> bytes:
    """Translate a YARA hex string into a bytes regex.

    Supports literal bytes, ``??`` wildcards and ``[n-m]`` jumps - the subset
    the built-in rules actually use.
    """
    out = bytearray()
    tokens = spec.replace("\n", " ").split()
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token == "??":
            out += b"."
        elif token.startswith("["):
            inner = token.strip("[]")
            if "-" in inner:
                low, high = inner.split("-", 1)
                out += ".{{{0},{1}}}".format(low or 0, high or 64).encode()
            else:
                out += ".{{{0}}}".format(inner).encode()
        else:
            out += re.escape(bytes.fromhex(token))
        index += 1
    return bytes(out)


@dataclass
class Rule:
    name: str
    description: str
    severity: str                      # informational | low | medium | high | critical
    weight: float
    tags: tuple = ()
    technique: str | None = None
    family: str | None = None
    strings: list = field(default_factory=list)
    min_matches: int = 1               # "N of them"
    require: tuple = ()                # identifiers that must all match
    # Identifier prefixes: at least one string of each group must match
    # ("any of ($api*) and any of ($ask*)"). Expresses "an LLM endpoint AND
    # a prompt asking for commands" without listing every combination.
    groups: tuple = ()
    author: str = "MalSight"

    def to_yara(self) -> str:
        # YARA tags must be bare identifiers, so "anti-analysis" has to become
        # "anti_analysis" on the way out. The declared form stays hyphenated
        # because that is how the categories read everywhere else in MalSight.
        tags = [re.sub(r"[^A-Za-z0-9_]", "_", tag) for tag in self.tags]
        tag_suffix = (" : " + " ".join(tags)) if tags else ""
        lines = ["rule {0}{1}".format(self.name, tag_suffix), "{", "    meta:"]
        lines.append('        author = "{0}"'.format(self.author))
        lines.append('        description = "{0}"'.format(self.description.replace('"', "'")))
        lines.append('        severity = "{0}"'.format(self.severity))
        lines.append('        weight = "{0}"'.format(self.weight))
        if self.technique:
            lines.append('        attack_technique = "{0}"'.format(self.technique))
        if self.family:
            lines.append('        family = "{0}"'.format(self.family))

        lines.append("    strings:")
        for item in self.strings:
            lines.append(item.to_yara())

        conditions = []
        if self.require:
            conditions.append(" and ".join("${0}".format(r) for r in self.require))
        for prefix in self.groups:
            conditions.append("any of (${0}*)".format(prefix))
        if self.min_matches >= len(self.strings):
            conditions.append("all of them")
        elif self.min_matches > 1:
            conditions.append("{0} of them".format(self.min_matches))
        else:
            conditions.append("any of them")
        lines.append("    condition:")
        lines.append("        " + " and ".join(conditions))
        lines.append("}")
        return "\n".join(lines)


def _t(identifier: str, value: str, *, nocase: bool = False, wide: bool = False) -> RuleString:
    return RuleString(identifier, TEXT, value, nocase=nocase, wide=wide)


def _h(identifier: str, value: str) -> RuleString:
    return RuleString(identifier, HEX, value)


# --------------------------------------------------------------------------
# Rule set
# --------------------------------------------------------------------------
RULES: tuple[Rule, ...] = (
    Rule(
        name="MalSight_Packer_UPX",
        description="UPX-packed executable",
        severity="medium", weight=1.4, tags=("packer",), technique="T1027.002",
        family="UPX",
        strings=[_t("a", "UPX!"), _t("b", "UPX0"), _t("c", "UPX1"),
                 _t("d", "This file is packed with the UPX")],
        min_matches=2,
    ),
    Rule(
        name="MalSight_Protector_VMProtect",
        description="VMProtect virtualisation-based protector",
        severity="high", weight=2.0, tags=("protector",), technique="T1027.002",
        family="VMProtect",
        strings=[_t("a", ".vmp0"), _t("b", ".vmp1"), _t("c", "VMProtect")],
        min_matches=1,
    ),
    Rule(
        name="MalSight_Protector_Themida",
        description="Themida / WinLicense protector",
        severity="high", weight=2.0, tags=("protector",), technique="T1027.002",
        family="Themida",
        strings=[_t("a", "Themida"), _t("b", "WinLicense"), _t("c", ".winlice")],
        min_matches=1,
    ),
    Rule(
        name="MalSight_Injection_RemoteThread",
        description="Remote process injection API chain",
        severity="high", weight=3.0, tags=("injection",), technique="T1055.002",
        strings=[_t("a", "VirtualAllocEx"), _t("b", "WriteProcessMemory"),
                 _t("c", "CreateRemoteThread"), _t("d", "OpenProcess")],
        min_matches=3,
    ),
    Rule(
        name="MalSight_Injection_ProcessHollowing",
        description="Process hollowing primitives",
        severity="critical", weight=3.6, tags=("injection",), technique="T1055.012",
        strings=[_t("a", "NtUnmapViewOfSection"), _t("b", "ZwUnmapViewOfSection"),
                 _t("c", "SetThreadContext"), _t("d", "ResumeThread"),
                 _t("e", "CreateProcessA"), _t("f", "GetThreadContext")],
        min_matches=3,
    ),
    Rule(
        name="MalSight_Injection_APC",
        description="APC queue injection",
        severity="high", weight=3.0, tags=("injection",), technique="T1055.004",
        strings=[_t("a", "QueueUserAPC"), _t("b", "NtQueueApcThread"),
                 _t("c", "NtAlertResumeThread"), _t("d", "OpenThread")],
        min_matches=2,
    ),
    Rule(
        name="MalSight_Ransomware_ShadowDeletion",
        description="Destroys recovery points - ransomware impact stage",
        severity="critical", weight=4.0, tags=("ransomware", "impact"), technique="T1490",
        strings=[_t("a", "vssadmin", nocase=True, wide=True),
                 _t("b", "delete shadows", nocase=True, wide=True),
                 _t("c", "wbadmin", nocase=True, wide=True),
                 _t("d", "bcdedit", nocase=True, wide=True),
                 _t("e", "recoveryenabled no", nocase=True, wide=True),
                 _t("f", "shadowcopy delete", nocase=True, wide=True),
                 # PowerShell / WMI form used by Akira and others:
                 # Get-WmiObject Win32_Shadowcopy | Remove-WmiObject
                 _t("g", "Win32_ShadowCopy", nocase=True, wide=True),
                 _t("h", "Remove-WmiObject", nocase=True, wide=True)],
        min_matches=2,
    ),
    Rule(
        name="MalSight_Ransomware_Note",
        description="Extortion note language embedded in the binary",
        severity="critical", weight=3.8, tags=("ransomware",), technique="T1486",
        strings=[_t("a", "your files have been encrypted", nocase=True, wide=True),
                 _t("b", "all your files", nocase=True, wide=True),
                 _t("c", "decryption key", nocase=True, wide=True),
                 _t("d", "bitcoin", nocase=True, wide=True),
                 _t("e", ".onion", nocase=True, wide=True),
                 _t("f", "pay the ransom", nocase=True, wide=True)],
        min_matches=2,
    ),
    Rule(
        name="MalSight_Ransomware_CryptoChain",
        description="Key generation plus bulk encryption capability",
        severity="high", weight=2.8, tags=("ransomware",), technique="T1486",
        strings=[_t("a", "CryptGenKey"), _t("b", "CryptEncrypt"),
                 _t("c", "CryptAcquireContext"), _t("d", "BCryptEncrypt"),
                 _t("e", "CryptGenRandom")],
        min_matches=3,
    ),
    Rule(
        name="MalSight_Keylogger",
        description="Keystroke capture with window attribution",
        severity="high", weight=3.0, tags=("collection",), technique="T1056.001",
        strings=[_t("a", "GetAsyncKeyState"), _t("b", "GetKeyboardState"),
                 _t("c", "GetForegroundWindow"), _t("d", "SetWindowsHookEx"),
                 _t("e", "GetWindowTextA"), _t("f", "MapVirtualKey")],
        min_matches=3,
    ),
    Rule(
        # IsDebuggerPresent and OutputDebugString are MSVC CRT boilerplate and
        # appear in essentially every Windows binary, notepad.exe included.
        # Matching on them is a guaranteed false positive, so the rule leads
        # with APIs that have no ordinary use and requires three hits.
        name="MalSight_AntiDebug",
        description="Multiple deliberate debugger-detection techniques",
        severity="medium", weight=2.2, tags=("anti-analysis",), technique="T1622",
        strings=[_t("a", "CheckRemoteDebuggerPresent"),
                 _t("b", "NtSetInformationThread"),
                 _t("c", "DebugActiveProcess"),
                 _t("d", "ProcessDebugPort"),
                 _t("e", "ProcessDebugFlags"),
                 _t("f", "NtQueryInformationProcess"),
                 _t("g", "IsDebuggerPresent")],
        min_matches=3,
    ),
    Rule(
        name="MalSight_AntiVM",
        description="Virtual machine and sandbox detection artefacts",
        severity="high", weight=2.6, tags=("anti-analysis",), technique="T1497.001",
        strings=[_t("a", "VMware", nocase=True, wide=True),
                 _t("b", "VBoxGuest", nocase=True, wide=True),
                 _t("c", "VIRTUALBOX", nocase=True, wide=True),
                 _t("d", "QEMU", wide=True),
                 _t("e", "SbieDll.dll", nocase=True, wide=True),
                 _t("f", "vmtoolsd", nocase=True, wide=True),
                 _t("g", "SOFTWARE\\VMware, Inc.", nocase=True, wide=True),
                 _t("h", "wine_get_unix_file_name", nocase=True),
                 # Guest-addition files a program looks for by name.
                 _t("i", "vboxmrxnp", nocase=True, wide=True),
                 _t("j", "VBoxHook", nocase=True, wide=True),
                 _t("k", "VBoxTray", nocase=True, wide=True),
                 _t("l", "vmGuestLib", nocase=True, wide=True),
                 _t("m", "vmhgfs", nocase=True, wide=True)],
        min_matches=2,
    ),
    Rule(
        name="MalSight_AnalysisToolDetection",
        description="Looks for analyst tooling on the host",
        severity="high", weight=2.8, tags=("anti-analysis",), technique="T1518.001",
        strings=[_t("a", "ollydbg", nocase=True, wide=True),
                 _t("b", "x64dbg", nocase=True, wide=True),
                 _t("c", "windbg", nocase=True, wide=True),
                 _t("d", "wireshark", nocase=True, wide=True),
                 _t("e", "procmon", nocase=True, wide=True),
                 _t("f", "processhacker", nocase=True, wide=True),
                 _t("g", "idaq", nocase=True, wide=True),
                 _t("h", "fiddler", nocase=True, wide=True)],
        min_matches=2,
    ),
    Rule(
        name="MalSight_CredentialTheft",
        description="Credential store and browser secret access",
        severity="critical", weight=3.4, tags=("credential-access",), technique="T1555",
        strings=[_t("a", "CryptUnprotectData"), _t("b", "vaultcli.dll", nocase=True),
                 _t("c", "Login Data", wide=True), _t("d", "logins.json", wide=True),
                 _t("e", "signons.sqlite", wide=True), _t("f", "CredEnumerate"),
                 _t("g", "wallet.dat", wide=True)],
        min_matches=2,
    ),
    Rule(
        name="MalSight_LSASSAccess",
        description="LSASS memory access - credential dumping",
        severity="critical", weight=3.8, tags=("credential-access",), technique="T1003.001",
        strings=[_t("a", "lsass.exe", nocase=True, wide=True),
                 _t("b", "MiniDumpWriteDump"), _t("c", "SeDebugPrivilege", wide=True),
                 _t("d", "dbghelp.dll", nocase=True)],
        min_matches=2,
    ),
    Rule(
        # ShellExecute and CreateProcess are present in every GUI application;
        # pairing them matched notepad.exe. Only download-specific APIs count
        # toward this rule now - execution is implied by the dropper pattern,
        # not evidence of it.
        name="MalSight_Downloader",
        description="Retrieves remote content for execution",
        severity="high", weight=3.0, tags=("dropper",), technique="T1105",
        strings=[_t("a", "URLDownloadToFile"), _t("b", "InternetReadFile"),
                 _t("c", "WinHttpReadData"), _t("d", "InternetOpenUrl"),
                 _t("e", "HttpSendRequest"), _t("f", "WinHttpReceiveResponse"),
                 _t("g", "URLOpenBlockingStream")],
        min_matches=2,
    ),
    Rule(
        name="MalSight_Persistence_RunKey",
        description="Autorun registry persistence",
        severity="high", weight=2.6, tags=("persistence",), technique="T1547.001",
        strings=[_t("a", "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                    nocase=True, wide=True),
                 _t("b", "RegSetValueEx"), _t("c", "CurrentVersion\\RunOnce",
                                              nocase=True, wide=True),
                 _t("d", "Winlogon\\Shell", nocase=True, wide=True)],
        min_matches=2,
    ),
    Rule(
        name="MalSight_Persistence_Service",
        description="Windows service installation",
        severity="high", weight=2.6, tags=("persistence",), technique="T1543.003",
        strings=[_t("a", "OpenSCManager"), _t("b", "CreateService"),
                 _t("c", "StartService"), _t("d", "ChangeServiceConfig")],
        min_matches=3,
    ),
    Rule(
        name="MalSight_Persistence_ScheduledTask",
        description="Scheduled task persistence",
        severity="medium", weight=2.2, tags=("persistence",), technique="T1053.005",
        strings=[_t("a", "schtasks", nocase=True, wide=True),
                 _t("b", "/create", nocase=True, wide=True),
                 _t("c", "ITaskScheduler", wide=True),
                 _t("d", "taskschd.dll", nocase=True)],
        min_matches=2,
    ),
    Rule(
        name="MalSight_DefenseEvasion_Defender",
        description="Microsoft Defender tampering",
        severity="critical", weight=3.4, tags=("defense-evasion",), technique="T1562.001",
        strings=[_t("a", "DisableRealtimeMonitoring", nocase=True, wide=True),
                 _t("b", "Set-MpPreference", nocase=True, wide=True),
                 _t("c", "Add-MpPreference", nocase=True, wide=True),
                 _t("d", "ExclusionPath", nocase=True, wide=True),
                 _t("e", "MsMpEng", nocase=True, wide=True)],
        min_matches=1,
    ),
    Rule(
        name="MalSight_LOLBin_Abuse",
        description="Living-off-the-land binary abuse",
        severity="high", weight=2.8, tags=("defense-evasion",), technique="T1218",
        strings=[_t("a", "certutil -urlcache", nocase=True, wide=True),
                 _t("b", "regsvr32 /s /u /i:", nocase=True, wide=True),
                 _t("c", "mshta http", nocase=True, wide=True),
                 _t("d", "bitsadmin /transfer", nocase=True, wide=True),
                 _t("e", "rundll32.exe javascript:", nocase=True, wide=True)],
        min_matches=1,
    ),
    Rule(
        name="MalSight_PowerShell_Encoded",
        description="Base64-encoded PowerShell command",
        severity="high", weight=3.0, tags=("execution",), technique="T1059.001",
        strings=[_t("a", "powershell", nocase=True, wide=True),
                 _t("b", "-EncodedCommand", nocase=True, wide=True),
                 _t("c", "-enc ", nocase=True, wide=True),
                 _t("d", "FromBase64String", nocase=True, wide=True),
                 _t("e", "IEX", wide=True)],
        min_matches=2,
    ),
    Rule(
        name="MalSight_Shellcode_Stub",
        description="Position-independent code prologue",
        severity="medium", weight=2.0, tags=("shellcode",), technique="T1027",
        strings=[
            # call $+5 ; pop reg - classic GetPC
            _h("a", "E8 00 00 00 00 5?"),
            # PEB walk: mov eax, fs:[30h]
            _h("b", "64 A1 30 00 00 00"),
            # x64 PEB walk: mov rax, gs:[60h]
            _h("c", "65 48 8B 04 25 60 00 00 00"),
            # InLoadOrderModuleList walk that usually follows a PEB fetch
            _h("d", "8B 40 0C 8B 40 ??"),
        ],
        # The bare gs:[60h] PEB fetch appears in ordinary x64 CRT startup, so
        # one hit means nothing. Requiring two means a GetPC prologue *and* a
        # PEB walk - which together are shellcode, not compiler output.
        min_matches=2,
    ),
    Rule(
        name="MalSight_MimikatzArtifacts",
        description="Mimikatz strings and module names",
        severity="critical", weight=4.0, tags=("credential-access",), technique="T1003",
        family="Mimikatz",
        strings=[_t("a", "sekurlsa", nocase=True, wide=True),
                 _t("b", "mimikatz", nocase=True, wide=True),
                 _t("c", "gentilkiwi", nocase=True, wide=True),
                 _t("d", "logonPasswords", nocase=True, wide=True),
                 _t("e", "kerberos::", nocase=True, wide=True)],
        min_matches=1,
    ),
    Rule(
        name="MalSight_CobaltStrike_Beacon",
        description="Cobalt Strike beacon configuration artefacts",
        severity="critical", weight=4.0, tags=("c2",), technique="T1071.001",
        family="Cobalt Strike",
        strings=[_t("a", "beacon.dll", nocase=True),
                 _t("b", "ReflectiveLoader"),
                 _t("c", "%s as %s\\%s: %d", ),
                 _t("d", "could not connect to pipe"),
                 _h("e", "4D 5A 41 52 55 48 89 E5")],
        min_matches=2,
    ),
    Rule(
        name="MalSight_C2_Beaconing",
        description="HTTP C2 client behaviour",
        severity="medium", weight=2.0, tags=("c2",), technique="T1071.001",
        strings=[_t("a", "User-Agent: ", nocase=True, wide=True),
                 _t("b", "Content-Type: application/x-www-form-urlencoded",
                    nocase=True, wide=True),
                 _t("c", "POST /", wide=True),
                 _t("d", "InternetOpenUrl"), _t("e", "HttpSendRequest")],
        min_matches=2,
    ),
    Rule(
        name="MalSight_Discovery_HostFingerprint",
        description="Host and domain reconnaissance",
        severity="medium", weight=1.8, tags=("discovery",), technique="T1082",
        strings=[_t("a", "GetComputerName"), _t("b", "GetUserName"),
                 _t("c", "GetVolumeInformation"), _t("d", "NetWkstaGetInfo"),
                 _t("e", "GetAdaptersInfo"), _t("f", "systeminfo", nocase=True, wide=True)],
        min_matches=3,
    ),
    Rule(
        name="MalSight_Geofencing",
        description="Locale checks used to avoid specific regions",
        severity="medium", weight=2.2, tags=("defense-evasion",), technique="T1614.001",
        strings=[_t("a", "GetKeyboardLayoutList"), _t("b", "GetUserDefaultLangID"),
                 _t("c", "GetLocaleInfo"), _t("d", "GetSystemDefaultUILanguage")],
        min_matches=2,
    ),
    Rule(
        name="MalSight_Clipper_CryptoWallet",
        description="Cryptocurrency address clipping or wallet theft",
        severity="high", weight=3.0, tags=("collection",), technique="T1115",
        strings=[
            _t("a", "OpenClipboard"),
            _t("b", "GetClipboardData"),
            RuleString("c", REGEX, r"\b(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}\b"),
            RuleString("d", REGEX, r"\b0x[a-fA-F0-9]{40}\b"),
            _t("e", "wallet.dat", nocase=True, wide=True),
        ],
        min_matches=2,
    ),
    # ---- Emerging threats (2025-26) -----------------------------------
    Rule(
        name="MalSight_AI_LLM_Runtime_Malware",
        description=("Asks a large language model for commands or code at run time "
                     "(LAMEHUG / PROMPTSTEAL, PROMPTFLUX, PromptLock style)"),
        severity="high", weight=3.0, tags=("execution", "ai-enabled"), technique="T1059",
        strings=[_t("api1", "api-inference.huggingface.co", nocase=True, wide=True),
                 _t("api2", "router.huggingface.co", nocase=True, wide=True),
                 _t("api3", "generativelanguage.googleapis.com", nocase=True, wide=True),
                 _t("api4", "api.openai.com/v1", nocase=True, wide=True),
                 _t("api5", "api.anthropic.com", nocase=True, wide=True),
                 _t("api6", "api.deepseek.com", nocase=True, wide=True),
                 _t("api7", "openrouter.ai/api", nocase=True, wide=True),
                 _t("api8", ":11434/api/generate", nocase=True, wide=True),
                 _t("api9", "/v1/chat/completions", nocase=True, wide=True),
                 _t("ask1", "return only the command", nocase=True, wide=True),
                 _t("ask2", "only the command", nocase=True, wide=True),
                 _t("ask3", "without markdown", nocase=True, wide=True),
                 _t("ask4", "no explanation", nocase=True, wide=True),
                 _t("ask5", "evade antivirus", nocase=True, wide=True),
                 _t("ask6", "obfuscated code", nocase=True, wide=True),
                 _t("ask7", "windows command", nocase=True, wide=True),
                 _t("ask8", "lua script", nocase=True, wide=True)],
        groups=("api", "ask"),
        min_matches=2,
    ),
    Rule(
        name="MalSight_ClickFix_Lure",
        description="Fake verification page that copies a command for the user to paste into Win+R",
        severity="critical", weight=3.5, tags=("initial-access", "execution"),
        technique="T1204.004",
        strings=[_t("clip1", "navigator.clipboard.writeText", nocase=True, wide=True),
                 _t("clip2", "execCommand(\"copy\")", nocase=True, wide=True),
                 _t("clip3", "execCommand('copy')", nocase=True, wide=True),
                 _t("cmd1", "powershell", nocase=True, wide=True),
                 _t("cmd2", "mshta", nocase=True, wide=True),
                 _t("cmd3", "cmd /c", nocase=True, wide=True),
                 _t("lure1", "Windows + R", nocase=True, wide=True),
                 _t("lure2", "Win+R", nocase=True, wide=True),
                 _t("lure3", "CTRL + V", nocase=True, wide=True),
                 _t("lure4", "I'm not a robot", nocase=True, wide=True),
                 _t("lure5", "verify you are human", nocase=True, wide=True),
                 _t("lure6", "Verification ID", nocase=True, wide=True)],
        groups=("clip", "cmd", "lure"),
        min_matches=3,
    ),
)


def write_rule_file(path: Path) -> Path:
    """Emit the built-in rules as a compilable ``.yar`` file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    header = (
        "/*\n"
        " * MalSight built-in rule set - GENERATED FILE, DO NOT EDIT.\n"
        " * Source of truth: malsight/tools/yara_rules.py\n"
        " * Regenerated on every start so the native and fallback engines agree.\n"
        " * Put your own rules in a separate .yar file in this directory.\n"
        " */\n\n"
    )
    body = "\n\n".join(rule.to_yara() for rule in RULES)
    path.write_text(header + body + "\n", encoding="utf-8")
    return path


def rule_index() -> dict:
    return {rule.name: rule for rule in RULES}
