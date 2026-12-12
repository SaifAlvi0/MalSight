"""
MalSight :: script analysis (PowerShell, JScript, VBScript, batch, HTA, WSF).

Scripts are how most intrusions start after the document: a downloader, a
loader, a tampering command. They hide by *encoding*, so this tool works in
two stages:

1. **Decode, layer by layer, as text.** Base64 (UTF-16 or UTF-8, gzip and
   deflate), string concatenation, PowerShell backticks, format operator and
   ``[char]`` arithmetic, ``fromCharCode``, ``%uXXXX`` and ``\\xNN`` escapes,
   VBScript ``Chr()`` chains and ``StrReverse``, batch carets. Each decoded
   layer is searched for further layers, to a fixed depth and size.
2. **Read behaviour from every layer**, with comments and signature blocks
   removed: download, execute, hidden windows, security tampering,
   persistence, credential access, in-memory loading, ransom preparation.

Nothing is executed or evaluated. Decoding is string substitution only.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import math
import re
import time
import zlib
from collections import Counter
from urllib.parse import unquote

from malsight.core.logging_conf import get_logger
from malsight.db.models import ToolImplementation
from malsight.tools.base import (
    Direction,
    StaticTool,
    StaticToolResult,
    ToolContext,
    evidence,
    register,
)
from malsight.tools.strings_extract import ExtractedString, StringHarvest

log = get_logger("malsight.tools.script")

MAX_TEXT = 4 * 1024 * 1024
MAX_LAYERS = 24
MAX_DEPTH = 6

LANGUAGES = {
    ".ps1": "powershell", ".psm1": "powershell", ".psd1": "powershell",
    ".js": "javascript", ".jse": "javascript", ".vbs": "vbscript", ".vbe": "vbscript",
    ".bat": "batch", ".cmd": "batch", ".hta": "hta", ".wsf": "wsf",
    ".html": "html", ".htm": "html", ".py": "python", ".pyw": "python",
}
_TECHNIQUE = {"powershell": "T1059.001", "javascript": "T1059.007", "vbscript": "T1059.005",
              "batch": "T1059.003", "hta": "T1218.005", "wsf": "T1059.005",
              "html": "T1059.007", "python": "T1059.006"}

_I = re.IGNORECASE
_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/=])")
_ENCODED_ARG = re.compile(r"-e(?:nc|ncodedcommand|c)?\s+[\"']?([A-Za-z0-9+/]{16,}={0,2})", _I)
# A backtick inside a word that is not one of PowerShell's own escapes (`n `t ...).
_TICK = re.compile(r"(?<=[A-Za-z])`(?=[A-Za-z])(?![0abefnrtuv])")
# ... and not one that merely ends a variable name ("$message`Text").
_TICKED_WORD = re.compile(r"(?<![\w$:`])(?:[A-Za-z]+`){1,12}[A-Za-z]+")
_LONG_RUN = re.compile(r"[A-Za-z0-9+/=]{1500,}")
_SIGNATURE_BLOCK = re.compile(r"# SIG # Begin signature block.*?# SIG # End signature block", _I | re.S)


class _AllOf:
    """Every pattern must occur somewhere. Each is one linear search, so a
    hostile file cannot make it slow the way chained lookaheads can."""

    def __init__(self, *patterns):
        self._patterns = [re.compile(x, _I) for x in patterns]

    def search(self, text):
        found = [x.search(text) for x in self._patterns]
        return found[0] if all(found) else None


# (key, severity, weight, technique, what it means, pattern)
_BEHAVIOURS = (
    ("script.download", "high", 2.0, "T1105", "downloads content from the network", re.compile(
        r"\.Download(?:String|File|Data)\b|\bInvoke-(?:WebRequest|RestMethod)\b|\b(?:iwr|irm)\s+[\"'(h$]|"
        r"\bStart-BitsTransfer\b|MSXML2\.(?:Server)?XMLHTTP|Microsoft\.XMLHTTP|WinHttp\.WinHttpRequest|"
        r"URLDownloadToFile|\bbitsadmin\b[^\n]{0,200}/transfer|\bcertutil\b[^\n]{0,200}-urlcache|\b(?:curl|wget)(?:\.exe)?\s[^\n]{0,300}https?:", _I)),
    ("script.execute", "medium", 1.0, None, "runs a program or a string as code", re.compile(
        r"\bInvoke-Expression\b|(?:^|[|;({\s&\"'=])iex\b|\bStart-Process\b|\.ShellExecute\b|WScript\.Shell[\s\S]{0,6000}?\.(?:Run|Exec)\b|"
        r"\bsubprocess\.(?:run|Popen|call|check_output)\b|\bos\.(?:system|popen)\s*\(|\bExecuteGlobal\b|\beval\s*\(|\bnew\s+Function\s*\(|\bcmd(?:\.exe)?\s+/[ck]\b|\b(?:mshta|rundll32|regsvr32)(?:\.exe)?\s", _I | re.M)),
    ("script.encoded_command", "high", 2.0, "T1027.010", "passes PowerShell an encoded command", re.compile(
        r"powershell(?:\.exe)?[^\n]{0,200}?\s-e(?:nc|ncodedcommand|c)?\s+[\"']?[A-Za-z0-9+/=]{16,}", _I)),
    ("script.hidden_window", "medium", 1.4, "T1564.003", "runs with a hidden window", re.compile(
        r"-w(?:indowstyle)?\s+(?:hidden|h\b|1\b)|WindowStyle\s*=?\s*[\"']?Hidden|WScript\.Shell[\s\S]{0,6000}?\.Run\b[^\n]{0,300}?,\s*0\s*(?:,|\)|$)|"
        r"window\.(?:resizeTo\s*\(\s*0|moveTo\s*\(\s*-\d{3,})", _I | re.M)),
    ("script.policy_bypass", "low", 0.8, "T1059.001", "bypasses the PowerShell execution policy", re.compile(
        r"-e(?:xecutionpolicy|p|x)\s+(?:bypass|unrestricted)|Set-ExecutionPolicy\s+(?:-\w+\s+)*(?:bypass|unrestricted)", _I)),
    ("script.scan_bypass", "critical", 3.4, "T1562.001", "disables the antimalware scan interface (AMSI) or script logging",
     re.compile(r"amsi(?:utils|initfailed|scanbuffer|context)|ScriptBlockLogging[\"'\s,;)=\]]{1,6}[^\n]{0,40}(?:\$null|0|false)", _I)),
    ("script.defence_tamper", "critical", 3.0, "T1562.001", "turns off or weakens security software", re.compile(
        r"(?:Set|Add)-MpPreference\s+[^\n]{0,300}?-(?:Disable\w+|Exclusion\w+)|\bsc(?:\.exe)?\s+(?:stop|delete|config)\s+(?:WinDefend|Sense|wscsvc)|"
        r"netsh\s+(?:advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+(?:mode=)?disable)|"
        r"DisableAntiSpyware|wevtutil\s+cl\b|Clear-EventLog\s+-LogName", _I)),
    ("script.persistence", "high", 2.4, "T1547.001", "makes itself start again after a restart", re.compile(
        r"CurrentVersion\\Run(?:Once)?\b|\\Start Menu\\Programs\\Startup|shell:startup|SpecialFolders\s*\(\s*[\"']Startup", _I)),
    ("script.scheduled_task", "high", 2.0, "T1053.005", "creates a scheduled task", re.compile(
        r"schtasks(?:\.exe)?\s+/create|Register-ScheduledTask\b|Schedule\.Service", _I)),
    ("script.recovery_tamper", "critical", 3.2, "T1490", "destroys backups or recovery options", re.compile(
        r"vssadmin(?:\.exe)?\s+(?:delete|resize)\s+shadow|shadowcopy\s+delete|Win32_Shadowcopy[^\n]{0,200}\.Delete|"
        r"bcdedit[^\n]{0,200}recoveryenabled\s+no|wbadmin\s+delete", _I)),
    ("script.reflective_load", "critical", 2.8, "T1620", "loads code straight into memory", re.compile(
        r"Reflection\.Assembly\]?\s*::\s*Load\b|Assembly\.Load\s*\(|GetDelegateForFunctionPointer|"
        r"VirtualAlloc(?:Ex)?\b[\s\S]{0,4000}?Create(?:Remote)?Thread", _I)),
    ("script.credential_access", "critical", 2.8, "T1003", "reads stored credentials", re.compile(
        r"sekurlsa|mimi[ck]atz|comsvcs(?:\.dll)?[\"',\s]+MiniDump|reg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)|"
        r"\\Google\\Chrome\\User Data\\[^\n]{0,120}Login Data|vaultcmd\s+/list", _I)),
    ("script.keylog", "high", 2.4, "T1056.001", "records keystrokes", re.compile(r"GetAsyncKeyState|SetWindowsHookEx", _I)),
    ("script.exfiltration", "high", 2.4, "T1567", "sends data to a web service", re.compile(
        r"discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot|Send-MailMessage\b|\.Upload(?:String|File|Data)\s*\(", _I)),
    ("script.remote_shell", "critical", 3.4, "T1059", "connects a command shell to a remote host", _AllOf(
        r"Net\.Sockets\.TCPClient", r"GetStream\s*\(|StreamReader", r"\biex\b|Invoke-Expression|\bcmd(?:\.exe)?\b",
        r"\.(?:Write|Flush)\s*\(")),
    ("script.mass_encryption", "critical", 3.0, "T1486", "encrypts files in bulk", _AllOf(
        r"AesManaged|RijndaelManaged|AesCryptoServiceProvider|CreateEncryptor",
        r"Get-ChildItem[^\n]{0,200}-Recurse|EnumerateFiles|GetFiles\s*\(", r"WriteAllBytes|Set-Content|CryptoStream")),
    ("script.wmi_process", "high", 1.8, "T1047", "starts a process through WMI", re.compile(
        r"Win32_Process[\"'\s)]*\)?\s*\.?\s*(?:\.Create\b|-Name\s+Create)|wmic[^\n]{0,200}process\s+call\s+create|Invoke-WmiMethod[^\n]{0,200}Win32_Process", _I)),
    # Emerging (2025-26): malware that asks a large language model for its
    # commands or code at run time (LAMEHUG / PROMPTSTEAL queried Qwen on
    # Hugging Face, PROMPTFLUX asks Gemini to rewrite its VBScript, PromptLock
    # has a local model write Lua). The model endpoint alone is ordinary in AI
    # software; together with a prompt that asks for commands, code or evasion
    # it is the behaviour itself.
    ("script.llm_runtime", "high", 2.6, "T1059", "asks an AI language model to write commands or code for it at run time", _AllOf(
        r"api-inference\.huggingface\.co|router\.huggingface\.co|huggingface\.co/api/|generativelanguage\.googleapis\.com|"
        r"api\.openai\.com/v1|api\.anthropic\.com|api\.deepseek\.com|openrouter\.ai/api|api\.groq\.com|"
        r"(?:localhost|127\.0\.0\.1):11434/api|/v1/chat/completions",
        r"(?:return|respond|reply|output)\s+(?:with\s+)?only\s+(?:the\s+)?(?:command|code|script)|without\s+(?:any\s+)?(?:markdown|explanation)|"
        r"(?:windows|cmd|powershell|shell|lua|vbscript)\s+(?:command|commands|script|code)\s+(?:to|that)|"
        r"obfuscat\w*[^\n]{0,120}(?:antivirus|detection|evade)|evade\s+(?:antivirus|detection|av\b)")),
    # ClickFix / fake CAPTCHA (2024-26): a page copies a command to the
    # clipboard and tells the visitor to paste it into Win+R. The user runs
    # the payload, so nothing is downloaded that a mail filter could catch.
    ("script.clickfix", "critical", 3.2, "T1204.004", "puts a command on the clipboard and tells the user to paste and run it (ClickFix lure)", _AllOf(
        r"navigator\.clipboard\.writeText|execCommand\s*\(\s*[\"']copy|clipboardData\.setData",
        r"powershell|mshta|cmd(?:\.exe)?\s+/c|\bcurl\b|\biwr\b|\birm\b|-enc\b",
        r"Win(?:dows)?\s*(?:key)?\s*\+\s*R|Ctrl\s*\+\s*V|CTRL\s*\+\s*V|not\s+a\s+robot|verify\s+(?:you\s+are|that\s+you\s+are)\s+human|Verification\s+ID|press\s+Enter")),
    ("script.discovery", "low", 0.6, "T1082", "collects information about the system", re.compile(
        r"\bsysteminfo\b|\bwhoami\b\s*/all|Win32_ComputerSystem\b|Win32_OperatingSystem\b|ipconfig\s+/all", _I)),
)


class ScriptTool(StaticTool):
    name = "script"
    label = "Script analyser (decoder + behaviour rules)"
    component = "static"
    description = ("Decodes hidden layers in PowerShell, JScript, VBScript, batch, HTA, WSF and "
                   "HTML lure pages and reads what they do.")
    cost = 1

    def is_available(self) -> bool:
        return True

    def implementation(self) -> str:
        return ToolImplementation.LIBRARY

    def analyze(self, ctx: ToolContext) -> StaticToolResult:
        started = time.perf_counter()
        result = StaticToolResult(tool=self.name, implementation=self.implementation(), version="1.0")
        language = (ctx.variant or "").removeprefix("script-") or "powershell"
        text = decode_text(ctx.data)[:MAX_TEXT]
        body = strip_comments(_SIGNATURE_BLOCK.sub("", text), language)

        layers, payloads = decode_layers(body, language)
        summary: dict = {"language": language, "characters": len(text), "lines": text.count("\n") + 1,
                         "layers": [{"method": m, "depth": d, "preview": t[:1200]} for m, d, t in layers[:8]],
                         "signed": "SIG # Begin signature block" in text, "behaviours": []}

        if ctx.data[:4] == b"#@~^" or "#@~^" in text[:4096]:
            result.add(_ev("script.encoded_source", "#@~^", "high", 2.0, "T1027",
                           "The source is encoded with Microsoft Script Encoder, which hides it from a "
                           "reader while Windows still runs it. Its contents were not read."))
            summary["unreadable"] = True

        self._behaviours(body, layers, language, result, summary)
        self._obfuscation(body, layers, result, summary)
        for blob, depth in payloads:
            digest = hashlib.sha256(blob).hexdigest()
            result.add(_ev("script.embedded_program", digest, "critical", 3.2, "T1027.009",
                           "The script carries a Windows program of {0:,} bytes inside its encoded text "
                           "(SHA-256 {1}), which it can drop or load without a download.".format(len(blob), digest)))
            summary.setdefault("payloads", []).append({"sha256": digest, "size": len(blob), "depth": depth})

        active = [e for e in result.evidence if e["direction"] == Direction.SUPPORTING]
        result.add(_ev("script.inspected", language, "informational", 0.0, None,
                       "Read {0:,} characters of {1} and {2} decoded layer{3}.".format(
                           len(text), language, len(layers), "" if len(layers) == 1 else "s"),
                       direction=Direction.NEUTRAL))
        if not active:
            result.add(_ev("script.no_hostile_behaviour", "none", "informational", 1.0, None,
                           "No download, hidden execution, tampering, persistence or encoding was found in "
                           "the script.", direction=Direction.CONTRADICTORY))

        harvest = ctx.cache.get("string_harvest") or StringHarvest()
        harvest.static.extend(_lines(body, "Line of the script."))
        for method, _depth, layer in layers:
            harvest.decoded.extend(_lines(layer, "Decoded from the script ({0}).".format(method)))
        ctx.cache["string_harvest"] = harvest

        result.summary = summary
        result.duration_ms = int((time.perf_counter() - started) * 1000)
        return result

    # ------------------------------------------------------------------
    def _behaviours(self, body, layers, language, result, summary) -> None:
        sources = [("the script as written", body)] + [
            ("a decoded layer ({0})".format(m), t) for m, _d, t in layers]
        # LLM-enabled malware keeps the endpoint in plain sight and hides the
        # prompt (LAMEHUG base64-encodes it), so that rule also reads the
        # script and its decoded layers as one text.
        combined = [("the script together with its decoded layers",
                     "\n".join(t for _w, t in sources))] if layers else []
        for key, severity, weight, technique, meaning, pattern in _BEHAVIOURS:
            for where, text in sources + (combined if key == "script.llm_runtime" else []):
                match = pattern.search(text)
                if not match:
                    continue
                shown = " ".join(match.group(0).split())[:160]
                result.add(_ev(key, shown, severity, weight, technique or _TECHNIQUE.get(language),
                               "The script {0}: '{1}', in {2}.".format(meaning, shown, where)
                               if shown else "The script {0}, in {1}.".format(meaning, where)))
                summary["behaviours"].append(key)
                break
        found = set(summary["behaviours"])
        # Running what was just downloaded is the downloader pattern itself.
        for where, text in sources:
            if {"script.download", "script.execute"} <= found and _download_and_run(text):
                result.add(_ev("script.download_execute", where, "high", 2.6, "T1105",
                               "The script runs what it downloads, in {0}. Installers do this too, so it is "
                               "decisive only together with concealment.".format(where)))
                summary["behaviours"].append("script.download_execute")
                break

    def _obfuscation(self, body, layers, result, summary) -> None:
        signs = []
        real = [x for x in layers if x[0] != "string concatenation" or len(x[2]) > 0]
        methods = Counter(m for m, _d, _t in real)
        decoded = [m for m in methods if m not in ("string concatenation", "caret escapes")]
        if decoded:
            signs.append("{0} decoded layer{1} ({2})".format(
                sum(methods[m] for m in decoded), "" if sum(methods[m] for m in decoded) == 1 else "s",
                ", ".join(sorted(decoded))))
        ticks = _ticks(body) if summary["language"] == "powershell" else 0
        if ticks >= 4:
            signs.append("{0} backticks inside words".format(ticks))
        carets = len(re.findall(r"[A-Za-z]\^[A-Za-z]", body))
        if carets >= 8:
            signs.append("{0} carets inside words".format(carets))
        joins = len(re.findall(r"[\"']\s*[+&]\s*[\"']", body))
        if joins >= 12 and joins > body.count("\n") * 0.5:
            signs.append("{0} split strings".format(joins))
        # Minified code has long lines too; an unbroken run of encoded
        # characters that is not an inline image or font does not.
        runs = [m for m in _LONG_RUN.finditer(body)
                if not re.search(r"base64,\s*$", body[max(0, m.start() - 40):m.start()])
                and _entropy(m.group(0)[:4000]) > 4.5]
        if runs:
            signs.append("a {0:,}-character run of encoded text".format(max(len(m.group(0)) for m in runs)))
        summary["obfuscation"] = signs
        if signs:
            strong = bool(decoded) or len(signs) >= 2
            result.add(_ev("script.obfuscation", "; ".join(signs), "high" if strong else "medium",
                           2.2 if strong else 1.2, "T1027",
                           "The script hides its text: {0}.".format("; ".join(signs))))


# --------------------------------------------------------------------------
def _ev(key, value, severity, weight, technique, description, direction=Direction.SUPPORTING):
    return evidence("script", key, value, description=description, confidence=0.85,
                    weight=0.0 if direction == Direction.NEUTRAL else weight, direction=direction,
                    severity=severity if direction == Direction.SUPPORTING else "informational",
                    attack_technique=technique, source_tool="script",
                    implementation=ToolImplementation.LIBRARY)


def _ticks(text: str) -> int:
    return sum(len(_TICK.findall(m.group(0))) for m in _TICKED_WORD.finditer(text))


def _lines(text: str, note: str) -> list:
    return [ExtractedString(value=line.strip()[:2000], offset=0, encoding="utf-8", note=note)
            for line in text.splitlines()[:4000] if len(line.strip()) >= 4]


def _entropy(text: str) -> float:
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values()) if text else 0.0


def decode_text(data: bytes) -> str:
    """Script bytes as text: UTF-8 and UTF-16 with or without a mark, else Latin-1."""
    if data[:3] == b"\xef\xbb\xbf":
        return data[3:].decode("utf-8", "replace")
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if len(data) >= 8 and data[1:8:2].count(0) >= 3:
        return data.decode("utf-16-le", "replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def strip_comments(text: str, language: str) -> str:
    """Comments describe behaviour without having it. Only whole-line and
    block comments go: cutting at a mid-line marker could hide code."""
    if language == "powershell":
        text = re.sub(r"<#.*?#>", "", text, flags=re.S)
        return re.sub(r"^\s*#.*$", "", text, flags=re.M)
    if language == "javascript":
        text = re.sub(r"^\s*/\*.*?\*/", "", text, flags=re.S | re.M)
        return re.sub(r"^\s*//.*$", "", text, flags=re.M)
    if language == "vbscript":
        return re.sub(r"^\s*(?:'|REM\b).*$", "", text, flags=re.M | re.I)
    if language == "batch":
        return re.sub(r"^\s*@?(?:REM\b|::).*$", "", text, flags=re.M | re.I)
    if language == "python":
        return re.sub(r"^\s*#.*$", "", text, flags=re.M)
    return re.sub(r"<!--.*?-->", "", text, flags=re.S)


def _download_and_run(text: str) -> bool:
    return bool(re.search(
        r"(?:\biex\b|Invoke-Expression)[\s\S]{0,400}?(?:\.Download(?:String|Data)|Invoke-WebRequest|\biwr\b|\birm\b|Invoke-RestMethod)|"
        r"(?:\.Download(?:String|Data)|Invoke-WebRequest|\biwr\b|\birm\b|Invoke-RestMethod)[\s\S]{0,400}?\|\s*(?:iex\b|Invoke-Expression)|"
        r"(?:\.DownloadFile|URLDownloadToFile|SaveToFile|-urlcache|/transfer|-OutFile|Start-BitsTransfer)[\s\S]{0,1200}?"
        r"(?:Start-Process|\.Run\b|\.Exec\b|ShellExecute|cmd(?:\.exe)?\s+/c|\bstart\s+[\"\w%]|&\s*[\"'$])", text, _I))


# ---- decoding -------------------------------------------------------------
def decode_layers(body: str, language: str) -> tuple:
    """``([(method, depth, text)], [(program bytes, depth)])``."""
    layers, payloads, seen = [], [], {hash(body)}
    queue = [(body, 0)]
    while queue and len(layers) < MAX_LAYERS:
        text, depth = queue.pop(0)
        if depth >= MAX_DEPTH:
            continue
        for method, decoded in _one_layer(text, language, payloads, depth):
            mark = hash(decoded)
            if mark in seen or len(decoded.strip()) < 6 or len(layers) >= MAX_LAYERS:
                continue
            seen.add(mark)
            layers.append((method, depth + 1, decoded[:MAX_TEXT]))
            queue.append((decoded[:MAX_TEXT], depth + 1))
    return layers, payloads


def _one_layer(text: str, language: str, payloads: list, depth: int):
    for match in list(_ENCODED_ARG.finditer(text))[:8] + list(_B64.finditer(text))[:24]:
        token = match.group(1) if match.re is _ENCODED_ARG else match.group(0)
        kind, value = _base64(token)
        if kind == "program":
            if value not in [p for p, _ in payloads]:
                payloads.append((value, depth + 1))
        elif kind == "text":
            yield "base64", value
    plain = _join_strings(text, language)
    if plain != text:
        yield "string concatenation", plain
    if language == "powershell" or "powershell" in text.lower():
        ticks = re.sub(r"`(?=[A-Za-z])(?![0abefnrtuv])|(?<=[A-Za-z])`(?=[a-zA-Z])", "", text)
        if ticks != text and _ticks(text) >= 2:
            yield "backtick escapes", ticks
    if language == "batch":
        bare = re.sub(r"\^(?=[^\n\r])", "", text)
        if bare != text:
            yield "caret escapes", bare
    for method, value in _literals(text):
        yield method, value


def _base64(token: str) -> tuple:
    try:
        raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None, None
    for wbits in (31, -15) if raw[:2] == b"\x1f\x8b" else (-15,) if len(raw) > 48 else ():
        try:
            raw = zlib.decompressobj(wbits).decompress(raw, MAX_TEXT)
            break
        except zlib.error:
            continue
    if raw[:2] == b"MZ" and len(raw) > 256 and b"PE\0\0" in raw[:4096]:
        return "program", raw
    for text in (_as_utf16(raw), _as_utf8(raw)):
        if text and _looks_like_code(text):
            return "text", text
    return None, None


def _as_utf16(raw: bytes):
    if len(raw) >= 8 and raw[1::2].count(0) > len(raw) * 0.35:
        return raw.decode("utf-16-le", "replace")
    return None


def _as_utf8(raw: bytes):
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _looks_like_code(text: str) -> bool:
    if len(text) < 8:
        return False
    printable = sum(32 <= ord(c) < 127 or c in "\r\n\t" for c in text)
    return printable / len(text) > 0.95 and bool(re.search(r"[A-Za-z]{3}", text)) and \
        bool(re.search(r"[ ().$=:;/\\]", text))


def _join_strings(text: str, language: str) -> str:
    """'ab' + 'cd' -> 'abcd' in one linear pass; VBScript joins with &."""
    operator = r"[+&]" if language in ("vbscript", "hta", "wsf") else r"\+"
    if language != "vbscript":
        text = re.sub(r"(?<!\\)'[ \t]{0,8}" + operator + r"[ \t]{0,8}'", "", text)
    return re.sub(r'(?<!\\)"[ \t]{0,8}' + operator + r'[ \t]{0,8}"', "", text)


def _numbers(text: str) -> str | None:
    try:
        values = [int(n, 0) for n in re.findall(r"0x[0-9A-Fa-f]+|\d+", text)]
    except ValueError:
        return None
    if len(values) < 6 or any(v > 0x10FFFF for v in values):
        return None
    out = "".join(chr(v) for v in values)
    return out if _looks_like_code(out) else None


def _literals(text: str):
    for m in list(re.finditer(r"fromCharCode(?:\.apply\([^,]*,\s*\[)?\s*\(?([0-9xA-Fa-f,\s]{12,})", text))[:8]:
        value = _numbers(m.group(1))
        if value:
            yield "character codes", value
    for m in list(re.finditer(r"[(\[=@]\s*((?:(?:0x[0-9A-Fa-f]{1,4}|\d{1,5})\s*,\s*){7,}(?:0x[0-9A-Fa-f]{1,4}|\d{1,5}))", text))[:8]:
        value = _numbers(m.group(1))
        if value:
            yield "character codes", value
    chain = list(re.finditer(r"(?:(?:ChrW?|\[char\])\s*\(?\s*(?:0x|&H)?[0-9A-Fa-f]{1,5}\s*\)?\s*[&+]?\s*){4,}", text, _I))[:12]
    for m in chain:
        codes = re.findall(r"(?:ChrW?|\[char\])\s*\(?\s*((?:0x|&H)?[0-9A-Fa-f]{1,5})", m.group(0), _I)
        try:
            value = "".join(chr(int(c[2:], 16) if c[:2].lower() in ("0x", "&h") else int(c)) for c in codes)
        except (ValueError, OverflowError):
            continue
        if len(value) >= 4 and value.isprintable():
            yield "character codes", text[:m.start()][-400:] + '"' + value + '"' + text[m.end():][:400]
    for m in list(re.finditer(r"StrReverse\s*\(\s*\"([^\"\n]{6,})\"", text, _I))[:8]:
        yield "reversed string", m.group(1)[::-1]
    for m in list(re.finditer(r"['\"]([^'\"\n]{8,})['\"]\s*\[\s*-1\s*\.\.\s*-", text))[:8]:
        yield "reversed string", m.group(1)[::-1]
    for m in list(re.finditer(r"\(?\s*(['\"])((?:\{\d+\})+)\1\s*-f\s*((?:['\"][^'\"\n]*['\"]\s*,?\s*)+)", text, _I))[:40]:
        parts = re.findall(r"['\"]([^'\"\n]*)['\"]", m.group(3))
        try:
            value = "".join(parts[int(n)] for n in re.findall(r"\{(\d+)\}", m.group(2)))
        except IndexError:
            continue
        yield "format operator", text[:m.start()][-300:] + value + text[m.end():][:300]
    # Escapes hide text when they spell out words one character at a time;
    # a few of them, or a Unicode range in a regular expression, do not.
    for method, pattern, decode in _ESCAPES:
        hidden = [m for m in list(pattern.finditer(text))[:200] if _is_words(decode(m.group(0)))]
        if hidden:
            yield method, pattern.sub(lambda m: decode(m.group(0)), text)


def _is_words(text: str) -> bool:
    printable = sum(32 <= ord(c) < 127 or c in "\r\n\t" for c in text)
    return printable / len(text) > 0.95 and bool(re.search(r"[A-Za-z]{3}", text)) if text else False


def _percent(run: str) -> str:
    return unquote(re.sub(r"%u([0-9A-Fa-f]{4})", lambda m: chr(int(m.group(1), 16)), run), errors="replace")


def _backslash(run: str) -> str:
    return re.sub(r"\\x([0-9A-Fa-f]{2})|\\u([0-9A-Fa-f]{4})",
                  lambda m: chr(int(m.group(1) or m.group(2), 16)), run)


_ESCAPES = (("percent escapes", re.compile(r"(?:%[0-9A-Fa-f]{2}|%u[0-9A-Fa-f]{4}){8,}"), _percent),
            ("hex escapes", re.compile(r"(?:\\x[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4}){6,}"), _backslash))


register(ScriptTool())
