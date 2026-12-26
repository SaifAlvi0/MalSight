"""Windows command lines: normalising them, and the backup-destroying ones.

One place for these patterns, because three engines read command lines (the
folder monitor, the behaviour engine and the Sysmon parser) and a form missed
by one was missed by all. A command is normalised before it is matched:
quotes and carets removed (``"C:\\Windows\\System32\\vssadmin.exe" delete``,
``vss^admin``), spaces collapsed, and a PowerShell ``-EncodedCommand`` decoded.
"""
from __future__ import annotations

import base64
import binascii
import re

_ENCODED = re.compile(r"\s[-/]e(?:nc?|ncodedcommand|c)?\s+([A-Za-z0-9+/=]{16,})", re.I)

# (pattern, what it does). T1490, Inhibit System Recovery.
SHADOW_COPIES = (
    (re.compile(r"\bvssadmin(\.exe)?\s+(delete\s+shadows|resize\s+shadowstorage)", re.I),
     "vssadmin deletes or shrinks shadow copies"),
    (re.compile(r"\bwmic(\.exe)?\s[^|&\n]{0,200}?\bshadowcopy\b[^|&\n]{0,200}?\bdelete\b", re.I),
     "wmic deletes shadow copies"),
    (re.compile(r"Win32_ShadowCopy.{0,80}(Delete|Remove)", re.I | re.S),
     "WMI/PowerShell deletes shadow copies"),
    (re.compile(r"\bdiskshadow(\.exe)?\s+([/-]s\b|[^|&\n]{0,100}\bdelete\s+shadows)", re.I),
     "diskshadow runs a script or deletes shadow copies"),
    (re.compile(r"\bwbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup|backup)", re.I),
     "wbadmin deletes the backup catalog"),
)
RECOVERY_OPTIONS = (
    (re.compile(r"\bbcdedit(\.exe)?\s+[/-]set\s+(\S+\s+)?(recoveryenabled\s+(no|off|0)\b|"
                r"bootstatuspolicy\s+ignoreallfailures)", re.I),
     "bcdedit disables Windows recovery"),
    (re.compile(r"\breagentc(\.exe)?\s+[/-]disable", re.I), "reagentc disables the recovery agent"),
    (re.compile(r"\b(net1?(\.exe)?\s+stop\s+(vss|swprv)\b|"
                r"sc(\.exe)?\s+(stop\s+(vss|swprv)\b|config\s+(vss|swprv)\s+start=\s*disabled)|"
                r"(stop|set)-service\s+(-name\s+)?(vss|swprv)\b(?!.*\b(manual|automatic)\b))", re.I),
     "the Volume Shadow Copy service is stopped or disabled"),
)
RECOVERY_INHIBITION = SHADOW_COPIES + RECOVERY_OPTIONS

# T1070.001, Clear Windows Event Logs.
LOG_CLEARING = (
    (re.compile(r"\bwevtutil(\.exe)?\s+(cl|clear-log)\s", re.I), "wevtutil clears an event log"),
    (re.compile(r"\b(Clear-EventLog|Remove-EventLog)\b", re.I), "PowerShell clears an event log"),
)


def normalise(command: str) -> str:
    """The command as Windows runs it, near enough to match patterns on."""
    text = command or ""
    for blob in _ENCODED.findall(text)[:3]:
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-16-le")
        except (binascii.Error, ValueError):
            continue
        if decoded.isprintable() or "\n" in decoded:
            text += "\n" + decoded
    text = text.replace('"', "").replace("'", "").replace("^", "").replace("`", "")
    return re.sub(r"[ \t]+", " ", text)


def _found(patterns, command: str) -> list[str]:
    text = normalise(command)
    return [why for pattern, why in patterns if pattern.search(text)]


def shadow_copies(command: str) -> list[str]:
    return _found(SHADOW_COPIES, command)


def recovery_options(command: str) -> list[str]:
    return _found(RECOVERY_OPTIONS, command)


def recovery_inhibition(command: str) -> list[str]:
    """Every backup-destroying action in a command line or script text."""
    return _found(RECOVERY_INHIBITION, command)


def log_clearing(command: str) -> list[str]:
    return _found(LOG_CLEARING, command)
