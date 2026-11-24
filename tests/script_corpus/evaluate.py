"""
MalSight :: script acceptance test.

Submits every script of the test set through MalSight's normal path and checks
what was recorded against what each script is known to contain (see build.py).

    python tests/script_corpus/evaluate.py inbox/script-testset.zip
    docker compose run --rm app python tests/script_corpus/evaluate.py /data/inbox/script-testset.zip
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("doc_evaluate", ROOT / "tests" / "doc_corpus" / "evaluate.py")
harness = importlib.util.module_from_spec(_spec)
sys.modules["doc_evaluate"] = harness
_spec.loader.exec_module(harness)

FLAGGED, CLEAN, BAD = harness.FLAGGED, harness.CLEAN, ("malicious",)
ALARMS = ("script.download", "script.download_execute", "script.encoded_command", "script.hidden_window",
          "script.scan_bypass", "script.defence_tamper", "script.persistence", "script.recovery_tamper",
          "script.reflective_load", "script.credential_access", "script.exfiltration", "script.remote_shell",
          "script.mass_encryption", "script.embedded_program", "script.obfuscation")


def _k(*names):
    return ["script." + n for n in names]


def _clean(what):
    return dict(what=what, format="script", verdict=CLEAN, max_score=25, clean=True,
                keys=["script.no_hostile_behaviour"])


URL = [("url", "files.malsight-test.example")]
EXPECTED = {
    "c_backup.ps1": _clean("Backup script"),
    "c_comment_only.ps1": _clean("Names a downloader only in comments"),
    "c_clean.vbs": _clean("Folder check"),
    "c_clean.bat": _clean("Report batch file"),
    "c_minified.js": _clean("Minified library code with RegExp .exec"),
    "c_installer.ps1": dict(what="Plain installer bootstrap (download and run)", format="script",
                            keys=_k("download_execute"), attack=["T1105"], iocs=URL, verdict=("suspicious",)),
    "s_encoded.ps1": dict(what="Hidden PowerShell with an encoded command", format="script",
                          keys=_k("encoded_command", "hidden_window", "download_execute", "obfuscation"),
                          attack=["T1027", "T1105", "T1564.003"], iocs=URL, verdict=BAD),
    "s_ticks.ps1": dict(what="Backtick-split downloader", format="script",
                        keys=_k("download_execute", "obfuscation"), attack=["T1027"], iocs=URL, verdict=BAD),
    "s_format.ps1": dict(what="Format-operator and split-string downloader", format="script",
                         keys=_k("download_execute", "obfuscation"), verdict=BAD),
    "s_nested.ps1": dict(what="Base64 inside base64", format="script",
                         keys=_k("download_execute", "obfuscation"), iocs=URL, verdict=BAD),
    "s_utf16.ps1": dict(what="UTF-16 downloader run in a hidden window", format="script",
                        keys=_k("download_execute", "hidden_window"), iocs=URL, verdict=BAD),
    "s_codes.js": dict(what="JScript built from character codes", format="script",
                       keys=_k("download", "obfuscation"), attack=["T1027"], iocs=URL, verdict=FLAGGED),
    "s_escaped.js": dict(what="JScript eval of percent escapes", format="script",
                         keys=_k("execute", "hidden_window", "obfuscation"), verdict=FLAGGED),
    "s_chr.vbs": dict(what="VBScript URL built with Chr()", format="script",
                      keys=_k("download", "hidden_window", "obfuscation"), iocs=URL, verdict=FLAGGED),
    "s_reversed.vbs": dict(what="VBScript StrReverse", format="script", keys=_k("execute", "obfuscation"),
                           verdict=FLAGGED),
    "s_carets.bat": dict(what="Batch carets around a hidden downloader", format="script",
                         keys=_k("download_execute", "hidden_window", "obfuscation"), verdict=BAD),
    "s_hta.hta": dict(what="HTA starting a hidden downloader", format="script",
                      keys=_k("download_execute", "hidden_window"), verdict=BAD),
    "s_scan_bypass.ps1": dict(what="Antimalware scan interface bypass", format="script",
                              keys=_k("scan_bypass"), attack=["T1562.001"], verdict=BAD),
    "s_tamper.ps1": dict(what="Turns off Defender", format="script", keys=_k("defence_tamper"),
                         attack=["T1562.001"], verdict=FLAGGED),
    "s_recovery.bat": dict(what="Deletes shadow copies and recovery", format="script",
                           keys=_k("recovery_tamper"), attack=["T1490"], verdict=BAD),
    "s_persist.ps1": dict(what="Run key plus a hidden window", format="script",
                          keys=_k("persistence", "hidden_window"), attack=["T1547.001"], verdict=FLAGGED),
    "s_shell.ps1": dict(what="Reverse shell", format="script", keys=_k("remote_shell"), verdict=BAD),
    "s_embedded.ps1": dict(what="Program in base64, loaded into memory", format="script",
                           keys=_k("embedded_program", "reflective_load"), attack=["T1027.009", "T1620"], verdict=BAD),
    "s_exfil.ps1": dict(what="Posts to a chat webhook", format="script", keys=_k("exfiltration"),
                        attack=["T1567"], verdict=FLAGGED),
    "r_binary.ps1": dict(what="Binary noise renamed to .ps1", reject=True),
    "r_pe.js": dict(what="A Windows program renamed to .js", robust=True),
    "r_long.js": dict(what="One 2 MB line", robust=True),
}


def robustness(members: dict) -> dict:
    return {"r_binary.ps1": bytes((i * 131 + 7) % 251 for i in range(6000)),
            "r_pe.js": b"MZ" + b"\0" * 400,
            "r_long.js": b"var a='" + b"ab cd," * 350_000 + b"';"}


if __name__ == "__main__":
    raise SystemExit(harness.main(expected=EXPECTED, robustness=robustness, tool="script", alarms=ALARMS,
                                  title="scripts", prefix="script_acceptance",
                                  description=__doc__.split("\n\n")[1]))
