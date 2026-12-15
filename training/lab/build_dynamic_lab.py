"""Build the dynamic-analysis test programs inside the analysis VM.

    .venv/bin/python training/lab/build_dynamic_lab.py

Compiles ``tests/dynamic_lab/*.cs`` with the C# compiler that ships with
Windows (.NET Framework 4, ``csc.exe``) inside the isolated VM, copies the
executables out to ``data/dynamic_lab/`` and reverts the VM to its clean
snapshot. Nothing is downloaded and nothing is compiled or run on Ubuntu.

Outputs (all harmless; see the source comments):
  ms_ransim_full.exe          ransomware simulator, whole-file encryption
  ms_ransim_intermittent.exe  every other 16-byte block (LockFile style)
  ms_ransim_headonly.exe      first 4 KB only (BlackCat "head only")
  ms_ransim_class_a.exe       overwrites in place, then renames
  ms_ransim_class_b.exe       moves, encrypts, moves back
  ms_ransim_slow.exe          one file every 1.5 s
  ms_ransim_custom.exe        home-made cipher, no crypto library
  ms_ransim_chain.exe         worker child, printed recovery commands, Run key, wallpaper, AI lookup
  ms_benign_backup.exe        benign control: backup, zip, edits, renames
  ms_benign_office.exe        saves every document twice, the way Word does
  ms_benign_archive.exe       packs each file into .gz and deletes the original
  ms_benign_bulkcopy.exe      copies 1,000 files at full speed
  ms_llm_openai.exe           asks the stand-in OpenAI, runs the (harmless) reply
  ms_llm_ip.exe               the same through a fixed address, like PromptLock
  ms_llm_ollama.exe           asks a local Ollama, saves the reply
  ms_benign_chat.exe          benign control: asks a question, prints the answer
  ms_task_new.exe             registers a new scheduled task (its command only echoes)
  ms_task_command.exe         changes the command of a task that already existed
  ms_task_date.exe            changes only that task's date, as Windows does itself

The VM settings (``MALSIGHT_VMX_PATH``, guest login) come from ``.env``.
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from malsight.config import settings  # noqa: E402
from malsight.dynamic.vmware import Vmrun  # noqa: E402

CSC = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
BUILD = r"C:\malsight\build"
SOURCES = ROOT / "tests" / "dynamic_lab"
OUT = ROOT / "data" / "dynamic_lab"

_ZIP = ["/r:System.IO.Compression.dll", "/r:System.IO.Compression.FileSystem.dll"]
TARGETS = (
    ("ms_ransim_full.exe", "ms_ransim.cs", ["/define:MODE_FULL"]),
    ("ms_ransim_intermittent.exe", "ms_ransim.cs", ["/define:MODE_INTERMITTENT"]),
    ("ms_ransim_headonly.exe", "ms_ransim.cs", ["/define:MODE_HEADONLY"]),
    ("ms_ransim_class_a.exe", "ms_ransim.cs", ["/define:MODE_CLASS_A"]),
    ("ms_ransim_class_b.exe", "ms_ransim.cs", ["/define:MODE_CLASS_B"]),
    ("ms_ransim_slow.exe", "ms_ransim.cs", ["/define:MODE_SLOW"]),
    ("ms_ransim_custom.exe", "ms_ransim.cs", ["/define:MODE_CUSTOM"]),
    ("ms_ransim_chain.exe", "ms_ransim.cs", ["/define:MODE_CHAIN"]),
    ("ms_benign_backup.exe", "ms_benign_backup.cs", _ZIP),
    ("ms_benign_office.exe", "ms_benign_office.cs", _ZIP),
    ("ms_benign_archive.exe", "ms_benign_archive.cs", _ZIP),
    ("ms_benign_bulkcopy.exe", "ms_benign_bulkcopy.cs", _ZIP),
    ("ms_llm_openai.exe", "ms_llm.cs", ["/define:MODE_OPENAI"]),
    ("ms_llm_ip.exe", "ms_llm.cs", ["/define:MODE_IP"]),
    ("ms_llm_ollama.exe", "ms_llm.cs", ["/define:MODE_OLLAMA"]),
    ("ms_benign_chat.exe", "ms_llm.cs", ["/define:MODE_CHAT"]),
    ("ms_task_new.exe", "ms_task.cs", ["/define:MODE_NEW"]),
    ("ms_task_command.exe", "ms_task.cs", ["/define:MODE_COMMAND"]),
    ("ms_task_date.exe", "ms_task.cs", ["/define:MODE_DATE"]),
)


def main() -> int:
    vm = Vmrun(settings.VMWARE_VMX_PATH, settings.VMWARE_GUEST_USER,
               settings.VMWARE_GUEST_PASSWORD)
    OUT.mkdir(parents=True, exist_ok=True)
    print("reverting to", settings.VMWARE_SNAPSHOT, "and starting the VM ...")
    vm.stop()
    vm.revert(settings.VMWARE_SNAPSHOT)
    vm.start()
    vm.wait_for_tools()
    try:
        vm.mkdir(r"C:\malsight")
        vm.mkdir(BUILD)
        for source in sorted({t[1] for t in TARGETS}):
            vm.copy_in(str(SOURCES / source), "{0}\\{1}".format(BUILD, source))
        for exe, source, flags in TARGETS:
            guest_exe = "{0}\\{1}".format(BUILD, exe)
            result = vm.run(CSC, "/nologo", "/optimize", "/target:exe", *flags,
                            "/out:" + guest_exe, "{0}\\{1}".format(BUILD, source), timeout=180)
            if result.returncode != 0:
                print("FAILED to compile", exe, result.stdout[-500:])
                return 1
            vm.copy_out(guest_exe, str(OUT / exe))
            digest = hashlib.sha256((OUT / exe).read_bytes()).hexdigest()
            print("built {0:28s} {1:7d} bytes  sha256 {2}".format(
                exe, (OUT / exe).stat().st_size, digest[:16]))
    finally:
        print("reverting the VM ...")
        vm.stop()
        vm.revert(settings.VMWARE_SNAPSHOT)
    print("done: executables in", OUT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
