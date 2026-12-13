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
  ms_benign_backup.exe        benign control: backup, zip, edits, renames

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

TARGETS = (
    ("ms_ransim_full.exe", "ms_ransim.cs", ["/define:MODE_FULL"]),
    ("ms_ransim_intermittent.exe", "ms_ransim.cs", ["/define:MODE_INTERMITTENT"]),
    ("ms_ransim_headonly.exe", "ms_ransim.cs", ["/define:MODE_HEADONLY"]),
    ("ms_benign_backup.exe", "ms_benign_backup.cs",
     ["/r:System.IO.Compression.dll", "/r:System.IO.Compression.FileSystem.dll"]),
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
