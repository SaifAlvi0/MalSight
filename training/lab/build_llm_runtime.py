"""Pack a portable Windows Python for the AI emulator in the analysis VM.

    .venv/bin/python training/lab/build_llm_runtime.py [--python /mnt/e/Malsight/.python312]

Takes the interpreter files from an unpacked python.org "embeddable" Python 3.12
(read only, nothing is run) and adds the Windows wheels the emulator needs from
PyPI. Writes data/llm_lab/runtime.zip. Needed once per machine.
"""
import argparse
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PACKAGES = ["fastapi==0.115.6", "uvicorn==0.34.0", "colorama"]
SKIP = {"_msi.pyd", "winsound.pyd", "_sqlite3.pyd", "sqlite3.dll"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--python", type=Path, default=Path("/mnt/e/Malsight/.python312"))
    args = ap.parse_args()
    if not (args.python / "python312.zip").is_file():
        sys.exit("No embeddable Python 3.12 in {0}".format(args.python))
    target = ROOT / "data" / "llm_lab" / "runtime.zip"
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["uv", "pip", "install", "--target", tmp, "--python-platform", "windows",
                        "--python-version", "3.12", "--only-binary", ":all:", *PACKAGES], check=True)
        with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as z:
            for path in sorted(args.python.iterdir()):
                if path.suffix.lower() in (".dll", ".pyd", ".exe", ".zip") and path.name.lower() not in SKIP:
                    z.write(path, path.name)
            z.writestr("python312._pth", "python312.zip\n.\nsite\n")
            for path in sorted(Path(tmp).rglob("*")):
                if path.is_file() and "__pycache__" not in path.parts and path.parts[len(Path(tmp).parts)] != "bin":
                    z.write(path, "site/" + path.relative_to(tmp).as_posix())
    print("written {0} ({1:.1f} MB)".format(target, target.stat().st_size / 1e6))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
