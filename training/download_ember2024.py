"""Download EMBER2024 feature files from Hugging Face (joyce8/EMBER2024).

The dataset holds JSON feature records, not executables: nothing here is
malware. Each zip is unpacked and deleted straight away to save space, and a
finished part is skipped on a re-run, so the script can be interrupted.

    python training/download_ember2024.py /data/ember2024 Dot_Net Win64 Win32 challenge
"""
from __future__ import annotations

import sys
import time
import zipfile
from pathlib import Path

from huggingface_hub import hf_hub_download

REPO = "joyce8/EMBER2024"


def parts(kind: str) -> list:
    return ["challenge.zip"] if kind == "challenge" else \
        ["{0}_test.zip".format(kind), "{0}_train.zip".format(kind)]


def fetch(target: Path, name: str) -> None:
    done = target / ".done" / name
    if done.exists():
        print("skip", name, "(already unpacked)", flush=True)
        return
    started = time.time()
    path = Path(hf_hub_download(repo_id=REPO, filename=name, repo_type="dataset",
                                local_dir=str(target / ".zips")))
    size = path.stat().st_size
    print("downloaded {0}: {1:.2f} GB in {2:.0f} s".format(name, size / 1e9, time.time() - started), flush=True)
    with zipfile.ZipFile(path) as archive:
        for member in archive.infolist():
            # Feature files only, and never outside the target folder.
            if member.is_dir() or not member.filename.endswith(".jsonl"):
                continue
            out = target / Path(member.filename).name
            with archive.open(member) as src, open(out, "wb") as dst:
                while chunk := src.read(1 << 22):
                    dst.write(chunk)
    path.unlink()
    done.parent.mkdir(parents=True, exist_ok=True)
    done.touch()
    print("unpacked", name, flush=True)


def main() -> None:
    target = Path(sys.argv[1])
    target.mkdir(parents=True, exist_ok=True)
    for kind in sys.argv[2:]:
        for name in parts(kind):
            fetch(target, name)
    print("all done", flush=True)


if __name__ == "__main__":
    main()
