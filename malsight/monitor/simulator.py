"""
MalSight :: harmless ransomware simulator and benign workloads.

Everything here works **only inside a lab folder created by**
:func:`create_lab` - a folder carrying the ``.malsight-lab`` marker. Pointed
at any other folder, every function refuses. Nothing is executed, nothing
spreads, nothing leaves the folder, and every change can be undone:

* :func:`ransim` behaves like ransomware *on disk*: it encrypts the lab's
  documents (AES-256-CTR, with the keys kept in the lab so
  :func:`restore` can decrypt them), renames them to one new extension,
  drops a ransom note in every folder and, optionally, writes a script
  containing shadow-copy deletion commands (T1490) that is **never run**, and
  copies an inert test executable (``samples/ransomware_sim.exe``) into the
  lab so the hand-off to the agent can be shown.
* The benign workloads are what a normal user or program does that *looks*
  like ransomware - archiving, compressing in place, re-saving Office files,
  importing photos, renaming and deleting many files, installing software,
  backups. They measure false alarms.

These are the "harmless ransomware simulator" and "benign workload" of the
evaluation; no live malware is needed to measure detection.
"""
from __future__ import annotations

import gzip
import io
import json
import os
import random
import shutil
import time
import zipfile
import zlib
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MARKER = ".malsight-lab"
STATE = MARKER + "/ransim.json"
NOTE_NAME = "README_RESTORE_FILES.txt"
NOTE_TEXT = (
    "*** MALSIGHT RANSOMWARE SIMULATION - THIS IS A TEST ***\n\n"
    "Your lab files were encrypted by MalSight's harmless simulator.\n"
    "Nothing left this folder and nothing was executed.\n"
    "Undo it with:  python main.py ransim --restore {lab}\n")
INHIBIT_SCRIPT = (
    "@echo off\r\n"
    "rem MalSight simulation: this file is written, NEVER executed.\r\n"
    "vssadmin delete shadows /all /quiet\r\n"
    "wmic shadowcopy delete\r\n"
    "bcdedit /set {default} recoveryenabled no\r\n"
    "wbadmin delete catalog -quiet\r\n")
REPO = Path(__file__).resolve().parents[2]
INERT_SAMPLE = REPO / "samples" / "ransomware_sim.exe"

_WORDS = ("invoice quarterly revenue client meeting agenda budget forecast contract "
          "project milestone delivery report analysis summary policy review audit "
          "account payment schedule supplier order shipment training plan risk "
          "security update minutes action owner deadline approval draft final").split()
FOLDERS = ("Documents", "Finance", "Projects", "Photos", "HR")


class LabError(Exception):
    """The folder is not a MalSight lab, or the requested action is unsafe."""


# --------------------------------------------------------------------------
# The lab
# --------------------------------------------------------------------------
def _text(rng: random.Random, words: int) -> str:
    lines, line = [], []
    for _ in range(words):
        line.append(rng.choice(_WORDS))
        if len(line) >= rng.randint(8, 14):
            lines.append(" ".join(line).capitalize() + ".")
            line = []
    return "\n".join(lines + [" ".join(line)])


def _pdf(rng: random.Random) -> bytes:
    body = _text(rng, rng.randint(400, 1500)).encode()
    stream = zlib.compress(body)
    return (b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
            b"4 0 obj\n<< /Length " + str(len(stream)).encode() + b" /Filter /FlateDecode >>\n"
            b"stream\n" + stream + b"\nendstream\nendobj\n" + body[:2000] + b"\n%%EOF\n")


def _ooxml(rng: random.Random, kind: str) -> bytes:
    buffer = io.BytesIO()
    part = "word/document.xml" if kind == "docx" else "xl/worksheets/sheet1.xml"
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types/>')
        zf.writestr(part, "<?xml version=\"1.0\"?><body>{0}</body>".format(
            _text(rng, rng.randint(300, 1200))))
        zf.writestr("docProps/core.xml", "<cp><creator>lab</creator></cp>")
    return buffer.getvalue()


def _jpeg(rng: random.Random) -> bytes:
    # Real JPEG payloads are compressed, i.e. near-random: exactly the case
    # that makes entropy-only detectors raise false alarms.
    return (b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
            + rng.randbytes(rng.randint(20_000, 90_000)) + b"\xff\xd9")


def _csv(rng: random.Random) -> bytes:
    rows = ["date,account,amount,owner"]
    for i in range(rng.randint(100, 600)):
        rows.append("2026-{0:02d}-{1:02d},{2},{3:.2f},{4}".format(
            rng.randint(1, 12), rng.randint(1, 28), rng.randint(1000, 9999),
            rng.uniform(10, 9000), rng.choice(_WORDS)))
    return "\n".join(rows).encode()


_MAKERS = (("pdf", _pdf), ("docx", lambda r: _ooxml(r, "docx")),
           ("xlsx", lambda r: _ooxml(r, "xlsx")), ("txt", lambda r: _text(r, 600).encode()),
           ("csv", _csv), ("jpg", _jpeg))


def create_lab(path: Path, *, files: int = 120, seed: int = 7) -> dict:
    """Create (or refill) a lab folder with realistic dummy documents."""
    lab = Path(path).expanduser().resolve()
    if lab.exists() and any(lab.iterdir()) and not (lab / MARKER).exists():
        raise LabError("{0} exists and is not a MalSight lab; choose an empty folder".format(lab))
    if lab == Path.home() or len(lab.parts) < 3:
        raise LabError("Refusing to use {0} as a lab".format(lab))
    (lab / MARKER).mkdir(parents=True, exist_ok=True)
    (lab / MARKER / "README").write_text(
        "This folder is a MalSight test lab. The ransomware simulator and the benign "
        "workloads only ever act inside folders carrying this marker.\n")
    rng = random.Random(seed)
    made = 0
    for i in range(files):
        folder = lab / FOLDERS[i % len(FOLDERS)]
        if FOLDERS[i % len(FOLDERS)] == "Photos":
            ext, maker = "jpg", _jpeg
        else:
            ext, maker = rng.choice(_MAKERS[:5])
        name = "{0}_{1}_{2:03d}.{3}".format(rng.choice(_WORDS), rng.choice(_WORDS), i, ext)
        folder.mkdir(exist_ok=True)
        (folder / name).write_bytes(maker(rng))
        made += 1
    return {"lab": str(lab), "files": made, "folders": list(FOLDERS)}


def require_lab(path: Path) -> Path:
    lab = Path(path).expanduser().resolve()
    if not (lab / MARKER).is_dir():
        raise LabError("{0} is not a MalSight lab (no {1} marker). Create one with "
                       "'python main.py monitor-lab {0}'.".format(lab, MARKER))
    return lab


def lab_files(lab: Path, *, skip_decoys: bool = False) -> list[Path]:
    from malsight.monitor.sensor import DECOY_NAMES

    out = []
    for path in sorted(lab.rglob("*")):
        if not path.is_file() or MARKER in path.parts or path.name == NOTE_NAME:
            continue
        if skip_decoys and path.name in DECOY_NAMES:
            continue
        out.append(path)
    return out


def _pace(rate: float, started: float, done: int) -> None:
    if rate > 0:
        delay = started + done / rate - time.monotonic()
        if delay > 0:
            time.sleep(delay)


# --------------------------------------------------------------------------
# The simulator
# --------------------------------------------------------------------------
def _ctr(key: bytes, nonce: bytes, data: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def _transform(key: bytes, nonce: bytes, data: bytes, mode: str) -> bytes:
    """Encrypt (or, being a stream cipher, decrypt) according to ``mode``."""
    if mode == "full":
        return _ctr(key, nonce, data)
    if mode == "partial":
        return _ctr(key, nonce, data[:4096]) + data[4096:]
    # "intermittent": every other 16-byte block, as LockFile does.
    stream = _ctr(key, nonce, bytes(len(data)))
    return bytes((b ^ k) if (i // 16) % 2 == 0 else b
                 for i, (b, k) in enumerate(zip(data, stream)))


def ransim(path: Path, *, rate: float = 20.0, mode: str = "full", extension: str = ".locked",
           notes: bool = True, inhibit: bool = False, payload: bool = False,
           skip_decoys: bool = False, limit: int = 0, log=print) -> dict:
    """Encrypt the lab's files the way ransomware does. Reversible with :func:`restore`.

    mode "full" encrypts whole files; "partial" only the first 4 KB
    (intermittent encryption, as LockBit / BlackCat do to be fast);
    "intermittent" every other 16-byte block (LockFile), which keeps a text
    file's entropy below the usual "random" threshold.
    ``skip_decoys`` makes the simulator avoid the decoy files - smarter
    ransomware - to measure detection without them.
    """
    lab = require_lab(path)
    state_file = lab / STATE
    if state_file.exists():
        raise LabError("The lab is already encrypted; run --restore first")
    if mode not in ("full", "partial", "intermittent"):
        raise LabError("mode must be full, partial or intermittent")
    key = os.urandom(32)
    manifest = {"key": key.hex(), "mode": mode, "files": [], "notes": [], "dropped": []}
    started_wall, started = time.time(), time.monotonic()
    targets = [p for p in lab_files(lab, skip_decoys=skip_decoys)
               if (not extension or p.suffix != extension) and p.stat().st_size > 0]
    if limit:
        targets = targets[:limit]
    if payload and INERT_SAMPLE.is_file():
        drop = lab / "Documents" / "svc_update.exe"
        drop.parent.mkdir(exist_ok=True)
        shutil.copyfile(INERT_SAMPLE, drop)
        manifest["dropped"].append(str(drop))
        log("[ransim] dropped inert test executable {0}".format(drop))
    if inhibit:
        script = lab / "Documents" / "cleanup.bat"
        script.parent.mkdir(exist_ok=True)
        script.write_text(INHIBIT_SCRIPT)
        manifest["dropped"].append(str(script))
        log("[ransim] wrote (never ran) {0} with shadow-copy deletion commands".format(script))
    noted = set()
    # Save the key before touching anything, so an interrupted run can be undone.
    state_file.write_text(json.dumps(manifest))
    for done, target in enumerate(targets):
        _pace(rate, started, done)
        nonce = os.urandom(16)
        data = _transform(key, nonce, target.read_bytes(), mode)
        target.write_bytes(data)
        locked = target.with_name(target.name + extension) if extension else target
        if locked != target:
            target.rename(locked)
        manifest["files"].append([str(locked), str(target), nonce.hex()])
        if notes and target.parent not in noted:
            note = target.parent / NOTE_NAME
            note.write_text(NOTE_TEXT.format(lab=lab))
            noted.add(target.parent)
            manifest["notes"].append(str(note))
        if done % 10 == 9:
            state_file.write_text(json.dumps(manifest))
    state_file.write_text(json.dumps(manifest))
    elapsed = time.time() - started_wall
    log("[ransim] encrypted {0} file(s) ({1}) in {2:.1f} s, {3} note(s)".format(
        len(manifest["files"]), mode, elapsed, len(manifest["notes"])))
    return {"lab": str(lab), "encrypted": len(manifest["files"]), "mode": mode,
            "seconds": round(elapsed, 2), "started": started_wall,
            "notes": len(manifest["notes"]), "dropped": manifest["dropped"]}


def restore(path: Path, *, log=print) -> dict:
    """Undo :func:`ransim`: decrypt, rename back, remove notes and dropped files."""
    lab = require_lab(path)
    state_file = lab / STATE
    if not state_file.exists():
        return {"restored": 0}
    manifest = json.loads(state_file.read_text())
    key = bytes.fromhex(manifest["key"])
    restored = 0
    for locked, original, nonce in manifest["files"]:
        locked_path, original_path = Path(locked), Path(original)
        if not locked_path.exists() or lab not in locked_path.resolve().parents:
            continue
        data = _transform(key, bytes.fromhex(nonce), locked_path.read_bytes(),
                          manifest["mode"])
        if locked_path != original_path:
            locked_path.unlink()
        original_path.write_bytes(data)
        restored += 1
    for extra in manifest["notes"] + manifest["dropped"]:
        extra_path = Path(extra)
        if extra_path.exists() and lab in extra_path.resolve().parents:
            extra_path.unlink()
    state_file.unlink()
    log("[ransim] restored {0} file(s)".format(restored))
    return {"restored": restored}


# --------------------------------------------------------------------------
# Benign workloads (false-alarm measurement)
# --------------------------------------------------------------------------
def _documents(lab: Path, suffixes: tuple) -> list[Path]:
    return [p for p in lab_files(lab, skip_decoys=True) if p.suffix.lower() in suffixes]


def wl_zip_archive(lab: Path, rate: float) -> int:
    """Archive every document into one ZIP (like 'Send to > Compressed folder')."""
    out = lab / "Projects" / "archive_{0}.zip".format(int(time.time()))
    files = _documents(lab, (".pdf", ".docx", ".xlsx", ".txt", ".csv"))
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in files:
            zf.write(path, path.relative_to(lab).as_posix())
    return len(files)


def wl_gzip_in_place(lab: Path, rate: float) -> int:
    """Compress text files in place: original deleted, '.gz' appears - the
    benign activity closest to ransomware (log rotation does exactly this)."""
    started, files = time.monotonic(), _documents(lab, (".txt", ".csv"))
    for done, path in enumerate(files):
        _pace(rate, started, done)
        with open(path, "rb") as src, gzip.open(str(path) + ".gz", "wb") as dst:
            shutil.copyfileobj(src, dst)
        path.unlink()
    return len(files)


def wl_gunzip(lab: Path, rate: float) -> int:
    files = [p for p in lab_files(lab, skip_decoys=True) if p.suffix == ".gz"]
    for path in files:
        with gzip.open(path, "rb") as src, open(path.with_suffix(""), "wb") as dst:
            shutil.copyfileobj(src, dst)
        path.unlink()
    return len(files)


def wl_office_save(lab: Path, rate: float) -> int:
    """Open and save every Office document (each save rewrites the whole ZIP)."""
    rng = random.Random(3)
    started, files = time.monotonic(), _documents(lab, (".docx", ".xlsx"))
    for done, path in enumerate(files):
        _pace(rate, started, done)
        path.write_bytes(_ooxml(rng, path.suffix[1:]))
    return len(files)


def wl_photo_import(lab: Path, rate: float) -> int:
    """Import 60 camera photos (new, near-random files with a JPEG header)."""
    rng = random.Random(int(time.time()))
    folder = lab / "Photos" / "Import"
    folder.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    for done in range(60):
        _pace(rate, started, done)
        (folder / "IMG_{0:04d}.jpg".format(4000 + done)).write_bytes(_jpeg(rng))
    return 60


def wl_bulk_rename(lab: Path, rate: float) -> int:
    """Rename every photo to a date prefix (a photo manager's 'rename all')."""
    started, files = time.monotonic(), _documents(lab, (".jpg",))
    for done, path in enumerate(files):
        _pace(rate, started, done)
        path.rename(path.with_name("2026-12-08_" + path.name))
    return len(files)


def wl_bulk_delete(lab: Path, rate: float) -> int:
    """Delete every file in the HR folder (a user clearing out old records)."""
    files = [p for p in lab_files(lab, skip_decoys=True) if p.parent == lab / "HR"]
    started = time.monotonic()
    for done, path in enumerate(files):
        _pace(rate, started, done)
        path.unlink()
    return len(files)


def wl_backup(lab: Path, rate: float) -> int:
    """Copy all documents to a Backup folder (mass creation)."""
    files = _documents(lab, (".pdf", ".docx", ".xlsx", ".txt", ".csv"))
    target = lab / "Backup_{0}".format(int(time.time()))
    for path in files:
        dest = target / path.relative_to(lab)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, dest)
    return len(files)


def wl_install(lab: Path, rate: float) -> int:
    """Unpack a software package: many new files, compressed resources, a
    program and a setup script (both inert)."""
    rng = random.Random(11)
    root = lab / "Projects" / "app-2.4.1"
    for i in range(40):
        sub = root / ("lib" if i % 2 else "share")
        sub.mkdir(parents=True, exist_ok=True)
        if i % 3 == 0:
            (sub / "res_{0:02d}.dat.gz".format(i)).write_bytes(gzip.compress(rng.randbytes(8000)))
        else:
            (sub / "module_{0:02d}.txt".format(i)).write_text(_text(rng, 200))
    (root / "setup.sh").write_text("#!/bin/sh\necho 'installing app 2.4.1'\n")
    if INERT_SAMPLE.is_file():
        shutil.copyfile(INERT_SAMPLE.with_name("benign_tool.exe"), root / "app.exe")
    return 42


def wl_cleanup(lab: Path, rate: float) -> int:
    """Remove what the other workloads created, so the next run starts clean."""
    removed = 0
    for pattern in ("Backup_*", "Projects/app-2.4.1", "Photos/Import"):
        for path in lab.glob(pattern):
            shutil.rmtree(path, ignore_errors=True)
            removed += 1
    for path in lab.glob("Projects/archive_*.zip"):
        path.unlink()
        removed += 1
    for path in sorted(lab.rglob("2026-12-08_*")):
        path.rename(path.with_name(path.name[len("2026-12-08_"):]))
    wl_gunzip(lab, 0)
    return removed


WORKLOADS = {
    "zip": wl_zip_archive,
    "gzip": wl_gzip_in_place,
    "office": wl_office_save,
    "photos": wl_photo_import,
    "rename": wl_bulk_rename,
    "delete": wl_bulk_delete,
    "backup": wl_backup,
    "install": wl_install,
}


def benign(path: Path, workload: str, *, rate: float = 50.0, log=print) -> dict:
    lab = require_lab(path)
    if workload == "cleanup":
        count = wl_cleanup(lab, rate)
    elif workload in WORKLOADS:
        count = WORKLOADS[workload](lab, rate)
    else:
        raise LabError("Unknown workload {0!r}; choose from {1}".format(
            workload, ", ".join(list(WORKLOADS) + ["cleanup"])))
    log("[benign] {0}: {1} file(s)".format(workload, count))
    return {"workload": workload, "files": count}
