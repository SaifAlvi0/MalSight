"""
MalSight :: file integrity monitoring (FIM) engine.

A *baseline* records, for every file under a watched root, what it should look
like: SHA-256, size, modification time, permissions and owner, Shannon entropy
of its content and its real type from the first bytes (not its extension).
Later observations are compared against it and every difference becomes an
:class:`FimEvent`.

The baseline is signed (HMAC-SHA-256). A baseline that was edited after it was
written - by malware hiding its own changes, for example - fails verification
and is refused instead of being trusted.

Changes to sensitive locations are mapped to MITRE ATT&CK (start-up folders,
scheduled tasks, cron, systemd units, SSH keys, the hosts file, web roots).
Planted *decoy* files are part of the baseline: no legitimate user or program
has a reason to touch them.
"""
from __future__ import annotations

import datetime as dt
import fnmatch
from collections import Counter
import hashlib
import hmac
import json
import math
import os
import stat
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath

BASELINE_VERSION = 1
# Entropy is measured on the first ENTROPY_SAMPLE bytes: enough to tell text,
# documents and encrypted data apart, and bounded for very large files.
ENTROPY_SAMPLE = 1024 * 1024
HEADER_BYTES = 16
# Intermittent ("partial") encryption - LockBit, BlackCat - encrypts only the
# start of each file to be fast, which barely moves whole-file entropy. The
# entropy of the first HEAD_BYTES is recorded separately to catch it.
HEAD_BYTES = 4096
# Files larger than this are recorded by size and mtime only (no hash), so a
# multi-gigabyte disk image does not stall a rescan.
MAX_HASH_BYTES = 256 * 1024 * 1024

# Folders the FIM never descends into: its own state, VCS metadata, and the
# test lab's control folder (the simulator's keys are lab plumbing, not
# evidence).
SKIP_DIRS = frozenset({".git", ".malsight", ".malsight-lab", "__pycache__"})


class BaselineError(Exception):
    """The baseline is missing, unreadable or of an unknown version."""


class BaselineTampered(BaselineError):
    """The baseline's signature does not match its content."""


# --------------------------------------------------------------------------
# Real file type from the first bytes
# --------------------------------------------------------------------------
_MAGIC = (
    (b"%PDF-", "pdf"),
    (b"PK\x03\x04", "zip"),            # also docx / xlsx / pptx / jar / apk
    (b"PK\x05\x06", "zip"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole2"),   # doc / xls / ppt / msi
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"BM", "bmp"),
    (b"RIFF", "riff"),                 # wav / avi / webp
    (b"ID3", "mp3"),
    (b"\x1f\x8b", "gzip"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"BZh", "bzip2"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
    (b"SQLite format 3\x00", "sqlite"),
    (b"MZ", "pe"),
    (b"\x7fELF", "elf"),
    (b"{\\rtf", "rtf"),
)
# Formats whose content is compressed or encrypted by design: high entropy in
# them is normal and is not, on its own, a sign of ransomware.
COMPRESSED_FORMATS = frozenset({"zip", "gzip", "7z", "rar", "xz", "bzip2", "zstd",
                                "png", "jpeg", "gif", "mp3"})
EXECUTABLE_FORMATS = frozenset({"pe", "elf"})
SCRIPT_EXTENSIONS = frozenset({".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js",
                               ".jse", ".wsf", ".hta", ".sh", ".py"})


def real_type(header: bytes) -> str:
    """The file's type from its leading bytes; ``text``, ``empty`` or ``data``
    when no signature matches."""
    if not header:
        return "empty"
    for signature, name in _MAGIC:
        if header.startswith(signature):
            return name
    sample = header[:HEADER_BYTES]
    if all(32 <= b < 127 or b in (9, 10, 13) for b in sample) or sample.startswith(
            (b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")):
        return "text"
    return "data"


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0.0 - 8.0)."""
    if not data:
        return 0.0
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in Counter(data).values())


# --------------------------------------------------------------------------
# One file
# --------------------------------------------------------------------------
@dataclass
class FileRecord:
    path: str                   # relative to the watched root, '/' separated
    size: int
    mtime: float
    mode: int
    uid: int
    gid: int
    sha256: str | None
    entropy: float
    real_type: str
    header: str                 # first bytes, hex
    decoy: bool = False
    head_entropy: float = 0.0   # entropy of the first HEAD_BYTES

    @property
    def extension(self) -> str:
        return PurePosixPath(self.path).suffix.lower()

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "FileRecord":
        return cls(**{k: data[k] for k in cls.__dataclass_fields__ if k in data})


def snapshot(root: Path, path: Path, *, decoy: bool = False) -> FileRecord | None:
    """Fingerprint one file. ``None`` if it vanished or cannot be read."""
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            return None
        digest = hashlib.sha256()
        sample = b""
        with open(path, "rb") as handle:
            if info.st_size <= MAX_HASH_BYTES:
                while True:
                    block = handle.read(1 << 20)
                    if not block:
                        break
                    if len(sample) < ENTROPY_SAMPLE:
                        sample += block[:ENTROPY_SAMPLE - len(sample)]
                    digest.update(block)
                sha = digest.hexdigest()
            else:
                sample = handle.read(ENTROPY_SAMPLE)
                sha = None
    except (FileNotFoundError, PermissionError, IsADirectoryError, OSError):
        return None
    return FileRecord(
        path=path.relative_to(root).as_posix(),
        size=info.st_size,
        mtime=round(info.st_mtime, 6),
        mode=stat.S_IMODE(info.st_mode),
        uid=getattr(info, "st_uid", 0),
        gid=getattr(info, "st_gid", 0),
        sha256=sha,
        entropy=round(entropy(sample), 4),
        real_type=real_type(sample[:HEADER_BYTES]),
        header=sample[:HEADER_BYTES].hex(),
        decoy=decoy,
        head_entropy=round(entropy(sample[:HEAD_BYTES]), 4),
    )


def format_broken(path: Path, kind: str) -> bool:
    """Does a changed file keep its header but no longer end like its format?

    A zip (and every .docx / .xlsx) ends with a central directory and a PDF
    with an ``%%EOF`` marker. Encrypting everything but the first bytes, or
    putting a fake header before ciphertext, destroys both.
    """
    tail = {"zip": (b"PK\x05\x06", 66_000), "pdf": (b"%%EOF", 4096)}.get(kind)
    if tail is None:
        return False
    marker, length = tail
    try:
        with open(path, "rb") as handle:
            size = handle.seek(0, os.SEEK_END)
            handle.seek(max(0, size - length))
            return marker not in handle.read(length)
    except OSError:
        return False


def walk(root: Path):
    """Every regular file under ``root``, skipping MalSight's own folders."""
    for directory, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            yield Path(directory) / name


# --------------------------------------------------------------------------
# ATT&CK mapping of sensitive locations
# --------------------------------------------------------------------------
# (glob on the lower-cased relative or absolute path, technique, name, why)
LOCATION_RULES: tuple[tuple[str, str, str, str], ...] = (
    ("*start menu/programs/startup/*", "T1547.001", "Boot or Logon Autostart: Startup Folder",
     "runs at every log-on"),
    ("*/autostart/*", "T1547.013", "Boot or Logon Autostart: XDG Autostart Entries",
     "runs at every desktop log-on"),
    ("*windows/system32/tasks/*", "T1053.005", "Scheduled Task", "runs on a schedule"),
    ("*/cron*", "T1053.003", "Scheduled Task/Job: Cron", "runs on a schedule"),
    ("*/systemd/system/*", "T1543.002", "Create or Modify System Process: Systemd Service",
     "starts as a service"),
    ("*/drivers/*.sys", "T1543.003", "Create or Modify System Process: Windows Service",
     "a kernel driver"),
    ("*drivers/etc/hosts", "T1565.001", "Data Manipulation: Stored Data Manipulation",
     "redirects name resolution"),
    ("*etc/hosts", "T1565.001", "Data Manipulation: Stored Data Manipulation",
     "redirects name resolution"),
    ("*/.ssh/authorized_keys", "T1098.004", "Account Manipulation: SSH Authorized Keys",
     "grants remote log-in"),
    ("*.bashrc", "T1546.004", "Event Triggered Execution: Unix Shell Configuration",
     "runs in every shell"),
    ("*.profile", "T1546.004", "Event Triggered Execution: Unix Shell Configuration",
     "runs in every shell"),
)
WEB_SHELL_EXTENSIONS = frozenset({".php", ".asp", ".aspx", ".jsp", ".jspx", ".cfm"})


def attack_for(path: str, action: str, *, web_root: bool = False) -> list[dict]:
    """ATT&CK techniques implied by a change at ``path``."""
    lowered = "/" + path.replace("\\", "/").lower()
    hits = []
    for pattern, technique, name, why in LOCATION_RULES:
        if fnmatch.fnmatch(lowered, pattern):
            hits.append({"technique_id": technique, "technique": name, "why": why})
    if web_root and action in ("created", "modified") \
            and PurePosixPath(lowered).suffix in WEB_SHELL_EXTENSIONS:
        hits.append({"technique_id": "T1505.003", "technique": "Server Software Component: Web Shell",
                     "why": "server-side script appeared in a web root"})
    return hits


# --------------------------------------------------------------------------
# Changes
# --------------------------------------------------------------------------
@dataclass
class FimEvent:
    action: str                       # created | modified | deleted | renamed
    path: str
    timestamp: float
    before: FileRecord | None = None
    after: FileRecord | None = None
    old_path: str | None = None       # for renames
    changed: list = field(default_factory=list)
    attack: list = field(default_factory=list)

    @property
    def decoy(self) -> bool:
        return bool((self.before and self.before.decoy) or (self.after and self.after.decoy))

    def to_dict(self) -> dict:
        return {
            "action": self.action, "path": self.path, "timestamp": self.timestamp,
            "old_path": self.old_path, "changed": list(self.changed),
            "attack": list(self.attack), "decoy": self.decoy,
            "before": self.before.to_dict() if self.before else None,
            "after": self.after.to_dict() if self.after else None,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "FimEvent":
        return cls(
            action=data["action"], path=data["path"], timestamp=float(data["timestamp"]),
            old_path=data.get("old_path"), changed=list(data.get("changed") or []),
            attack=list(data.get("attack") or []),
            before=FileRecord.from_dict(data["before"]) if data.get("before") else None,
            after=FileRecord.from_dict(data["after"]) if data.get("after") else None,
        )


_COMPARED = ("sha256", "size", "mode", "uid", "gid", "real_type")


def compare(before: FileRecord | None, after: FileRecord | None, *, timestamp: float,
            web_root: bool = False) -> FimEvent | None:
    """The change from ``before`` to ``after`` (either may be ``None``)."""
    if before is None and after is None:
        return None
    if before is None:
        event = FimEvent("created", after.path, timestamp, after=after)
    elif after is None:
        event = FimEvent("deleted", before.path, timestamp, before=before)
    else:
        changed = [name for name in _COMPARED if getattr(before, name) != getattr(after, name)]
        if not changed:
            return None
        event = FimEvent("modified", after.path, timestamp, before=before, after=after,
                         changed=changed)
        if after.decoy is False and before.decoy:
            after.decoy = True
    event.attack = attack_for(event.path, event.action, web_root=web_root)
    return event


def pair_renames(events: list[FimEvent]) -> list[FimEvent]:
    """Merge a deletion and a creation of identical content into one rename."""
    deleted = {e.before.sha256: e for e in events
               if e.action == "deleted" and e.before and e.before.sha256}
    out, used = [], set()
    for event in events:
        if event.action == "created" and event.after and event.after.sha256 in deleted:
            gone = deleted[event.after.sha256]
            if id(gone) not in used:
                used.add(id(gone))
                event.after.decoy = gone.before.decoy
                out.append(FimEvent("renamed", event.path, event.timestamp, before=gone.before,
                                    after=event.after, old_path=gone.path, changed=["path"],
                                    attack=event.attack))
                continue
        out.append(event)
    out = [e for e in out if not (e.action == "deleted" and id(e) in used)]
    return _pair_by_name(out)


def _pair_by_name(events: list[FimEvent]) -> list[FimEvent]:
    """Pair ``a/report.pdf`` deleted with ``a/report.pdf.locked`` (or
    ``a/report.locked``) created: a rename whose content also changed - how
    ransomware that writes a new file and deletes the original looks to a
    rescan. The pair keeps the old record, so the header loss is visible."""
    deleted = {}
    for event in events:
        if event.action == "deleted" and event.before is not None:
            deleted.setdefault(event.path, event)
    if not deleted:
        return events
    by_stem = {}
    for path, event in deleted.items():
        pure = PurePosixPath(path)
        by_stem.setdefault((str(pure.parent), pure.stem), event)
    out, used = [], set()
    for event in events:
        if event.action == "created" and event.after is not None:
            pure = PurePosixPath(event.path)
            gone = deleted.get(str(pure.with_suffix(""))) if pure.suffix else None
            if gone is None:
                gone = by_stem.get((str(pure.parent), pure.stem))
            if gone is not None and id(gone) not in used and gone.path != event.path:
                used.add(id(gone))
                event.after.decoy = gone.before.decoy
                changed = ["path"] + [n for n in _COMPARED
                                      if getattr(gone.before, n) != getattr(event.after, n)]
                out.append(FimEvent("renamed", event.path, event.timestamp, before=gone.before,
                                    after=event.after, old_path=gone.path, changed=changed,
                                    attack=event.attack))
                continue
        out.append(event)
    return [e for e in out if not (e.action == "deleted" and id(e) in used)]


# --------------------------------------------------------------------------
# Baseline
# --------------------------------------------------------------------------
def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass
class Baseline:
    root: str
    created: str
    records: dict = field(default_factory=dict)      # relative path -> FileRecord
    host: str = ""
    version: int = BASELINE_VERSION

    # -- building -------------------------------------------------------
    @classmethod
    def build(cls, root: Path, *, decoys: set | None = None, host: str = "") -> "Baseline":
        root = Path(root).resolve()
        decoys = decoys or set()
        records = {}
        for path in walk(root):
            relative = path.relative_to(root).as_posix()
            record = snapshot(root, path, decoy=relative in decoys)
            if record is not None:
                records[record.path] = record
        return cls(root=str(root), created=dt.datetime.now(dt.timezone.utc).isoformat(),
                   records=records, host=host)

    @property
    def decoys(self) -> set:
        return {path for path, record in self.records.items() if record.decoy}

    def digest(self) -> str:
        """SHA-256 over the baseline's canonical content - its identity."""
        return hashlib.sha256(_canonical(self._payload())).hexdigest()

    def _payload(self) -> dict:
        return {"version": self.version, "root": self.root, "created": self.created,
                "host": self.host,
                "records": {k: v.to_dict() for k, v in sorted(self.records.items())}}

    # -- signing --------------------------------------------------------
    def sign(self, key: bytes) -> str:
        return hmac.new(key, _canonical(self._payload()), hashlib.sha256).hexdigest()

    def save(self, path: Path, key: bytes) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        document = {**self._payload(), "signature": self.sign(key), "algorithm": "HMAC-SHA256"}
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_text(json.dumps(document, indent=1, sort_keys=True), encoding="utf-8")
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)          # atomic: never a half-written baseline

    @classmethod
    def load(cls, path: Path, key: bytes) -> "Baseline":
        try:
            document = json.loads(Path(path).read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise BaselineError("No baseline at {0}".format(path)) from exc
        except (OSError, ValueError) as exc:
            raise BaselineError("Unreadable baseline at {0}: {1}".format(path, exc)) from exc
        if document.get("version") != BASELINE_VERSION:
            raise BaselineError("Unknown baseline version {0!r}".format(document.get("version")))
        baseline = cls(root=document["root"], created=document["created"],
                       host=document.get("host", ""),
                       records={k: FileRecord.from_dict(v)
                                for k, v in document.get("records", {}).items()})
        expected = baseline.sign(key)
        if not hmac.compare_digest(expected, str(document.get("signature", ""))):
            raise BaselineTampered(
                "Baseline signature mismatch at {0}: it was changed after it was "
                "written, or signed with another key".format(path))
        return baseline

    # -- comparing ------------------------------------------------------
    def diff(self, *, web_root: bool = False, now: float | None = None) -> list[FimEvent]:
        """Every change on disk since the baseline (a full rescan)."""
        root = Path(self.root)
        now = now if now is not None else dt.datetime.now(dt.timezone.utc).timestamp()
        seen, events = set(), []
        for path in walk(root):
            relative = path.relative_to(root).as_posix()
            seen.add(relative)
            before = self.records.get(relative)
            after = snapshot(root, path, decoy=bool(before and before.decoy))
            event = compare(before, after, timestamp=now, web_root=web_root)
            if event:
                events.append(event)
        for relative, before in self.records.items():
            if relative not in seen:
                events.append(compare(before, None, timestamp=now, web_root=web_root))
        return pair_renames(events)


def derive_key(secret: bytes | str, purpose: str = "fim-baseline") -> bytes:
    """A purpose-bound HMAC key from a master secret (never the secret itself)."""
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    if not secret:
        raise BaselineError("No key material to sign the baseline with")
    return hmac.new(secret, "malsight/{0}/v1".format(purpose).encode(), hashlib.sha256).digest()
