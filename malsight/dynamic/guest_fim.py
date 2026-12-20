"""
MalSight :: file integrity monitoring and ransomware detection inside the
analysis VM (Mode A, sample analysis).

The analysis guest has no Python, so the guest side is PowerShell with a small
C# helper compiled on the fly (``Add-Type``) for speed. Everything else - the
comparison, the ATT&CK mapping and the ransomware scoring - is MalSight's own
engine (:mod:`malsight.monitor.fim`, :mod:`malsight.monitor.ransomware`), the
same code that runs in monitoring mode (Mode B).

One detonation:

1. **Seed** a lab of ordinary office files into the guest user's Documents,
   Desktop and Pictures (PDF, DOCX, XLSX, TXT, CSV, PNG, JPEG, ZIP), including
   **decoy (canary) files** that no legitimate program touches. Ransomware
   enumerates the user's folders, so the lab is where it does its damage.
2. **Baseline**: fingerprint every file under the watched roots - path, size,
   modification time, SHA-256, Shannon entropy (whole file and first 4 KB),
   chi-square of the byte histogram, and the real type from the first bytes.
   The watched roots also cover the persistence and tampering locations of
   the FIM design: the Startup folders, Scheduled Tasks and the hosts file.
3. Run the sample, wait.
4. **Rescan** and compare. Deletion + creation pairs become renames, so the
   header loss of ``report.pdf`` -> ``report.pdf.locked`` stays visible.
5. **Replay** the changes, in the order of their modification times, together
   with the sample's command lines from Sysmon (shadow-copy deletion, T1490),
   through :class:`RansomwareDetector`. The result carries the weighted
   signals, *time to detect* and *files lost before the alert*.

The two scans see the end state, not every intermediate write; the replay's
timing comes from the files' own modification times in the guest. That is
enough for the metrics the ransomware literature reports (detection, time to
detect, data lost before detection), and it needs no driver in the guest.
"""
from __future__ import annotations

import hashlib
import io
import json
import random
import re
import struct
import zipfile
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import PurePosixPath
from statistics import mean

from malsight.monitor.fim import FileRecord, FimEvent, compare, pair_renames, real_type
from malsight.monitor.ransomware import (
    ALERT_THRESHOLD, RansomwareDetector, encryption_strength, entropy_only, severity,
)

# Guest-side file names (all under vmware.GUEST_DIR).
LAB_ARCHIVE = "malsight_lab.zip"
SEED_SCRIPT = "lab_seed.ps1"
SCAN_SCRIPT = "fim_scan.ps1"
SCAN_BEFORE = "fim_before.tsv"
SCAN_AFTER = "fim_after.tsv"

LAB_DIR = "MalSightLab"
LAB_MARKER = "Documents/{0}/MALSIGHT_LAB.txt".format(LAB_DIR)
# Decoys sort first ("!000_") and last ("zz_") in their folders, because
# ransomware walks folders in different orders, and some sit in a hidden folder.
_DECOY_FOLDERS = ("Finance", "HR", "Projects", "Clients")
_HIDDEN = "Documents/{0}/.vault".format(LAB_DIR)
DECOYS = (
    "Documents/{0}/!000_Contracts_DO_NOT_DELETE.docx".format(LAB_DIR),
    "Desktop/{0}/!000_backup_codes.txt".format(LAB_DIR),
    "Pictures/{0}/!000_passport_scan.jpg".format(LAB_DIR),
) + tuple("Documents/{0}/{1}/{2}".format(LAB_DIR, folder, name) for folder in _DECOY_FOLDERS
          for name in ("!000_{0}_budget.xlsx".format(folder.lower()),
                       "!000_{0}_salaries.pdf".format(folder.lower()),
                       "zz_{0}_notes.docx".format(folder.lower()),
                       "zz_{0}_list.txt".format(folder.lower()))) + (
    "Desktop/{0}/zz_passwords.txt".format(LAB_DIR),
    "Pictures/{0}/zz_family.jpg".format(LAB_DIR),
    _HIDDEN + "/!000_recovery_keys.txt", _HIDDEN + "/wallet_backup.docx",
    _HIDDEN + "/zz_archive.pdf",
)
MAX_SCAN_FILES = 20000
MAX_FILE_EVENTS = 300


# ==========================================================================
# 1. The lab: ordinary office files, built on the host
# ==========================================================================
_WORDS = ("invoice payment quarterly report customer account balance total amount due tax "
          "revenue salary employee project meeting budget forecast contract supplier order "
          "delivery schedule review approval manager department policy office travel expense "
          "audit summary target growth margin plan risk client service").split()


def _text(rng: random.Random, size: int) -> str:
    lines, length = [], 0
    while length < size:
        line = " ".join(rng.choice(_WORDS) for _ in range(rng.randint(6, 14)))
        line = line.capitalize() + " {0:,}.{1:02d}.".format(rng.randint(10, 99999),
                                                         rng.randint(0, 99))
        lines.append(line)
        length += len(line) + 2
    return "\r\n".join(lines)


def _pdf(rng: random.Random, size: int) -> bytes:
    body = _text(rng, size).replace("(", "").replace(")", "")
    stream = "BT /F1 10 Tf 50 750 Td ({0}) Tj ET".format(body).encode("latin-1")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream
        + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = []
    for number, obj in enumerate(objects, 1):
        offsets.append(out.tell())
        out.write(b"%d 0 obj\n" % number + obj + b"\nendobj\n")
    xref = out.tell()
    out.write(b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1))
    for offset in offsets:
        out.write(b"%010d 00000 n \n" % offset)
    out.write(b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n"
              % (len(objects) + 1, xref))
    return out.getvalue()


def _entry(name: str) -> zipfile.ZipInfo:
    """A ZIP entry with a fixed date, so the lab is byte-identical every time."""
    info = zipfile.ZipInfo(name, date_time=(2026, 1, 2, 9, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    return info


def _ooxml(rng: random.Random, size: int, kind: str) -> bytes:
    """A minimal but well-formed .docx / .xlsx (a ZIP of XML parts)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(_entry("[Content_Types].xml"),
                   '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.'
                   'openxmlformats.org/package/2006/content-types"/>')
        part = "word/document.xml" if kind == "docx" else "xl/worksheets/sheet1.xml"
        z.writestr(_entry(part), "<?xml version=\"1.0\"?><doc>{0}</doc>".format(_text(rng, size)))
    return buf.getvalue()


def _png(rng: random.Random, width: int = 96, height: int = 64) -> bytes:
    rows = b"".join(b"\x00" + bytes(rng.randrange(256) // 32 * 32 for _ in range(width * 3))
                    for _ in range(height))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(
            ">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b""))


def _jpeg(rng: random.Random, size: int) -> bytes:
    # A JPEG's scan data is compressed: high entropy behind a valid header -
    # exactly the benign case an entropy-only detector gets wrong.
    return (b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
            + bytes(rng.randrange(256) for _ in range(size)) + b"\xff\xd9")


def _zip_of(rng: random.Random, names: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for i in range(names):
            z.writestr(_entry("notes_{0}.txt".format(i)), _text(rng, 6000))
    return buf.getvalue()


def lab_files(seed: int = 2026) -> dict:
    """``{relative path under the user profile: bytes}`` - deterministic."""
    rng = random.Random(seed)
    files: dict = {}
    docs = "Documents/{0}".format(LAB_DIR)
    files[LAB_MARKER] = (b"MalSight analysis lab. Dummy files seeded by MalSight before a "
                         b"detonation; the VM is reverted afterwards.\r\n")
    for folder in ("Finance", "HR", "Projects", "Clients"):
        for i in range(1, 4):
            stem = "{0}/{1}/{2}_{3:02d}".format(docs, folder, folder.lower(), i)
            files[stem + ".pdf"] = _pdf(rng, rng.randint(6000, 20000))
            files[stem + ".docx"] = _ooxml(rng, rng.randint(8000, 30000), "docx")
        files["{0}/{1}/{2}_ledger.xlsx".format(docs, folder, folder.lower())] = \
            _ooxml(rng, 20000, "xlsx")
        files["{0}/{1}/{2}_notes.txt".format(docs, folder, folder.lower())] = \
            _text(rng, rng.randint(4000, 16000)).encode()
        files["{0}/{1}/{2}_export.csv".format(docs, folder, folder.lower())] = "\r\n".join(
            "{0},{1},{2:.2f}".format(i, rng.choice(_WORDS), rng.random() * 9999)
            for i in range(600)).encode()
    files["{0}/Archive/old_reports_2025.zip".format(docs)] = _zip_of(rng, 4)
    desk = "Desktop/{0}".format(LAB_DIR)
    for i in range(1, 4):
        files["{0}/todo_{1}.txt".format(desk, i)] = _text(rng, 3000).encode()
        files["{0}/minutes_{1}.docx".format(desk, i)] = _ooxml(rng, 9000, "docx")
    pics = "Pictures/{0}".format(LAB_DIR)
    for i in range(1, 5):
        files["{0}/photo_{1:02d}.jpg".format(pics, i)] = _jpeg(rng, rng.randint(20000, 60000))
        files["{0}/chart_{1:02d}.png".format(pics, i)] = _png(rng)
    # Decoys look like the most valuable files in their folder.
    files[DECOYS[0]] = _ooxml(rng, 12000, "docx")
    files[DECOYS[1]] = _text(rng, 2000).encode()
    files[DECOYS[2]] = _jpeg(rng, 40000)
    make = {"xlsx": lambda: _ooxml(rng, 9000, "xlsx"), "docx": lambda: _ooxml(rng, 9000, "docx"),
            "pdf": lambda: _pdf(rng, 7000), "txt": lambda: _text(rng, 3000).encode(),
            "jpg": lambda: _jpeg(rng, 30000)}
    for path in DECOYS[3:]:
        files[path] = make[path.rsplit(".", 1)[-1]]()
    return files


def build_lab_archive(seed: int = 2026) -> bytes:
    """The lab as one ZIP, extracted into the guest user's profile."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for path, data in sorted(lab_files(seed).items()):
            z.writestr(path, data)
    return buf.getvalue()


# ==========================================================================
# 2. Guest scripts
# ==========================================================================
SEED_PS1 = r"""
# MalSight: extract the analysis lab into the user's profile.
param([string]$Archive)
$ErrorActionPreference = 'Stop'
Expand-Archive -LiteralPath $Archive -DestinationPath $env:USERPROFILE -Force
$vault = Join-Path $env:USERPROFILE 'Documents\MalSightLab\.vault'
if (Test-Path -LiteralPath $vault) { (Get-Item -LiteralPath $vault -Force).Attributes = 'Directory, Hidden' }
"""

# The roots mirror the FIM design: user data (what ransomware destroys) and
# the persistence / tampering locations. Paths are reported in full, with
# forward slashes, so the ATT&CK location rules of the FIM engine apply.
SCAN_PS1 = r"""
# MalSight: fingerprint the watched folders (read-only).
param([string]$Out)
$ErrorActionPreference = 'Stop'
Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Security.Cryptography;
public static class MalSightFim {
    static double Entropy(byte[] b, int n) {
        if (n <= 0) return 0.0;
        int[] c = new int[256];
        for (int i = 0; i < n; i++) c[b[i]]++;
        double e = 0.0;
        foreach (int k in c) { if (k == 0) continue; double p = (double)k / n; e -= p * Math.Log(p, 2); }
        return e;
    }
    static double ChiSquare(byte[] b, int n) {
        if (n <= 0) return 0.0;
        int[] c = new int[256];
        for (int i = 0; i < n; i++) c[b[i]]++;
        double expected = n / 256.0, x = 0.0;
        foreach (int k in c) x += (k - expected) * (k - expected) / expected;
        return x;
    }
    static readonly DateTime Epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
    static int count = 0;
    // A scheduled task: hash of what it runs and as whom, and the command as
    // text. Empty when it is not a readable task; the host then assumes the worst.
    static string Task(string path) {
        if (path.IndexOf("\\System32\\Tasks\\", StringComparison.OrdinalIgnoreCase) < 0) return "\t";
        try {
            string xml;
            using (FileStream s = new FileStream(path, FileMode.Open, FileAccess.Read,
                                                 FileShare.ReadWrite | FileShare.Delete))
            using (StreamReader r = new StreamReader(s, true)) {
                if (s.Length > 1048576) return "\t";
                xml = r.ReadToEnd();
            }
            MatchCollection actions = Regex.Matches(xml, "<Actions[\\s>].*?</Actions>", RegexOptions.Singleline);
            if (actions.Count != 1) return "\t";
            Match who = Regex.Match(xml, "<Principals[\\s>].*?</Principals>", RegexOptions.Singleline);
            string does_ = Regex.Replace(actions[0].Value, "\\s+", " ");
            string hash;
            using (SHA256 h = SHA256.Create())
                hash = BitConverter.ToString(h.ComputeHash(Encoding.UTF8.GetBytes(
                    does_ + "|" + Regex.Replace(who.Value, "\\s+", " ")))).Replace("-", "").ToLowerInvariant();
            string text = Regex.Replace(Regex.Replace(does_, "<[^>]*>", " "), "\\s+", " ").Trim();
            return hash + "\t" + (text.Length > 300 ? text.Substring(0, 300) : text);
        } catch (Exception) { return "\t"; }
    }
    static void One(FileInfo f, StreamWriter w) {
        if (count >= __MAX__) return;
        try {
            byte[] sample = new byte[1048576];
            int n = 0;
            string sha = "";
            using (FileStream s = new FileStream(f.FullName, FileMode.Open, FileAccess.Read,
                                                 FileShare.ReadWrite | FileShare.Delete)) {
                using (SHA256 h = SHA256.Create()) {
                    byte[] block = new byte[1048576];
                    int r;
                    while ((r = s.Read(block, 0, block.Length)) > 0) {
                        if (n < sample.Length) {
                            int take = Math.Min(r, sample.Length - n);
                            Buffer.BlockCopy(block, 0, sample, n, take);
                            n += take;
                        }
                        h.TransformBlock(block, 0, r, null, 0);
                    }
                    h.TransformFinalBlock(new byte[0], 0, 0);
                    sha = BitConverter.ToString(h.Hash).Replace("-", "").ToLowerInvariant();
                }
            }
            int head = Math.Min(n, 4096);
            string hex = BitConverter.ToString(sample, 0, Math.Min(n, 16)).Replace("-", "").ToLowerInvariant();
            w.WriteLine(string.Join("\t", new string[] {
                f.FullName.Replace('\\', '/'),
                f.Length.ToString(),
                ((f.LastWriteTimeUtc - Epoch).TotalSeconds).ToString("F3", System.Globalization.CultureInfo.InvariantCulture),
                sha,
                Entropy(sample, n).ToString("F4", System.Globalization.CultureInfo.InvariantCulture),
                Entropy(sample, head).ToString("F4", System.Globalization.CultureInfo.InvariantCulture),
                ChiSquare(sample, n).ToString("F1", System.Globalization.CultureInfo.InvariantCulture),
                hex, Task(f.FullName) }));
            count++;
        } catch (Exception) { }
    }
    static void Walk(DirectoryInfo d, StreamWriter w) {
        if ((d.Attributes & FileAttributes.ReparsePoint) != 0) return;
        FileInfo[] files; DirectoryInfo[] dirs;
        try { files = d.GetFiles(); dirs = d.GetDirectories(); } catch (Exception) { return; }
        foreach (FileInfo f in files) One(f, w);
        foreach (DirectoryInfo sub in dirs) Walk(sub, w);
    }
    public static int Scan(string[] roots, string outPath) {
        count = 0;
        using (StreamWriter w = new StreamWriter(outPath, false, new UTF8Encoding(false))) {
            w.WriteLine("#scan_utc\t" + ((DateTime.UtcNow - Epoch).TotalSeconds).ToString("F3", System.Globalization.CultureInfo.InvariantCulture));
            foreach (string root in roots) {
                if (File.Exists(root)) { One(new FileInfo(root), w); continue; }
                if (Directory.Exists(root)) Walk(new DirectoryInfo(root), w);
            }
        }
        return count;
    }
}
'@
$roots = @(
    "$env:USERPROFILE\Documents",
    "$env:USERPROFILE\Desktop",
    "$env:USERPROFILE\Pictures",
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
    "$env:SystemRoot\System32\Tasks",
    "$env:SystemRoot\System32\drivers\etc\hosts"
)
[void][MalSightFim]::Scan($roots, $Out)
""".replace("__MAX__", str(MAX_SCAN_FILES))


# ==========================================================================
# 3. Parsing and comparison
# ==========================================================================
@dataclass
class GuestScan:
    scanned_at: float = 0.0
    files: dict = field(default_factory=dict)        # path -> FileRecord
    chi2: dict = field(default_factory=dict)         # path -> chi-square
    tasks: dict = field(default_factory=dict)        # path -> (hash of action + account, command)


def parse_scan(text: str, decoys: set | None = None) -> GuestScan:
    """Parse the TSV the guest scan writes. Paths keep the guest's full form
    (``C:/Users/pc/Documents/...``)."""
    scan = GuestScan()
    for line in text.splitlines():
        if not line.strip():
            continue
        if line.startswith("#scan_utc\t"):
            scan.scanned_at = float(line.split("\t", 1)[1])
            continue
        parts = line.rstrip("\r").split("\t")
        if len(parts) not in (8, 10):
            continue
        path, size, mtime, sha, ent, head_ent, chi, header_hex = parts[:8]
        if len(parts) == 10 and parts[8]:
            scan.tasks[path] = (parts[8], parts[9])
        try:
            header = bytes.fromhex(header_hex)
            record = FileRecord(
                path=path, size=int(size), mtime=float(mtime), mode=0, uid=0, gid=0,
                sha256=sha or None, entropy=float(ent), real_type=real_type(header),
                header=header_hex, decoy=_is_decoy(path, decoys),
                head_entropy=float(head_ent))
        except ValueError:
            continue
        scan.files[path] = record
        try:
            scan.chi2[path] = float(chi)
        except ValueError:
            pass
    return scan


def scan_from_files(files: dict, *, profile: str = "C:/Users/analyst", mtime: float = 0.0,
                    scanned_at: float = 0.0, decoys: set | None = None) -> GuestScan:
    """A GuestScan computed on the host from ``{relative path: bytes}``: the
    same fingerprint as the guest's C# scan, for tests and evaluation."""
    from malsight.monitor.fim import HEAD_BYTES, entropy

    scan = GuestScan(scanned_at=scanned_at)
    for rel, data in files.items():
        path = "{0}/{1}".format(profile, rel)
        when = mtime[rel] if isinstance(mtime, dict) else mtime
        sample = data[:1 << 20]
        counts = [0] * 256
        for byte in sample:
            counts[byte] += 1
        expected = len(sample) / 256.0 if sample else 1.0
        scan.files[path] = FileRecord(
            path=path, size=len(data), mtime=float(when), mode=0, uid=0, gid=0,
            sha256=hashlib.sha256(data).hexdigest(), entropy=round(entropy(sample), 4),
            real_type=real_type(sample[:16]), header=sample[:16].hex(),
            decoy=_is_decoy(path, decoys), head_entropy=round(entropy(sample[:HEAD_BYTES]), 4))
        scan.chi2[path] = sum((c - expected) ** 2 / expected for c in counts) if sample else 0.0
    return scan


def _profile_relative(path: str) -> str:
    """``C:/Users/pc/Documents/x`` -> ``Documents/x`` (for decoy matching)."""
    parts = PurePosixPath(path).parts
    lowered = [p.lower() for p in parts]
    if "users" in lowered:
        i = lowered.index("users")
        return "/".join(parts[i + 2:])
    return path


def _is_decoy(path: str, decoys: set | None) -> bool:
    return _profile_relative(path) in (decoys if decoys is not None else set(DECOYS))


def diff_scans(before: GuestScan, after: GuestScan) -> list:
    """FIM events from two scans, timed by the files' own modification times."""
    events = []
    for path in sorted(set(before.files) | set(after.files)):
        old, new = before.files.get(path), after.files.get(path)
        stamp = new.mtime if new is not None else 0.0
        event = compare(old, new, timestamp=stamp)
        if event is not None:
            events.append(event)
    events = pair_renames(events)
    # A deletion has no time of its own in a rescan: place it at the latest
    # change seen (or the rescan itself when nothing else changed).
    changed_times = [e.timestamp for e in events if e.action != "deleted" and e.timestamp]
    fallback = max(changed_times) if changed_times else after.scanned_at
    for event in events:
        if event.action == "deleted" or not event.timestamp:
            event.timestamp = fallback
    # Every difference happened after the baseline scan. A file whose
    # modification time claims otherwise had its timestamp reset (some
    # ransomware restores the original times): place it at the baseline.
    for event in events:
        event.timestamp = max(event.timestamp, before.scanned_at)
    return sorted(events, key=lambda e: e.timestamp)


def utc_to_epoch(value: str) -> float | None:
    """Sysmon's ``UtcTime`` / ``SystemTime`` to seconds since the epoch."""
    if not value:
        return None
    text = value.strip().replace("T", " ").rstrip("Z")
    if "." in text:
        head, frac = text.split(".", 1)
        text = "{0}.{1}".format(head, frac[:6])
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
    return None


_TASK_FOLDER = "/windows/system32/tasks/"
_TASK_COMMAND = re.compile(r"schtasks|scheduledtask|schedule\.service|taskschd|\\system32\\tasks", re.IGNORECASE)


def task_change(event, before: GuestScan, after: GuestScan, commands: list | None) -> dict | None:
    """What happened to a scheduled task, or None when ``event`` is not one.

    Windows updates its own tasks at any time (dates, triggers), and a scan
    cannot see who did it: the Task Scheduler service writes the file even when
    malware asked for it. So the content decides. ``routine`` is True only when
    a task that already existed still runs the same command under the same
    account and the sample ran nothing that manages tasks. Anything new,
    unreadable or different is never routine."""
    if _TASK_FOLDER not in event.path.replace("\\", "/").lower():
        return None
    if event.action != "modified":
        return {"routine": False, "why": "a scheduled task was {0} during the run".format(event.action),
                "command": after.tasks.get(event.path, before.tasks.get(event.path, ("", "")))[1]}
    old, new = before.tasks.get(event.path), after.tasks.get(event.path)
    if old is None or new is None:
        return {"routine": False, "why": "a scheduled task changed and its content could not be compared",
                "command": ""}
    if old[0] != new[0]:
        return {"routine": False, "why": "the scheduled task now runs something else or under another account",
                "command": new[1], "command_before": old[1]}
    if any(_TASK_COMMAND.search(str(command)) for _ts, command in commands or []):
        return {"routine": False, "why": "the sample ran a command that manages scheduled tasks",
                "command": new[1]}
    return {"routine": True, "command": new[1],
            "why": "an existing task still runs the same command under the same account; "
                   "Windows updates its own tasks this way, so it adds no weight"}


# ==========================================================================
# 4. Ransomware replay and the report
# ==========================================================================
@dataclass
class GuestFimResult:
    events: list                     # FimEvent, time-ordered
    summary: dict
    ransomware: dict
    dynamic_events: list             # DynamicReport events
    routine_paths: frozenset = frozenset()   # Windows' own scheduled-task updates


def analyse(before: GuestScan, after: GuestScan, commands: list | None = None,
            sample_started: float | None = None) -> GuestFimResult:
    """Compare the scans and score the changes for ransomware.

    ``commands`` are ``(epoch, command_line)`` pairs of the sample's process
    tree from Sysmon; ``sample_started`` is when the sample's process began.
    """
    events = diff_scans(before, after)
    detector = RansomwareDetector()
    observations = [(e.timestamp, 0, e) for e in events]
    observations += [(ts, 1, cmd) for ts, cmd in (commands or []) if ts is not None]
    observations.sort(key=lambda item: (item[0], item[1]))
    peak = {"score": 0.0, "signals": {}}
    for ts, kind, item in observations:
        update = detector.observe(item) if kind == 0 else detector.observe_command(
            item, ts, source="sysmon")
        if update.score >= peak["score"]:
            peak = {"score": update.score, "signals": update.signals}

    incidents = [i for i in detector.closed + ([detector.incident] if detector.incident else [])
                 if i is not None]
    alerted = [i for i in incidents if i.alerted_at is not None]
    incident = alerted[0] if alerted else (max(incidents, key=lambda i: i.peak_score)
                                           if incidents else None)

    tasks = {id(e): change for e in events for change in [task_change(e, before, after, commands)] if change}
    routine = {key for key, change in tasks.items() if change["routine"]}
    origin = sample_started or before.scanned_at
    encrypted = [e for e in events if encryption_strength(e) >= 1.0]
    ransomware = {
        "detected": bool(alerted),
        "score": round(incident.score_at_alert if alerted else peak["score"], 3),
        "peak_score": round(max([i.peak_score for i in incidents] + [peak["score"]]), 3),
        "threshold": ALERT_THRESHOLD,
        "severity": severity(incident.score_at_alert if alerted else peak["score"]),
        "signals": (incident.signals if alerted else peak["signals"]),
        "time_to_detect_s": incident.time_to_detect if alerted else None,
        "files_lost_before_alert": incident.files_lost_before_alert if alerted else None,
        "first_suspicious_after_start_s": (round(incident.started - origin, 3)
                                           if incident else None),
        "alert_after_start_s": (round(incident.alerted_at - origin, 3)
                                if alerted else None),
        "entropy_only_would_flag": sum(1 for e in events if entropy_only(e)),
        "method": "replay of guest FIM changes (file modification times) and Sysmon "
                  "command lines through the MalSight ransomware engine",
    }

    times = [e.timestamp for e in events if e.action != "deleted"]
    new_extensions = sorted({PurePosixPath(e.path).suffix.lower() for e in events
                             if e.action in ("renamed", "created") and PurePosixPath(e.path).suffix})
    summary = {
        "files_before": len(before.files), "files_after": len(after.files),
        "created": sum(1 for e in events if e.action == "created"),
        "modified": sum(1 for e in events if e.action == "modified"),
        "deleted": sum(1 for e in events if e.action == "deleted"),
        "renamed": sum(1 for e in events if e.action == "renamed"),
        "encrypted": len(encrypted),
        "decoys_touched": sorted({e.path for e in events if e.decoy}),
        "entropy_before_mean": round(mean(e.before.entropy for e in encrypted), 2)
        if encrypted else None,
        "entropy_after_mean": round(mean(e.after.entropy for e in encrypted), 2)
        if encrypted else None,
        "headers_lost": sum(1 for e in encrypted
                            if e.before and e.before.real_type not in ("data", "empty")),
        "change_span_s": round(max(times) - min(times), 3) if len(times) > 1 else 0.0,
        "new_extensions": new_extensions[:10],
        "attack_locations": sorted({a["technique_id"] for e in events if id(e) not in routine for a in e.attack}),
        "routine_task_updates": len(routine),
        "chi2_after_mean_encrypted": round(mean(after.chi2.get(e.path, 0.0) for e in encrypted), 1)
        if encrypted else None,
    }
    return GuestFimResult(events=events, summary=summary, ransomware=ransomware,
                          dynamic_events=_to_dynamic_events(events, summary, ransomware, origin, tasks),
                          routine_paths=frozenset(e.path for e in events if id(e) in routine))


def monitor_relay(before: GuestScan, result: GuestFimResult, commands: list | None = None) -> dict:
    """The run's file changes and command lines in the Monitor's event format,
    oldest first, with the size of the baseline they were measured against."""
    events = []
    for e in result.events:
        fim = e.to_dict()
        if e.path in result.routine_paths:
            # Windows updating its own scheduled task (judged by what the task
            # runs): kept as an event, but not an ATT&CK location change.
            fim["attack"] = []
        events.append({"kind": "file", "fim": fim})
    events += [{"kind": "command", "command": cmd, "timestamp": ts, "action": "command",
                "source": "sysmon (analysis VM)"}
               for ts, cmd in (commands or []) if ts is not None]
    events.sort(key=lambda i: i["fim"]["timestamp"] if i["kind"] == "file" else i["timestamp"])
    digest = hashlib.sha256("\n".join(
        "{0} {1}".format(path, record.sha256) for path, record in sorted(before.files.items())
    ).encode("utf-8")).hexdigest()
    return {"baseline_files": len(before.files),
            "decoys": sum(1 for record in before.files.values() if record.decoy),
            "baseline_digest": digest, "events": events}


def _short(path: str) -> str:
    rel = _profile_relative(path)
    return rel if rel != path else path


def _to_dynamic_events(events: list, summary: dict, ransomware: dict, origin: float,
                       tasks: dict | None = None) -> list:
    """Normalise to DynamicReport events. Each file change goes on the
    timeline as context (informational); the evidential weight sits in a few
    summary events, so fifty encrypted files are one finding, not fifty."""
    out = []

    def base(ts: float) -> dict:
        return {"source": "fim", "process": None, "pid": None, "result": "SUCCESS",
                "offset_ms": max(0, int((ts - origin) * 1000)) if ts else 0}

    for event in events[:MAX_FILE_EVENTS]:
        strength = encryption_strength(event)
        operation = {"created": "FileCreated", "modified": "FileModified",
                     "deleted": "FileDeleted", "renamed": "FileRenamed"}[event.action]
        if strength >= 1.0:
            operation = "FileEncrypted"
        attack = event.attack[0]["technique_id"] if event.attack else None
        detail = {"observed": True, "action": event.action, "decoy": event.decoy,
                  "old_path": event.old_path,
                  "before": _brief(event.before), "after": _brief(event.after)}
        task = (tasks or {}).get(id(event))
        if task:
            detail["task"] = task
            if task["routine"]:
                attack = None
        if attack:
            detail["attack_technique"] = attack
            detail["attack_why"] = event.attack[0]["why"]
        out.append({**base(event.timestamp), "event_code": "fim", "category": "file",
                    "operation": operation, "target": _short(event.path),
                    "severity": "high" if attack and event.action != "deleted"
                    else "informational",
                    "detail": detail})

    signals = ransomware.get("signals") or {}
    first = events[0].timestamp if events else 0.0
    if ransomware["detected"]:
        out.append({**base(first), "event_code": "fim", "category": "file",
                    "operation": "RansomwareBehaviour",
                    "target": "{0} file(s) encrypted, {1} header(s) lost, entropy {2} -> {3}; "
                              "score {4} (alert at {5})".format(
                                  summary["encrypted"], summary["headers_lost"],
                                  summary["entropy_before_mean"], summary["entropy_after_mean"],
                                  ransomware["score"], ransomware["threshold"]),
                    "severity": "critical",
                    "detail": {"observed": True, "attack_technique": "T1486",
                               "time_to_detect_s": ransomware["time_to_detect_s"],
                               "files_lost_before_alert": ransomware["files_lost_before_alert"],
                               "signals": sorted(signals)}})
    if "decoy_touched" in signals:
        out.append({**base(first), "event_code": "fim", "category": "file",
                    "operation": "DecoyFileTouched",
                    "target": signals["decoy_touched"]["summary"][:200], "severity": "critical",
                    "detail": {"observed": True, "attack_technique": "T1486"}})
    if "ransom_note" in signals:
        out.append({**base(first), "event_code": "fim", "category": "file",
                    "operation": "RansomNoteDropped",
                    "target": signals["ransom_note"]["summary"][:200], "severity": "high",
                    "detail": {"observed": True, "attack_technique": "T1486"}})
    if "extension_cluster" in signals:
        out.append({**base(first), "event_code": "fim", "category": "file",
                    "operation": "MassExtensionChange",
                    "target": signals["extension_cluster"]["summary"][:200], "severity": "high",
                    "detail": {"observed": True}})
    if not ransomware["detected"] and (summary["modified"] + summary["deleted"]
                                       + summary["renamed"]) >= 5:
        out.append({**base(first), "event_code": "fim", "category": "file",
                    "operation": "FileIntegrityChange",
                    "target": "{0} modified, {1} renamed, {2} deleted, {3} created; ransomware "
                              "score {4} below the alert threshold {5}".format(
                                  summary["modified"], summary["renamed"], summary["deleted"],
                                  summary["created"], ransomware["peak_score"],
                                  ransomware["threshold"]),
                    # Context, not evidence: the ransomware engine looked at these
                    # changes and cleared them (backups and installers change many
                    # files too). Shown on the timeline, no weight in the verdict.
                    "severity": "informational", "detail": {"observed": True}})
    return out


def _brief(record: FileRecord | None) -> dict | None:
    if record is None:
        return None
    return {"size": record.size, "type": record.real_type, "entropy": record.entropy,
            "head_entropy": record.head_entropy, "sha256": (record.sha256 or "")[:16]}


def lab_manifest() -> dict:
    """What was seeded, for the report: counts by type and the decoys."""
    files = lab_files()
    by_type: dict = {}
    for path, data in files.items():
        by_type[real_type(data[:16])] = by_type.get(real_type(data[:16]), 0) + 1
    return {"files": len(files), "by_type": by_type, "decoys": list(DECOYS),
            "sha256": hashlib.sha256(json.dumps(sorted(files)).encode()).hexdigest()[:16]}
