"""
MalSight :: Component 12 - hash reputation (known-good allowlist).

Static capability analysis cannot tell certutil.exe from a downloader: both
import the download, crypto and token APIs, because certutil *is* a tool that
downloads, encrypts and manipulates tokens. That is exactly why attackers
abuse it. Commercial products resolve this with reputation - an allowlist of
exact hashes of vendor-signed files (NIST's NSRL is the industry reference) -
not by ignoring capabilities.

This module is MalSight's reputation store.

* Lists live in ``rules/reputation/*.tsv`` (``sha256 <TAB> signer <TAB> source
  <TAB> filename``). The directory is operator-controlled and mounted
  read-only in Docker, like the YARA rules.
* ``python main.py reputation-build`` creates a list on a Windows host by
  verifying the Authenticode or catalog signature of each file with the
  operating system's own verifier (Get-AuthenticodeSignature) and recording
  only files whose signature is *valid* and issued to an allowed signer.
* Matching is by exact SHA-256 only. A patched, trojanised or re-packed copy of
  a trusted binary has a different hash and gets no benefit at all - an
  allowlist cannot be used to launder a modified file.
"""
from __future__ import annotations

import csv
import hashlib
import json
import subprocess
from dataclasses import dataclass
from pathlib import Path

from malsight.config import settings
from malsight.core.logging_conf import get_logger

log = get_logger("malsight.intel.reputation")

DEFAULT_SIGNERS = ("Microsoft Windows", "Microsoft Corporation")
_HEADER = ("sha256", "signer", "source", "filename")


@dataclass(frozen=True)
class KnownGood:
    sha256: str
    signer: str
    source: str
    filename: str

    def to_dict(self) -> dict:
        return {"sha256": self.sha256, "signer": self.signer,
                "source": self.source, "filename": self.filename}


def reputation_dir() -> Path:
    return settings.RULES_DIR / "reputation"


class ReputationStore:
    """Exact-hash allowlist, loaded lazily and reloaded when a list changes."""

    def __init__(self, directory: Path | None = None) -> None:
        self._directory = directory
        self._entries: dict[str, KnownGood] = {}
        self._signature: tuple = ()

    @property
    def directory(self) -> Path:
        return self._directory or reputation_dir()

    def _files(self) -> list:
        return sorted(p for p in self.directory.glob("*.tsv")
                      if not p.name.startswith("publishers"))

    def _current_signature(self) -> tuple:
        if not self.directory.is_dir():
            return ()
        return tuple(sorted((p.name, p.stat().st_mtime, p.stat().st_size)
                            for p in self._files()))

    def _reload_if_changed(self) -> None:
        signature = self._current_signature()
        if signature == self._signature:
            return
        entries: dict[str, KnownGood] = {}
        for path in self._files() if signature else []:
            with open(path, encoding="utf-8", newline="") as handle:
                for row in csv.reader(handle, delimiter="\t"):
                    if not row or row[0].startswith("#") or row[0] == "sha256":
                        continue
                    sha = row[0].strip().lower()
                    if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
                        continue
                    padded = (row + ["", "", ""])[:4]
                    entries[sha] = KnownGood(sha, padded[1].strip(), padded[2].strip(),
                                             padded[3].strip())
        self._entries = entries
        self._signature = signature
        log.info("Reputation lists loaded", extra={"entries": len(entries),
                                                    "files": len(signature)})

    def lookup(self, sha256: str) -> KnownGood | None:
        if not settings.REPUTATION_ENABLED:
            return None
        self._reload_if_changed()
        return self._entries.get((sha256 or "").lower())

    def size(self) -> int:
        if not settings.REPUTATION_ENABLED:
            return 0
        self._reload_if_changed()
        return len(self._entries)

    def describe(self) -> dict:
        self._reload_if_changed()
        return {"directory": str(self.directory), "entries": len(self._entries),
                "lists": [name for name, _m, _s in self._signature]}


store = ReputationStore()


# --------------------------------------------------------------------------
# Publisher reputation (second tier)
# --------------------------------------------------------------------------
# Exact-hash allowlisting only covers files whose bytes are known. Publisher
# reputation covers the rest of a vendor's signed software: a sample whose
# signing certificate is one Windows has validated on this host, and whose
# signature still matches its contents, is very probably that vendor's code.
# It is strong evidence, not a verdict - certificates do get stolen - so it
# weighs against capabilities instead of overriding them.

@dataclass(frozen=True)
class TrustedPublisher:
    thumbprint: str
    subject: str
    files_seen: int

    def to_dict(self) -> dict:
        return {"thumbprint": self.thumbprint, "subject": self.subject,
                "files_seen": self.files_seen}


class PublisherStore:
    def __init__(self, directory: Path | None = None) -> None:
        self._directory = directory
        self._entries: dict[str, TrustedPublisher] = {}
        self._signature: tuple = ()

    @property
    def directory(self) -> Path:
        return self._directory or reputation_dir()

    def _reload_if_changed(self) -> None:
        files = sorted(self.directory.glob("publishers*.tsv")) if self.directory.is_dir() else []
        signature = tuple((p.name, p.stat().st_mtime) for p in files)
        if signature == self._signature:
            return
        entries: dict[str, TrustedPublisher] = {}
        for path in files:
            with open(path, encoding="utf-8", newline="") as handle:
                for row in csv.reader(handle, delimiter="\t"):
                    if not row or row[0].startswith("#") or row[0] == "thumbprint":
                        continue
                    thumb = row[0].strip().upper()
                    if len(thumb) != 40:
                        continue
                    padded = (row + ["", "0"])[:3]
                    try:
                        seen = int(padded[2] or 0)
                    except ValueError:
                        seen = 0
                    entries[thumb] = TrustedPublisher(thumb, padded[1].strip(), seen)
        self._entries, self._signature = entries, signature

    def lookup(self, thumbprints) -> TrustedPublisher | None:
        if not settings.REPUTATION_ENABLED:
            return None
        self._reload_if_changed()
        for thumb in thumbprints:
            hit = self._entries.get(str(thumb).upper())
            if hit:
                return hit
        return None

    def size(self) -> int:
        if not settings.REPUTATION_ENABLED:
            return 0
        self._reload_if_changed()
        return len(self._entries)


publishers = PublisherStore()


def signer_thumbprints(data: bytes) -> list:
    """SHA-1 thumbprints (Windows' format) of every X.509 certificate inside a
    PE's Authenticode signature block.

    The whole block is scanned rather than only the top-level PKCS#7
    certificate set: dual-signed binaries (Discord, Chrome, most large
    vendors) carry their second signature nested in an unauthenticated
    attribute, and Windows may report the nested signer as the publisher.
    Matching is against a list of *signing* certificates only, so the CA
    certificates this also finds can never match by accident.

    Parsed with ``cryptography`` rather than LIEF: LIEF 0.16.2 segfaults when
    asked for a certificate's raw bytes on some signed binaries.
    """
    from malsight.tools.pe_structure import parse_pe

    try:
        from cryptography import x509
    except Exception:  # noqa: BLE001
        return []
    pe = parse_pe(data)
    entry = pe.directories.get("SECURITY") or {}
    offset, size = int(entry.get("rva") or 0), int(entry.get("size") or 0)
    if not size or offset + size > len(data):
        return []
    blob = data[offset:offset + size]
    thumbprints: list = []
    position = blob.find(b"\x30\x82")
    while position != -1 and position + 4 < len(blob):
        length = _der_length(blob[position:])
        candidate = blob[position:position + length]
        if len(candidate) == length and 300 < length < 16384:
            try:
                x509.load_der_x509_certificate(candidate)
                thumb = hashlib.sha1(candidate).hexdigest().upper()  # noqa: S324
                if thumb not in thumbprints:
                    thumbprints.append(thumb)
            except Exception:  # noqa: BLE001 - most 30 82 runs are not certificates
                pass
        position = blob.find(b"\x30\x82", position + 1)
    return thumbprints


def _der_length(blob: bytes) -> int:
    """Total length of the leading DER element, trailing padding excluded."""
    first = blob[1]
    if first < 0x80:
        return 2 + first
    count = first & 0x7F
    return 2 + count + int.from_bytes(blob[2:2 + count], "big")


# --------------------------------------------------------------------------
# Building a list (Windows host only)
# --------------------------------------------------------------------------
# Arguments reach the script block as parameters; the values are embedded as
# single-quoted PowerShell literals (quotes doubled), never interpolated.
_PS_SCRIPT = r"""
& {
  param([string]$Dir, [string]$Recurse)
  $ErrorActionPreference = 'SilentlyContinue'
  $exts = '.exe','.dll','.sys','.cpl','.scr','.ocx','.drv','.efi'
  $files = Get-ChildItem -LiteralPath $Dir -File -Recurse:($Recurse -eq 'true') |
           Where-Object { $exts -contains $_.Extension.ToLowerInvariant() }
  foreach ($f in $files) {
    $s = Get-AuthenticodeSignature -LiteralPath $f.FullName
    if ($s.Status -eq 'Valid' -and $s.SignerCertificate) {
      [pscustomobject]@{ path = $f.FullName; signer = $s.SignerCertificate.Subject; type = [string]$s.SignatureType } | ConvertTo-Json -Compress
    }
  }
} __DIR__ __RECURSE__
"""


def _ps_literal(value: str) -> str:
    return "'" + str(value).replace("'", "''") + "'"


_PS_PUBLISHERS = r"""
& {
  param([string]$Dir, [string]$Recurse)
  $ErrorActionPreference = 'SilentlyContinue'
  $exts = '.exe','.dll','.sys'
  Get-ChildItem -LiteralPath $Dir -File -Recurse:($Recurse -eq 'true') |
    Where-Object { $exts -contains $_.Extension.ToLowerInvariant() } |
    ForEach-Object {
      $s = Get-AuthenticodeSignature -LiteralPath $_.FullName
      if ($s.Status -eq 'Valid' -and $s.SignerCertificate) {
        [pscustomobject]@{ thumb = $s.SignerCertificate.Thumbprint; subject = $s.SignerCertificate.Subject } | ConvertTo-Json -Compress
      }
    }
} __DIR__ __RECURSE__
"""


def build_publishers(directory: str, output: Path, *, recurse: bool = True) -> dict:
    """Record the signing certificates Windows validates under ``directory``."""
    from collections import Counter

    script = (_PS_PUBLISHERS.replace("__DIR__", _ps_literal(directory))
              .replace("__RECURSE__", _ps_literal(str(bool(recurse)).lower())))
    completed = subprocess.run(  # noqa: S603 - fixed argv, no shell
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        shell=False, capture_output=True, timeout=7200,
    )
    seen: Counter = Counter()
    subjects: dict = {}
    for line in completed.stdout.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if line.startswith("{"):
            record = json.loads(line)
            thumb = str(record.get("thumb", "")).upper()
            if len(thumb) == 40:
                seen[thumb] += 1
                subjects[thumb] = _signer_name(record.get("subject", ""))
    output.parent.mkdir(parents=True, exist_ok=True)
    with open(output, "w", encoding="utf-8", newline="") as handle:
        handle.write("# MalSight trusted publishers: signing certificates Windows validated\n")
        handle.write("# under {0}. Thumbprint = SHA-1 of the signer certificate.\n".format(directory))
        writer = csv.writer(handle, delimiter="\t", lineterminator="\n")
        writer.writerow(("thumbprint", "subject", "files_seen"))
        for thumb, count in seen.most_common():
            writer.writerow((thumb, subjects[thumb], count))
    return {"publishers": len(seen), "files": sum(seen.values()), "output": str(output)}


def _signer_name(subject: str) -> str:
    for part in subject.split(","):
        part = part.strip()
        if part.upper().startswith("CN="):
            return part[3:].strip().strip('"')
    return subject.strip()


def build_known_good(directory: str, output: Path, *, recurse: bool = False,
                     signers: tuple = DEFAULT_SIGNERS) -> dict:
    """Verify signatures under ``directory`` and write the valid ones to a TSV.

    Uses Windows' own signature verifier, which understands catalog signing -
    the mechanism most System32 files use instead of an embedded signature.
    """
    script = (_PS_SCRIPT.replace("__DIR__", _ps_literal(directory))
              .replace("__RECURSE__", _ps_literal(str(bool(recurse)).lower())))
    completed = subprocess.run(  # noqa: S603 - fixed argv, no shell
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        shell=False, capture_output=True, timeout=7200,
    )
    rows, rejected_signer = [], 0
    for line in completed.stdout.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        record = json.loads(line)
        signer = _signer_name(record.get("signer", ""))
        if not any(signer == allowed for allowed in signers):
            rejected_signer += 1
            continue
        path = Path(record["path"])
        try:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            continue
        source = "authenticode-{0}".format((record.get("type") or "unknown").lower())
        rows.append((digest, signer, source, path.name))

    # Merge with the existing list rather than replace it. Windows Update
    # swaps system files every month; a rebuild that dropped the previous
    # versions would turn yesterday's genuine notepad.exe into an unknown
    # file. Every row was signature-verified when it was added.
    previous = _existing_rows(output)
    merged = set(rows) | previous
    output.parent.mkdir(parents=True, exist_ok=True)
    with open(output, "w", encoding="utf-8", newline="") as handle:
        handle.write("# MalSight known-good list. Exact SHA-256 matches only.\n")
        handle.write("# Built from {0} with Get-AuthenticodeSignature; signers: {1}. "
                     "Rebuilds merge, so earlier verified versions stay listed.\n".format(
                         directory, ", ".join(signers)))
        writer = csv.writer(handle, delimiter="\t", lineterminator="\n")
        writer.writerow(_HEADER)
        for row in sorted(merged):
            writer.writerow(row)
    return {"written": len(merged), "added": len(merged - previous),
            "rejected_signer": rejected_signer, "output": str(output),
            "stderr": completed.stderr.decode("utf-8", "replace")[-500:]}


def _existing_rows(output: Path) -> set:
    """Rows already in a known-good list, for merging."""
    if not output.is_file():
        return set()
    with open(output, encoding="utf-8", newline="") as handle:
        lines = [line for line in handle if line.strip() and not line.startswith("#")]
    reader = csv.reader(lines, delimiter="\t")
    header = next(reader, None)
    return {tuple(row) for row in reader if header and len(row) == len(header)}
