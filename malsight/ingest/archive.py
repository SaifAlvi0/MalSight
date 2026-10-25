"""
MalSight :: Component 1 - password-protected sample archives.

Malware is exchanged as encrypted zips (MalwareBazaar, VirusShare, vx-underground
and most CTF and course material use the password ``infected``). The
encryption is not secrecy - the password is public - it is a handling control:
an encrypted archive cannot be launched by a double-click, mail gateways and
endpoint antivirus leave it alone, and nobody opens it by accident.

This module preserves that property all the way into the vault. Members are
decrypted **in memory** and handed straight to :func:`ingest_sample`, which
seals them (SC-1). The live executable never exists as a plain file on disk.

Defences against hostile archives
---------------------------------
* member count, per-member size and total expanded size are capped before
  anything is decompressed (zip bombs);
* directory entries, links and path components in member names are discarded -
  only the sanitised basename is used (path traversal);
* nested archives are not unpacked recursively.
"""
from __future__ import annotations

import io
import zipfile
from dataclasses import dataclass

from malsight.config import settings
from malsight.core.exceptions import IngestError, MalformedSampleError
from malsight.core.security import sanitize_filename

try:
    import pyzipper as _zip

    _AES_SUPPORTED = True
except Exception:  # noqa: BLE001 - stdlib zipfile still reads ZipCrypto archives
    _zip = zipfile
    _AES_SUPPORTED = False

# pyzipper ships its own copy of zipfile, so its BadZipFile is a distinct class.
_BAD_ZIP = tuple({zipfile.BadZipFile, getattr(_zip, "BadZipFile", zipfile.BadZipFile)})

ARCHIVE_EXTENSIONS = frozenset({".zip"})
DEFAULT_PASSWORD = "infected"
MAX_MEMBERS = 32
MAX_EXPANSION = 8          # total expanded size may not exceed this multiple of the cap


class ArchivePasswordError(IngestError):
    """The archive is encrypted and the password did not open it."""

    code = "archive_password"


@dataclass(frozen=True)
class ArchiveMember:
    name: str
    data: bytes


def is_archive(filename: str) -> bool:
    return any(filename.lower().endswith(ext) for ext in ARCHIVE_EXTENSIONS)


def extract_members(blob: bytes, password: str | None = DEFAULT_PASSWORD) -> list[ArchiveMember]:
    """Decrypt an archive in memory and return its file members."""
    try:
        archive = _zip.ZipFile(io.BytesIO(blob)) if not _AES_SUPPORTED \
            else _zip.AESZipFile(io.BytesIO(blob))
    except _BAD_ZIP as exc:
        raise MalformedSampleError("Not a valid zip archive: {0}".format(exc)) from exc

    with archive:
        infos = [info for info in archive.infolist() if not info.is_dir()]
        if not infos:
            raise MalformedSampleError("The archive contains no files")
        if len(infos) > MAX_MEMBERS:
            raise MalformedSampleError(
                "The archive holds {0} files; at most {1} are accepted per upload".format(
                    len(infos), MAX_MEMBERS))

        cap = settings.MAX_UPLOAD_BYTES
        oversized = [i.filename for i in infos if i.file_size > cap]
        if oversized:
            raise MalformedSampleError(
                "Archive member exceeds the {0:.0f} MiB limit: {1}".format(
                    cap / 1048576, sanitize_filename(oversized[0])))
        if sum(i.file_size for i in infos) > cap * MAX_EXPANSION:
            raise MalformedSampleError("The archive expands beyond the accepted total size")

        if password:
            archive.setpassword(password.encode("utf-8"))

        members: list[ArchiveMember] = []
        for info in infos:
            name = sanitize_filename(info.filename.replace("\\", "/").rsplit("/", 1)[-1])
            try:
                # read() enforces the declared size, so a member that lies in
                # its header about its length fails here rather than ballooning.
                data = archive.read(info)
            except RuntimeError as exc:
                text = str(exc).lower()
                if "password" in text or "encrypted" in text:
                    raise ArchivePasswordError(
                        "The archive is encrypted and the password did not open it. "
                        "Malware archives normally use 'infected'.") from exc
                raise MalformedSampleError("Could not read {0}: {1}".format(name, exc)) from exc
            except NotImplementedError as exc:
                raise MalformedSampleError(
                    "Unsupported compression or encryption in {0}{1}".format(
                        name, "" if _AES_SUPPORTED else " (install pyzipper for AES zips)")
                ) from exc
            except _BAD_ZIP as exc:
                raise MalformedSampleError("Corrupt member {0}: {1}".format(name, exc)) from exc
            members.append(ArchiveMember(name=name, data=data))
        return members
