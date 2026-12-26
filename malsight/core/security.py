"""
MalSight :: Security control implementations (SC-1, SC-2 support, SC-3).

This module is the single chokepoint for every byte of attacker-controlled
data that touches the filesystem.  Nothing else in the codebase is permitted
to write a sample to disk.

Controls implemented here
-------------------------
SC-1  Malware defang staging
      Uploaded binaries are never persisted in executable form.  Bytes are
      masked (AES-256-GCM by default, XOR-0x55 as a dependency-free fallback)
      and written under a randomised ``<sample_id>.bin.vir`` name, stripping
      both the PE magic and any extension the OS would honour.

SC-3  Storage security
      All sample material lives under ``settings.QUARANTINE_DIR``, which is
      outside the web application's document/static root and is never mounted
      by StaticFiles.  :func:`resolve_within` enforces that every derived path
      stays inside its declared root, defeating ``..`` traversal and absolute
      path injection from filenames.

Supporting helpers
------------------
* :func:`sanitize_filename` - render an uploaded filename inert for display
  and for any downstream path construction.
* :func:`sanitize_tool_argument` - argv hardening used by
  :mod:`malsight.core.exec_guard` (SC-2).
* :func:`redact` - keep secrets out of logs and reports.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import os
import re
import secrets
import stat
import struct
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from malsight.config import settings
from malsight.core.exceptions import (
    DefangError,
    PathTraversalError,
    SecurityViolation,
    VaultIntegrityError,
)
from malsight.core.ids import is_valid_sample_id
from malsight.core.logging_conf import get_logger

log = get_logger("malsight.security")

# --------------------------------------------------------------------------
# Optional AES backend.  The system stays fully functional without it.
# --------------------------------------------------------------------------
try:  # pragma: no cover - import-time capability probe
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    _AES_AVAILABLE = True
except Exception:  # noqa: BLE001 - any import failure means "no AES"
    AESGCM = None  # type: ignore[assignment]
    _AES_AVAILABLE = False


# ==========================================================================
# Defang container format
# ==========================================================================
# Layout:
#   magic    6 bytes   b"MSVIR\x01"
#   method   1 byte    1 = XOR mask, 2 = AES-256-GCM
#   flags    1 byte    reserved, currently 0
#   origlen  8 bytes   big-endian original length
#   sha256  32 bytes   digest of the ORIGINAL plaintext (integrity + provenance)
#   noncelen 1 byte
#   nonce    N bytes
#   payload  remainder
_MAGIC = b"MSVIR\x01"
_METHOD_XOR = 1
_METHOD_AES = 2
_HEADER_STRUCT = struct.Struct(">6sBBQ32sB")
_HEADER_SIZE = _HEADER_STRUCT.size  # 49


@dataclass(frozen=True)
class VaultRecord:
    """Metadata describing one defanged sample on disk."""

    path: Path
    method: str
    original_size: int
    sha256: str
    stored_size: int

    def to_dict(self) -> dict:
        return {
            "path": str(self.path),
            "method": self.method,
            "original_size": self.original_size,
            "sha256": self.sha256,
            "stored_size": self.stored_size,
        }


# --------------------------------------------------------------------------
# Key management
# --------------------------------------------------------------------------
_KEY_FILENAME = ".defang.key"


def _key_file() -> Path:
    return settings.DATA_DIR / _KEY_FILENAME


def _harden_permissions(path: Path) -> None:
    """Best-effort 0600. On Windows this is a no-op that must not raise."""
    try:
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except (OSError, NotImplementedError):  # pragma: no cover - platform dependent
        pass


def load_or_create_master_key() -> bytes:
    """Return the 32-byte defang key.

    Priority: ``MALSIGHT_DEFANG_AES_KEY`` (hex) > on-disk key file > freshly
    generated key persisted to the key file.  Persisting matters: an ephemeral
    key would make every previously quarantined sample unreadable after a
    restart.
    """
    configured = settings.DEFANG_AES_KEY_HEX.strip()
    if configured:
        try:
            key = bytes.fromhex(configured)
        except ValueError as exc:
            raise DefangError("MALSIGHT_DEFANG_AES_KEY is not valid hex") from exc
        if len(key) != 32:
            raise DefangError("MALSIGHT_DEFANG_AES_KEY must decode to exactly 32 bytes")
        return key

    path = _key_file()
    if path.is_file():
        raw = path.read_bytes().strip()
        try:
            key = bytes.fromhex(raw.decode("ascii"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise DefangError("Corrupt defang key file at {0}".format(path)) from exc
        if len(key) == 32:
            return key
        raise DefangError("Defang key file holds {0} bytes, expected 32".format(len(key)))

    key = secrets.token_bytes(32)
    path.write_text(key.hex(), encoding="ascii")
    _harden_permissions(path)
    log.warning(
        "Generated a new defang master key",
        extra={"key_file": str(path), "control": "SC-1"},
    )
    return key


def _effective_method() -> int:
    requested = settings.DEFANG_METHOD
    if requested == "aes" and _AES_AVAILABLE:
        return _METHOD_AES
    if requested == "aes" and not _AES_AVAILABLE:
        log.warning(
            "cryptography is not installed - falling back to XOR defang masking",
            extra={"control": "SC-1", "requested": "aes", "effective": "xor"},
        )
    return _METHOD_XOR


def _xor_table(key_byte: int) -> bytes:
    return bytes(b ^ key_byte for b in range(256))


def _xor_mask(data: bytes, key_byte: int) -> bytes:
    """Symmetric byte mask. Dependency-free and - critically - enough to
    destroy the ``MZ``/``PE`` magic so no loader will ever map the file.

    Implemented with ``bytes.translate`` so a 100 MiB sample masks in C, not
    in a Python loop.
    """
    return data.translate(_xor_table(key_byte))


def defang(data: bytes) -> tuple[bytes, str, str]:
    """Mask ``data`` into the MalSight vault container.

    Returns ``(container_bytes, method_name, sha256_of_plaintext)``.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise DefangError("defang() expects raw bytes")
    data = bytes(data)
    digest = hashlib.sha256(data).digest()
    method = _effective_method()

    if method == _METHOD_AES:
        key = load_or_create_master_key()
        nonce = secrets.token_bytes(12)
        payload = AESGCM(key).encrypt(nonce, data, _MAGIC)
        method_name = "aes-256-gcm"
    else:
        nonce = b""
        payload = _xor_mask(data, settings.DEFANG_XOR_KEY)
        method_name = "xor-0x{0:02x}".format(settings.DEFANG_XOR_KEY)

    header = _HEADER_STRUCT.pack(_MAGIC, method, 0, len(data), digest, len(nonce))
    return header + nonce + payload, method_name, digest.hex()


def refang(container: bytes) -> bytes:
    """Reverse :func:`defang`, verifying the embedded SHA-256.

    Callers must treat the result as live malware: hold it in memory, hand it
    to a parser, and drop it.  Only :func:`materialize` may write it to disk,
    and only to a locked-down temporary path.
    """
    if len(container) < _HEADER_SIZE:
        raise VaultIntegrityError("Vault object is shorter than its header")

    magic, method, _flags, orig_len, digest, nonce_len = _HEADER_STRUCT.unpack(
        container[:_HEADER_SIZE]
    )
    if magic != _MAGIC:
        raise VaultIntegrityError("Vault object has an invalid magic header")

    cursor = _HEADER_SIZE
    nonce = container[cursor:cursor + nonce_len]
    payload = container[cursor + nonce_len:]

    if method == _METHOD_AES:
        if not _AES_AVAILABLE:
            raise DefangError(
                "Sample was sealed with AES-256-GCM but the cryptography "
                "package is not installed in this environment"
            )
        key = load_or_create_master_key()
        try:
            data = AESGCM(key).decrypt(nonce, payload, _MAGIC)
        except Exception as exc:  # noqa: BLE001 - InvalidTag and friends
            raise VaultIntegrityError(
                "AES-GCM authentication failed - wrong key or tampered vault object"
            ) from exc
    elif method == _METHOD_XOR:
        data = _xor_mask(payload, settings.DEFANG_XOR_KEY)
    else:
        raise VaultIntegrityError("Unknown defang method id {0}".format(method))

    if len(data) != orig_len:
        raise VaultIntegrityError(
            "Length mismatch: header says {0}, recovered {1}".format(orig_len, len(data))
        )
    if not hmac.compare_digest(hashlib.sha256(data).digest(), digest):
        raise VaultIntegrityError("SHA-256 mismatch - vault object is corrupt")
    return data


# ==========================================================================
# Path safety (SC-3)
# ==========================================================================
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_WINDOWS_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *{"COM{0}".format(i) for i in range(1, 10)},
    *{"LPT{0}".format(i) for i in range(1, 10)},
}


def sanitize_filename(name: str, *, max_length: int = 160, fallback: str = "unnamed") -> str:
    """Reduce an uploaded filename to a display-safe, path-safe token.

    Strips directory components (including Windows ``\\`` separators that
    ``os.path.basename`` ignores on POSIX), control characters, and anything
    outside ``[A-Za-z0-9._-]``.  The result is *never* used to build a storage
    path - storage names are derived from the sample id - but it is rendered
    in the UI and embedded in reports, so it must be inert.
    """
    if not name:
        return fallback
    candidate = name.replace("\\", "/").split("/")[-1]
    candidate = candidate.replace("\x00", "")
    candidate = "".join(ch for ch in candidate if ch.isprintable())
    candidate = _SAFE_NAME_RE.sub("_", candidate).strip("._-")
    if not candidate:
        return fallback
    stem = candidate.split(".")[0].upper()
    if stem in _WINDOWS_RESERVED:
        candidate = "_" + candidate
    if len(candidate) > max_length:
        head, _, tail = candidate.rpartition(".")
        if head and len(tail) <= 8:
            candidate = head[: max_length - len(tail) - 1] + "." + tail
        else:
            candidate = candidate[:max_length]
    return candidate


def resolve_within(root: Path, *parts: str) -> Path:
    """Join ``parts`` onto ``root`` and assert the result stays inside it.

    Raises :class:`PathTraversalError` on ``..`` escape, absolute components,
    or symlinked escapes.  Every filesystem read/write in MalSight that uses
    externally-influenced names goes through this function.
    """
    root = root.resolve()
    for part in parts:
        if not isinstance(part, str) or not part:
            raise PathTraversalError("Empty or non-string path component rejected")
        if "\x00" in part:
            raise PathTraversalError("NUL byte in path component")
        if Path(part).is_absolute() or part.startswith(("/", "\\")) or ":" in part:
            raise PathTraversalError("Absolute path component rejected: {0!r}".format(part))

    candidate = root.joinpath(*parts)
    try:
        resolved = candidate.resolve()
    except OSError as exc:  # pragma: no cover - exotic filesystem states
        raise PathTraversalError("Unable to resolve path {0}".format(candidate)) from exc

    if resolved != root and root not in resolved.parents:
        raise PathTraversalError(
            "Path {0} escapes its permitted root {1}".format(resolved, root)
        )
    return resolved


def assert_not_web_readable(path: Path) -> None:
    """Fail closed if a path we are about to write sits inside the static root."""
    static_root = (Path(__file__).resolve().parent.parent / "web" / "static").resolve()
    resolved = path.resolve()
    if resolved == static_root or static_root in resolved.parents:
        raise SecurityViolation(
            "Refusing to write sample material inside the web static root: {0}".format(resolved)
        )


# ==========================================================================
# Quarantine vault
# ==========================================================================
LIVE_PREFIX = "malsight_live_"


def purge_abandoned(folder: Path | None = None) -> int:
    """Shred unsealed samples left by a MalSight process that was killed.

    :meth:`QuarantineVault.materialize_bytes` cleans up in a ``finally``
    block, which a kill or a power cut skips: live samples stayed on disk for
    days (audit F-04). Called at every start. Only folders named after a
    process that no longer runs are touched. Returns how many were removed.
    """
    removed = 0
    for path in Path(folder or tempfile.gettempdir()).glob(LIVE_PREFIX + "*"):
        owner = path.name[len(LIVE_PREFIX):].split("_", 1)[0]
        if path.is_symlink() or not path.is_dir() or not owner.isdigit() or _alive(int(owner)):
            continue
        for item in path.iterdir():
            if item.is_symlink() or not item.is_file():
                continue
            with contextlib.suppress(OSError):
                with open(item, "r+b") as handle:
                    handle.write(b"\x00" * min(item.stat().st_size, 8 * 1024 * 1024))
                item.unlink()
        with contextlib.suppress(OSError):
            path.rmdir()
            removed += 1
    return removed


def _alive(pid: int) -> bool:
    if pid == os.getpid():
        return True
    try:
        if os.name == "nt":                 # os.kill(pid, 0) would end the process there
            return True
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


class QuarantineVault:
    """Owns the on-disk lifecycle of defanged samples (SC-1 + SC-3)."""

    def __init__(self, root: Path | None = None) -> None:
        self.root = (root or settings.QUARANTINE_DIR).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        assert_not_web_readable(self.root)

    # -- naming -----------------------------------------------------------
    def _object_name(self, sample_id: str) -> str:
        if not is_valid_sample_id(sample_id):
            raise SecurityViolation("Invalid sample id for vault path: {0!r}".format(sample_id))
        # Shard by year so a few hundred thousand samples do not land in one
        # directory; the year is already validated by the sample id regex.
        return sample_id + settings.QUARANTINE_SUFFIX

    def path_for(self, sample_id: str) -> Path:
        if not is_valid_sample_id(sample_id):
            raise SecurityViolation("Invalid sample id for vault path: {0!r}".format(sample_id))
        year = sample_id.split("-")[1]
        return resolve_within(self.root, year, self._object_name(sample_id))

    # -- write ------------------------------------------------------------
    def store(self, sample_id: str, data: bytes) -> VaultRecord:
        """Defang ``data`` and persist it. Returns the provenance record."""
        target = self.path_for(sample_id)
        assert_not_web_readable(target)
        target.parent.mkdir(parents=True, exist_ok=True)

        container, method_name, sha256_hex = defang(data)

        # Atomic write: a partially written vault object must never be
        # mistaken for a complete one by a concurrent analysis run.
        fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), suffix=".part")
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(container)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, target)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
        _harden_permissions(target)

        log.info(
            "Sample sealed into quarantine",
            extra={
                "control": "SC-1",
                "sample_id": sample_id,
                "method": method_name,
                "original_size": len(data),
                "stored_size": len(container),
                "sha256": sha256_hex,
            },
        )
        return VaultRecord(
            path=target,
            method=method_name,
            original_size=len(data),
            sha256=sha256_hex,
            stored_size=len(container),
        )

    # -- read -------------------------------------------------------------
    def load(self, sample_id: str) -> bytes:
        """Return the original sample bytes. The caller holds live malware."""
        path = self.path_for(sample_id)
        if not path.is_file():
            raise VaultIntegrityError("No vault object for sample {0}".format(sample_id))
        return refang(path.read_bytes())

    def exists(self, sample_id: str) -> bool:
        try:
            return self.path_for(sample_id).is_file()
        except SecurityViolation:
            return False

    def stored_size(self, sample_id: str) -> int:
        path = self.path_for(sample_id)
        return path.stat().st_size if path.is_file() else 0

    @contextmanager
    def materialize(self, sample_id: str, *, suffix: str = ".vir") -> Iterator[Path]:
        """Temporarily write refanged bytes for a native tool that needs a path.

        The file is created in a private temporary directory with a
        non-executable suffix, is never placed on ``PATH`` or inside the web
        root, and is shredded on exit even if the tool crashes.  This is the
        *only* code path in MalSight that puts live sample bytes on disk, and
        it exists solely because YARA/capa/Ghidra take a filename.
        """
        with self.materialize_bytes(self.load(sample_id), sample_id, suffix=suffix) as path:
            yield path

    @contextmanager
    def materialize_bytes(self, data: bytes, name: str, *,
                          suffix: str = ".vir") -> Iterator[Path]:
        """The same shredding temp file for bytes that are not in the vault
        themselves - a payload unpacked from a vaulted sample in memory."""
        if not name or _SAFE_NAME_RE.search(name):
            raise SecurityViolation("Unsafe temp-file name: {0!r}".format(name))
        # The process id lets a later start recognise folders whose owner died.
        tmpdir = tempfile.mkdtemp(prefix="{0}{1}_".format(LIVE_PREFIX, os.getpid()))
        target = Path(tmpdir) / (name + suffix)
        sample_id = name
        try:
            with open(target, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            _harden_permissions(target)
            log.debug(
                "Materialized sample for native tooling",
                extra={"sample_id": sample_id, "path": str(target), "control": "SC-1"},
            )
            yield target
        finally:
            try:
                if target.exists():
                    # Overwrite before unlink so the bytes do not linger in
                    # free space on the analyst workstation.
                    with open(target, "r+b") as handle:
                        length = handle.seek(0, os.SEEK_END)
                        handle.seek(0)
                        handle.write(b"\x00" * min(length, 8 * 1024 * 1024))
                        handle.flush()
                    target.unlink()
            except OSError:  # pragma: no cover - best effort shredding
                log.warning("Failed to shred temp sample", extra={"path": str(target)})
            try:
                os.rmdir(tmpdir)
            except OSError:
                pass

    def delete(self, sample_id: str) -> bool:
        path = self.path_for(sample_id)
        if not path.is_file():
            return False
        path.unlink()
        log.info("Vault object deleted", extra={"sample_id": sample_id, "control": "SC-1"})
        return True


# ==========================================================================
# argv hardening (supports SC-2) and log hygiene
# ==========================================================================
_ARG_SAFE_RE = re.compile(r"^[A-Za-z0-9 ._:+=@/\\-]{1,4096}$")


def sanitize_tool_argument(value: object, *, allow_path: bool = False) -> str:
    """Validate one element of an argv array before it reaches subprocess.

    With ``shell=False`` there is no shell to inject into, but argument
    *injection* is still real: a crafted value starting with ``-`` can turn
    into an option, and NUL bytes truncate the string at the OS boundary.  We
    therefore require a conservative character class and reject anything that
    looks like an unexpected flag.
    """
    if isinstance(value, Path):
        value = str(value)
    if not isinstance(value, str):
        raise SecurityViolation("Tool argument must be a string, got {0}".format(type(value).__name__))
    if "\x00" in value:
        raise SecurityViolation("NUL byte in tool argument")
    if not value:
        raise SecurityViolation("Empty tool argument rejected")
    if not _ARG_SAFE_RE.match(value):
        raise SecurityViolation("Tool argument contains disallowed characters: {0!r}".format(value[:120]))
    if not allow_path and value.startswith("-") and len(value) > 2 and " " in value:
        raise SecurityViolation("Suspicious compound flag argument: {0!r}".format(value[:120]))
    return value


def redact(value: str, *, keep: int = 4) -> str:
    """Mask a secret for logs/reports, preserving a short prefix for support."""
    if not value:
        return ""
    if len(value) <= keep:
        return "*" * len(value)
    return value[:keep] + "*" * (len(value) - keep)


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def generate_csrf_token() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("=")


# Shared singleton used across the pipeline.
vault = QuarantineVault()
