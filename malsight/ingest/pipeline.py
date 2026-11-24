"""
MalSight :: Components 1 and 2 - secure ingestion and pre-processing.

Order of operations matters here and is deliberate:

    validate -> identify -> hash -> deduplicate -> seal -> index

Validation and identification happen entirely in memory, *before* anything is
written, so a rejected upload never touches the filesystem.  Sealing (SC-1)
happens before the database row exists, so there is no window in which the
index points at an unsealed file.  If sealing fails, nothing is indexed.
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy.orm import Session

from malsight.config import settings
from malsight.core.hashing import HashSet, compute_hashset
from malsight.core.logging_conf import get_logger
from malsight.core.security import sanitize_filename, vault
from malsight.core.exceptions import (
    EmptyUploadError,
    FileTooLargeError,
    MalformedSampleError,
    UnsupportedFileTypeError,
)
from malsight.db import repository as repo
from malsight.db.models import Sample, SampleStatus
from malsight.ingest.magic import FileIdentification, identify

log = get_logger("malsight.ingest")


@dataclass
class IngestResult:
    """Everything the API layer needs to answer an upload request."""

    sample: Sample
    identification: FileIdentification
    hashes: HashSet
    is_duplicate: bool = False
    warnings: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "sample": self.sample.to_dict(),
            "identification": self.identification.to_dict(),
            "is_duplicate": self.is_duplicate,
            "warnings": self.warnings,
        }


# ==========================================================================
# Component 1 :: validation
# ==========================================================================
def extract_extension(filename: str) -> str:
    """Lowercase final extension of a filename, '' when there is none.

    Uses the *last* component only, after the sanitizer has stripped any
    directory parts, so ``..\\..\\evil.exe`` and ``a.exe.txt`` both resolve
    honestly.
    """
    name = sanitize_filename(filename)
    suffix = Path(name).suffix.lower()
    return suffix if suffix else ""


def validate_upload(filename: str, size: int) -> str:
    """Reject anything outside the accepted envelope. Returns the extension.

    Raised before a single byte is persisted.
    """
    if size <= 0:
        raise EmptyUploadError("The uploaded file is empty")

    if size < settings.MIN_UPLOAD_BYTES:
        raise MalformedSampleError(
            "File is {0} bytes - too small to be a file MalSight can analyse".format(size)
        )

    if size > settings.MAX_UPLOAD_BYTES:
        raise FileTooLargeError(
            "File is {0:.1f} MiB; the limit is {1:.0f} MiB".format(
                size / 1048576, settings.MAX_UPLOAD_BYTES / 1048576
            ),
            detail={"size": size, "limit": settings.MAX_UPLOAD_BYTES},
        )

    extension = extract_extension(filename)
    if not extension:
        raise UnsupportedFileTypeError(
            "The file has no extension. MalSight v1 accepts: {0}".format(
                ", ".join(sorted(settings.ALLOWED_EXTENSIONS))
            )
        )

    if extension in settings.FUTURE_EXTENSIONS:
        raise UnsupportedFileTypeError(
            "{0} files are on the roadmap but have no analysis pipeline in v1. "
            "Accepted today: {1}".format(extension, ", ".join(sorted(settings.ALLOWED_EXTENSIONS))),
            detail={"extension": extension, "status": "planned"},
        )

    if extension not in settings.ALLOWED_EXTENSIONS:
        raise UnsupportedFileTypeError(
            "{0} is not an accepted file type. Accepted: {1}".format(
                extension, ", ".join(sorted(settings.ALLOWED_EXTENSIONS))
            ),
            detail={"extension": extension},
        )

    return extension


# Content formats a pipeline analyses, and the extensions that may carry them.
# An Office extension on a PE, or a PE extension on a document, is refused:
# the bytes decide, and a mismatch is a finding the analyst should see first.
_FORMATS_BY_EXTENSION_GROUP = (
    (lambda ext: ext in settings.OFFICE_EXTENSIONS, {"ole2", "ooxml", "rtf"},
     "an Office document"),
    (lambda ext: ext in settings.PDF_EXTENSIONS, {"pdf"}, "a PDF document"),
    (lambda ext: ext in settings.SCRIPT_EXTENSIONS, {"script"}, "a script"),
)


def validate_content(identification: FileIdentification, extension: str) -> None:
    """Content-based gate. The extension got the file in the door; the bytes
    decide whether it stays.

    A file whose content no pipeline analyses is refused rather than
    quarantined - there is nothing MalSight could tell an analyst about it,
    and the vault should not accumulate material no pipeline will ever read.
    """
    if identification.is_pe:
        return
    for matches, formats, _ in _FORMATS_BY_EXTENSION_GROUP:
        if matches(extension) and identification.file_format in formats:
            return

    expected = next((label for matches, _, label in _FORMATS_BY_EXTENSION_GROUP
                     if matches(extension)), "a Windows PE")
    raise UnsupportedFileTypeError(
        "The {0} extension was accepted, but the file's contents are '{1}', not "
        "{2}.".format(extension, identification.label, expected),
        detail={
            "declared_extension": extension,
            "detected_format": identification.file_format,
            "detected_label": identification.label,
            "magic_bytes": identification.magic_signature,
        },
    )


# ==========================================================================
# Component 2 :: pre-processing
# ==========================================================================
def ingest_sample(
    session: Session,
    *,
    filename: str,
    data: bytes,
    submitted_by: str = "analyst",
    source_ip: str | None = None,
    channel: str = "web",
    enforce_pe: bool = True,
) -> IngestResult:
    """Validate, identify, hash, seal and index one uploaded binary."""
    warnings: list[str] = []

    # ---- 1. envelope validation (nothing on disk yet) ------------------
    extension = validate_upload(filename, len(data))

    # ---- 2. identification from magic bytes ---------------------------
    identification = identify(data, declared_extension=extension)
    if enforce_pe:
        validate_content(identification, extension)
    warnings.extend(identification.warnings)

    extension_matches = not any(
        "Extension" in warning for warning in identification.warnings
    )

    # ---- 3. hashing ----------------------------------------------------
    hashes = compute_hashset(data)

    # ---- 4. deduplication ---------------------------------------------
    existing = repo.get_sample_by_sha256(session, hashes.sha256)
    if existing is not None:
        log.info(
            "Duplicate upload rejected at the index, existing sample returned",
            extra={"sample_id": existing.sample_id, "sha256": hashes.sha256},
        )
        repo.audit(
            session,
            action="sample.upload.duplicate",
            actor=submitted_by,
            target_type="sample",
            target_id=existing.sample_id,
            source_ip=source_ip,
            detail={"sha256": hashes.sha256, "filename": sanitize_filename(filename)},
        )
        warnings.append(
            "This binary is already in the evidence store as {0} (uploaded {1}).".format(
                existing.sample_id,
                existing.created_at.strftime("%Y-%m-%d %H:%M UTC") if existing.created_at else "earlier",
            )
        )
        return IngestResult(
            sample=existing,
            identification=identification,
            hashes=hashes,
            is_duplicate=True,
            warnings=warnings,
        )

    # ---- 5. seal into quarantine (SC-1) before indexing ----------------
    sample_id = repo.allocate_sample_id(session)
    record = vault.store(sample_id, data)

    # ---- 6. index ------------------------------------------------------
    safe_name = sanitize_filename(filename)
    try:
        sample = repo.create_sample(
            session,
            sample_id=sample_id,
            original_filename=filename[:512],
            safe_filename=safe_name,
            extension=extension,
            submitted_by=submitted_by,
            source_ip=source_ip,
            submission_channel=channel,
            size=hashes.size,
            md5=hashes.md5,
            sha1=hashes.sha1,
            sha256=hashes.sha256,
            sha512=hashes.sha512,
            tlsh=hashes.tlsh,
            tlsh_impl=hashes.tlsh_impl,
            ssdeep=hashes.ssdeep,
            ssdeep_impl=hashes.ssdeep_impl,
            entropy=hashes.entropy,
            chi_square=float(hashes.extra.get("chi_square", 0.0)),
            magic_signature=identification.magic_signature,
            mime_type=identification.mime_type,
            file_format=identification.file_format,
            pe_subsystem=identification.subsystem,
            architecture=identification.architecture,
            bitness=identification.bitness,
            extension_matches_content=extension_matches,
            vault_path=str(record.path),
            defang_method=record.method,
            stored_size=record.stored_size,
            status=SampleStatus.RECEIVED,
            tags=_initial_tags(identification, hashes),
        )
    except Exception:
        # Never leave a sealed object the index does not know about.
        vault.delete(sample_id)
        raise

    repo.audit(
        session,
        action="sample.upload",
        actor=submitted_by,
        target_type="sample",
        target_id=sample_id,
        source_ip=source_ip,
        control="SC-1",
        detail={
            "filename": safe_name,
            "size": hashes.size,
            "sha256": hashes.sha256,
            "format": identification.file_format,
            "shape": identification.shape,
            "defang_method": record.method,
            "channel": channel,
        },
    )

    log.info(
        "Sample ingested",
        extra={
            "sample_id": sample_id,
            "filename": safe_name,
            "size": hashes.size,
            "format": identification.file_format,
            "arch": identification.architecture,
            "entropy": round(hashes.entropy, 3),
        },
    )

    return IngestResult(
        sample=sample,
        identification=identification,
        hashes=hashes,
        is_duplicate=False,
        warnings=warnings,
    )


def _initial_tags(identification: FileIdentification, hashes: HashSet) -> list:
    """Cheap triage tags attached at ingest time, before any tool runs.

    These are visible on the dashboard the instant an upload lands, which is
    what makes the queue scannable while deeper analysis is still running.
    """
    tags: list[str] = []
    if identification.shape != "unknown":
        tags.append(identification.shape)
    if identification.architecture:
        tags.append(identification.architecture)
    if identification.subsystem == "NATIVE":
        tags.append("kernel-mode")
    if hashes.entropy >= 7.2:
        tags.append("high-entropy")
    elif hashes.entropy <= 4.5:
        tags.append("low-entropy")
    if identification.warnings:
        tags.append("header-anomaly")
    if hashes.size < 16 * 1024:
        tags.append("tiny")
    elif hashes.size > 16 * 1024 * 1024:
        tags.append("large")
    return tags


# ==========================================================================
# Streaming helper for the web layer
# ==========================================================================
async def read_upload(upload, *, limit: int | None = None) -> bytes:
    """Read a Starlette ``UploadFile`` with a hard byte ceiling.

    Enforcing the limit during the read - rather than after - means an
    oversized upload is abandoned mid-stream instead of being buffered in
    full and then rejected.
    """
    limit = limit or settings.MAX_UPLOAD_BYTES
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await upload.read(settings.UPLOAD_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise FileTooLargeError(
                "Upload exceeded the {0:.0f} MiB limit and was aborted".format(limit / 1048576),
                detail={"limit": limit},
            )
        chunks.append(chunk)
    return b"".join(chunks)


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)
