"""Encrypted sample archives: opened in memory, sealed without touching disk."""
from __future__ import annotations

import io
import zipfile

import pytest

from malsight.core.exceptions import MalformedSampleError
from malsight.ingest import archive as archive_mod
from malsight.ingest.archive import ArchivePasswordError, extract_members, is_archive
from tests.make_fixtures import build_pe, fixtures

pyzipper = pytest.importorskip("pyzipper")


def _benign_pe() -> bytes:
    spec = next(s for s in fixtures() if s.filename == "benign_tool.exe")
    return build_pe(spec)


def _aes_zip(members: dict, password: bytes = b"infected") -> bytes:
    buffer = io.BytesIO()
    with pyzipper.AESZipFile(buffer, "w", compression=pyzipper.ZIP_DEFLATED,
                             encryption=pyzipper.WZ_AES) as archive:
        archive.setpassword(password)
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


class TestExtraction:
    def test_detects_archives_by_extension(self):
        assert is_archive("sample.ZIP")
        assert not is_archive("sample.exe")

    def test_aes_archive_opens_with_default_password(self):
        pe = _benign_pe()
        members = extract_members(_aes_zip({"abc.exe": pe}))
        assert [(m.name, m.data) for m in members] == [("abc.exe", pe)]

    def test_wrong_password_is_a_clear_error(self):
        blob = _aes_zip({"abc.exe": _benign_pe()}, password=b"something-else")
        with pytest.raises(ArchivePasswordError):
            extract_members(blob, "infected")

    def test_member_paths_are_reduced_to_a_basename(self):
        blob = _aes_zip({"../../windows/evil.exe": _benign_pe()})
        assert extract_members(blob)[0].name == "evil.exe"

    def test_directories_are_skipped_and_empty_archives_refused(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("folder/", b"")
        with pytest.raises(MalformedSampleError):
            extract_members(buffer.getvalue())

    def test_not_a_zip(self):
        with pytest.raises(MalformedSampleError):
            extract_members(b"MZ" + b"\0" * 200)

    def test_zip_bomb_is_refused_before_decompression(self, monkeypatch):
        monkeypatch.setattr(archive_mod.settings, "MAX_UPLOAD_BYTES", 4096)
        bomb = _aes_zip({"big.bin": b"\0" * 50_000})
        with pytest.raises(MalformedSampleError, match="exceeds"):
            extract_members(bomb)

    def test_member_count_is_capped(self, monkeypatch):
        monkeypatch.setattr(archive_mod, "MAX_MEMBERS", 3)
        blob = _aes_zip({"f{0}.exe".format(i): b"x" * 100 for i in range(5)})
        with pytest.raises(MalformedSampleError, match="at most 3"):
            extract_members(blob)


class TestIngestFromArchive:
    def test_member_is_sealed_and_never_written_plain(self, tmp_path, monkeypatch):
        """End to end: archive -> ingest -> vault. The vault must hold only the
        sealed container, never the PE bytes."""
        from malsight.core.security import vault
        from malsight.db.base import SessionLocal, init_db
        from malsight.ingest.pipeline import ingest_sample

        init_db()
        pe = _benign_pe()
        member = extract_members(_aes_zip({"archived_tool.exe": pe}))[0]

        session = SessionLocal()
        try:
            result = ingest_sample(session, filename=member.name, data=member.data,
                                   submitted_by="test", channel="test-archive")
            session.commit()
            stored = vault.path_for(result.sample.sample_id)
            assert stored.exists()
            assert pe not in stored.read_bytes()          # sealed, not plain
            assert vault.load(result.sample.sample_id) == pe   # and recoverable
        finally:
            session.close()
