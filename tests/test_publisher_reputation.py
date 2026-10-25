"""Second-tier reputation: trusted publisher certificates."""
from __future__ import annotations

import datetime as dt
import hashlib
import struct

import pytest

from malsight.intel import reputation
from malsight.tools import reputation_tool
from malsight.tools.base import ToolContext
from tests.make_fixtures import build_pe, fixtures

x509 = pytest.importorskip("cryptography.x509")


def _test_certificate() -> bytes:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "MalSight Test Publisher")])
    now = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1234)
            .not_valid_before(now).not_valid_after(now + dt.timedelta(days=365))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


def _signed_like(cert_der: bytes) -> bytes:
    """A fixture PE whose SECURITY directory holds a WIN_CERTIFICATE carrying
    the certificate (structurally; the signature itself is not real)."""
    spec = next(s for s in fixtures() if s.filename == "benign_tool.exe")
    base = build_pe(spec)
    blob = b"\x30\x82" + struct.pack(">H", len(cert_der) + 4) + b"\x06\x00" + cert_der
    entry = struct.pack("<IHH", 8 + len(blob), 0x0200, 0x0002) + blob
    entry += b"\x00" * (-len(entry) % 8)
    data = bytearray(base + entry)
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    magic = struct.unpack_from("<H", data, pe_offset + 24)[0]
    dirs = pe_offset + 24 + (112 if magic == 0x20B else 96)
    struct.pack_into("<II", data, dirs + 4 * 8, len(base), len(entry))
    return bytes(data)


@pytest.fixture()
def publisher_env(tmp_path, monkeypatch):
    cert = _test_certificate()
    thumb = hashlib.sha1(cert).hexdigest().upper()
    (tmp_path / "publishers-test.tsv").write_text(
        "thumbprint\tsubject\tfiles_seen\n{0}\tMalSight Test Publisher\t12\n".format(thumb),
        encoding="utf-8")
    monkeypatch.setattr(reputation, "publishers", reputation.PublisherStore(tmp_path))
    monkeypatch.setattr(reputation_tool, "publishers", reputation.publishers)
    monkeypatch.setattr(reputation_tool, "store", reputation.ReputationStore(tmp_path))
    return cert, thumb


def test_certificates_are_found_in_the_signature_block(publisher_env):
    cert, thumb = publisher_env
    assert thumb in reputation.signer_thumbprints(_signed_like(cert))


def test_unsigned_file_has_no_thumbprints():
    spec = next(s for s in fixtures() if s.filename == "benign_tool.exe")
    assert reputation.signer_thumbprints(build_pe(spec)) == []


def test_publisher_list_is_not_mistaken_for_a_hash_list(publisher_env, tmp_path):
    assert reputation.ReputationStore(tmp_path).size() == 0


def _run(data):
    from malsight.ingest.magic import identify

    ctx = ToolContext(sample_id="MS-2026-PUBL1", data=data, identification=identify(data, ".exe"))
    return reputation_tool.ReputationTool().analyze(ctx)


def test_trusted_publisher_with_intact_signature_weighs_benign(publisher_env, monkeypatch):
    cert, _ = publisher_env
    monkeypatch.setattr(reputation_tool, "_signature_intact", lambda data: True)
    result = _run(_signed_like(cert))
    item = next(e for e in result.evidence if e["key"] == reputation_tool.PUBLISHER_KEY)
    assert item["direction"] == "contradictory" and item["weight"] == 8.0
    assert result.summary["publisher_match"] is True


def test_reused_signature_blob_earns_nothing(publisher_env, monkeypatch):
    cert, _ = publisher_env
    monkeypatch.setattr(reputation_tool, "_signature_intact", lambda data: False)
    result = _run(_signed_like(cert))
    keys = {e["key"]: e for e in result.evidence}
    assert reputation_tool.PUBLISHER_KEY not in keys
    assert keys["reputation.publisher_mismatch"]["weight"] == 0
