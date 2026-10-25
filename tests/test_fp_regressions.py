"""False positives found by running the native tools over clean software.

Each test pins one cause observed on a real, legitimately signed program in
the Docker evaluation (Epic Games updater, VMware vnetlib64, Discord, Chrome).
"""
from __future__ import annotations

import struct

from malsight.tools import floss_tool
from malsight.tools.pe_structure import parse_pe
from malsight.tools.strings_extract import ExtractedString, StringHarvest
from tests.make_fixtures import build_pe, fixtures


def _benign() -> bytes:
    spec = next(s for s in fixtures() if s.filename == "benign_tool.exe")
    return build_pe(spec)


def _with_security_directory(data: bytes, offset: int, size: int) -> bytes:
    """Point the PE's SECURITY data directory (index 4) at offset/size."""
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    magic = struct.unpack_from("<H", data, pe_offset + 24)[0]
    dirs = pe_offset + 24 + (112 if magic == 0x20B else 96)
    buf = bytearray(data)
    struct.pack_into("<II", buf, dirs + 4 * 8, offset, size)
    return bytes(buf)


class TestOverlayExcludesSignature:
    def test_certificate_alone_is_not_overlay(self):
        base = _benign()
        signed = _with_security_directory(base + b"\x30" * 10680, len(base), 10680)
        pe = parse_pe(signed)
        assert pe.certificate_size == 10680
        assert pe.overlay_size == 0

    def test_data_before_the_certificate_is_still_overlay(self):
        base = _benign()
        payload = bytes(range(256)) * 64            # an installer's appended archive
        signed = _with_security_directory(base + payload + b"\x30" * 4096,
                                          len(base) + len(payload), 4096)
        pe = parse_pe(signed)
        assert pe.certificate_size == 4096
        assert pe.overlay_size == len(payload)

    def test_unsigned_overlay_unchanged(self):
        base = _benign()
        assert parse_pe(base + b"\x90" * 5000).overlay_size == 5000


class TestRansomNote:
    def _emit(self, strings):
        from malsight.tools.base import StaticToolResult

        found = StringHarvest()
        found.static = [ExtractedString(value=s, offset=i, encoding="ascii")
                        for i, s in enumerate(strings)]
        result = StaticToolResult(tool="floss")
        floss_tool.FlossTool()._emit(result, found, "native")
        return [e for e in result.evidence if e["key"] == "strings.ransom_note"]

    def test_generic_words_are_not_a_ransom_note(self):
        # Help-text and wallet vocabulary from legitimate software.
        assert not self._emit(["Contact us at support@example.com",
                               "Recover your data from the cloud backup",
                               "Bitcoin wallet support", "ransomware protection"])

    def test_extortion_phrase_with_payment_detail_is(self):
        assert self._emit(["All your files have been encrypted!",
                           "Send 0.5 bitcoin to the address below",
                           "Contact us at decrypt@example.onion"])
