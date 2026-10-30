"""The pure-Python TLSH port must agree with Trend Micro's reference library.

The expected digests below were produced by py-tlsh 4.x inside the MalSight
Docker image. A broader randomised comparison (about 3,000 inputs and 3,000
digest pairs, zero mismatches) is run the same way when the port changes.
"""
from __future__ import annotations

import random

import pytest

from malsight.core import hashing, tlsh_ref


def _sample(seed: int, length: int, alphabet: int) -> bytes:
    rng = random.Random(seed)
    return bytes(rng.randrange(alphabet) for _ in range(length))


REFERENCE = [
    (1, 50, 256, "T15F900215111895942741098117C18F0548590533E35E508214D66611655C26D20E1515"),
    (2, 300, 256, "T10DE0E7C181154F1F84C5D5245D49743DB1404AFF25C2C97CDD05C6171673248DB1711D"),
    (3, 656, 256, "T1EBF083A4290C66988DFA0463ABF33E01C3230D963B792C2F138AD69246825667CB8C59"),
    (4, 657, 64, "T1CB018D9E40AAC200C0AC136E38733AAB0403D92B02F8E4EA213C6F8B18208A6C3C4A14"),
    (5, 3199, 16, "T139611A5098E8B4735F9BC303EFA1E8A16016F005505F3C6B24870B569982B747FAB28B"),
    (6, 3200, 256, "T1C5616DAD8019777AC7063ADA7DCE4454AC6AC0B24C408AF6F4159390DE8DBF25126812"),
    (7, 70_000, 256, "T14F6302CFB9D6499266FC2A81508F14B840D3FB31DF197CD2A807AA3CDCAD25E53A9354"),
    (8, 5_000, 4, "T1A2A1C602975B3742356D0D1810BE1B2AD312BA153B27CBF7A51D7E7AA2BB2C2379025C"),
    (9, 200_000, 256, "T160141257FF10E768F3C3740115F9E51BCACDAEF232B624AA48163B521D6A15650A3839"),
]


@pytest.mark.parametrize("seed,length,alphabet,expected", REFERENCE)
def test_digest_matches_reference(seed, length, alphabet, expected):
    assert tlsh_ref.tlsh_hash(_sample(seed, length, alphabet)) == expected


def test_distance_matches_reference():
    a, b = REFERENCE[6][3], REFERENCE[8][3]
    assert tlsh_ref.tlsh_diff(a, b) == 337
    assert tlsh_ref.tlsh_diff(a, b, include_length=False) == 205
    assert tlsh_ref.tlsh_diff(a, a) == 0


def test_vectorised_and_plain_paths_agree():
    rng = random.Random(42)
    for _ in range(60):
        data = bytes(rng.randrange(rng.choice([2, 16, 256]))
                     for _ in range(rng.choice([50, 777, 9_000])))
        assert tlsh_ref._buckets_python(data) == tlsh_ref._buckets_numpy(data)


def test_no_digest_for_short_or_flat_input():
    assert tlsh_ref.tlsh_hash(b"x" * 49) is None
    assert tlsh_ref.tlsh_hash(b"\x00" * 4096) is None


def test_hashing_uses_a_reference_implementation():
    digest, impl = hashing.compute_tlsh(_sample(7, 70_000, 256))
    assert digest == REFERENCE[6][3]
    assert impl in hashing.TLSH_REFERENCE_IMPLS
    assert hashing.tlsh_comparable("native", "reference")
    assert not hashing.tlsh_comparable("malsight_fallback", "reference")


def test_matches_py_tlsh_when_installed():
    tlsh = pytest.importorskip("tlsh")
    rng = random.Random(5)
    for _ in range(200):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(50, 20_000)))
        expected = tlsh.hash(data)
        assert tlsh_ref.tlsh_hash(data) == (None if expected in ("", "TNULL") else expected)
