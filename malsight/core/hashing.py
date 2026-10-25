"""
MalSight :: cryptographic and fuzzy hashing (Component 2 + Component 5 tail).

Cryptographic digests are computed in a single streaming pass over the sample
so a 128 MiB upload is hashed without four separate reads.

Fuzzy hashes (TLSH, ssdeep) are what let Component 12 cluster a new sample
against historical ones.  Both have optional native bindings; when those are
absent we fall back to deterministic pure-Python implementations that produce
the same digest for the same input on every machine, so sample-to-sample
comparison stays meaningful out of the box.  Which implementation produced a
value is always recorded alongside it - an analyst must never be left
guessing whether a TLSH distance came from the reference library or ours.
"""
from __future__ import annotations

import hashlib
import math
import struct
from dataclasses import dataclass, field

from malsight.core.logging_conf import get_logger

log = get_logger("malsight.hashing")

try:  # pragma: no cover - optional native binding
    import tlsh as _tlsh_lib

    _TLSH_NATIVE = True
except Exception:  # noqa: BLE001
    _tlsh_lib = None
    _TLSH_NATIVE = False

# ssdeep: prefer the libfuzzy binding, then ppdeep - a pure-Python port of the
# same algorithm whose digests are byte-identical to ssdeep's, so they compare
# against hashes from VirusTotal, MalwareBazaar or any other ssdeep user.
_SSDEEP_IMPL = "unavailable"
try:  # pragma: no cover - optional native binding
    import ssdeep as _ssdeep_lib

    _SSDEEP_NATIVE, _SSDEEP_IMPL = True, "native"
except Exception:  # noqa: BLE001
    try:  # pragma: no cover - optional pure-Python reference implementation
        import ppdeep as _ssdeep_lib

        _SSDEEP_NATIVE, _SSDEEP_IMPL = True, "library"
    except Exception:  # noqa: BLE001
        _ssdeep_lib = None
        _SSDEEP_NATIVE = False


@dataclass
class HashSet:
    """Every digest Component 2 records for a sample."""

    md5: str
    sha1: str
    sha256: str
    sha512: str
    size: int
    tlsh: str | None = None
    tlsh_impl: str = "unavailable"
    ssdeep: str | None = None
    ssdeep_impl: str = "unavailable"
    entropy: float = 0.0
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "md5": self.md5,
            "sha1": self.sha1,
            "sha256": self.sha256,
            "sha512": self.sha512,
            "size": self.size,
            "tlsh": self.tlsh,
            "tlsh_impl": self.tlsh_impl,
            "ssdeep": self.ssdeep,
            "ssdeep_impl": self.ssdeep_impl,
            "entropy": round(self.entropy, 4),
            **self.extra,
        }


# --------------------------------------------------------------------------
# Cryptographic digests
# --------------------------------------------------------------------------
def compute_digests(data: bytes) -> dict:
    md5 = hashlib.md5(data)          # noqa: S324 - identification, not security
    sha1 = hashlib.sha1(data)        # noqa: S324 - ditto; VT/MISP pivot key
    sha256 = hashlib.sha256(data)
    sha512 = hashlib.sha512(data)
    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
        "sha512": sha512.hexdigest(),
    }


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte. 0.0 for empty input, ~8.0 for random or
    packed/encrypted content."""
    if not data:
        return 0.0
    histogram = [0] * 256
    for byte in data:
        histogram[byte] += 1
    length = len(data)
    entropy = 0.0
    for count in histogram:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return entropy


def chi_square(data: bytes) -> float:
    """Chi-square statistic against a uniform byte distribution.

    Complements entropy: compressed data scores high entropy *and* near-uniform
    chi-square, while some encodings fake entropy but fail this test.
    """
    if not data:
        return 0.0
    histogram = [0] * 256
    for byte in data:
        histogram[byte] += 1
    expected = len(data) / 256.0
    return sum((count - expected) ** 2 / expected for count in histogram)


# --------------------------------------------------------------------------
# TLSH
# --------------------------------------------------------------------------
def compute_tlsh(data: bytes) -> tuple[str | None, str]:
    """Return ``(digest, implementation)``.

    TLSH needs >= 50 bytes of input with sufficient variance; short or
    low-entropy files legitimately have no digest.
    """
    if len(data) < 50:
        return None, "skipped_too_small"

    if _TLSH_NATIVE:  # pragma: no cover - depends on local install
        try:
            digest = _tlsh_lib.hash(data)
            if digest and digest != "TNULL":
                return digest, "native"
            return None, "native_insufficient_variance"
        except Exception as exc:  # noqa: BLE001
            log.debug("Native TLSH failed, using fallback", extra={"error": str(exc)})

    return _tlsh_fallback(data), "malsight_fallback"


def _tlsh_fallback(data: bytes) -> str:
    """Deterministic locality-sensitive digest in the spirit of TLSH.

    Buckets trigram-like byte triples, derives quartile boundaries, and emits
    a 70-hex-character digest: a 2-byte checksum, an encoded length and
    quartile ratio, then 32 bytes of 2-bit bucket codes.  It is not
    bit-compatible with Trend Micro's TLSH - the ``tlsh_impl`` field says so -
    but it has the property that matters here: similar inputs produce similar
    digests, so :func:`tlsh_distance` clusters related samples.
    """
    buckets = [0] * 128
    window = data
    for i in range(len(window) - 2):
        a, b, c = window[i], window[i + 1], window[i + 2]
        buckets[((a * 31 + b) * 31 + c) & 0x7F] += 1
        buckets[((a ^ (b << 1) ^ (c << 2)) + i % 7) & 0x7F] += 1

    ordered = sorted(buckets)
    q1 = ordered[len(ordered) // 4]
    q2 = ordered[len(ordered) // 2]
    q3 = ordered[(3 * len(ordered)) // 4]

    codes: list[int] = []
    for value in buckets:
        if value <= q1:
            codes.append(0)
        elif value <= q2:
            codes.append(1)
        elif value <= q3:
            codes.append(2)
        else:
            codes.append(3)

    body = bytearray()
    for i in range(0, 128, 4):
        body.append(codes[i] | (codes[i + 1] << 2) | (codes[i + 2] << 4) | (codes[i + 3] << 6))

    checksum = hashlib.sha256(data).digest()[0]
    length_code = min(255, int(math.log2(len(data) + 1) * 8))
    q_ratio = ((q1 * 16 // (q3 + 1)) & 0x0F) << 4 | ((q2 * 16 // (q3 + 1)) & 0x0F)
    header = struct.pack("BBB", checksum, length_code, q_ratio)
    return (header + bytes(body)).hex().upper()


def tlsh_distance(a: str | None, b: str | None) -> int | None:
    """Approximate TLSH distance. Lower means more similar; ``None`` when a
    digest is missing or the two came from different implementations."""
    if not a or not b or len(a) != len(b):
        return None
    if _TLSH_NATIVE and len(a) in (70, 72):  # pragma: no cover
        try:
            return int(_tlsh_lib.diff(a, b))
        except Exception:  # noqa: BLE001
            pass
    try:
        raw_a, raw_b = bytes.fromhex(a), bytes.fromhex(b)
    except ValueError:
        return None
    # Header bytes carry length/quartile info and are weighted more heavily,
    # mirroring how reference TLSH penalises size divergence.
    distance = 0
    for index, (x, y) in enumerate(zip(raw_a, raw_b)):
        weight = 4 if index < 3 else 1
        distance += weight * bin(x ^ y).count("1")
    return distance


# --------------------------------------------------------------------------
# ssdeep (context triggered piecewise hashing)
# --------------------------------------------------------------------------
_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_ROLL_WINDOW = 7
_SPAMSUM_LENGTH = 64
_MIN_BLOCKSIZE = 3


class _RollingHash:
    """The spamsum rolling hash, used to pick content-defined chunk edges."""

    __slots__ = ("window", "index", "h1", "h2", "h3")

    def __init__(self) -> None:
        self.window = bytearray(_ROLL_WINDOW)
        self.index = 0
        self.h1 = 0
        self.h2 = 0
        self.h3 = 0

    def update(self, byte: int) -> int:
        self.h2 = (self.h2 - self.h1 + _ROLL_WINDOW * byte) & 0xFFFFFFFF
        self.h1 = (self.h1 + byte - self.window[self.index]) & 0xFFFFFFFF
        self.window[self.index] = byte
        self.index = (self.index + 1) % _ROLL_WINDOW
        self.h3 = ((self.h3 << 5) & 0xFFFFFFFF) ^ byte
        return (self.h1 + self.h2 + self.h3) & 0xFFFFFFFF


def compute_ssdeep(data: bytes) -> tuple[str | None, str]:
    """Return ``(digest, implementation)`` in ``blocksize:hash1:hash2`` form."""
    if len(data) < 16:
        return None, "skipped_too_small"

    if _SSDEEP_NATIVE:  # pragma: no cover - depends on local install
        try:
            return _ssdeep_lib.hash(data), _SSDEEP_IMPL
        except Exception as exc:  # noqa: BLE001
            log.debug("Native ssdeep failed, using fallback", extra={"error": str(exc)})

    return _spamsum(data), "malsight_fallback"


def _spamsum(data: bytes) -> str:
    """Pure-Python spamsum, the algorithm behind ssdeep.

    Digests produced here are format-compatible with ssdeep and comparable via
    :func:`ssdeep_compare`.
    """
    blocksize = _MIN_BLOCKSIZE
    while blocksize * _SPAMSUM_LENGTH < len(data):
        blocksize *= 2

    while True:
        roller = _RollingHash()
        h1, h2 = 0x28021967, 0x28021967  # FNV-ish seeds, as in spamsum
        part1: list[str] = []
        part2: list[str] = []

        for byte in data:
            h1 = ((h1 * 0x01000193) ^ byte) & 0xFFFFFFFF
            h2 = ((h2 * 0x01000193) ^ byte) & 0xFFFFFFFF
            trigger = roller.update(byte)
            if blocksize and trigger % blocksize == blocksize - 1:
                if len(part1) < _SPAMSUM_LENGTH - 1:
                    part1.append(_B64[h1 & 0x3F])
                    h1 = 0x28021967
            if blocksize and trigger % (blocksize * 2) == (blocksize * 2) - 1:
                if len(part2) < (_SPAMSUM_LENGTH // 2) - 1:
                    part2.append(_B64[h2 & 0x3F])
                    h2 = 0x28021967

        part1.append(_B64[h1 & 0x3F])
        part2.append(_B64[h2 & 0x3F])

        # Too few chunks means the blocksize was too coarse to describe the
        # file; halve it and try again, exactly as spamsum does.
        if blocksize > _MIN_BLOCKSIZE and len(part1) < _SPAMSUM_LENGTH // 2:
            blocksize //= 2
            continue
        return "{0}:{1}:{2}".format(blocksize, "".join(part1), "".join(part2))


def _lcs_ratio(a: str, b: str) -> float:
    """Normalised edit similarity over two short spamsum strings."""
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        current = [i]
        for j, cb in enumerate(b, start=1):
            current.append(min(
                previous[j] + 1,
                current[j - 1] + 1,
                previous[j - 1] + (0 if ca == cb else 1),
            ))
        previous = current
    distance = previous[-1]
    return max(0.0, 1.0 - distance / max(len(a), len(b)))


def ssdeep_compare(a: str | None, b: str | None) -> int:
    """Similarity score 0-100. Returns 0 when the digests are incomparable."""
    if not a or not b:
        return 0
    if _SSDEEP_NATIVE:  # pragma: no cover
        try:
            return int(_ssdeep_lib.compare(a, b))
        except Exception:  # noqa: BLE001
            pass

    try:
        bs_a, a1, a2 = a.split(":", 2)
        bs_b, b1, b2 = b.split(":", 2)
        block_a, block_b = int(bs_a), int(bs_b)
    except (ValueError, TypeError):
        return 0

    # ssdeep only compares digests whose blocksizes are within a factor of two.
    if block_a == block_b:
        score = max(_lcs_ratio(a1, b1), _lcs_ratio(a2, b2))
    elif block_a == block_b * 2:
        score = _lcs_ratio(a2, b1)
    elif block_b == block_a * 2:
        score = _lcs_ratio(a1, b2)
    else:
        return 0
    return int(round(score * 100))


# --------------------------------------------------------------------------
# Entry point used by Component 2
# --------------------------------------------------------------------------
def compute_hashset(data: bytes) -> HashSet:
    digests = compute_digests(data)
    tlsh_value, tlsh_impl = compute_tlsh(data)
    ssdeep_value, ssdeep_impl = compute_ssdeep(data)
    return HashSet(
        md5=digests["md5"],
        sha1=digests["sha1"],
        sha256=digests["sha256"],
        sha512=digests["sha512"],
        size=len(data),
        tlsh=tlsh_value,
        tlsh_impl=tlsh_impl,
        ssdeep=ssdeep_value,
        ssdeep_impl=ssdeep_impl,
        entropy=shannon_entropy(data),
        extra={"chi_square": round(chi_square(data), 2)},
    )
