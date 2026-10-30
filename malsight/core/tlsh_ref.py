"""
MalSight :: pure-Python TLSH (Trend Micro Locality Sensitive Hash).

A line-for-line port of the reference implementation's default mode
(128 buckets, 1-byte checksum, "T1" version prefix), so a digest computed
here is identical to ``tlsh.hash()`` from py-tlsh and comparable with TLSH
values published by MalwareBazaar, VirusTotal and others.

It exists for hosts where the py-tlsh C extension cannot be used - on Windows
there is no prebuilt wheel, and a locally compiled one is unsigned, which
Smart App Control blocks. ``tests/test_tlsh_ref.py`` checks it against the
reference library inside the Docker image.
"""
from __future__ import annotations

import math

# Pearson hashing permutation from the reference implementation.
V_TABLE = bytes((
    1, 87, 49, 12, 176, 178, 102, 166, 121, 193, 6, 84, 249, 230, 44, 163,
    14, 197, 213, 181, 161, 85, 218, 80, 64, 239, 24, 226, 236, 142, 38, 200,
    110, 177, 104, 103, 141, 253, 255, 50, 77, 101, 81, 18, 45, 96, 31, 222,
    25, 107, 190, 70, 86, 237, 240, 34, 72, 242, 20, 214, 244, 227, 149, 235,
    97, 234, 57, 22, 60, 250, 82, 175, 208, 5, 127, 199, 111, 62, 135, 248,
    174, 169, 211, 58, 66, 154, 106, 195, 245, 171, 17, 187, 182, 179, 0, 243,
    132, 56, 148, 75, 128, 133, 158, 100, 130, 126, 91, 13, 153, 246, 216, 219,
    119, 68, 223, 78, 83, 88, 201, 99, 122, 11, 92, 32, 136, 114, 52, 10,
    138, 30, 48, 183, 156, 35, 61, 26, 143, 74, 251, 94, 129, 162, 63, 152,
    170, 7, 115, 167, 241, 206, 3, 150, 55, 59, 151, 220, 90, 53, 23, 131,
    125, 173, 15, 238, 79, 95, 89, 16, 105, 137, 225, 224, 217, 160, 37, 123,
    118, 73, 2, 157, 46, 116, 9, 145, 134, 228, 207, 212, 202, 215, 69, 229,
    27, 188, 67, 124, 168, 252, 42, 4, 29, 108, 21, 247, 19, 205, 39, 203,
    233, 40, 186, 147, 198, 192, 155, 33, 164, 191, 98, 204, 165, 180, 117, 76,
    140, 36, 210, 172, 41, 54, 159, 8, 185, 232, 113, 196, 231, 47, 146, 120,
    51, 65, 28, 144, 254, 221, 93, 189, 194, 139, 112, 43, 71, 109, 184, 209,
))

MIN_DATA_LENGTH = 50
_BUCKETS = 128
_CODE_SIZE = 32          # 128 buckets x 2 bits
_LOG_1_5 = 0.4054651
_LOG_1_3 = 0.26236426
_LOG_1_1 = 0.095310180


def _b_mapping(salt: int, i: int, j: int, k: int) -> int:
    h = V_TABLE[salt]
    h = V_TABLE[h ^ i]
    h = V_TABLE[h ^ j]
    return V_TABLE[h ^ k]


def _l_capturing(length: int) -> int:
    if length <= 656:
        i = int(math.floor(math.log(length) / _LOG_1_5))
    elif length <= 3199:
        i = int(math.floor(math.log(length) / _LOG_1_3 - 8.72777))
    else:
        i = int(math.floor(math.log(length) / _LOG_1_1 - 62.5472))
    return i & 0xFF


def _buckets_python(data: bytes) -> tuple[list, int]:
    """Bucket counts and checksum, exactly as the reference computes them."""
    buckets = [0] * 256
    checksum = 0
    vt = V_TABLE
    # Sliding window of five bytes: c0 is the newest. The reference feeds
    # byte by byte and starts counting once the window is full.
    c1 = c2 = c3 = c4 = 0
    for index, c0 in enumerate(data):
        if index >= 4:
            checksum = vt[vt[vt[vt[0] ^ c0] ^ c1] ^ checksum]
            buckets[vt[vt[vt[vt[2] ^ c0] ^ c1] ^ c2]] += 1
            buckets[vt[vt[vt[vt[3] ^ c0] ^ c1] ^ c3]] += 1
            buckets[vt[vt[vt[vt[5] ^ c0] ^ c2] ^ c3]] += 1
            buckets[vt[vt[vt[vt[7] ^ c0] ^ c2] ^ c4]] += 1
            buckets[vt[vt[vt[vt[11] ^ c0] ^ c1] ^ c4]] += 1
            buckets[vt[vt[vt[vt[13] ^ c0] ^ c3] ^ c4]] += 1
        c4, c3, c2, c1 = c3, c2, c1, c0
    return buckets, checksum


# The six (salt, window positions) triplets the reference hashes per byte.
_TRIPLETS = ((2, 1, 2), (3, 1, 3), (5, 2, 3), (7, 2, 4), (11, 1, 4), (13, 3, 4))
_CHUNK = 4 * 1024 * 1024


def _buckets_numpy(data: bytes) -> tuple[list, int]:
    """The same counts, vectorised over chunks; about 20x faster.

    Every bucket index depends only on the five-byte window, so whole chunks
    are mapped at once. The checksum chains each byte to the previous
    checksum, so only its last table lookup runs as a byte-by-byte loop.
    """
    np = _np
    vt = np.frombuffer(V_TABLE, dtype=np.uint8)
    arr = np.frombuffer(data, dtype=np.uint8)
    counts = np.zeros(256, dtype=np.int64)
    checksum = 0
    table = V_TABLE
    for start in range(4, len(arr), _CHUNK):
        end = min(start + _CHUNK, len(arr))
        window = [arr[start - k:end - k] for k in range(5)]     # c0 .. c4
        for salt, j, k in _TRIPLETS:
            mapped = vt[vt[vt[vt[salt] ^ window[0]] ^ window[j]] ^ window[k]]
            counts += np.bincount(mapped, minlength=256)
        inner = vt[vt[vt[0] ^ window[0]] ^ window[1]].tobytes()
        for value in inner:
            checksum = table[value ^ checksum]
    return counts.tolist(), checksum


try:  # numpy ships with MalSight's ML stack; the pure loop is the fallback
    import numpy as _np
except Exception:  # noqa: BLE001
    _np = None


def _swap(byte: int) -> int:
    return ((byte & 0xF0) >> 4) | ((byte & 0x0F) << 4)


def tlsh_hash(data: bytes) -> str | None:
    """The ``T1`` TLSH digest of ``data``, or None when TLSH defines none
    (input under 50 bytes, or too little variation to fill the buckets)."""
    length = len(data)
    if length < MIN_DATA_LENGTH:
        return None

    buckets, checksum = (_buckets_numpy(data) if _np is not None else _buckets_python(data))

    effective = buckets[:_BUCKETS]
    ordered = sorted(effective)
    q1, q2, q3 = ordered[31], ordered[63], ordered[95]
    if q3 == 0:
        return None
    if sum(1 for value in effective if value > 0) <= 4 * _CODE_SIZE // 2:
        return None

    code = bytearray(_CODE_SIZE)
    for i in range(_CODE_SIZE):
        h = 0
        for j in range(4):
            value = effective[4 * i + j]
            if q3 < value:
                h += 3 << (j * 2)
            elif q2 < value:
                h += 2 << (j * 2)
            elif q1 < value:
                h += 1 << (j * 2)
        code[i] = h

    lvalue = _l_capturing(length)
    q1_ratio = int(float(q1 * 100) / float(q3)) % 16
    q2_ratio = int(float(q2 * 100) / float(q3)) % 16
    q_byte = (q1_ratio & 0x0F) | ((q2_ratio & 0x0F) << 4)

    raw = bytes((_swap(checksum), _swap(lvalue), _swap(q_byte))) + bytes(reversed(code))
    return "T1" + raw.hex().upper()


# --------------------------------------------------------------------------
# Distance
# --------------------------------------------------------------------------
def _parse(digest: str) -> tuple[int, int, int, int, bytes]:
    text = digest[2:] if digest[:2].upper() == "T1" else digest
    raw = bytes.fromhex(text)
    if len(raw) != 3 + _CODE_SIZE:
        raise ValueError("not a 128-bucket, 1-byte-checksum TLSH digest")
    checksum, lvalue, q_byte = _swap(raw[0]), _swap(raw[1]), _swap(raw[2])
    return checksum, lvalue, q_byte & 0x0F, (q_byte >> 4) & 0x0F, bytes(reversed(raw[3:]))


def _mod_diff(x: int, y: int, r: int) -> int:
    if y > x:
        dl, dr = y - x, x + r - y
    else:
        dl, dr = x - y, y + r - x
    return dr if dl > dr else dl


def _pair_distance(x: int, y: int) -> int:
    total = 0
    for shift in (0, 2, 4, 6):
        d = abs(((x >> shift) & 3) - ((y >> shift) & 3))
        total += 6 if d == 3 else d
    return total


def tlsh_diff(a: str, b: str, *, include_length: bool = True) -> int:
    """Reference TLSH distance: 0 for identical, growing as files differ."""
    ca, la, q1a, q2a, code_a = _parse(a)
    cb, lb, q1b, q2b, code_b = _parse(b)
    diff = 0
    if include_length:
        ldiff = _mod_diff(la, lb, 256)
        diff += ldiff if ldiff <= 1 else ldiff * 12
    for qa, qb in ((q1a, q1b), (q2a, q2b)):
        qdiff = _mod_diff(qa, qb, 16)
        diff += qdiff if qdiff <= 1 else (qdiff - 1) * 12
    if ca != cb:
        diff += 1
    diff += sum(_pair_distance(x, y) for x, y in zip(code_a, code_b))
    return diff
