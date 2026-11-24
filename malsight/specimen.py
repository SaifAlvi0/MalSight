"""
MalSight :: specimen map - a picture of a sample's actual bytes.

The file is divided into equal cells, in file order, and each cell is
classified from its own bytes:

* ``e`` empty    - one repeated value (padding);
* ``t`` text     - at least 85% printable characters;
* ``c`` concealed - entropy so high the bytes must be packed, encrypted or
  compressed (measured over at least 1 KiB, because short runs cannot show it);
* ``d`` data     - everything else: code and structured data.

The sample is read from quarantine into memory, measured and dropped. Nothing
is written to disk and nothing is executed. The map is descriptive: it carries
no weight in the verdict.
"""
from __future__ import annotations

import threading
from collections import OrderedDict

import numpy as np

from malsight.core.logging_conf import get_logger
from malsight.core.security import vault

log = get_logger("malsight.specimen")

MAX_CELLS = 1280
COLUMNS = 64
_WINDOW = 1024              # bytes needed before entropy can be called high
_WINDOW_CAP = 65536         # enough to measure; keeps large files fast
_CONCEALED_BITS = 7.2
_TEXT_RATIO = 0.85

LABELS = {"c": "Packed, encrypted or compressed", "d": "Code and data",
          "t": "Readable text", "e": "Empty"}

_PRINTABLE = np.zeros(256, dtype=bool)
_PRINTABLE[32:127] = True
_PRINTABLE[[9, 10, 13]] = True

_cache: OrderedDict = OrderedDict()
_lock = threading.Lock()


def _entropy(chunk: np.ndarray) -> float:
    counts = np.bincount(chunk, minlength=256)
    share = counts[counts > 0] / chunk.size
    return float(-(share * np.log2(share)).sum())


def measure(data: bytes) -> dict:
    """The map of ``data``: cells, levels, shares per class and sections."""
    size = len(data)
    raw = np.frombuffer(data, dtype=np.uint8)
    count = min(MAX_CELLS, size)
    columns = COLUMNS if count >= 640 else max(16, int(round((count * 3.2) ** 0.5)))
    edges = np.linspace(0, size, count + 1).astype(np.int64)

    kinds, levels = [], []
    for start, end in zip(edges[:-1], edges[1:]):
        chunk = raw[start:end]
        middle, half = (start + end) // 2, max(_WINDOW, end - start) // 2
        low = max(0, min(middle - half, size - 2 * half))
        high = min(size, low + 2 * half)
        if high - low > _WINDOW_CAP:
            low, high = middle - _WINDOW_CAP // 2, middle + _WINDOW_CAP // 2
        window = raw[low:high]
        bits = _entropy(window)
        if (chunk == chunk[0]).all() and (chunk.size > 1 or chunk[0] == 0):
            kind = "e"
        elif window.size >= _WINDOW and bits >= _CONCEALED_BITS:
            kind = "c"
        elif _PRINTABLE[chunk].mean() >= _TEXT_RATIO:
            kind = "t"
        else:
            kind = "d"
        kinds.append(kind)
        levels.append(min(3, int(bits // 2)))

    return {"size": size, "columns": columns, "rows": -(-count // columns),
            "bytes_per_cell": max(1, int(round(size / count))) if count else 0,
            "cells": "".join(kinds), "levels": "".join(map(str, levels)),
            "shares": {k: round(100.0 * kinds.count(k) / count, 1) if count else 0.0
                       for k in LABELS},
            "sections": _sections(data)}


def _sections(data: bytes) -> list:
    if data[:2] != b"MZ":
        return []
    from malsight.tools.pe_structure import parse_pe

    return [{"name": s.name or "(unnamed)", "offset": s.raw_pointer, "size": s.raw_size,
             "entropy": round(s.entropy, 2)}
            for s in parse_pe(data).sections if s.raw_size > 0][:12]


def for_sample(sample) -> dict | None:
    """The map of a quarantined sample, or None when it cannot be read."""
    with _lock:
        if sample.sha256 in _cache:
            _cache.move_to_end(sample.sha256)
            return _cache[sample.sha256]
    try:
        found = measure(vault.load(sample.sample_id))
    except Exception as exc:  # noqa: BLE001 - a missing picture never fails a page
        log.info("Specimen map unavailable",
                 extra={"sample_id": sample.sample_id, "error": str(exc)[:120]})
        return None
    if not found["cells"]:
        return None
    with _lock:
        _cache[sample.sha256] = found
        while len(_cache) > 256:
            _cache.popitem(last=False)
    return found


def svg_paths(spec: dict, gap: float = 0.14) -> list:
    """One SVG path per (class, level), so a map is a few elements, not 1,280."""
    groups: dict = {}
    side = 1 - gap
    for index, (kind, level) in enumerate(zip(spec["cells"], spec["levels"])):
        y, x = divmod(index, spec["columns"])
        groups.setdefault((kind, level), []).append(
            "M{0} {1}h{2:g}v{2:g}h-{2:g}z".format(x, y, side))
    return [{"kind": k, "level": lv, "d": "".join(parts)}
            for (k, lv), parts in sorted(groups.items())]
