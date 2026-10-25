"""
MalSight :: Component 5 - hash reputation lookup.

The cheapest tool in the layer and the first to run: one dictionary lookup
against the operator's known-good lists (see :mod:`malsight.intel.reputation`).

A match is strong contradictory evidence and makes correlation return a benign
verdict - the file is byte-for-byte identical to one whose vendor signature
was verified. Capability findings are still collected and shown, because a
known-good binary can still be *abused* (certutil downloading a payload is an
attack technique even though certutil.exe is not malware).

No match means nothing. Most benign software is in no allowlist, so absence is
recorded as neutral context with zero weight.
"""
from __future__ import annotations

import time

from malsight.db.models import ToolImplementation
from malsight.intel.reputation import store
from malsight.tools.base import (
    Direction,
    StaticTool,
    StaticToolResult,
    ToolContext,
    evidence,
    register,
)

KNOWN_GOOD_KEY = "reputation.known_good"


class ReputationTool(StaticTool):
    name = "reputation"
    label = "Hash reputation"
    component = "static"
    description = "Exact-hash lookup against verified vendor-signed known-good lists."
    cost = 1

    def implementation(self) -> str:
        return ToolImplementation.LIBRARY if store.size() else ToolImplementation.FALLBACK

    def analyze(self, ctx: ToolContext) -> StaticToolResult:
        started = time.perf_counter()
        sha256 = (ctx.hashes or {}).get("sha256") or _sha256(ctx.data)
        entry = store.lookup(sha256)
        result = StaticToolResult(
            tool=self.name,
            implementation=self.implementation(),
            version="malsight-reputation/1.0",
        )
        if entry is not None:
            result.add(evidence(
                "reputation", KNOWN_GOOD_KEY, entry.filename or sha256[:16],
                description=(
                    "Exact SHA-256 match with a known-good file: '{0}', signed by "
                    "{1} ({2}). The signature was verified by the operating system "
                    "when the list was built. Any modification to the file - "
                    "patching, re-packing, appending a payload - changes the hash "
                    "and removes this match. Capabilities below are still reported, "
                    "because a trusted binary can be abused, but the file itself is "
                    "not malware."
                ).format(entry.filename, entry.signer, entry.source),
                confidence=0.97, weight=12.0, direction=Direction.CONTRADICTORY,
                severity="informational",
                context=entry.to_dict(),
                source_tool=self.name, implementation=result.implementation,
            ))
        else:
            result.add(evidence(
                "reputation", "reputation.unknown", sha256[:16],
                description=(
                    "Not in any known-good list ({0} entries loaded). Absence is "
                    "not evidence of malice - most legitimate software is in no "
                    "allowlist."
                ).format(store.size()),
                confidence=1.0, weight=0.0, direction=Direction.NEUTRAL,
                source_tool=self.name, implementation=result.implementation,
            ))
        result.summary = {"backend": "allowlist", "known_good": entry is not None,
                          "entries_loaded": store.size(),
                          "match": entry.to_dict() if entry else None}
        result.duration_ms = int((time.perf_counter() - started) * 1000)
        return result


def _sha256(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


register(ReputationTool())
