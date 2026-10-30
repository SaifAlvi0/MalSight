"""
MalSight :: Component 5 - TLSH / ssdeep similarity clustering.

The only tool in the static layer that looks beyond the sample in hand.  It
compares the new sample's fuzzy hashes against every previously analysed
sample in the evidence store, and reports neighbours.

Why fuzzy hashing matters operationally
---------------------------------------
A cryptographic hash answers "have I seen this exact file?".  Attackers
recompile, repack and pad, so the answer is almost always no.  TLSH and ssdeep
answer the useful question instead: "have I seen something built from the same
code?"  A new sample that lands 30 TLSH units from a confirmed ransomware
sample from last month is triaged in seconds rather than hours.

The tool reads the corpus but never writes.  Matches are returned in the
result summary and persisted by the orchestrator, keeping every database write
in one place.
"""
from __future__ import annotations

import time

from malsight.config import settings
from malsight.core.hashing import ssdeep_compare, tlsh_comparable, tlsh_distance
from malsight.db.models import ToolImplementation
from malsight.tools.base import (
    Direction,
    StaticTool,
    StaticToolResult,
    ToolContext,
    evidence,
    register,
)


class SimilarityTool(StaticTool):
    name = "similarity"
    label = "TLSH / ssdeep clustering"
    component = "static"
    description = "Fuzzy-hash comparison against previously analysed samples."
    cost = 2

    def implementation(self) -> str:
        # TLSH always has a reference implementation (native py-tlsh or the
        # byte-identical port in core.tlsh_ref), so clustering never falls back.
        return ToolImplementation.LIBRARY

    def analyze(self, ctx: ToolContext) -> StaticToolResult:
        started = time.perf_counter()
        implementation = self.implementation()
        result = StaticToolResult(
            tool=self.name,
            implementation=implementation,
            version="malsight-similarity/1.0",
        )

        own_tlsh = ctx.hashes.get("tlsh")
        own_ssdeep = ctx.hashes.get("ssdeep")
        own_tlsh_impl = ctx.hashes.get("tlsh_impl", "unavailable")
        own_ssdeep_impl = ctx.hashes.get("ssdeep_impl", "unavailable")

        if ctx.session is None:
            result.status = "skipped"
            result.error = "No corpus session available for comparison"
            result.summary = {"matches": [], "reason": "no_session"}
            return result

        if not own_tlsh and not own_ssdeep:
            result.add(evidence(
                "similarity", "similarity.no_digest", "unavailable",
                description=(
                    "Neither a TLSH nor an ssdeep digest could be computed for this "
                    "sample, so corpus clustering was not possible. This happens with "
                    "very small or very low-variance files."
                ),
                confidence=0.9, weight=0.0, direction=Direction.NEUTRAL,
                source_tool=self.name, implementation=implementation,
            ))
            result.summary = {"matches": [], "reason": "no_digest"}
            return result

        from malsight.db import repository as repo

        candidates = repo.all_samples_with_fuzzy_hashes(ctx.session, ctx.sample_pk)
        matches: list[dict] = []
        compared = 0

        for candidate in candidates:
            compared += 1

            # Only compare digests from compatible implementations - py-tlsh and
            # MalSight's reference port agree byte for byte, but the old
            # fallback digest is on a different scale, and mixing them would
            # produce meaningless neighbours.
            if own_tlsh and candidate.tlsh \
                    and tlsh_comparable(candidate.tlsh_impl, own_tlsh_impl):
                distance = tlsh_distance(own_tlsh, candidate.tlsh)
                if distance is not None and distance <= settings.TLSH_MATCH_DISTANCE:
                    matches.append({
                        "matched_sample_pk": candidate.id,
                        "matched_sample_id": candidate.sample_id,
                        "matched_filename": candidate.original_filename,
                        "method": "tlsh",
                        "distance": distance,
                        "score": max(0.0, 100.0 * (1 - distance / 300.0)),
                        "implementation": own_tlsh_impl,
                        "note": "TLSH distance {0} (threshold {1})".format(
                            distance, settings.TLSH_MATCH_DISTANCE),
                    })

            if own_ssdeep and candidate.ssdeep and candidate.ssdeep_impl == own_ssdeep_impl:
                score = ssdeep_compare(own_ssdeep, candidate.ssdeep)
                if score >= settings.SSDEEP_MATCH_SCORE:
                    matches.append({
                        "matched_sample_pk": candidate.id,
                        "matched_sample_id": candidate.sample_id,
                        "matched_filename": candidate.original_filename,
                        "method": "ssdeep",
                        "distance": None,
                        "score": float(score),
                        "implementation": own_ssdeep_impl,
                        "note": "ssdeep similarity {0}/100 (threshold {1})".format(
                            score, settings.SSDEEP_MATCH_SCORE),
                    })

        matches.sort(key=lambda m: m["score"], reverse=True)

        if matches:
            best = matches[0]
            families = sorted({m["matched_sample_id"] for m in matches})
            result.add(evidence(
                "similarity", "similarity.cluster", len(families),
                description=(
                    "Clusters with {0} previously analysed sample(s). Closest: {1} "
                    "({2}, {3}). Shared structure across samples indicates a common "
                    "codebase or builder, so prior findings on those samples are a "
                    "strong prior for this one."
                ).format(len(families), best["matched_sample_id"],
                         best["matched_filename"], best["note"]),
                confidence=0.8, weight=2.0, direction=Direction.SUPPORTING,
                severity="medium",
                context={"matches": matches[:25]},
                source_tool=self.name, implementation=implementation,
            ))

            # Inherit the verdict context of the neighbours, as a prior only.
            by_pk = {candidate.id: candidate for candidate in candidates}
            verdicts: dict[str, int] = {}
            for pk in {m["matched_sample_pk"] for m in matches[:25]}:
                candidate = by_pk.get(pk)
                runs = getattr(candidate, "runs", None) if candidate else None
                if runs:
                    verdict = runs[0].verdict
                    if verdict and verdict != "unknown":
                        verdicts[verdict] = verdicts.get(verdict, 0) + 1
            if verdicts:
                dominant = max(verdicts.items(), key=lambda kv: kv[1])
                result.add(evidence(
                    "similarity", "similarity.neighbour_verdicts", dominant[0],
                    description=(
                        "Of the clustered neighbours, {0} were previously assessed as "
                        "'{1}'. This is corroborating context, not a verdict in itself - "
                        "the current sample is judged on its own evidence."
                    ).format(dominant[1], dominant[0]),
                    confidence=0.6,
                    weight=1.5 if dominant[0] in ("malicious", "suspicious") else 0.8,
                    direction=(Direction.SUPPORTING
                               if dominant[0] in ("malicious", "suspicious")
                               else Direction.CONTRADICTORY),
                    context={"verdict_counts": verdicts},
                    source_tool=self.name, implementation=implementation,
                ))
        else:
            result.add(evidence(
                "similarity", "similarity.no_match", compared,
                description=(
                    "No fuzzy-hash neighbour among {0} previously analysed sample(s). "
                    "The sample is structurally novel relative to this corpus, which on "
                    "a small corpus says little."
                ).format(compared),
                confidence=0.7, weight=0.2, direction=Direction.NEUTRAL,
                source_tool=self.name, implementation=implementation,
            ))

        if implementation == ToolImplementation.FALLBACK:
            result.add(evidence(
                "tooling", "similarity.fallback_notice", "pure-python",
                description=(
                    "python-tlsh and ssdeep are not installed. Digests came from "
                    "MalSight's pure-Python implementations: the ssdeep fallback is "
                    "format-compatible spamsum, while the TLSH fallback is a "
                    "locality-sensitive digest of our own design - comparable within "
                    "this corpus but not with external TLSH values."
                ),
                confidence=1.0, weight=0.0, direction=Direction.NEUTRAL,
                source_tool=self.name, implementation=ToolImplementation.FALLBACK,
            ))

        result.summary = {
            "backend": implementation,
            "compared": compared,
            "match_count": len(matches),
            "matches": matches[:50],
            "tlsh_threshold": settings.TLSH_MATCH_DISTANCE,
            "ssdeep_threshold": settings.SSDEEP_MATCH_SCORE,
            "tlsh_impl": own_tlsh_impl,
            "ssdeep_impl": own_ssdeep_impl,
        }
        result.duration_ms = int((time.perf_counter() - started) * 1000)
        return result


register(SimilarityTool())
