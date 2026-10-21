"""
MalSight :: training dataset adapters.

Each adapter maps an external corpus onto a named subset of the v1 feature
schema and reports which features it could not supply. The subset is part of
the trained model's identity: a model trained on EMBER sees fewer columns than
MalSight computes at inference, and the classifier slices accordingly rather
than silently misaligning them.
"""
from __future__ import annotations

from malsight.ml.datasets import ember

ADAPTERS = {
    "ember": ember,
}


def get_adapter(name: str):
    adapter = ADAPTERS.get((name or "").lower())
    if adapter is None:
        raise ValueError(
            "Unknown dataset '{0}'. Available: {1}".format(
                name, ", ".join(sorted(ADAPTERS)))
        )
    return adapter


def available() -> list:
    return sorted(ADAPTERS)
