
import os
import sys

from llmlab.evidence.store import EvidenceStore

path, type_, source = sys.argv[1:4]

with open(path, "rb") as f:
    e = EvidenceStore().add(
        f.read(),
        type_,
        source,
        {"filename": os.path.basename(path)},
    )

print(e["id"], e["sha256"])
