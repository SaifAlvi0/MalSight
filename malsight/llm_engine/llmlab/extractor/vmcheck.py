"""VM-check detection (1.10): strings in a sample that look like anti-VM checks.
Static and advisory only: a string can be dead code or built at runtime, and the sample
may never run the check. Reports categories and matches, never the sample's code."""
import argparse
import json
import re
import sys
from pathlib import Path

RULES = [
    ("vmware", re.compile(r"vmware|vmtoolsd|vmhgfs|vmmouse|vmci|vmrawdsk", re.I)),
    ("virtualbox", re.compile(r"vboxservice|vboxguest|vboxmouse|vboxvideo|innotek|virtualbox", re.I)),
    ("qemu-xen-hyperv", re.compile(r"qemu|xenvbd|xensvc|hyper-v|vmbus", re.I)),
    ("mac-oui", re.compile(r"\b(?:00[:-]0c[:-]29|00[:-]50[:-]56|00[:-]05[:-]69|08[:-]00[:-]27|00[:-]15[:-]5d)"
                           r"(?:[:-][0-9a-f]{2}){3}\b", re.I)),
    ("hw-registry", re.compile(r"SystemBiosVersion|SystemManufacturer|SystemProductName", re.I)),
]


def scan(raw: bytes):
    seen = set()
    for text in (raw.decode("latin-1"), raw.decode("utf-16le", "ignore")):
        for cat, rx in RULES:
            for m in rx.finditer(text):
                seen.add((cat, m.group(0).lower()))
    return [{"category": c, "match": m} for c, m in sorted(seen)]


def main(argv=None):
    ap = argparse.ArgumentParser(description="Static VM-check hints for a sample.")
    ap.add_argument("sample")
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    hits = scan(Path(a.sample).read_bytes())
    Path(a.out).write_text(json.dumps({"sample": Path(a.sample).name, "hits": hits}, indent=2) + "\n",
                           encoding="utf-8")
    cats = sorted({h["category"] for h in hits}) or ["none"]
    print(f"VM-check hints: {len(hits)} ({', '.join(cats)})  written: {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
