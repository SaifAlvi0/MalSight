"""MalSight AI lab 1.9b: store a sample-side pinhook log as evidence (type sample-hook)."""
import argparse
import json
import sys
from pathlib import Path

from llmlab.evidence.store import EvidenceStore


def parse(raw: bytes):
    recs = [json.loads(l) for l in raw.decode("utf-8").splitlines() if l.strip()]
    if not recs or recs[0].get("event") != "hook-start":
        raise ValueError("not a pinhook log (missing hook-start)")
    return recs[0], [r for r in recs if r.get("event") == "tls-session"]


def summary(start, sessions):
    lines = [f"script: {start.get('script')}  sha256 {str(start.get('script_sha256'))[:16]}",
             f"declared pins: {len(start.get('declared_pins', []))}"]
    for s in sessions:
        lines.append(f"session to {s.get('server_name')}: cert {str(s.get('cert_sha256'))[:16]}  "
                     f"app data sent: {s.get('app_data_sent')}  pin match: {s.get('pin_match')}")
    if not sessions:
        lines.append("no TLS session recorded")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Store a pinhook log as sample-hook evidence.")
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--log", required=True)
    a = ap.parse_args(argv)
    raw = Path(a.log).read_bytes()
    start, sessions = parse(raw)
    store = EvidenceStore(a.evidence)
    problems = store.verify()
    if problems:
        print("REFUSING: the evidence store failed verification:", problems)
        return 1
    e = store.add(raw, "sample-hook", "pinhook", {"filename": Path(a.log).name})
    print(summary(start, sessions))
    print(f"evidence: sample-hook {e['sha256'][:16]}  {e['id']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
