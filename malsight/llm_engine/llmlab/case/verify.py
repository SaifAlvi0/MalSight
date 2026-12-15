"""Verify an exported case folder: file hashes, evidence chain, declared exclusions."""
import json
import sys
from pathlib import Path

from llmlab.evidence.store import GENESIS, EvidenceStore, _entry_hash, sha256_bytes


def verify_case(case_dir) -> dict:
    d = Path(case_dir)
    problems, checks = [], []
    try:
        manifest = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
        case = json.loads((d / "case.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {"ok": False, "problems": [f"cannot read manifest or case.json: {exc}"], "checks": []}

    listed = {f["path"] for f in manifest.get("files", [])}
    for f in manifest.get("files", []):
        p = d / f["path"]
        if not p.is_file():
            problems.append(f'missing file: {f["path"]}')
        elif sha256_bytes(p.read_bytes()) != f["sha256"]:
            problems.append(f'file modified: {f["path"]}')
    present = {p.relative_to(d).as_posix() for p in d.rglob("*")
               if p.is_file() and not p.relative_to(d).as_posix().startswith("reviews/")}
    for extra in sorted(present - listed - {"manifest.json"}):
        problems.append(f"file not in manifest: {extra}")
    checks.append(f'{len(listed)} file(s) checked against the manifest')

    excluded = {x["sha256"] for x in case.get("evidence", {}).get("excluded_blobs", [])}
    prev, n, head = GENESIS, 0, ""
    log = d / "evidence" / "log.jsonl"
    if not log.is_file():
        problems.append("evidence/log.jsonl is missing")
    else:
        for line_no, line in enumerate(log.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            e = json.loads(line)
            n += 1
            if e["prev_hash"] != prev:
                problems.append(f"evidence line {line_no}: chain broken")
            if _entry_hash(e) != e["entry_hash"]:
                problems.append(f"evidence line {line_no}: entry modified")
            blob = d / "evidence" / "blobs" / e["sha256"]
            if blob.is_file():
                if sha256_bytes(blob.read_bytes()) != e["sha256"]:
                    problems.append(f"evidence line {line_no}: artifact modified")
            elif e["sha256"] not in excluded:
                problems.append(f"evidence line {line_no}: artifact missing and not declared as excluded")
            prev, head = e["entry_hash"], e["entry_hash"]
        checks.append(f"{n} evidence entr{'y' if n == 1 else 'ies'} chained; {len(excluded)} declared exclusion(s)")
        if head != manifest.get("evidence_head"):
            problems.append("evidence head does not match the manifest")

    rv = d / "reviews"
    if (rv / "log.jsonl").is_file():
        rp = EvidenceStore(rv).verify()
        problems += [f"reviews: {p}" for p in rp]
        checks.append("review log checked")
    return {"ok": not problems, "problems": problems, "checks": checks}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print("usage: python -m llmlab.case.verify data/cases/CASE_ID")
        return 2
    r = verify_case(argv[0])
    for c in r["checks"]:
        print("check:", c)
    for p in r["problems"]:
        print("PROBLEM:", p)
    print("RESULT:", "OK" if r["ok"] else "FAILED")
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
