"""Integrity checks with row-level evidence (sub-phase 1.6b).

run_all(case_dir) runs seven checks and returns the results plus a seal summary.
It only reads files. It does not change the evidence store, case.json or the CLI
verifier (llmlab.case.verify), which keeps its own behaviour.
"""
import datetime
import json
import re
from pathlib import Path

from llmlab.case.keyscan import count_keys
from llmlab.evidence.store import GENESIS, EvidenceStore, _entry_hash, sha256_bytes

HEX64 = re.compile(r"^[0-9a-f]{64}$")


def now_utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_jsonl(path) -> list:
    """Parseable JSON objects in a jsonl file, in order. Missing file gives []."""
    p = Path(path)
    if not p.is_file():
        return []
    out = []
    for line in p.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def _parsed_lines(path) -> list:
    """(line_number, dict or None) for every non-empty line. Keeps bad lines so the chain can flag them."""
    p = Path(path)
    if not p.is_file():
        return []
    out = []
    lines = [line for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
    for n, line in enumerate(lines, 1):
        try:
            out.append((n, json.loads(line)))
        except ValueError:
            out.append((n, None))
    return out


def log_entries(d) -> list:
    """Parseable evidence entries of one case folder, in log order."""
    return read_jsonl(Path(d) / "evidence" / "log.jsonl")


def _result(cid, title, rows, passed, summary, explain="", **extra):
    res = {"id": cid, "title": title, "status": "PASS" if passed else "FAIL",
           "summary": summary, "rows": rows, "explain": "" if passed else explain}
    res.update(extra)
    return res


def check_manifest(d, manifest) -> dict:
    rows, bad, listed = [], [], set()
    for f in manifest.get("files", []):
        rel = str(f.get("path", ""))
        listed.add(rel)
        p = Path(d) / rel
        if not p.is_file():
            actual, st = "(missing)", "FAIL"
        else:
            actual = sha256_bytes(p.read_bytes())
            st = "PASS" if actual == f.get("sha256") else "FAIL"
        if st == "FAIL":
            bad.append(rel)
        rows.append({"path": rel, "expected": str(f.get("sha256", "")), "actual": actual, "status": st})
    for p in sorted(Path(d).rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(d).as_posix()
        if rel in listed or rel == "manifest.json" or rel.startswith("reviews/"):
            continue
        rows.append({"path": rel, "expected": "(not in manifest)",
                     "actual": sha256_bytes(p.read_bytes()), "status": "FAIL"})
        bad.append(rel)
    return _result("manifest", "1. Manifest file hashes", rows, not bad,
                   "every listed file matches" if not bad else f"{len(bad)} file(s) changed, missing or added",
                   "These files changed, went missing, or were added after the case was built: "
                   + ", ".join(bad) + ". Distrust them and compare with the original run folder.")


def check_chain(log_rows) -> dict:
    rows, prev, first_bad, head = [], GENESIS, None, ""
    for n, e in log_rows:
        if e is None:
            rows.append({"n": n, "id": "?", "type": "?", "prev_hash": "", "entry_hash": "",
                         "status": "FAIL", "why": "line is not valid JSON"})
            if first_bad is None:
                first_bad = n
            continue
        try:
            recomputed = _entry_hash(e)
        except Exception:
            recomputed = None
        prev_ok = e.get("prev_hash") == prev
        entry_ok = recomputed is not None and recomputed == e.get("entry_hash")
        why = []
        if not prev_ok:
            why.append("prev_hash does not point to the entry above")
        if not entry_ok:
            why.append("entry_hash does not match the entry content")
        ok = prev_ok and entry_ok
        rows.append({"n": n, "id": str(e.get("id", "?")), "type": str(e.get("type", "?")),
                     "prev_hash": str(e.get("prev_hash", "")), "entry_hash": str(e.get("entry_hash", "")),
                     "status": "PASS" if ok else "FAIL", "why": "; ".join(why)})
        if not ok and first_bad is None:
            first_bad = n
        prev = str(e.get("entry_hash", ""))
        head = prev
    if not rows:
        return _result("chain", "2. Evidence hash chain", [], False,
                       "evidence log is empty or missing",
                       "The evidence log has no entries. Distrust evidence/log.jsonl.",
                       first_broken=None, head="", count=0)
    passed = first_bad is None
    return _result("chain", "2. Evidence hash chain", rows, passed,
                   f"{len(rows)} entr{'y' if len(rows) == 1 else 'ies'} linked" if passed
                   else f"first broken link at log line {first_bad}",
                   f"The chain breaks at log line {first_bad}. Entries from that line on were changed or "
                   f"reordered. Distrust evidence/log.jsonl from line {first_bad} onward.",
                   first_broken=first_bad, head=head, count=len(rows))


def check_blobs(d, log_rows, excluded) -> dict:
    bdir = Path(d) / "evidence" / "blobs"
    rows, referenced = [], set()
    for n, e in log_rows:
        if e is None:
            continue
        sha = str(e.get("sha256", ""))
        eid = str(e.get("id", "?"))
        if not HEX64.match(sha):
            rows.append({"id": eid, "sha256": sha, "actual": "(not a hash)", "status": "FAIL",
                         "why": "sha256 field is not a 64-character lowercase hex value"})
            continue
        referenced.add(sha)
        if (bdir / sha).is_file():
            actual = sha256_bytes((bdir / sha).read_bytes())
            st = "PASS" if actual == sha else "FAIL"
            why = "" if st == "PASS" else "blob content does not match its name"
        elif sha in excluded:
            actual, st, why = "(withheld)", "WITHHELD", "withheld on purpose; see check 4"
        else:
            actual, st, why = "(missing)", "FAIL", "blob missing and not listed as withheld"
        rows.append({"id": eid, "sha256": sha, "actual": actual, "status": st, "why": why})
    if bdir.is_dir():
        for p in sorted(bdir.iterdir()):
            if p.is_file() and p.name not in referenced:
                rows.append({"id": "-", "sha256": p.name, "actual": sha256_bytes(p.read_bytes()),
                             "status": "FAIL", "why": "blob is not in the evidence log"})
    bad = [r for r in rows if r["status"] == "FAIL"]
    ok = sum(1 for r in rows if r["status"] == "PASS")
    wh = sum(1 for r in rows if r["status"] == "WITHHELD")
    return _result("blobs", "3. Every blob hash", rows, not bad,
                   f"{ok} blob(s) match, {wh} withheld" if not bad else f"{len(bad)} blob problem(s)",
                   "A blob does not match its hash, is missing, or is not in the log. "
                   "Distrust the rows marked FAIL and their files in evidence/blobs/.")


def check_exclusions(case, log_rows) -> dict:
    logged = {str(e.get("sha256", "")) for _, e in log_rows if e is not None}
    rows = []
    for x in (case.get("evidence") or {}).get("excluded_blobs", []):
        sha = str(x.get("sha256", ""))
        reason = str(x.get("reason", "")).strip()
        ok = sha in logged and bool(reason)
        rows.append({"type": str(x.get("type", "?")), "sha256": sha,
                     "reason": reason or "(no reason given)", "status": "PASS" if ok else "FAIL"})
    bad = [r for r in rows if r["status"] == "FAIL"]
    if not rows:
        summary = "nothing withheld"
    elif not bad:
        summary = f"{len(rows)} withheld artifact(s), each with a reason"
    else:
        summary = f"{len(bad)} exclusion(s) without a log entry or a reason"
    return _result("exclusions", "4. Declared exclusions", rows, not bad, summary,
                   "Some withheld artifacts are not in the evidence log or have no reason. "
                   "The export may be incomplete or edited.")


def check_head(case, manifest, chain_head) -> dict:
    cval = str((case.get("evidence") or {}).get("head_hash", ""))
    mval = str(manifest.get("evidence_head", ""))
    same = bool(chain_head) and chain_head == cval == mval
    rows = [{"source": "evidence log, last entry", "value": chain_head or "(empty)"},
            {"source": "case.json evidence.head_hash", "value": cval or "(empty)"},
            {"source": "manifest.json evidence_head", "value": mval or "(empty)"}]
    for r in rows:
        r["status"] = "PASS" if same else "FAIL"
    return _result("head", "5. Evidence head equals manifest head", rows, same,
                   "all three heads are equal" if same else "the heads differ",
                   "The last evidence entry does not match the head recorded in case.json or "
                   "manifest.json. Distrust the evidence folder and the manifest.")


def check_reviews(d) -> dict:
    rdir = Path(d) / "reviews"
    if not (rdir / "log.jsonl").is_file():
        return _result("reviews", "6. Review log chain", [], True, "no reviews recorded yet")
    problems = EvidenceStore(rdir).verify()
    rows = [{"status": "FAIL", "why": str(p)} for p in problems]
    n = len(read_jsonl(rdir / "log.jsonl"))
    return _result("reviews", "6. Review log chain", rows, not problems,
                   (f"{n} review entr{'y' if n == 1 else 'ies'} chained" if not problems
                    else f"{len(problems)} problem(s)"),
                   "The review log was changed. Distrust reviews/log.jsonl. Analyst decisions in it "
                   "cannot be relied on.")


def check_keys(d) -> dict:
    rows, total, scanned = [], 0, 0
    for p in sorted(Path(d).rglob("*")):
        if not p.is_file():
            continue
        scanned += 1
        n = count_keys(p.read_bytes().decode("utf-8", "ignore"))
        if n:
            total += n
            rows.append({"path": p.relative_to(d).as_posix(), "hits": n, "status": "FAIL",
                         "why": "full key-shaped value found"})
    return _result("keys", "7. Key-redaction scan", rows, total == 0,
                   f"no key-shaped values in {scanned} file(s)" if total == 0
                   else f"{total} key-shaped value(s) found",
                   "A full key-shaped value is stored in a file of this case. Keys must stay redacted. "
                   "Do not share this case folder. Rebuild it without --allow-keys.")


def run_all(case_dir) -> dict:
    d = Path(case_dir)
    cid = d.name
    try:
        manifest = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
        case = json.loads((d / "case.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {"overall": "FAIL", "error": f"cannot read manifest.json or case.json ({exc.__class__.__name__})",
                "checks": [], "failures": ["manifest.json or case.json cannot be read. Distrust this case folder."],
                "seal": {"case_id": cid, "verified_utc": now_utc(), "head": "", "entries": 0,
                         "checks_total": 0, "checks_passed": 0, "checks_failed": 0, "overall": "FAIL",
                         "reproduce": f"python -m llmlab.case.verify {d.as_posix()}"}}
    log_rows = _parsed_lines(d / "evidence" / "log.jsonl")
    excluded = {str(x.get("sha256", "")) for x in (case.get("evidence") or {}).get("excluded_blobs", [])}
    chain = check_chain(log_rows)
    checks = [check_manifest(d, manifest), chain, check_blobs(d, log_rows, excluded),
              check_exclusions(case, log_rows), check_head(case, manifest, chain.get("head", "")),
              check_reviews(d), check_keys(d)]
    failed = [c for c in checks if c["status"] == "FAIL"]
    overall = "FAIL" if failed else "PASS"
    seal = {"case_id": str(case.get("case_id", cid)), "verified_utc": now_utc(),
            "head": chain.get("head", ""), "entries": chain.get("count", 0),
            "checks_total": len(checks), "checks_passed": len(checks) - len(failed),
            "checks_failed": len(failed), "overall": overall,
            "reproduce": f"python -m llmlab.case.verify {d.as_posix()}"}
    return {"overall": overall, "error": "", "checks": checks, "seal": seal,
            "failures": [c["explain"] for c in failed if c["explain"]]}
