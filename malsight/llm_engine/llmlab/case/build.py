"""Case export (sub-phase 1.6): one folder per case, readable in a browser.

  python -m llmlab.case.build --case-id CASE --evidence data/runs/CASE \
      --report data/extract/report.json --redirect data/extract/redirect.json \
      --timeline-dir data/timeline/CASE [--bundle B] [--pcap P] [--dns-log D]
"""
import argparse
import datetime
import json
import os
import re
import shutil
import sys
from pathlib import Path

from llmlab.evidence.store import EvidenceStore, sha256_bytes
from llmlab.case.parse import parse_timeline_text
from llmlab.case.render import render_report_page

CASE_SCHEMA = "1.0"
BUILDER = "1.6.0"
CASE_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
EXCLUDED_TYPES = {"sample"}          # the sample may be malware and may hold keys
TEXT_TYPES = {"prompt", "response", "static-report", "redirect-list", "generated-config",
              "timeline", "timeline-report", "dns-log", "replay-miss", "request-unmatched"}
KEY_RES = [re.compile(p) for p in (
    r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{10,}", r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}",
    r"(?<![A-Za-z0-9])gsk_[A-Za-z0-9]{20,}", r"(?<![A-Za-z0-9])hf_[A-Za-z0-9]{30,}")]

LIMITATIONS = [
    "In this lab the AI response is whatever the emulator served (see each response's source label). "
    "It is not what a real provider would have produced.",
    "Static findings are hints: strings can be dead code, built at runtime or encoded.",
    "Response-to-action links come from time and process lineage. They are correlation, not proof of causality.",
    "A sample that uses certificate pinning, hardcoded IPs, VM detection or an API format the emulator "
    "does not implement can stall. The diagnostics section explains what was seen.",
    "Findings are unverified until an analyst reviews them. This report is not an antivirus verdict.",
]


class KeyLeak(Exception):
    pass


def count_keys(text: str) -> int:
    # Shared with the web console. Exact OpenSSH algorithm names are excluded there.
    from llmlab.case.keyscan import count_keys as _scan
    return _scan(text)


def redact_text(text: str) -> str:
    for rx in KEY_RES:
        text = rx.sub(lambda m: m.group(0)[:6] + "...", text)
    return text


def _entries(store):
    return [json.loads(l) for l in store.log_path.read_text(encoding="utf-8").splitlines() if l.strip()]


def _ensure(store, entries, data, type_, source, meta):
    """Add an artifact to the evidence store unless the same type and hash is already there."""
    digest = sha256_bytes(data)
    for e in entries:
        if e["type"] == type_ and e["sha256"] == digest:
            return e
    e = store.add(data, type_, source, meta)
    entries.append(e)
    return e


def _ref(e):
    return {"entry_id": e["id"], "type": e["type"], "sha256": e["sha256"]}


def _prompt_excerpt(store, e):
    try:
        data = json.loads((store.blobs / e["sha256"]).read_bytes())
        for m in reversed(data.get("messages", [])):
            if isinstance(m, dict) and m.get("role") == "user":
                c = m.get("content", "")
                if isinstance(c, list):
                    c = " ".join(p.get("text", "") for p in c if isinstance(p, dict))
                return redact_text(str(c))[:200]
    except Exception:
        pass
    return ""


def _make_findings(store, entries, static, dyn, refs):
    findings = []

    def add(title, basis, statement, evidence, detail=None):
        findings.append({"id": f"F-{len(findings) + 1:02d}", "title": title, "basis": basis,
                         "statement": statement, "evidence": evidence[:50],
                         "detail": detail or [], "review_status": "unverified"})

    sref = [_ref(refs["static"])] if refs.get("static") else []
    if static and sref:
        hosts = [h for h in static["hostnames"] if h["confidence"] in ("high", "medium")]
        if hosts:
            add("Network endpoints referenced by the sample", "static-hint",
                "Hostnames found in the file: " + ", ".join(h["value"] for h in hosts) + ".", sref,
                [f'{h["value"]} ({h["confidence"]}, provider {h.get("provider") or "unknown"})' for h in hosts])
        if static["prompt_candidates"]:
            add("Prompt-like strings embedded in the sample", "static-hint",
                f'{len(static["prompt_candidates"])} string(s) look like prompts.', sref,
                [p["text"] for p in static["prompt_candidates"][:5]])
        if static["key_patterns"]:
            add("API-key-shaped strings embedded in the sample", "static-hint",
                f'{len(static["key_patterns"])} key-shaped value(s), stored redacted. '
                "Presence alone does not show the key is valid or used.", sref,
                [f'{k["kind"]}: {k["redacted"]} (sha256 {k["sha256"][:16]}…)' for k in static["key_patterns"]])
        if static["warnings"]:
            add("Caveats raised by the static extractor", "static-hint",
                f'{len(static["warnings"])} warning(s).', sref, static["warnings"][:8])

    prompts = [e for e in entries if e["type"] == "prompt"]
    responses = [e for e in entries if e["type"] == "response"]
    if prompts:
        add("Sample reached the emulated AI endpoint", "observed",
            f"{len(prompts)} prompt(s) were captured as sent.", [_ref(e) for e in prompts],
            [x for x in (_prompt_excerpt(store, e) for e in prompts[:8]) if x])
    if responses:
        srcs = sorted({e["source"] for e in responses})
        add("Responses were served by the lab emulator", "observed",
            f"{len(responses)} response(s) served; source label(s): {', '.join(srcs)}. "
            "These are not real provider output.", [_ref(e) for e in responses])
    misses = [e for e in entries if e["type"] == "replay-miss"]
    if misses:
        add("Replay could not answer some prompts", "observed",
            f"{len(misses)} prompt(s) had no recorded response.", [_ref(e) for e in misses])
    unm = [e for e in entries if e["type"] == "request-unmatched"]
    if unm:
        paths = sorted({e["meta"].get("path", "?") for e in unm})
        add("Sample called endpoints the emulator does not implement", "observed",
            f"{len(unm)} request(s) to: {', '.join(paths[:10])}. The emulator answered 404.",
            [_ref(e) for e in unm])

    for h in [e for e in entries if e["type"] == "sample-hook"]:
        raw = (store.blobs / h["sha256"]).read_bytes()
        recs = [json.loads(l) for l in raw.decode("utf-8").splitlines() if l.strip()]
        sess = [r for r in recs if r.get("event") == "tls-session"]
        parts = [f'session to {x.get("server_name")}: app data sent: {x.get("app_data_sent")}, '
                 f'pin match: {x.get("pin_match")}' for x in sess] or ["no TLS session recorded"]
        add("Sample-side TLS decision", "observed",
            "The sample's own TLS code recorded: " + "; ".join(parts) + ".", [_ref(h)])
    tl_refs = [_ref(refs[k]) for k in ("timeline_report", "timeline", "bundle") if refs.get(k)]
    for link in dyn.get("links", []):
        r = [x for x in responses if link["response_ref"] and x["sha256"].startswith(link["response_ref"])]
        add("A served response was followed by a host action", "correlated",
            f'Response #{link["response_ref"]} ({link["response_source"]}) → {link["action"]} '
            f'({link["delta"]}, {link["relation"]}, strength {link["strength"]}).',
            [_ref(x) for x in r[:1]] + tl_refs, [link["note"]] if link["note"] else [])
    for d in dyn.get("diagnostics", []):
        if d["level"] in ("fail", "warn"):
            add(f'Diagnostic {d["level"].upper()}: {d["check"]}', "observed", d["text"], tl_refs)
    return findings


def build_case(case_id, evidence_dir, out_root="data/cases", report_path=None, redirect_path=None,
               timeline_dir=None, bundle=None, pcap=None, dns_log=None, include_sample=False,
               analyst="", allow_keys=False):
    if not CASE_ID_RE.match(case_id):
        raise ValueError("case id may only use letters, digits, '_', '.', '-' (max 64)")
    out = Path(out_root) / case_id
    if out.exists():
        raise FileExistsError(f"{out} already exists; choose a new case id")
    ev_dir = Path(evidence_dir)
    if not (ev_dir / "log.jsonl").is_file():
        raise FileNotFoundError(f"no evidence log in {ev_dir}")

    store = EvidenceStore(ev_dir)
    entries = _entries(store)
    meta = {"case_id": case_id}
    refs = {}

    static = redirect = None
    static_bytes = None
    if report_path:
        static_bytes = Path(report_path).read_bytes()
        report = json.loads(static_bytes)
        refs["static"] = _ensure(store, entries, static_bytes, "static-report", "static-extractor",
                                 {**meta, "filename": Path(report_path).name})
        st = report
        static = {
            "hostnames": st.get("hostnames", []), "prompt_candidates": st.get("prompt_candidates", []),
            "key_patterns": [{k: v for k, v in x.items() if k in ("kind", "redacted", "sha256", "length")}
                             for x in st.get("key_patterns", [])],
            "providers": [{"provider": p["provider"]} for p in st.get("providers", [])],
            "yara": [m["rule"] for m in st.get("yara", {}).get("matches", [])],
            "warnings": st.get("warnings", []), "endpoint_paths": st.get("endpoint_paths", []),
            "model_hints": st.get("model_hints", []), "ips": st.get("ips", []),
            "pinning_hints": st.get("pinning_hints", []), "urls": st.get("urls", []),
        }
        s = st.get("sample", {})
        sample = {k: s.get(k) for k in ("filename", "size", "sha256", "format")}
    else:
        sample = {}
    if redirect_path:
        rb = Path(redirect_path).read_bytes()
        _ensure(store, entries, rb, "redirect-list", "static-extractor", {**meta, "filename": Path(redirect_path).name})
        redirect = json.loads(rb)
    for path, typ, src in ((bundle, "sysmon-bundle", "collector"), (pcap, "pcap", "tcpdump"),
                           (dns_log, "dns-log", "dnsmasq")):
        if path:
            e = _ensure(store, entries, Path(path).read_bytes(), typ, src, {**meta, "filename": Path(path).name})
            if typ == "sysmon-bundle":
                refs["bundle"] = e

    dyn, tl_json, tl_txt = {}, None, None
    if timeline_dir:
        td = Path(timeline_dir)
        if (td / "timeline.txt").is_file():
            tl_txt = (td / "timeline.txt").read_bytes()
            refs["timeline_report"] = _ensure(store, entries, tl_txt, "timeline-report", "timeline-builder", meta)
            dyn = parse_timeline_text(tl_txt.decode("utf-8", "replace"))
        if (td / "timeline.json").is_file():
            tl_json = (td / "timeline.json").read_bytes()
            refs["timeline"] = _ensure(store, entries, tl_json, "timeline", "timeline-builder", meta)
    if dyn:
        dyn["raw"] = redact_text(dyn["raw"])

    problems = store.verify()
    entries = _entries(store)
    counts, sources = {}, {}
    for e in entries:
        counts[e["type"]] = counts.get(e["type"], 0) + 1
        if e["type"] == "response":
            sources[e["source"]] = sources.get(e["source"], 0) + 1

    keep_types = set() if include_sample else EXCLUDED_TYPES
    included = {e["sha256"] for e in entries if e["type"] not in keep_types}
    excluded = [{"entry_id": e["id"], "type": e["type"], "sha256": e["sha256"],
                 "reason": "sample file is not exported by default (may be malware and may contain keys)"}
                for e in entries if e["type"] in keep_types and e["sha256"] not in included]

    case = {
        "schema_version": CASE_SCHEMA, "builder_version": BUILDER, "case_id": case_id,
        "created_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "analyst": analyst, "sample": sample, "static": static, "redirect": redirect,
        "dynamic": {k: v for k, v in dyn.items()} if dyn else {},
        "evidence": {"entries": len(entries), "head_hash": entries[-1]["entry_hash"] if entries else "",
                     "verify_at_export": problems, "counts": counts, "response_sources": sources,
                     "excluded_blobs": excluded, "source_dir": ev_dir.name,
                     "index": [{"id": e["id"], "type": e["type"], "source": e["source"],
                                "sha256": e["sha256"], "time": e["timestamp"]} for e in entries]},
        "findings": _make_findings(store, entries, static, dyn, refs),
        "redaction": {"default": True, "sample_blob_included": bool(include_sample and
                      any(e["type"] == "sample" for e in entries)), "scanned_files": 0, "key_hits": 0},
        "limitations": LIMITATIONS,
    }

    tmp = Path(out_root) / f".{case_id}.building"
    if tmp.exists():
        shutil.rmtree(tmp)
    try:
        (tmp / "evidence" / "blobs").mkdir(parents=True)
        (tmp / "analysis").mkdir()
        shutil.copyfile(store.log_path, tmp / "evidence" / "log.jsonl")
        for sha in sorted(included if not include_sample else {e["sha256"] for e in entries}):
            dst = tmp / "evidence" / "blobs" / sha
            shutil.copyfile(store.blobs / sha, dst)
            os.chmod(dst, 0o444)
        if tl_txt is not None:
            (tmp / "analysis" / "timeline.txt").write_bytes(redact_text(tl_txt.decode("utf-8", "replace")).encode())
        if tl_json is not None:
            (tmp / "analysis" / "timeline.json").write_bytes(tl_json)

        hits, scanned = {}, 0
        for e in entries:
            # Every evidence blob is scanned, not only text types. Captures can hold plain-text keys.
            if (tmp / "evidence" / "blobs" / e["sha256"]).is_file():
                n = count_keys((tmp / "evidence" / "blobs" / e["sha256"]).read_bytes().decode("utf-8", "ignore"))
                scanned += 1
                if n:
                    hits[f'evidence {e["type"]} {e["sha256"][:12]}'] = n
        for f in (tmp / "analysis").iterdir():
            scanned += 1
            n = count_keys(f.read_text(encoding="utf-8", errors="ignore"))
            if n:
                hits[f"analysis/{f.name}"] = n
        case_text = json.dumps(case, indent=2, sort_keys=True)
        report_html = render_report_page(case, None)
        for name, text in (("case.json", case_text), ("report.html", report_html)):
            scanned += 1
            n = count_keys(text)
            if n:
                hits[name] = n
        case["redaction"]["scanned_files"] = scanned
        case["redaction"]["key_hits"] = sum(hits.values())
        if hits and not allow_keys:
            raise KeyLeak("full key-shaped values found in: " + ", ".join(sorted(hits)) +
                          ". Nothing was exported. Re-run with --allow-keys only if you accept that.")

        case_text = json.dumps(case, indent=2, sort_keys=True) + "\n"
        (tmp / "case.json").write_text(case_text, encoding="utf-8")
        (tmp / "report.html").write_text(render_report_page(case, None), encoding="utf-8")
        files = []
        for p in sorted(tmp.rglob("*")):
            if p.is_file():
                files.append({"path": p.relative_to(tmp).as_posix(), "size": p.stat().st_size,
                              "sha256": sha256_bytes(p.read_bytes())})
        manifest = {"schema_version": CASE_SCHEMA, "case_id": case_id, "created_utc": case["created_utc"],
                    "evidence_entries": len(entries), "evidence_head": case["evidence"]["head_hash"],
                    "files": files}
        (tmp / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(tmp, out)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m llmlab.case.build")
    ap.add_argument("--case-id", required=True)
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--report")
    ap.add_argument("--redirect")
    ap.add_argument("--timeline-dir")
    ap.add_argument("--bundle")
    ap.add_argument("--pcap")
    ap.add_argument("--dns-log")
    ap.add_argument("--out", default="data/cases")
    ap.add_argument("--analyst", default="")
    ap.add_argument("--include-sample", action="store_true")
    ap.add_argument("--allow-keys", action="store_true")
    a = ap.parse_args(argv)
    try:
        out = build_case(a.case_id, a.evidence, a.out, a.report, a.redirect, a.timeline_dir, a.bundle,
                         a.pcap, a.dns_log, a.include_sample, a.analyst, a.allow_keys)
    except (ValueError, FileExistsError, FileNotFoundError, KeyLeak) as exc:
        print(f"ERROR: {exc}")
        return 1
    case = json.loads((out / "case.json").read_text())
    v = (case["dynamic"] or {}).get("verdict") or {}
    print(f"case:      {out}")
    print(f"verdict:   {v.get('level', '-')} {v.get('text', '')}")
    print(f"findings:  {len(case['findings'])}   evidence entries: {case['evidence']['entries']}")
    print(f"integrity: {'OK' if not case['evidence']['verify_at_export'] else 'FAILED'}")
    print("open it:   python -m llmlab.web.app   then browse http://127.0.0.1:8080")
    return 0


if __name__ == "__main__":
    sys.exit(main())
