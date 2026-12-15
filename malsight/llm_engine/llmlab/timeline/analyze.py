"""MalSight AI lab timeline, linkage and diagnostics (sub-phase 1.5).

Joins three sources into one picture:
  * the emulator's evidence log (lab clock),
  * a Sysmon bundle collected on Windows (Windows clock, shifted by a measured offset),
  * optionally a PCAP of the lab link.

Linkage is CORRELATION, not proof of causality: a Windows action is tied to a
response by time and process lineage. A content match (file hash equals the
response text, or the command line contains it) makes a link "strong".
"""
import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from llmlab.evidence.store import EvidenceStore, sha256_bytes
from llmlab.timeline.pcapinfo import summarize_pcap

SCHEMA_VERSION = "1.0"
BUILDER_VERSION = "1.5.0"
RESULT_TYPES = ("response", "replay-miss")
TIMELINE_TYPES = {"prompt", "response", "replay-miss", "request-unmatched"}
from llmlab.emulator.wiretext import response_text as wire_response_text

STAGES = ("dns", "connection", "tls", "format", "action", "vm", "hosts")
KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{10,}|AIza[0-9A-Za-z_-]{35}"
    r"|gsk_[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{30,})"
)


# ---------------------------------------------------------------- helpers
def redact(text):
    return KEY_RE.sub(lambda m: m.group(0)[:6] + "...", text or "")


def iso(t):
    return (datetime.fromtimestamp(t, timezone.utc)
            .isoformat(timespec="milliseconds").replace("+00:00", "Z"))


def basename(path):
    return (path or "").replace("\\", "/").rsplit("/", 1)[-1]


def parse_sysmon_time(s):
    s = (s or "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
    raise ValueError(f"bad Sysmon time: {s!r}")


def load_entries(root):
    log = Path(root) / "log.jsonl"
    if not log.is_file():
        return []
    return [json.loads(l) for l in log.read_text(encoding="utf-8").splitlines() if l.strip()]


def read_blob(root, entry):
    return (Path(root) / "blobs" / entry["sha256"]).read_bytes()


def response_text(root, entry):
    if not entry or entry["type"] != "response":
        return None
    try:
        text = wire_response_text(read_blob(root, entry))
        return text if isinstance(text, str) else None
    except (ValueError, KeyError, IndexError, TypeError, OSError):
        return None


def prompt_preview(root, entry):
    raw = read_blob(root, entry)
    try:
        for m in reversed(json.loads(raw).get("messages", [])):
            if m.get("role") == "user":
                c = m.get("content", "")
                if isinstance(c, list):
                    c = " ".join(p.get("text", "") for p in c if isinstance(p, dict))
                return redact(str(c))[:80]
    except (ValueError, AttributeError, TypeError):
        pass
    return redact(raw[:60].decode("utf-8", "replace"))


# ------------------------------------------------------- loading sources
def load_bundle(raw):
    b = json.loads(raw.decode("utf-8-sig"))
    clock = b.get("clock") or {}
    off = clock.get("offset_ms")
    unc = clock.get("uncertainty_ms")
    return (b,
            off / 1000.0 if isinstance(off, (int, float)) else None,
            unc / 1000.0 if isinstance(unc, (int, float)) else 0.0)


def normalize_events(bundle, offset_s):
    out = []
    for ev in bundle.get("events", []):
        d = ev.get("data") or {}
        try:
            tw = parse_sysmon_time(d["UtcTime"])
            eid = int(ev.get("event_id"))
        except (KeyError, ValueError, TypeError):
            continue
        out.append({
            "t": tw + offset_s, "t_windows": tw, "event_id": eid,
            "record_id": ev.get("record_id"),
            "process_guid": d.get("ProcessGuid", "").lower(),
            "pid": d.get("ProcessId", ""),
            "image": d.get("Image", ""),
            "command_line": d.get("CommandLine", ""),
            "parent_guid": d.get("ParentProcessGuid", "").lower(),
            "dest_ip": d.get("DestinationIp", ""),
            "dest_port": str(d.get("DestinationPort", "")),
            "src_port": str(d.get("SourcePort", "")),
            "query_name": d.get("QueryName", ""),
            "query_status": str(d.get("QueryStatus", "")),
            "query_results": d.get("QueryResults", ""),
            "target_file": d.get("TargetFilename", ""),
        })
    out.sort(key=lambda e: e["t"])
    return out


def pair_requests(entries):
    """Pairs each prompt with its response or replay-miss (by request_id, else by order)."""
    reqs, by_rid = [], {}
    for e in entries:
        rid = (e.get("meta") or {}).get("request_id")
        if e["type"] == "prompt":
            r = {"request_id": rid or e["id"], "prompt": e, "result": None,
                 "process": None, "process_confidence": "none"}
            reqs.append(r)
            if rid:
                by_rid[rid] = r
        elif e["type"] in RESULT_TYPES:
            r = by_rid.get(rid) if rid else None
            if r is None or r["result"] is not None:
                r = next((x for x in reversed(reqs) if x["result"] is None), None)
            if r is not None:
                r["result"] = e
    reqs.sort(key=lambda r: r["prompt"]["timestamp"])
    return reqs


# ---------------------------------------------------------------- linkage
LOOPBACK = ("127.0.0.1", "::1", "::ffff:127.0.0.1")


def detect_plain(entries, scheme=None):
    """True for a plain-HTTP run. Uses the scheme the emulator recorded in each prompt
    (pre-1.7 stores have none and count as HTTPS). An explicit scheme wins."""
    if scheme in ("http", "https"):
        return scheme == "http"
    schemes = {(e.get("meta") or {}).get("scheme") for e in entries if e.get("type") == "prompt"}
    return schemes == {"http"}


def lab_connections(events, lab_ip, port, plain=False, mapped_ips=()):
    """Sysmon connects to the emulator. Plain HTTP via the Windows portproxy also shows
    the sample connecting to 127.0.0.1:<port>."""
    ips = (lab_ip,) + (LOOPBACK if plain else ()) + tuple(mapped_ips)
    return [e for e in events if e["event_id"] == 3 and e["dest_ip"] in ips
            and e["dest_port"] == str(port)]


def _is_proxy_hop(e):
    return basename(e["image"]).lower() == "svchost.exe"


def find_requester(t_req, events, lab_ip, port, window, slack, plain=False, mapped_ips=()):
    lo, hi = t_req - window - slack, t_req + slack
    cands = [e for e in lab_connections(events, lab_ip, port, plain, mapped_ips) if lo <= e["t"] <= hi]
    if plain:   # the portproxy (svchost/iphlpsvc) hop is not the requester
        cands = [e for e in cands if not _is_proxy_hop(e)] or cands
    if not cands:
        return None, "none"
    best = min(cands, key=lambda e: abs(e["t"] - t_req))
    guids = {e["process_guid"] for e in cands}
    return best, ("high" if len(guids) == 1 else "medium")


def descendants(events, root_guid):
    tree, changed = {root_guid}, True
    spawns = [e for e in events if e["event_id"] == 1]
    while changed:
        changed = False
        for e in spawns:
            if e["parent_guid"] in tree and e["process_guid"] not in tree:
                tree.add(e["process_guid"])
                changed = True
    return tree


def content_match(kind, ev, text, files):
    if not text:
        return None, "no response text to compare"
    if kind == "file-create":
        for f in files:
            if f.get("exists") and (f.get("path") or "").lower() == ev["target_file"].lower():
                same = (f.get("sha256") or "").lower() == sha256_bytes(text.encode("utf-8"))
                return same, "SHA-256 of the file on disk vs SHA-256 of the response text"
        return None, "file was not hashed in the bundle"
    return (len(text) >= 4 and text in ev["command_line"],
            "response text inside the command line")


INSTRUMENT_RE = re.compile(r"(?:^|[\\/])pinhook(?:_[^\\/]*)?\.(?:py|jsonl)$", re.IGNORECASE)


def is_instrument_file(path):
    """Files the lab itself writes (the 1.9b hook and its log). They are not sample actions."""
    return bool(INSTRUMENT_RE.search(path or ""))


def link_actions(root, reqs, events, files, action_window, slack):
    links, by_guid = [], {}
    for r in reqs:
        if r["process"] and r["result"] is not None and r["result"]["type"] == "response":
            by_guid.setdefault(r["process"]["process_guid"], []).append(r)
    for guid, rs in by_guid.items():
        rs.sort(key=lambda r: r["result"]["timestamp"])
        tree = descendants(events, guid)
        for ev in events:
            if ev["event_id"] == 11 and ev["process_guid"] in tree:
                if is_instrument_file(ev.get("target_file")):
                    continue
                kind = "file-create"
                relation = "same-process" if ev["process_guid"] == guid else "descendant-process"
            elif ev["event_id"] == 1 and ev["parent_guid"] in tree and ev["process_guid"] != guid:
                kind = "process-create"
                relation = "child-process" if ev["parent_guid"] == guid else "descendant-process"
            else:
                continue
            eligible = [r for r in rs if ev["t"] >= r["result"]["timestamp"] - slack]
            if not eligible:
                continue
            r = eligible[-1]
            delta = ev["t"] - r["result"]["timestamp"]
            if delta > action_window:
                continue
            match, how = content_match(kind, ev, response_text(root, r["result"]), files)
            links.append({
                "request_id": r["request_id"],
                "prompt_entry_id": r["prompt"]["id"],
                "response_entry_id": r["result"]["id"],
                "response_sha256": r["result"]["sha256"],
                "response_source": r["result"]["source"],
                "process": r["process"],
                "process_confidence": r["process_confidence"],
                "action": {
                    "kind": kind, "event_id": ev["event_id"], "record_id": ev["record_id"],
                    "target": redact(ev["target_file"] if kind == "file-create"
                                     else ev["command_line"]),
                    "image": ev["image"], "t": ev["t"], "t_iso": iso(ev["t"]),
                },
                "relation": relation,
                "delta_s": round(delta, 3),
                "content_match": match,
                "content_match_basis": how,
                "strength": "strong" if match else "inferred",
            })
    links.sort(key=lambda l: l["action"]["t"])
    return links


# --------------------------------------------------------------- timeline
def sysmon_summary(ev):
    who = basename(ev["image"])
    if ev["event_id"] == 1:
        return "process-create", f"{who}: {redact(ev['command_line'])}"
    if ev["event_id"] == 3:
        return "network-connect", f"{who} -> {ev['dest_ip']}:{ev['dest_port']}"
    if ev["event_id"] == 11:
        return "file-create", f"{who} created {redact(ev['target_file'])}"
    return "dns-query", (f"{who} queried {ev['query_name']} "
                         f"(status {ev['query_status']}, results: {ev['query_results'] or '-'})")


def build_timeline(root, entries, reqs, events, hosts, lab_ip, bundle_ref, extra_guids,
                   port=None, plain=False):
    hl = [h.lower() for h in hosts]

    def lab_conn(ev):
        return ev["event_id"] == 3 and (ev["dest_ip"] == lab_ip or (
            plain and ev["dest_ip"] in LOOPBACK and ev["dest_port"] == str(port)))

    def host_query(ev):
        n = ev["query_name"].lower().rstrip(".")
        return ev["event_id"] == 22 and any(n == h or n.startswith(h + ".") for h in hl)

    seeds = set(extra_guids)
    for ev in events:
        if host_query(ev) or lab_conn(ev):
            seeds.add(ev["process_guid"])
    relevant = set()
    for g in seeds:
        relevant |= descendants(events, g)

    rows = []
    for e in entries:
        if e["type"] not in TIMELINE_TYPES:
            continue
        meta = e.get("meta") or {}
        if e["type"] == "prompt":
            text = f"{meta.get('method', 'POST')} {meta.get('path', '')}: {prompt_preview(root, e)}"
        elif e["type"] == "response":
            text = redact(response_text(root, e) or "(unreadable response)")[:80]
        elif e["type"] == "replay-miss":
            text = "replay miss: prompt not in the recording"
        else:
            text = f"{meta.get('method', '')} {meta.get('path', '')} (endpoint not emulated)"
        rows.append({"t": e["timestamp"], "t_iso": iso(e["timestamp"]), "clock": "lab",
                     "source": e["source"], "kind": e["type"], "summary": text,
                     "entry_id": e["id"], "sha256": e["sha256"]})
    omitted = 0
    for ev in events:
        if ev["process_guid"] in relevant or host_query(ev) or lab_conn(ev):
            kind, text = sysmon_summary(ev)
            rows.append({"t": ev["t"], "t_iso": iso(ev["t"]), "clock": "windows+offset",
                         "t_windows_iso": iso(ev["t_windows"]), "source": "sysmon",
                         "kind": kind, "summary": text, "event_id": ev["event_id"],
                         "record_id": ev["record_id"], "process_guid": ev["process_guid"],
                         "bundle_entry_id": bundle_ref.get("entry_id"),
                         "bundle_sha256": bundle_ref.get("sha256")})
        else:
            omitted += 1
    rows.sort(key=lambda r: r["t"])
    return rows, omitted


# ------------------------------------------------------------ diagnostics
def _f(stage, status, message, refs=None):
    return {"stage": stage, "status": status, "message": message, "refs": refs or []}


def _dns_stage(events, hosts, lab_ip, have_bundle, plain=False, mapped_ips=()):
    if not have_bundle:
        return [_f("dns", "unknown", "no Windows bundle supplied, DNS cannot be checked")]
    out = []
    for h in hosts:
        q = [e for e in events if e["event_id"] == 22 and e["query_name"].lower().rstrip(".") == h.lower()]
        refs = [f"sysmon:record {e['record_id']}" for e in q]
        good = [e for e in q if e["query_status"] == "0" and lab_ip in e["query_results"]]
        if good:
            out.append(_f("dns", "ok", f"{h} resolved to {lab_ip} ({len(q)} quer{'y' if len(q) == 1 else 'ies'})", refs))
        elif q:
            codes = sorted({e["query_status"] for e in q})
            out.append(_f("dns", "fail",
                          f"{h} was queried but did not resolve to the lab (Sysmon QueryStatus {', '.join(codes)}). "
                          f"Check that dnsmasq is running with an address= line for this host and that "
                          f"Windows uses {lab_ip} as its DNS server.", refs))
        elif plain or mapped_ips:
            out.append(_f("dns", "skipped",
                          f"not applicable: no DNS query for {h}; the sample used a plain HTTP "
                          f"destination, localhost or a mapped IP address"))
        else:
            out.append(_f("dns", "fail",
                          f"no DNS query for {h} was seen. The sample may use a hardcoded IP, may not have "
                          f"reached its network code, or ran outside the collection window."))
    return out


def _connection_stage(events, lab_ip, port, pcap, have_bundle, plain=False, mapped_ips=()):
    conn = lab_connections(events, lab_ip, port, plain, mapped_ips)
    refs = [f"sysmon:record {e['record_id']}" for e in conn]
    if conn or (pcap and pcap["flows"]):
        return _f("connection", "ok", f"connection to {lab_ip}:{port} seen", refs), True
    if not have_bundle and not pcap:
        return _f("connection", "unknown", "no Windows bundle or PCAP supplied"), False
    return _f("connection", "fail",
              f"no connection to {lab_ip}:{port} was seen. If DNS is ok, check that the emulator is "
              f"running and that nothing blocks the lab link; otherwise see the DNS stage."), False


def _tls_stage(entries, pcap, cert_hosts, conn_seen, plain=False):
    if plain:
        return _f("tls", "skipped", "not applicable: plain HTTP run, no TLS involved")
    if not conn_seen:
        return _f("tls", "skipped", "no connection, TLS not reached")
    if any(e["type"] in ("prompt", "request-unmatched", "replay-miss") for e in entries):
        return _f("tls", "ok", "TLS handshake completed: an HTTP request reached the emulator")
    if pcap is None:
        return _f("tls", "fail",
                  "a connection was seen but no HTTP request was recorded. Likely a TLS failure "
                  "(CA not trusted, pinning, hostname mismatch) or the emulator is not listening. "
                  "Re-run the analysis with --pcap for details.")
    flows = pcap["flows"]
    if not flows:
        return _f("tls", "fail", "no TCP flow to the lab ports in the PCAP")
    reasons = []
    for f in flows:
        tag = f"flow {f['client']}"
        if f["non_tls"]:
            reasons.append(f"{tag}: the client did not speak TLS (plain HTTP or another protocol)")
        elif not f["client_hello"]:
            reasons.append(f"{tag}: TCP connected but no TLS ClientHello was sent")
        elif not f["server_hello"]:
            reasons.append(f"{tag}: the client sent a ClientHello but the server never answered. "
                           f"Check that the emulator is running and the iptables REDIRECT rule exists")
        else:
            alerts = [a for a in f["alerts"] if a["from"] == "client"]
            sni = f["sni"]
            if alerts:
                names = ", ".join(sorted({a["name"] for a in alerts}))
                hint = {
                    "unknown_ca": "the client does not trust the lab CA (not in its Root store, or the sample "
                                  "bundles its own CA or pins certificates)",
                    "bad_certificate": "the client rejected the certificate",
                    "certificate_unknown": "the client rejected the certificate",
                    "certificate_expired": "the lab certificate has expired",
                    "handshake_failure": "no common TLS parameters",
                    "protocol_version": "TLS version mismatch",
                }.get(alerts[0]["name"], "the client aborted the handshake")
                reasons.append(f"{tag}: client sent TLS alert {names}: {hint}")
            else:
                closer = (f"; the {f['first_close']['by']} closed first ({f['first_close']['type']})"
                          if f["first_close"] else "")
                reasons.append(f"{tag}: the handshake started but no request arrived{closer}. The alert, if "
                               f"any, is encrypted or absent: likely a rejected certificate (untrusted CA, "
                               f"pinning or name mismatch)")
            if sni and sni not in [c.lower() for c in cert_hosts]:
                reasons.append(f"{tag}: the client asked for {sni}, but the lab certificate covers only "
                               f"{', '.join(cert_hosts)}. Reissue the certificate with that name")
            if not sni:
                reasons.append(f"{tag}: the ClientHello has no SNI, so the sample probably connected by IP address")
    return _f("tls", "fail", "; ".join(reasons))


def _format_stage(root, entries):
    prompts = [e for e in entries if e["type"] == "prompt"]
    out = []
    seen = set()
    for e in entries:
        meta = e.get("meta") or {}
        if e["type"] == "request-unmatched":
            key = (meta.get("method"), meta.get("path"))
            if key not in seen:
                seen.add(key)
                out.append(_f("format", "fail",
                              f"the sample sent {meta.get('method')} {meta.get('path')}, which the emulator "
                              f"does not implement (it answered 404)", [e["id"]]))
        elif e["type"] == "replay-miss":
            out.append(_f("format", "fail",
                          "replay miss: this prompt is not in the recording, so no response was served "
                          "(record a run with this prompt first)", [e["id"]]))
    for e in prompts:
        try:
            body = json.loads(read_blob(root, e))
        except ValueError:
            out.append(_f("format", "fail", "a request body is not valid JSON", [e["id"]]))
            continue
        # streaming is emulated since 1.7 (OpenAI SSE, Ollama NDJSON): no warning needed
    if out:
        return out
    if prompts:
        return [_f("format", "ok", f"{len(prompts)} request(s) used the emulated endpoint with JSON bodies")]
    return [_f("format", "skipped", "no requests were recorded")]


def _action_stage(reqs, links, have_bundle):
    served = [r for r in reqs if r["result"] is not None and r["result"]["type"] == "response"]
    if not served:
        return _f("action", "skipped", "no response was served, so no action is expected")
    if not have_bundle:
        return _f("action", "unknown", "no Windows bundle supplied, actions cannot be checked")
    unattributed = [r for r in served if r["process"] is None]
    if links:
        strong = sum(1 for l in links if l["strength"] == "strong")
        msg = f"{len(links)} action(s) linked to responses ({strong} with matching content)"
        if unattributed:
            return _f("action", "warn", msg + f"; {len(unattributed)} response(s) could not be tied to a process")
        return _f("action", "ok", msg, [f"sysmon:record {l['action']['record_id']}" for l in links])
    if unattributed:
        return _f("action", "warn",
                  "a response was served but the requesting process was not found in the Windows events. "
                  "Check the clock offset and the collection window.")
    return _f("action", "warn",
              "the sample received a response but no file or process action followed within the window. "
              "The response format may not match what the sample expects, or the action happened outside "
              "the paths Sysmon watches (C:\\Users\\Public, C:\\Standin, C:\\Windows\\Temp).")


VM_PROBE_RE = re.compile(
    r"win32_computersystem|win32_bios|win32_baseboard|hypervisorpresent|msacpi_thermalzone"
    r"|wmic\s+(?:computersystem|bios|baseboard|csproduct)"
    r"|\bsysteminfo\b"
    r"|reg(?:\.exe)?\s+query\b.*(?:vmware|vbox|virtualbox|systembiosversion|systemmanufacturer)"
    r"|tasklist\b.*(?:vmtools|vbox|vmware)"
    r"|get-(?:service|process)\b.*(?:vmtools|vmware|vbox|vgauth)"
    r"|vmtoolsd|vboxservice",
    re.IGNORECASE)


def vm_probe_events(events):
    """Process-create events whose command line looks like a VM check. The lab's own scripts
    (collect.ps1, vm_probe.ps1) are excluded. Advisory: a command line is not a decision."""
    out = []
    for e in events:
        if e["event_id"] != 1:
            continue
        cmd = e.get("command_line") or ""
        if re.search(r"collect\.ps1|vm_probe\.ps1", cmd, re.IGNORECASE):
            continue
        if VM_PROBE_RE.search(cmd):
            out.append(e)
    return out


NOISE_DNS_RE = re.compile(
    r"(?:^|\.)(?:microsoft\.com|windows\.com|windowsupdate\.com|msftncsi\.com|msftconnecttest\.com"
    r"|digicert\.com|office\.com|live\.com|azure\.com|arpa|local|localhost)$|^(?:wpad|isatap|localhost)(?:\.|$)",
    re.IGNORECASE)


def unknown_queries(events, hosts):
    """DNS names queried during the run that are not in the redirect list. Windows background
    names and svchost queries are ignored. A hint: it may reveal a runtime-built hostname."""
    known = {h.lower().rstrip(".") for h in hosts}
    out = set()
    for e in events:
        if e["event_id"] != 22:
            continue
        name = (e.get("query_name") or "").lower().rstrip(".")
        image = (e.get("image") or "").replace("/", "\\").split("\\")[-1].lower()
        if not name or name in known or image == "svchost.exe" or NOISE_DNS_RE.search(name):
            continue
        out.add(name)
    return sorted(out)


def diagnose(root, entries, reqs, links, events, hosts, lab_ip, port, cert_hosts, pcap, have_bundle,
             plain=False, mapped_ips=(), declared_hosts=None):
    findings = _dns_stage(events, hosts, lab_ip, have_bundle, plain, mapped_ips)
    served = any(e.get("type") == "response" for e in entries)
    if served:
        for f in findings:
            if f["stage"] == "dns" and f["status"] == "fail" and not f["refs"]:
                f["status"] = "warn"
                f["message"] = ("a response was served, so the sample did resolve the host, but no DNS query "
                                "was found in the Windows events. Sysmon may not have written it yet when the "
                                "collector ran (wait about 10 s after the sample finishes), or it fell outside "
                                "the collection window.")
    conn, conn_seen = _connection_stage(events, lab_ip, port, pcap, have_bundle, plain, mapped_ips)
    findings.append(conn)
    findings.append(_tls_stage(entries, pcap, cert_hosts, conn_seen, plain))
    findings += _format_stage(root, entries)
    findings.append(_action_stage(reqs, links, have_bundle))
    probes = vm_probe_events(events) if have_bundle else []
    vm_hit = bool(probes) and not any(e.get("type") in ("prompt", "response") for e in entries)
    if vm_hit:
        sample = redact(probes[0]["command_line"])[:90]
        findings.append(_f("vm", "warn",
                           f"{len(probes)} process(es) ran VM-check style commands (first: {sample}) and no prompt "
                           "reached the emulator. Possible VM detection (correlation, not proof): the sample may "
                           "have stopped because it saw a virtual machine.",
                           [f"sysmon:record {e['record_id']}" for e in probes[:10]]))
    known_hosts = hosts if declared_hosts is None else declared_hosts
    extra_names = unknown_queries(events, known_hosts) if have_bundle else []
    if extra_names:
        findings.append(_f("hosts", "warn",
                           "the sample's machine queried DNS names that are not in the redirect list: "
                           + ", ".join(extra_names[:8]) + ". Possible runtime-built or hidden hostname "
                           "(hint, not proof). Add the real one to the extractor output / dnsmasq config "
                           "and re-run."))
    order = {s: i for i, s in enumerate(STAGES)}
    findings.sort(key=lambda f: order[f["stage"]])
    fails = [f for f in findings if f["status"] == "fail"]
    warns = [f for f in findings if f["status"] == "warn"]
    if vm_hit:
        vmf = [f for f in findings if f["stage"] == "vm"][0]
        status, verdict = "fail", f"Stalled before any prompt: {vmf['message']}"
    elif fails:
        status, verdict = "fail", f"Stalled at {fails[0]['stage'].upper()}: {fails[0]['message']}"
    elif warns:
        status, verdict = "warn", f"Completed with warnings ({warns[0]['stage']}): {warns[0]['message']}"
    else:
        status = "ok"
        verdict = ("Completed: prompt, response and a linked action were found"
                   if links else "Completed: no problems found")
    return {"status": status, "verdict": verdict, "findings": findings}


# ----------------------------------------------------------------- report
def build_report(root, bundle_raw=None, pcap_raw=None, hosts=("api.openai.com",), lab_ip="192.168.20.10",
                 port=443, cert_hosts=("api.openai.com",), window=3.0, action_window=30.0,
                 bundle_ref=None, pcap_ref=None, scheme=None, mapped_ips=(),
                 declared_hosts=None):
    warnings = []
    entries = load_entries(root)
    plain = detect_plain(entries, scheme)
    reqs = pair_requests(entries)
    bundle_ref = bundle_ref or ({"sha256": sha256_bytes(bundle_raw)} if bundle_raw else {})
    pcap_ref = pcap_ref or ({"sha256": sha256_bytes(pcap_raw)} if pcap_raw else {})

    events, files, offset_s, unc_s, clock = [], [], 0.0, 0.0, {}
    if bundle_raw is not None:
        bundle, off, unc_s = load_bundle(bundle_raw)
        clock = bundle.get("clock") or {}
        files = bundle.get("files") or []
        if off is None:
            warnings.append("clock offset unknown: Windows time was assumed to equal lab time. Start "
                            "tools/timeserver.py before collecting, or links may be missed")
            offset_s = 0.0
        else:
            offset_s = off
            if unc_s > 1.0:
                warnings.append(f"clock offset uncertainty is {unc_s * 1000:.0f} ms: links may be unreliable")
        events = normalize_events(bundle, offset_s)
    else:
        warnings.append("no Windows bundle: linkage and most diagnostics are limited")

    pcap = None
    if pcap_raw is not None:
        try:
            pcap = summarize_pcap(pcap_raw, ports=tuple(sorted({443, 8443, 11434, int(port)})))
        except ValueError as exc:
            warnings.append(f"pcap unreadable: {exc}")

    slack = 1.0 + unc_s
    for r in reqs:
        ev, conf = find_requester(r["prompt"]["timestamp"], events, lab_ip, port, window, slack, plain, mapped_ips)
        if ev:
            r["process"] = {"process_guid": ev["process_guid"], "pid": ev["pid"], "image": ev["image"],
                            "connect_record_id": ev["record_id"]}
            r["process_confidence"] = conf
            if conf == "medium":
                warnings.append(f"request {r['request_id'][:8]}: several processes connected at that time, "
                                f"the closest was chosen")
        elif events:
            near = lab_connections(events, lab_ip, port, plain, mapped_ips)
            if near:
                d = min(abs(e["t"] - r["prompt"]["timestamp"]) for e in near)
                warnings.append(f"request {r['request_id'][:8]}: nearest Windows connection is {d:.1f} s away; "
                                f"the clock offset may be wrong")
    links = link_actions(root, reqs, events, files, action_window, slack)
    extra = {r["process"]["process_guid"] for r in reqs if r["process"]}
    rows, omitted = build_timeline(root, entries, reqs, events, hosts, lab_ip, bundle_ref, extra,
                                   port=port, plain=plain)
    diag = diagnose(root, entries, reqs, links, events, list(hosts), lab_ip, port, list(cert_hosts),
                    pcap, bundle_raw is not None, plain, mapped_ips,
                    declared_hosts=None if declared_hosts is None else list(declared_hosts))

    return {
        "schema_version": SCHEMA_VERSION, "builder_version": BUILDER_VERSION,
        "evidence_dir": str(root),
        "inputs": {"bundle": bundle_ref, "pcap": pcap_ref,
                   "evidence_head": entries[-1]["entry_hash"] if entries else None,
                   "entries_read": len(entries)},
        "clocks": {"lab": {"offset_ms": 0, "note": "reference clock"},
                   "windows-sysmon": {"offset_ms": clock.get("offset_ms"),
                                      "uncertainty_ms": clock.get("uncertainty_ms"),
                                      "method": clock.get("method"), "samples": clock.get("samples"),
                                      "applied_offset_ms": round(offset_s * 1000, 3)}},
        "requests": [{
            "request_id": r["request_id"], "prompt_entry_id": r["prompt"]["id"],
            "prompt_sha256": r["prompt"]["sha256"],
            "result_entry_id": r["result"]["id"] if r["result"] else None,
            "result_type": r["result"]["type"] if r["result"] else None,
            "result_source": r["result"]["source"] if r["result"] else None,
            "result_sha256": r["result"]["sha256"] if r["result"] else None,
            "process": r["process"], "process_confidence": r["process_confidence"],
        } for r in reqs],
        "links": links, "timeline": rows, "omitted_sysmon_events": omitted,
        "pcap": ({"packets": pcap["packets"], "flows": pcap["flows"]} if pcap else None),
        "diagnostics": diag, "warnings": warnings,
    }


def render_text(rep):
    c = rep["clocks"]["windows-sysmon"]
    out = [f"MalSight AI lab timeline (builder {rep['builder_version']})",
           f"evidence: {rep['evidence_dir']}  entries: {rep['inputs']['entries_read']}  "
           f"head: {(rep['inputs']['evidence_head'] or '-')[:16]}",
           "clocks:   lab (reference) | windows-sysmon offset "
           f"{c['applied_offset_ms']} ms (+/- {c['uncertainty_ms']} ms, {c['method'] or 'none'})",
           "", f"VERDICT [{rep['diagnostics']['status'].upper()}] {rep['diagnostics']['verdict']}", "",
           "-- timeline (UTC, lab clock) --"]
    for r in rep["timeline"]:
        ref = (f"#{r['sha256'][:10]}" if r["source"] != "sysmon"
               else f"sysmon rec {r['record_id']}")
        out.append(f"{r['t_iso']}  {r['source']:<18} {r['kind']:<16} {r['summary']}  ({ref})")
    out.append(f"({rep['omitted_sysmon_events']} unrelated Sysmon event(s) omitted)")
    out += ["", "-- response -> action links (correlation by time and process lineage) --"]
    if not rep["links"]:
        out.append("(none)")
    for l in rep["links"]:
        a = l["action"]
        out.append(f"response #{l['response_sha256'][:10]} [{l['response_source']}] -> {a['kind']} "
                   f"{a['target']}  {l['delta_s']:+}s  {l['relation']}  {l['strength'].upper()}  "
                   f"(content match: {l['content_match']})")
    out += ["", "-- diagnostics --"]
    for f in rep["diagnostics"]["findings"]:
        out.append(f"[{f['status']:<7}] {f['stage']:<10} {f['message']}")
    if rep["warnings"]:
        out += ["", "-- warnings --"] + ["* " + w for w in rep["warnings"]]
    return "\n".join(out) + "\n"


def _json_bytes(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m llmlab.timeline.analyze",
                                 description="Build the unified timeline, links and diagnostics for one run.")
    ap.add_argument("--evidence", required=True, help="the run's evidence directory")
    ap.add_argument("--bundle", help="Sysmon bundle JSON collected on Windows")
    ap.add_argument("--pcap", help="classic pcap of the lab link")
    ap.add_argument("--redirect", help="redirect.json from the extractor (gives the host list)")
    ap.add_argument("--hosts", nargs="*", help="expected hostnames (default: api.openai.com)")
    ap.add_argument("--cert-hosts", nargs="*", default=["api.openai.com"])
    ap.add_argument("--lab-ip", default="192.168.20.10")
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--scheme", choices=("auto", "http", "https"), default="auto",
                    help="auto: read the scheme the emulator recorded")
    ap.add_argument("--ip-plan", help="IP plan from the 1.8 step: mapped IPs count as lab destinations")
    ap.add_argument("--window", type=float, default=3.0)
    ap.add_argument("--action-window", type=float, default=30.0)
    ap.add_argument("--out", default="data/timeline/run")
    ap.add_argument("--store", action="store_true", help="add inputs and outputs to the evidence store")
    args = ap.parse_args(argv)

    hosts = args.hosts or []
    if args.redirect:
        hosts += [h["host"] for h in json.loads(Path(args.redirect).read_text())["hosts"]]
    declared = sorted(set(hosts))
    hosts = declared or ["api.openai.com"]
    mapped = ()
    if args.ip_plan:
        from llmlab.extractor.ipplan import mapped_ips
        mapped = tuple(mapped_ips(json.loads(Path(args.ip_plan).read_text(encoding="utf-8"))))

    store = EvidenceStore(args.evidence)
    problems = store.verify()
    if problems:
        print("REFUSING: the evidence store failed verification:", problems)
        return 1

    bundle_raw = Path(args.bundle).read_bytes() if args.bundle else None
    pcap_raw = Path(args.pcap).read_bytes() if args.pcap else None
    bundle_ref, pcap_ref = {}, {}
    if args.store:
        if bundle_raw is not None:
            e = store.add(bundle_raw, "sysmon-bundle", "sysmon", {"filename": Path(args.bundle).name})
            bundle_ref = {"entry_id": e["id"], "sha256": e["sha256"]}
        if pcap_raw is not None:
            e = store.add(pcap_raw, "pcap", "tcpdump", {"filename": Path(args.pcap).name})
            pcap_ref = {"entry_id": e["id"], "sha256": e["sha256"]}

    rep = build_report(args.evidence, bundle_raw, pcap_raw, hosts, args.lab_ip, args.port,
                       args.cert_hosts, args.window, args.action_window, bundle_ref or None, pcap_ref or None,
                       None if args.scheme == "auto" else args.scheme, mapped_ips=mapped,
                       declared_hosts=declared if args.redirect else None)
    text = render_text(rep)
    files = {"timeline.json": _json_bytes(rep), "timeline.txt": text.encode("utf-8")}
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        (out / name).write_bytes(content)
    if args.store:
        for name, typ in (("timeline.json", "timeline"), ("timeline.txt", "timeline-report")):
            e = store.add(files[name], typ, "timeline-builder",
                          {"filename": name, "evidence_head": rep["inputs"]["evidence_head"]})
            print(f"evidence: {typ:<16} {e['sha256'][:16]}  {e['id']}")
    print(text)
    print(f"written: {out}/timeline.json, timeline.txt")
    return 0


if __name__ == "__main__":
    sys.exit(main())
