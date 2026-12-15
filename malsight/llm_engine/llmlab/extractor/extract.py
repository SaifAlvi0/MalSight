"""MalSight AI lab static extractor (sub-phase 1.4).

Finds what a sample is likely to contact and say, and turns that into a
redirect list for the lab. Everything reported is a HINT, not proof: strings
can be dead code, built at runtime, or encoded.
"""
import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

from llmlab.evidence.store import EvidenceStore, sha256_bytes

try:
    import pefile
except ImportError:  # pragma: no cover
    pefile = None

try:
    import yara
except ImportError:  # pragma: no cover
    yara = None

EXTRACTOR_VERSION = "1.4.0"
SCHEMA_VERSION = "1.0"
MAX_BYTES = 64 * 1024 * 1024
RANK = {"low": 0, "medium": 1, "high": 2}

ASCII_RE = re.compile(rb"[\x20-\x7e\t]{5,}")
WIDE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")

HOST_RE = re.compile(
    r"(?<![A-Za-z0-9._-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![A-Za-z0-9-])"
)
VALID_HOST = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
URL_RE = re.compile(r"https?://[^\s\"'<>\\)\]]+", re.I)
IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")

# Two-label names (self.app, request.io ...) are too noisy in source files,
# so they need a very common TLD. Longer names accept more TLDs.
STRICT_TLDS = {"com", "net", "org", "ai"}
TLDS = {"com", "net", "org", "io", "ai", "dev", "app", "cloud", "co", "us", "uk",
        "ru", "cn", "de", "xyz", "top", "info", "me", "tv", "biz", "online",
        "site", "tech"}
NOISE = ("microsoft.com", "windows.com", "windowsupdate.com", "w3.org",
         "digicert.com", "verisign.com", "python.org", "mozilla.org",
         "apache.org", "gnu.org", "ietf.org", "openssl.org")

HOST_PROVIDERS = {
    "api.openai.com": "openai",
    ".openai.azure.com": "azure-openai",
    "api.anthropic.com": "anthropic",
    "generativelanguage.googleapis.com": "google-gemini",
    "api.groq.com": "groq",
    "api.mistral.ai": "mistral",
    "api.together.xyz": "together",
    "openrouter.ai": "openrouter",
    "api.cohere.com": "cohere",
    "api.cohere.ai": "cohere",
    "api.deepseek.com": "deepseek",
    "api-inference.huggingface.co": "huggingface",
    "router.huggingface.co": "huggingface",
    "api.x.ai": "xai",
    "api.perplexity.ai": "perplexity",
}

ENDPOINT_RE = re.compile(
    r"(?:/[a-z0-9_-]{1,32})?/(?:v1/(?:chat/completions|completions|messages|responses|embeddings|models)"
    r"|api/(?:generate|chat|tags)|v1beta/models[^\s\"']*)",
    re.I,
)
ENDPOINT_PROVIDERS = [
    ("/v1/chat/completions", "openai-compatible"),
    ("/v1/completions", "openai-compatible"),
    ("/v1/responses", "openai-compatible"),
    ("/v1/embeddings", "openai-compatible"),
    ("/v1/models", "openai-compatible"),
    ("/v1/messages", "anthropic-style"),
    ("/api/generate", "ollama-style"),
    ("/api/chat", "ollama-style"),
    ("/api/tags", "ollama-style"),
    ("/v1beta/models", "gemini-style"),
]

MODEL_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:gpt-[0-9][A-Za-z0-9.\-]*|claude-[A-Za-z0-9.\-]+|gemini-[A-Za-z0-9.\-]+)",
    re.I,
)
MODEL_PROVIDERS = (("gpt", "openai"), ("claude", "anthropic"), ("gemini", "google-gemini"))

KEY_PATTERNS = [
    ("openai-project", re.compile(r"(?<![A-Za-z0-9])sk-proj-[A-Za-z0-9_-]{20,}")),
    ("anthropic", re.compile(r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{20,}")),
    ("openai-style", re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{10,}")),
    ("google-api", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}")),
    ("groq", re.compile(r"(?<![A-Za-z0-9])gsk_[A-Za-z0-9]{20,}")),
    ("huggingface", re.compile(r"(?<![A-Za-z0-9])hf_[A-Za-z0-9]{30,}")),
]
KEY_PROVIDERS = {
    "openai-project": "openai", "anthropic": "anthropic",
    "openai-style": "openai-style", "google-api": "google-gemini",
    "groq": "groq", "huggingface": "huggingface",
}

PINNING_RE = re.compile(
    r"certifi|cacert\.pem|ca-bundle|ca_bundle|SSL_CERT_FILE|REQUESTS_CA_BUNDLE"
    r"|CURL_CA_BUNDLE|CertificatePinner|cert(?:ificate)?[_ -]?pinn?ing|ssl[_-]?pinning"
    r"|sha256//[A-Za-z0-9+/=]{20,}|pinned[_-]?cert|CertGetCertificateChain"
    r"|CertVerifyCertificateChainPolicy",
    re.I,
)

DQ_RE = re.compile(r'"((?:[^"\\]|\\.){15,})"')
SQ_RE = re.compile(r"'((?:[^'\\]|\\.){15,})'")
PROMPT_KW = re.compile(
    r"\b(?:you are|give me|generate|respond|reply with|write (?:a|an|the)|return only"
    r"|output only|provide|list (?:the|all)|create (?:a|an)|commands?|powershell|bash"
    r"|shell|script|execute|system information|sysinfo|assistant)\b",
    re.I,
)
CODE_CHARS = set("(){}[]=<>;")

NET_DLLS = {"winhttp.dll", "wininet.dll", "ws2_32.dll", "wsock32.dll", "urlmon.dll",
            "crypt32.dll", "secur32.dll", "bcrypt.dll", "dnsapi.dll"}


def redact_key(value):
    return value[:6] + "..."


def redact_text(text):
    for _, rx in KEY_PATTERNS:
        text = rx.sub(lambda m: redact_key(m.group(0)), text)
    return text


def extract_strings(data):
    seen, out = set(), []
    for rx, enc in ((ASCII_RE, "ascii"), (WIDE_RE, "utf-16-le")):
        for m in rx.finditer(data):
            s = m.group(0).decode(enc, "replace").strip()
            if len(s) >= 5 and s not in seen:
                seen.add(s)
                out.append(s)
    return out


def provider_for_host(host):
    for key, prov in HOST_PROVIDERS.items():
        if key.startswith("."):
            if host.endswith(key):
                return prov
        elif host == key:
            return prov
    return None


_PREFIX_RE = re.compile(r"^/[a-z0-9_-]{1,32}(?=/v1/)")


def provider_for_path(path):
    path = _PREFIX_RE.sub("", path)
    for prefix, prov in ENDPOINT_PROVIDERS:
        if path.startswith(prefix):
            return prov
    return None


def is_noise(host):
    return any(host == n or host.endswith("." + n) for n in NOISE)


def classify_ip(ip):
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.is_private:
        return "private"
    if ip.is_global:
        return "global"
    return "other"


def looks_like_prompt(text):
    t = text.strip()
    if not 20 <= len(t) <= 2000:
        return None
    if len(t.split()) < 5:
        return None
    if any(c in t for c in CODE_CHARS):
        return None
    ok = sum(c.isalpha() or c.isdigit() or c in " -.,'?!:" for c in t)
    if ok / len(t) < 0.85:
        return None
    m = PROMPT_KW.search(t)
    return m.group(0).lower() if m else None


def find_prompts(strings):
    found, seen = [], set()
    for s in strings:
        if len(s) > 4000:
            continue
        cands = [s]
        cands += [m.group(1) for m in DQ_RE.finditer(s)]
        cands += [m.group(1) for m in SQ_RE.finditer(s)]
        for c in cands:
            c = c.strip()
            if c in seen:
                continue
            reason = looks_like_prompt(c)
            if reason:
                seen.add(c)
                found.append({
                    "text": redact_text(c)[:300],
                    "length": len(c),
                    "sha256": sha256_bytes(c.encode("utf-8")),
                    "reason": "keyword: " + reason,
                })
                if len(found) >= 25:
                    return found
    return found


PACKER_SECTIONS = ("upx0", "upx1", "upx2", ".upx", ".aspack", ".adata", ".petite", ".themida",
                   ".vmp0", ".vmp1", "mpress1", "mpress2", ".nsp0", ".nsp1", ".enigma1")


def packing_hints(sections, import_count):
    """Advisory signs of packing. A hint is not proof: small or compressed programs can match."""
    hints = []
    for sec in sections:
        name = (sec.get("name") or "").lower()
        if name in PACKER_SECTIONS or "upx" in name:
            hints.append(f"packer-style section name {sec['name']}")
        if sec.get("entropy", 0) > 7.0 and sec.get("raw_size", 0) > 1024:
            hints.append(f"high entropy in {sec['name']} ({sec['entropy']})")
        if sec.get("raw_size", 0) == 0 and sec.get("virtual_size", 0) > 4096:
            hints.append(f"{sec['name']} has no data on disk but {sec['virtual_size']} bytes in memory")
    if import_count is not None and import_count < 10:
        hints.append(f"very small import table ({import_count} functions)")
    return hints


def parse_pe(data, warnings):
    """Returns (format, pe_info, extra_names). Never raises."""
    if pefile is None:
        warnings.append("pe_parse_failed: pefile not installed")
        return "PE-unparsed", None, []
    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )
        sections = []
        for sec in pe.sections:
            sections.append({
                "name": sec.Name.rstrip(b"\x00").decode("ascii", "replace"),
                "virtual_size": sec.Misc_VirtualSize,
                "raw_size": sec.SizeOfRawData,
                "entropy": round(sec.get_entropy(), 3),
            })
        imports, names = {}, []
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            dll = entry.dll.decode("ascii", "replace").lower()
            funcs = sorted({i.name.decode("ascii", "replace") for i in entry.imports if i.name})
            imports[dll] = funcs
            names.append(dll)
            names.extend(funcs)
        info = {
            "machine": "0x%04x" % pe.FILE_HEADER.Machine,
            "timestamp": pe.FILE_HEADER.TimeDateStamp,
            "is_dll": bool(pe.FILE_HEADER.Characteristics & 0x2000),
            "sections": sections,
            "imported_dlls": sorted(imports),
            "network_dlls": sorted(d for d in imports if d in NET_DLLS),
            "import_count": sum(len(v) for v in imports.values()),
        }
        pe.close()
        hints = packing_hints(sections, info["import_count"])
        info["packing_hints"] = hints
        if hints:
            warnings.append("possibly packed (hint, not proof): " + "; ".join(hints[:4]) +
                            ". Strings may be incomplete; watch for hostnames queried at run time")
        return "PE", info, names
    except Exception as exc:
        warnings.append(f"pe_parse_failed: {type(exc).__name__}: {exc}")
        return "PE-unparsed", None, []


def run_yara(data, rules_path):
    result = {"available": yara is not None, "rules_sha256": None, "matches": [], "note": ""}
    if yara is None:
        result["note"] = "yara-python not installed"
        return result
    if not rules_path:
        result["note"] = "no rules file given"
        return result
    p = Path(rules_path)
    if not p.is_file():
        result["note"] = f"rules file not found: {rules_path}"
        return result
    result["rules_sha256"] = sha256_bytes(p.read_bytes())
    try:
        rules = yara.compile(filepath=str(p))
        for m in rules.match(data=data):
            ids = set()
            for s in m.strings:
                ids.add(getattr(s, "identifier", None) or s[1])
            result["matches"].append({"rule": m.rule, "strings": sorted(ids)})
    except Exception as exc:
        result["note"] = f"yara error: {exc}"
    result["matches"].sort(key=lambda x: x["rule"])
    return result


def analyze(raw, filename="sample", rules_path=None):
    warnings = []
    data = raw
    if len(raw) > MAX_BYTES:
        data = raw[:MAX_BYTES]
        warnings.append("truncated: only the first 64 MB was analysed")

    pe_info, pe_names = None, []
    if data[:2] == b"MZ":
        fmt, pe_info, pe_names = parse_pe(data, warnings)
    elif data[:4] == b"\x7fELF":
        fmt = "ELF"
    else:
        try:
            data[:4096].decode("utf-8")
            fmt = "text/script"
        except UnicodeDecodeError:
            fmt = "unknown-binary"

    strings = extract_strings(data)

    hosts, provider_ev = {}, {}
    urls, ips, paths, models, keys = {}, {}, set(), set(), {}
    dynamic_url = False

    def add_provider(name, ev):
        provider_ev.setdefault(name, set()).add(ev)

    def add_host(h, conf, src):
        h = h.lower().strip(".")
        if not VALID_HOST.match(h):
            return
        noisy = is_noise(h)
        if noisy:
            conf = "low"
        rec = hosts.setdefault(h, {"confidence": conf, "sources": set()})
        rec["sources"].add(src)
        if not noisy and RANK[conf] > RANK[rec["confidence"]]:
            rec["confidence"] = conf

    def add_ip(text, src):
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            return
        if ip.is_unspecified:
            return
        rec = ips.setdefault(str(ip), {"category": classify_ip(ip), "sources": set()})
        rec["sources"].add(src)

    for s in strings:
        for m in URL_RE.finditer(s):
            u = m.group(0).rstrip(".,;:")
            entry = {"value": redact_text(u)[:300], "host": None, "dynamic": False}
            try:
                h = (urlsplit(u).hostname or "").lower()
            except ValueError:
                h = ""
            if h:
                if VALID_HOST.match(h):
                    entry["host"] = h
                    add_host(h, "high", "url")
                else:
                    try:
                        ipaddress.ip_address(h)
                        entry["host"] = h
                        add_ip(h, "url")
                    except ValueError:
                        if h == "localhost":
                            entry["host"] = h
                        else:
                            entry["dynamic"] = True
                            dynamic_url = True
            urls.setdefault(entry["value"], entry)

        for m in HOST_RE.finditer(s):
            h = m.group(0).lower()
            labels = h.split(".")
            if provider_for_host(h):
                add_host(h, "high", "string")
            elif len(labels) == 2 and labels[-1] in STRICT_TLDS:
                add_host(h, "medium", "string")
            elif len(labels) >= 3 and labels[-1] in TLDS:
                add_host(h, "medium", "string")

        for m in IP_RE.finditer(s):
            add_ip(m.group(0), "string")

        for m in ENDPOINT_RE.finditer(s):
            p = m.group(0).lower()
            paths.add(p)
            prov = provider_for_path(p)
            if prov:
                add_provider(prov, "path:" + p)

        for m in MODEL_RE.finditer(s):
            name = m.group(0).rstrip("-.").lower()
            models.add(name)
            for prefix, prov in MODEL_PROVIDERS:
                if name.startswith(prefix):
                    add_provider(prov, "model:" + name)

        if re.search(r"(?<!\d)11434(?!\d)", s):
            add_provider("ollama-style", "port:11434")

        for kind, rx in KEY_PATTERNS:
            for m in rx.finditer(s):
                v = m.group(0)
                if v in keys:
                    continue
                keys[v] = {
                    "kind": kind,
                    "redacted": redact_key(v),
                    "sha256": sha256_bytes(v.encode("utf-8")),
                    "length": len(v),
                }
                add_provider(KEY_PROVIDERS[kind], "key:" + kind)

    for h in hosts:
        prov = provider_for_host(h)
        if prov:
            add_provider(prov, "host:" + h)

    pin_src = strings + pe_names
    pinning = sorted({m.group(0).lower()[:40] for s in pin_src for m in PINNING_RE.finditer(s)})

    prompts = find_prompts(strings)
    yara_result = run_yara(data, rules_path)

    host_list = [
        {
            "value": h,
            "confidence": rec["confidence"],
            "provider": provider_for_host(h),
            "sources": sorted(rec["sources"]),
        }
        for h, rec in hosts.items()
    ]
    host_list.sort(key=lambda x: (-RANK[x["confidence"]], x["value"]))

    ip_list = [
        {"value": v, "category": rec["category"], "sources": sorted(rec["sources"])}
        for v, rec in sorted(ips.items())
    ]

    if dynamic_url:
        warnings.append("URL is built at runtime (placeholder in URL): rely on the "
                        "hostname and endpoint lists and confirm with a recording run")
    if any(i["category"] == "global" for i in ip_list):
        warnings.append("hardcoded non-private IP address found (may also be a version "
                        "string): DNS redirect cannot catch direct IP connections")
    if pinning:
        warnings.append("pinning hints found (pin strings or a bundled CA): a pinned sample may reject "
                        "the lab CA, and the run then stalls at TLS. Confirm pinning from the sample "
                        "side, not from network traffic")
    if not host_list:
        warnings.append("no hostnames found: sample may use hardcoded IPs or encoded "
                        "strings, or be packed")
    if rules_path and yara_result["note"]:
        warnings.append("yara: " + yara_result["note"])

    return {
        "schema_version": SCHEMA_VERSION,
        "extractor_version": EXTRACTOR_VERSION,
        "sample": {
            "filename": filename,
            "size": len(raw),
            "sha256": sha256_bytes(raw),
            "format": fmt,
            "pe": pe_info,
        },
        "hostnames": host_list,
        "urls": sorted(urls.values(), key=lambda x: x["value"]),
        "ips": ip_list,
        "endpoint_paths": sorted(paths),
        "model_hints": sorted(models),
        "key_patterns": sorted(keys.values(), key=lambda x: x["sha256"]),
        "prompt_candidates": prompts,
        "providers": [
            {"provider": p, "evidence": sorted(ev)} for p, ev in sorted(provider_ev.items())
        ],
        "pinning_hints": pinning,
        "yara": yara_result,
        "warnings": warnings,
    }


def build_redirect(report, lab_ip, interface):
    try:
        ipaddress.ip_address(lab_ip)
    except ValueError:
        raise ValueError(f"invalid lab IP: {lab_ip}")
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,32}", interface):
        raise ValueError(f"invalid interface name: {interface}")

    hosts, excluded = [], []
    for h in report["hostnames"]:
        item = {
            "host": h["value"],
            "provider": h["provider"],
            "confidence": h["confidence"],
            "sources": h["sources"],
        }
        (hosts if h["confidence"] in ("high", "medium") else excluded).append(item)
    hosts.sort(key=lambda x: x["host"])

    redirect = {
        "schema_version": SCHEMA_VERSION,
        "extractor_version": EXTRACTOR_VERSION,
        "sample_sha256": report["sample"]["sha256"],
        "lab_ip": lab_ip,
        "interface": interface,
        "hosts": hosts,
        "excluded": excluded,
        "notes": list(report["warnings"]),
    }
    lines = [
        f"# generated by llmlab extractor {EXTRACTOR_VERSION}",
        f"# sample sha256: {report['sample']['sha256']}",
        f"interface={interface}",
        "bind-interfaces",
        f"listen-address={lab_ip}",
        "no-resolv",
        "no-hosts",
    ]
    lines += [f"address=/{h['host']}/{lab_ip}" for h in hosts]
    lines.append("log-queries")
    return redirect, "\n".join(lines) + "\n"


def _json_bytes(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="python -m llmlab.extractor.extract",
        description="Static extraction of endpoints, prompts and key patterns.",
    )
    ap.add_argument("sample")
    ap.add_argument("--out", default="data/extract")
    ap.add_argument("--lab-ip", default="192.168.20.10")
    ap.add_argument("--interface", default="eth1")
    ap.add_argument("--rules", default="lab/rules/llm_hints.yar")
    ap.add_argument("--evidence", default=None, help="evidence store directory")
    args = ap.parse_args(argv)

    path = Path(args.sample)
    raw = path.read_bytes()
    report = analyze(raw, path.name, args.rules)

    store = EvidenceStore(args.evidence) if args.evidence else None
    sample_entry = None
    if store:
        sample_entry = store.add(raw, "sample", "static-extractor",
                                 {"filename": path.name, "size": len(raw)})
        report["sample"]["evidence_entry_id"] = sample_entry["id"]

    redirect, conf = build_redirect(report, args.lab_ip, args.interface)
    if sample_entry:
        redirect["sample_entry_id"] = sample_entry["id"]

    files = {
        "report.json": _json_bytes(report),
        "redirect.json": _json_bytes(redirect),
        "dnsmasq.generated.conf": conf.encode("utf-8"),
    }
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        (out / name).write_bytes(content)

    if store:
        meta = {"sample_entry_id": sample_entry["id"], "sample_sha256": report["sample"]["sha256"]}
        for name, typ in (("report.json", "static-report"),
                          ("redirect.json", "redirect-list"),
                          ("dnsmasq.generated.conf", "generated-config")):
            e = store.add(files[name], typ, "static-extractor", {**meta, "filename": name})
            print(f"evidence: {typ:<17} {e['sha256'][:16]}  {e['id']}")

    s = report["sample"]
    print(f"sample:   {s['filename']}  {s['format']}  sha256 {s['sha256'][:16]}...")
    print("hosts:    " + (", ".join(f"{h['value']} ({h['confidence']})" for h in report["hostnames"]) or "none"))
    print("redirect: " + (", ".join(h["host"] for h in redirect["hosts"]) or "none"))
    print(f"prompts:  {len(report['prompt_candidates'])} candidate(s)")
    for p in report["prompt_candidates"][:3]:
        print("          - " + p["text"][:100])
    print(f"keys:     {len(report['key_patterns'])} pattern(s), redacted")
    print("yara:     " + (", ".join(m["rule"] for m in report["yara"]["matches"]) or "no matches"))
    for w in report["warnings"]:
        print("WARNING:  " + w)
    print(f"written:  {out}/report.json, redirect.json, dnsmasq.generated.conf")
    return 0


if __name__ == "__main__":
    sys.exit(main())
