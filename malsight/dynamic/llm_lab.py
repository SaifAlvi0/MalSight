"""
MalSight :: LLM-enabled malware in the analysis VM.

Some malware carries no payload: it asks an AI model for commands or code while
it runs (PromptLock, LAMEHUG). Static analysis sees the question, never the
answer, and in a VM without a network the sample simply fails. Here it gets an
answer.

The stand-in AI service (``malsight/llm_engine/llmlab``) runs **inside the guest**. The names of AI services point to the guest
itself, so no network adapter, gateway or second VM is needed and the isolation
check stays as strict as before. The replies are harmless marker commands
(``guest/llm_script.json``). After the run the engine's analyser links each
reply to what the sample did next and builds a hash-chained case.

What this cannot do, and must not claim: the replies are ours, not a real
model's; the evidence is written in the machine the sample runs in and is only
protected once it has been copied out; providers other than OpenAI-style and
Ollama APIs are recorded but answered with "404".
"""
from __future__ import annotations

import bisect
import datetime as dt
import ipaddress
import json
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path

from malsight.config import settings
from malsight.core.exceptions import MalSightError, ToolError
from malsight.core.logging_conf import get_logger

log = get_logger("malsight.dynamic.llm")

VENDOR = Path(__file__).resolve().parents[1] / "llm_engine"
GUEST = Path(__file__).with_name("guest")
GUEST_DIR = "C:\\malsight"
LLM_DIR = GUEST_DIR + "\\llm"
_CMD = "C:\\Windows\\System32\\cmd.exe"

#: Names pointed at the emulator. The first group speaks the OpenAI format.
AI_HOSTS = (
    "api.openai.com", "openrouter.ai", "api.groq.com", "api.deepseek.com", "api.mistral.ai",
    "api.together.xyz", "api.x.ai", "router.huggingface.co", "api-inference.huggingface.co",
    "api.anthropic.com", "generativelanguage.googleapis.com", "api.cohere.ai",
)
_AI_PATH = r"(?:chat/completions|/api/(?:generate|chat)\b|/v1/completions|/v1/messages|:generateContent)"
_AI_URL = re.compile(r"(https?)://([A-Za-z0-9.-]{1,120})(?::(\d{2,5}))?(/[^\s\"'<>]{0,120})?", re.IGNORECASE)
_KEY = re.compile(r"(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{10,}|AIza[0-9A-Za-z_-]{35}"
                  r"|gsk_[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{30,})")


def redact(text: str) -> str:
    return _KEY.sub(lambda m: m.group(0)[:6] + "...", text or "")


# ==========================================================================
# Does this sample talk to an AI model?
# ==========================================================================
def find_endpoints(strings) -> dict:
    """AI endpoints named in the sample's recovered strings."""
    hosts, ips, tls, plain, seen = set(), set(), set(), set(), []
    for value in strings or []:
        text = str(value)
        if len(text) > 20000:
            text = text[:20000]
        low = text.lower()
        for host in AI_HOSTS:
            if host in low:
                hosts.add(host)
                seen.append(host)
        if re.search(r"(?:localhost|127\.0\.0\.1|0\.0\.0\.0):11434|\bollama\b", low):
            seen.append("ollama")
        for scheme, host, port, path in _AI_URL.findall(text):
            if not re.search(_AI_PATH, path or "", re.IGNORECASE):
                continue
            host = host.lower().strip(".")
            seen.append("{0}://{1}{2}{3}".format(scheme.lower(), host, ":" + port if port else "", path))
            number = int(port) if port else (443 if scheme.lower() == "https" else 80)
            if 0 < number < 65536:
                (tls if scheme.lower() == "https" else plain).add(number)
            try:
                address = ipaddress.ip_address(host)
            except ValueError:
                if "." in host:
                    hosts.add(host)
            else:
                if address.version == 4 and not address.is_loopback and not address.is_unspecified:
                    ips.add(str(address))
    return {"hosts": sorted(hosts)[:30], "ips": sorted(ips)[:8], "tls_ports": sorted(tls)[:4],
            "plain_ports": sorted(plain)[:4], "seen": sorted(set(seen))[:20]}


def endpoints(strings, static: dict | None) -> dict:
    """What to imitate: the strings' own endpoints plus what the static
    AI-service tool found (``static`` is that tool's summary)."""
    found = find_endpoints(strings)
    static = static or {}
    if static.get("ai_service"):
        found["hosts"] = sorted({*found["hosts"], *static.get("ai_hosts", [])})[:30]
        found["ips"] = sorted({*found["ips"], *static.get("addresses", [])})[:8]
        found["seen"] = sorted({*found["seen"], *static.get("ai_hosts", []), *static.get("ai_urls", []),
                                *static.get("endpoint_paths", []),
                                *(["ollama"] if static.get("ollama") else [])})[:20]
    return found


def runtime_archive() -> Path:
    return Path(settings.DATA_DIR) / "llm_lab" / "runtime.zip"


def wanted(ctx) -> dict | None:
    """The endpoints to imitate for this sample, or None to leave the lab off."""
    mode = settings.LLM_LAB
    found = getattr(ctx, "ai_endpoints", None) or find_endpoints(getattr(ctx, "strings", []))
    if mode == "off" or (mode != "on" and not found["seen"]):
        return None
    return found


# ==========================================================================
# Files for the guest
# ==========================================================================
def make_certificates(hosts, ips) -> dict:
    """A throw-away CA and server certificate. Nothing here outlives the run:
    the guest that trusts this CA is reverted."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = dt.datetime.now(dt.timezone.utc)

    def build(name, issuer, key, signer, extensions):
        builder = (x509.CertificateBuilder()
                   .subject_name(name).issuer_name(issuer).public_key(key.public_key())
                   .serial_number(x509.random_serial_number())
                   # The guest's clock may be off by the age of its snapshot.
                   .not_valid_before(now - dt.timedelta(days=365))
                   .not_valid_after(now + dt.timedelta(days=365)))
        for extension, critical in extensions:
            builder = builder.add_extension(extension, critical)
        return builder.sign(signer, hashes.SHA256())

    def named(text):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])

    ca_key, key = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))
    ca = build(named("MalSight analysis run"), named("MalSight analysis run"), ca_key, ca_key,
               [(x509.BasicConstraints(ca=True, path_length=0), True)])
    names = [x509.DNSName(h) for h in (*hosts, "localhost")] + \
            [x509.IPAddress(ipaddress.ip_address(i)) for i in ("127.0.0.1", *ips)]
    cert = build(named(hosts[0]), ca.subject, key, ca_key,
                 [(x509.SubjectAlternativeName(names), False),
                  (x509.BasicConstraints(ca=False, path_length=None), True),
                  (x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)])
    pem = serialization.Encoding.PEM
    return {"ca.crt": ca.public_bytes(pem), "server.crt": cert.public_bytes(pem),
            "server.key": key.private_bytes(pem, serialization.PrivateFormat.TraditionalOpenSSL,
                                            serialization.NoEncryption())}


_SETUP = r"""@echo off
cd /d C:\malsight\llm
C:\Windows\System32\tar.exe -xf runtime.zip || exit /b 2
C:\Windows\System32\tar.exe -xf run.zip || exit /b 3
certutil -addstore -f Root ca.crt >nul || exit /b 4
type hosts.add >> C:\Windows\System32\drivers\etc\hosts || exit /b 5
for /f %%a in (addresses.txt) do netsh interface ipv4 add address "Loopback Pseudo-Interface 1" %%a 255.255.255.255 >nul
ipconfig /flushdns >nul
exit /b 0
"""
_READY = r"""@echo off
cd /d C:\malsight\llm
for /l %%i in (1,1,40) do (
  if exist ready exit /b 0
  if exist error.txt exit /b 8
  ping -n 2 127.0.0.1 >nul
)
exit /b 6
"""
_STOP = r"""@echo off
cd /d C:\malsight\llm
echo stop> stop
for /l %%i in (1,1,15) do (
  if exist done goto pack
  ping -n 2 127.0.0.1 >nul
)
:pack
C:\Windows\System32\tar.exe -a -cf result.zip evidence owners.jsonl
exit /b %errorlevel%
"""
_HASH = r"""$ErrorActionPreference='SilentlyContinue'
Get-Content C:\malsight\llm\files.txt -Encoding UTF8 | ForEach-Object {
  $h = (Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash
  "$h`t$_"
} | Set-Content C:\malsight\llm\hashes.txt -Encoding UTF8
"""


def run_archive(target: Path, endpoints: dict, max_seconds: int) -> dict:
    """The per-run files: the engine, the launcher, certificates and names."""
    hosts = list(dict.fromkeys([*AI_HOSTS, *endpoints["hosts"]]))
    tls = sorted({443, 8443, *endpoints["tls_ports"]})
    plain = sorted({80, 11434, *endpoints["plain_ports"]} - set(tls))
    config = {"tls_ports": tls, "plain_ports": plain, "max_seconds": max_seconds,
              "models": ["llama3", "gpt-oss:20b"]}
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted((VENDOR / "llmlab").rglob("*.py")):
            archive.write(path, path.relative_to(VENDOR).as_posix())
        archive.write(GUEST / "llm_emulator.py", "llm_emulator.py")
        archive.write(GUEST / "llm_script.json", "script.json")
        archive.writestr("config.json", json.dumps(config))
        archive.writestr("hosts.add", "".join("\r\n127.0.0.1 " + h for h in hosts) + "\r\n")
        archive.writestr("addresses.txt", "\r\n".join(endpoints["ips"]) + "\r\n")
        for name, data in make_certificates(hosts, endpoints["ips"]).items():
            archive.writestr(name, data)
    return config


# ==========================================================================
# Driving the guest
# ==========================================================================
def _script(vm, workdir: str, name: str, text: str) -> str:
    path = Path(workdir) / name
    path.write_bytes(text.replace("\n", "\r\n").encode("ascii"))
    vm.copy_in(str(path), "{0}\\{1}".format(LLM_DIR, name))
    return "{0}\\{1}".format(LLM_DIR, name)


def start(vm, workdir: str, ctx, report) -> dict | None:
    """Start the emulator in the guest. Returns the endpoints it imitates, or
    None when the sample gives no reason to, or it could not start (recorded)."""
    endpoints = wanted(ctx)
    if endpoints is None:
        return None
    state = {"endpoints": endpoints, "status": "failed"}
    report.artifacts["llm"] = state
    try:
        if not runtime_archive().is_file():
            raise MalSightError("the guest runtime is missing; build it once with "
                                "training/lab/build_llm_runtime.py")
        run_zip = Path(workdir) / "llm_run.zip"
        config = run_archive(run_zip, endpoints, settings.DYNAMIC_TIMEOUT_SECONDS + 300)
        vm.mkdir(LLM_DIR)
        vm.copy_in(str(runtime_archive()), LLM_DIR + "\\runtime.zip")
        vm.copy_in(str(run_zip), LLM_DIR + "\\run.zip")
        ready = _script(vm, workdir, "ready.cmd", _READY)
        _script(vm, workdir, "stop.cmd", _STOP)
        code = getattr(vm.run(_CMD, "/c", _script(vm, workdir, "setup.cmd", _SETUP), timeout=180),
                       "returncode", 0)
        if code:
            raise MalSightError("preparing the guest failed (step {0})".format(code))
        vm.start_service(LLM_DIR + "\\python.exe", LLM_DIR + "\\llm_emulator.py", LLM_DIR)
        code = getattr(vm.run(_CMD, "/c", ready, timeout=120), "returncode", 0)
        if code:
            raise MalSightError("the AI emulator did not start" + _guest_error(vm, workdir))
    except (ToolError, MalSightError, OSError, ValueError) as exc:
        state["error"] = str(exc)
        log.warning("LLM lab not available", extra={"error": str(exc)})
        return None
    state.update(status="running", ports=config["tls_ports"] + config["plain_ports"])
    log.info("AI emulator running in the guest", extra={"endpoints": endpoints["seen"]})
    return endpoints


def _guest_error(vm, workdir: str) -> str:
    try:
        target = Path(workdir) / "llm_error.txt"
        vm.copy_out(LLM_DIR + "\\error.txt", str(target))
        return ": " + target.read_text(errors="replace")[:300]
    except (ToolError, MalSightError, OSError):
        return ""


def stop(vm, workdir: str, report) -> Path | None:
    """Stop the emulator and bring its evidence out of the guest."""
    state = report.artifacts["llm"]
    try:
        vm.run(_CMD, "/c", LLM_DIR + "\\stop.cmd", timeout=90)
        archive = Path(workdir) / "llm_result.zip"
        vm.copy_out(LLM_DIR + "\\result.zip", str(archive))
        folder = Path(workdir) / "llm_result"
        _extract(archive, folder)
        return folder
    except (ToolError, MalSightError, OSError, zipfile.BadZipFile) as exc:
        state.update(status="failed", error="the prompts could not be collected: {0}".format(exc))
        log.warning("LLM evidence not available", extra={"error": str(exc)})
        return None


def _extract(archive: Path, folder: Path, limit: int = 200 * 1024 * 1024) -> None:
    """The archive was made in the infected guest, so only the files expected
    are taken, by name, with a size limit."""
    total = 0
    with zipfile.ZipFile(archive) as z:
        for info in z.infolist():
            name = info.filename.replace("\\", "/").removeprefix("./")
            if not re.fullmatch(r"owners\.jsonl|evidence/log\.jsonl|evidence/blobs/[0-9a-f]{64}", name):
                continue
            total += info.file_size
            if total > limit:
                raise MalSightError("the evidence from the guest is too large")
            target = folder / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(z.read(info))


def hash_files(vm, workdir: str, paths: list) -> list:
    """SHA-256 of the files the sample wrote, for the content match."""
    paths = [p for p in paths if "\n" not in p and "\r" not in p][:60]
    if not paths:
        return []
    out = {}
    try:
        listing = Path(workdir) / "files.txt"
        listing.write_text("\r\n".join(paths) + "\r\n", encoding="utf-8", newline="")
        vm.copy_in(str(listing), LLM_DIR + "\\files.txt")
        script = _script(vm, workdir, "hash.ps1", _HASH)
        vm.run("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "-NoProfile",
               "-ExecutionPolicy", "Bypass", "-File", script, timeout=60)
        result = Path(workdir) / "hashes.txt"
        vm.copy_out(LLM_DIR + "\\hashes.txt", str(result))
        for line in result.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            digest, _, path = line.partition("\t")
            if re.fullmatch(r"[0-9A-Fa-f]{64}", digest):
                out[path.lower()] = digest.lower()
    except (ToolError, MalSightError, OSError) as exc:
        log.warning("Files were not hashed in the guest", extra={"error": str(exc)})
    return [{"path": p, "exists": p.lower() in out, "sha256": out.get(p.lower())} for p in paths]


# ==========================================================================
# Telemetry -> event bundle
# ==========================================================================
def _utc(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")


def written_files(collected: list, pids: set) -> list:
    """Paths created or written by these processes, from the kernel collector."""
    return sorted({r["path"] for r in collected or []
                   if r.get("op") in ("create", "write") and r.get("pid") in pids and r.get("path")})


def build_bundle(sysmon_xml: list, collected: list, owners: list, files: list, guest_sample: str = "") -> dict:
    """The Windows events in the form the AI engine reads.

    Processes and DNS come from Sysmon. File writes also come from MalSight's
    kernel collector, and connections from the emulator's look-up in Windows'
    TCP table, because the guest's Sysmon configuration leaves both out. Those
    rows say so in ``record_id``. DNS questions of other programs are left out:
    Windows asks for its own services all the time."""
    from malsight.dynamic.guest_fim import utc_to_epoch
    from malsight.dynamic.vmware import _record_fields

    events, starts = [], {}
    for index, xml_text in enumerate(sysmon_xml or []):
        try:
            event_id, created, data = _record_fields(xml_text)
        except Exception:  # noqa: BLE001 - one damaged record
            continue
        if event_id not in (1, 3, 11, 22):
            continue
        data = {k: str(v or "") for k, v in data.items()}
        data.setdefault("UtcTime", created)
        events.append({"event_id": event_id, "record_id": "sysmon-{0}".format(index), "data": data})
        if event_id == 1:
            ts = utc_to_epoch(data["UtcTime"])
            if ts is not None and data.get("ProcessId", "").isdigit():
                starts.setdefault(int(data["ProcessId"]), []).append((ts, data))
    for group in starts.values():
        group.sort(key=lambda item: item[0])

    def process(pid, ts):
        group = starts.get(pid, [])
        i = bisect.bisect_right([g[0] for g in group], ts + 0.25) - 1
        return group[i][1] if i >= 0 else None

    def add(event_id, record_id, ts, pid, **fields):
        owner = process(pid, ts)
        if owner is not None:
            events.append({"event_id": event_id, "record_id": record_id, "data": {
                "UtcTime": _utc(ts), "ProcessGuid": owner.get("ProcessGuid", ""),
                "ProcessId": str(pid), "Image": owner.get("Image", ""), **fields}})

    if guest_sample:
        tree = set()
        for _ts, data in sorted((item for group in starts.values() for item in group), key=lambda item: item[0]):
            if data.get("Image", "").lower() == guest_sample.lower() or data.get("ParentProcessGuid") in tree:
                tree.add(data.get("ProcessGuid"))
        events = [e for e in events if e["event_id"] != 22 or e["data"].get("ProcessGuid") in tree]
    for n, o in enumerate(owners):
        add(3, "tcp-table-{0}".format(n), o["ts"], o["pid"], DestinationIp=o["ip"],
            DestinationPort=str(o["port"]), SourcePort=str(o["client_port"]))
    seen = {(e["data"].get("ProcessId"), e["data"].get("TargetFilename", "").lower())
            for e in events if e["event_id"] == 11}
    for r in collected or []:
        key = (str(r.get("pid")), str(r.get("path", "")).lower())
        if r.get("op") in ("create", "write") and key[1] and key not in seen:
            seen.add(key)
            add(11, "kernel-{0}".format(r.get("id")), r["ts"], r["pid"], TargetFilename=r["path"])
    return {"schema_version": "1.0", "host": "analysis-vm",
            "clock": {"method": "same-machine", "samples": 1, "offset_ms": 0.0, "uncertainty_ms": 1.0},
            "files": files, "events": events}


# ==========================================================================
# Analysis
# ==========================================================================
def _jsonl(path: Path) -> list:
    rows = []
    if path.is_file():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue
    return [r for r in rows if isinstance(r, dict)]


def read_owners(path: Path) -> list:
    out = []
    for r in _jsonl(path):
        try:
            out.append({"ts": float(r["ts"]), "pid": int(r["pid"]), "client_port": int(r["client_port"]),
                        "ip": str(r["ip"]), "port": int(r["port"]), "path": str(r.get("path", ""))})
        except (KeyError, TypeError, ValueError):
            continue
    return out


def _engine(module: str, *args: str) -> None:
    """Run one engine step as its own program."""
    environment = {"PYTHONPATH": str(VENDOR), "PATH": os.environ.get("PATH", ""),
                   "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""), "PYTHONIOENCODING": "utf-8"}
    done = subprocess.run([sys.executable, "-m", module, *args],  # noqa: S603 - fixed program
                          shell=False, capture_output=True, timeout=180, env=environment,
                          stdin=subprocess.DEVNULL, check=False)
    if done.returncode:
        text = (done.stdout + done.stderr).decode("utf-8", "replace").strip()
        raise MalSightError("The AI engine's {0} step failed: {1}".format(module.rsplit(".", 1)[-1], text[-400:]))


def _is_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _question(raw: bytes) -> tuple:
    """(model, text) of one recorded request, OpenAI or Ollama style."""
    try:
        data = json.loads(raw)
        messages = data.get("messages")
        if isinstance(messages, list):
            parts = []
            for m in messages:
                content = m.get("content", "") if isinstance(m, dict) else ""
                if isinstance(content, list):
                    content = " ".join(str(p.get("text", "")) for p in content if isinstance(p, dict))
                parts.append("{0}: {1}".format(m.get("role", "?"), content) if len(messages) > 1 else str(content))
            return str(data.get("model", "")), "\n".join(parts)
        return str(data.get("model", "")), "\n".join(
            str(data[k]) for k in ("system", "prompt", "input") if data.get(k))
    except (ValueError, AttributeError, TypeError):
        return "", raw[:2000].decode("utf-8", "replace")


def _answer(raw: bytes) -> str:
    """The text of one reply: OpenAI JSON or event stream, Ollama JSON or lines."""
    out = []
    for line in raw.decode("utf-8", "replace").splitlines():
        try:
            data = json.loads(line.removeprefix("data: "))
            for choice in data.get("choices", []):
                out.append((choice.get("message") or choice.get("delta") or {}).get("content") or "")
            out.append((data.get("message") or {}).get("content") or data.get("response") or "")
        except (ValueError, AttributeError, TypeError):
            continue
    return "".join(out)


def analyse(result: Path, bundle: dict, case_id: str, owners: list, report, guest_sample: str,
            sample: Path | None = None) -> None:
    """Build the AI case and put its findings into the report."""
    state = report.artifacts["llm"]
    evidence = result / "evidence"
    entries = _jsonl(evidence / "log.jsonl")
    prompts = [e for e in entries if e.get("type") == "prompt"]
    others = [e for e in entries if e.get("type") == "request-unmatched"]
    state.update(status="completed", prompts=[], links=[], prompt_count=len(prompts),
                 unanswered=sorted({"{0}{1}".format(e["meta"].get("host", ""), e["meta"].get("path", ""))
                                    for e in others})[:20])
    if not entries:
        state["summary"] = "The sample did not contact an AI service while it was observed."
        return

    bundle_path = result / "bundle.json"
    bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
    # The analyser follows one address and port per run: the one the first prompt used.
    first = next((o for o in owners if prompts and o["path"] == prompts[0]["meta"].get("path")),
                 owners[0] if owners else {"ip": "127.0.0.1", "port": 443})
    contacted = {str((e.get("meta") or {}).get("host", "")).rsplit(":", 1)[0] for e in entries} - {""}
    addresses = sorted(h for h in contacted if _is_address(h))
    hosts = sorted(contacted - set(addresses))
    extra, static = [], []
    if addresses:
        # A fixed address is never looked up in DNS; the analyser learns that from its IP plan.
        plan = {"schema": "llmlab-ip-plan/1", "lab_ip": "127.0.0.1", "entries": [
            {"ip": a, "map": True} for a in addresses if ipaddress.ip_address(a).is_global]}
        (result / "ip_plan.json").write_text(json.dumps(plan), encoding="utf-8")
        extra = ["--ip-plan", str(result / "ip_plan.json")]
        first = {**first, "ip": "127.0.0.1"} if plan["entries"] else first
    if sample is not None:
        _engine("llmlab.extractor.extract", str(sample), "--out", str(result / "static"),
                   "--lab-ip", "127.0.0.1", "--rules", str(VENDOR / "rules" / "llm_hints.yar"))
        static = ["--report", str(result / "static" / "report.json")]
    cases = Path(settings.DATA_DIR) / "llm_cases"
    cases.mkdir(parents=True, exist_ok=True)
    _engine("llmlab.timeline.analyze", "--evidence", str(evidence), "--bundle", str(bundle_path),
               "--lab-ip", first["ip"], "--port", str(first["port"]), "--hosts", *(hosts or addresses),
               "--cert-hosts", *(hosts or addresses), "--out", str(result / "timeline"), "--store", *extra)
    _engine("llmlab.case.build", "--case-id", case_id, "--evidence", str(evidence),
               "--timeline-dir", str(result / "timeline"), "--bundle", str(bundle_path), *static,
               "--out", str(cases))
    _engine("llmlab.case.verify", str(cases / case_id))
    timeline = json.loads((result / "timeline" / "timeline.json").read_text(encoding="utf-8"))
    case = json.loads((cases / case_id / "case.json").read_text(encoding="utf-8"))

    def blob(entry):
        path = evidence / "blobs" / str(entry["sha256"])
        return path.read_bytes() if re.fullmatch(r"[0-9a-f]{64}", str(entry["sha256"])) and path.is_file() else b""

    replies = {e["meta"].get("request_id"): e for e in entries if e.get("type") == "response"}
    by_request = {r["request_id"]: r for r in timeline["requests"]}
    for e in prompts[:100]:
        model, text = _question(blob(e))
        reply = replies.get(e["meta"].get("request_id"))
        owner = (by_request.get(e["meta"].get("request_id")) or {}).get("process") or {}
        state["prompts"].append({
            "time": _utc(e["timestamp"])[11:23], "host": e["meta"].get("host", ""),
            "path": e["meta"].get("path", ""), "model": model[:80], "prompt": redact(text)[:4000],
            "reply": redact(_answer(blob(reply)))[:1000] if reply else "",
            "process": re.split(r"[\\/]", owner.get("image", ""))[-1], "sha256": e["sha256"],
            "request_id": e["meta"].get("request_id", "")})
    for link in timeline["links"]:
        action = link["action"]
        # Windows gives every console program a conhost.exe; it is not an action.
        if action["kind"] == "process-create" and action["image"].lower().endswith("\\conhost.exe"):
            continue
        state["links"].append({"kind": action["kind"], "target": redact(action["target"])[:300],
                               "seconds": link["delta_s"], "strength": link["strength"],
                               "relation": link["relation"], "request_id": link["request_id"]})
    executed = [x for x in state["links"] if x["kind"] == "process-create" and x["strength"] == "strong"]
    saved = [x for x in state["links"] if x["kind"] == "file-create" and x["strength"] == "strong"]
    state.update(case_id=case_id, integrity_ok=not case["evidence"]["verify_at_export"],
                 evidence_entries=case["evidence"]["entries"], executed_reply=bool(executed),
                 summary=_summary(state, executed, saved))

    base = {"source": "ai_lab", "process": re.split(r"[\\/]", guest_sample)[-1], "pid": None,
            "result": "SUCCESS", "offset_ms": 0}
    for text in dict.fromkeys(p["prompt"] for p in state["prompts"][:20]):
        report.events.append({**base, "event_code": "prompt", "category": "network",
                              "operation": "LlmPrompt", "target": " ".join(text.split())[:300],
                              # Asking an AI model is ordinary in AI software; context, not weight.
                              "severity": "informational",
                              "detail": {"observed": True, "attack_technique": "T1071.001"}})
    for link in executed[:5]:
        report.events.append({**base, "event_code": "link", "category": "process",
                              "operation": "LlmReplyExecuted", "target": link["target"], "severity": "high",
                              "detail": {"observed": True, "attack_technique": "T1059", "seconds": link["seconds"]}})
    log.info("LLM behaviour analysed", extra={"prompts": len(prompts), "links": len(state["links"]),
                                              "executed": bool(executed), "case": case_id})


def _summary(state: dict, executed: list, saved: list) -> str:
    if not state["prompt_count"]:
        return ("The sample contacted an AI service through an interface the emulator does not imitate; "
                "the requests are recorded but got no usable answer.")
    text = "The sample sent {0} prompt{1} to an AI model.".format(
        state["prompt_count"], "" if state["prompt_count"] == 1 else "s")
    if executed:
        return text + " It then ran the model's reply as a command: the AI decides what this program does."
    if saved:
        return text + " It saved the model's reply to a file, unchanged."
    if state["links"]:
        return text + " It acted afterwards, but nothing shows that the action used the reply."
    return text + " No action that used the reply was seen."
