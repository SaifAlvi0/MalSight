"""Regression tests for the independent audit of 25 December 2026 (F-xx)."""
from __future__ import annotations

import base64
import io
import os
import subprocess
import sys
import time
import zipfile
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from malsight.core import commands
from malsight.monitor.fim import FimEvent, format_broken, snapshot
from malsight.monitor.ransomware import encryption_strength

FIXTURES = Path(__file__).resolve().parent.parent / "samples"


# --- F-07: backup-destroying commands -------------------------------------
@pytest.mark.parametrize("command", [
    "vssadmin delete shadows /all /quiet",
    '"C:\\Windows\\System32\\vssadmin.exe" delete shadows /all',
    'cmd /c "vss^admin delete shadows /all"',
    "wmic shadowcopy delete",
    "wmic /nointeractive shadowcopy delete",
    "wmic shadowcopy where \"ID='{x}'\" delete",
    "Get-WmiObject Win32_Shadowcopy | ForEach-Object {$_.Delete();}",
    "diskshadow /s c:\\x.txt",
    "bcdedit /set {default} recoveryenabled No",
    "wbadmin DELETE SYSTEMSTATEBACKUP",
    "reagentc.exe /disable",
    "net stop vss",
    "sc config VSS start= disabled",
    "powershell -enc " + base64.b64encode("vssadmin delete shadows /all".encode("utf-16-le")).decode(),
])
def test_backup_destruction_is_recognised_in_every_form(command):
    assert commands.recovery_inhibition(command)


@pytest.mark.parametrize("command", [
    "vssadmin list shadows", "wmic shadowcopy list brief", "wmic os get caption", "net stop spooler",
    "bcdedit /enum", "wbadmin get versions", "Set-Service vss -StartupType Manual",
    "powershell -ExecutionPolicy Bypass -File delete_old_logs.ps1", "sc query vss"])
def test_ordinary_administration_is_not(command):
    assert not commands.recovery_inhibition(command) and not commands.log_clearing(command)


def test_clearing_an_event_log_is_its_own_finding():
    from malsight.agent.orchestrator import _technique_for_event

    assert commands.log_clearing('"C:\\Windows\\System32\\wevtutil.exe" cl Security')
    assert not commands.log_clearing("wevtutil el")
    assert _technique_for_event({"operation": "ProcessCreate", "target": "wevtutil cl System"}) == "T1070.001"


# --- F-06: encryption that keeps or fakes the header -----------------------
TEXT = b"the quick brown fox invoice total amount project report\n" * 700
PDF = b"%PDF-1.7\n" + zlib.compress(TEXT * 3) + TEXT + b"\n%%EOF\n"


def _changed(tmp_path, name, before, after):
    path = tmp_path / name
    path.write_bytes(before)
    old = snapshot(tmp_path, path)
    path.write_bytes(after)
    new = snapshot(tmp_path, path)
    if format_broken(path, new.real_type):                       # as the sensor does
        new.real_type = "data"
    return encryption_strength(FimEvent("modified", name, 0.0, before=old, after=new))


def test_encryption_that_hides_behind_a_header_is_seen(tmp_path):
    cipher = os.urandom(40_000)
    assert _changed(tmp_path, "a.txt", TEXT, TEXT[:512] + cipher) == 1.0        # header kept
    assert _changed(tmp_path, "b.pdf", PDF, PDF[:512] + cipher) == 1.0
    assert _changed(tmp_path, "c.txt", TEXT, base64.b64encode(cipher)) == 1.0   # encoded
    assert _changed(tmp_path, "d.pdf", PDF, b"PK\x03\x04" + cipher) == 1.0      # fake header


def test_ordinary_saves_are_not(tmp_path):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("x.txt", os.urandom(20_000))
    assert _changed(tmp_path, "a.txt", TEXT, TEXT + b"one more line\n") == 0.0
    assert _changed(tmp_path, "b.pdf", PDF, PDF.replace(b"%%EOF", b"% x\n%%EOF")) == 0.0
    assert _changed(tmp_path, "c.zip", b"PK\x03\x04" + b"a" * 900 + b"PK\x05\x06" + b"\0" * 18,
                    archive.getvalue()) == 0.0
    assert _changed(tmp_path, "d.csv", TEXT, b"id,name,value\n" + b"17,alpha,9\n" * 3000) == 0.0


# --- F-12: a change made while the server is down is reported later --------
def test_events_wait_for_the_server(tmp_path):
    from malsight.monitor.sensor import LocalSink, Sensor

    class Flaky(LocalSink):
        down = False

        def send(self, events):
            if self.down and events:
                raise RuntimeError("server down")
            return super().send(events)

    root, sink = tmp_path / "watched", Flaky()
    root.mkdir()
    sensor = Sensor([root], sink, key=b"k" * 32, state_dir=tmp_path / "state", handoff=False,
                    log=lambda m: None, rescan_seconds=999)
    sensor.prepare()
    sink.down = True
    (root / "during.txt").write_text("changed while the server was away")
    sensor.rescan()
    assert not sink.events
    sink.down = False
    (root / "after.txt").write_text("server is back")
    sensor.rescan()
    assert [Path(e["fim"]["path"]).name for e in sink.events] == ["during.txt", "after.txt"]


def test_decoys_are_never_planted_through_a_link(tmp_path):
    from malsight.monitor.sensor import plant_decoys

    outside, root = tmp_path / "outside", tmp_path / "root"
    outside.mkdir(), root.mkdir()
    (root / "link").symlink_to(outside)
    assert plant_decoys(root) and not list(outside.iterdir())


# --- F-18: file names are not domains --------------------------------------
def test_source_file_names_are_not_domains():
    from malsight.intel.ioc import extract_from_strings

    found = {i.value for i in extract_from_strings(
        ["panicking.rs", "readme.md", "install.sh", "evil-panel.cc", "http://drop.rs/a.exe"])
        if i.ioc_type == "domain"}
    assert "evil-panel.cc" in found and "drop.rs" in found
    assert not found & {"panicking.rs", "readme.md", "install.sh"}


# --- F-04: unsealed samples left by a killed run ---------------------------
def test_leftovers_of_a_dead_process_are_removed(tmp_path):
    from malsight.core.security import LIVE_PREFIX, purge_abandoned

    done = subprocess.run([sys.executable, "-c", "import os; print(os.getpid())"],
                          capture_output=True, text=True, check=True)
    dead = tmp_path / "{0}{1}_abc".format(LIVE_PREFIX, int(done.stdout))
    mine = tmp_path / "{0}{1}_abc".format(LIVE_PREFIX, os.getpid())
    other = tmp_path / "malsight_work_abc"
    for folder in (dead, mine, other):
        folder.mkdir()
        (folder / "MS-2026-TEST1.bin").write_bytes(b"MZ" + b"\0" * 100)
    assert purge_abandoned(tmp_path) == 1
    assert not dead.exists() and mine.exists() and other.exists()


# --- F-01, F-02, F-03, F-16: the web layer ---------------------------------
@pytest.fixture()
def client():
    from malsight.web.app import create_app
    with TestClient(create_app(), follow_redirects=False) as c:
        yield c


def test_an_unknown_host_name_is_refused(client):
    rebound = {"host": "evil.example:8001", "origin": "http://evil.example:8001",
               "sec-fetch-site": "same-origin"}
    assert client.get("/api/audit", headers=rebound).status_code == 421
    assert client.post("/upload", files={"file": ("a.exe", b"MZ")}, headers=rebound).status_code == 421
    for good in ("localhost:8001", "127.0.0.1:8000", "[::1]:8000", "LOCALHOST"):
        assert client.get("/api/health", headers={"host": good}).status_code == 200


def test_pages_cannot_be_framed(client):
    headers = client.get("/").headers
    assert headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in headers["content-security-policy"]


def test_a_flood_of_form_fields_is_refused(client):
    started = time.time()
    reply = client.post("/sample/x/label", content="a=1&" * 500_000,
                        headers={"content-type": "application/x-www-form-urlencoded"})
    assert reply.status_code == 413 and time.time() - started < 2


def test_identity_headers_are_believed_only_from_a_listed_proxy(monkeypatch):
    from malsight.config import settings
    from malsight.web import app as web

    request = SimpleNamespace(headers={"x-forwarded-user": "supervisor", "x-forwarded-for": "10.0.0.5"},
                              client=SimpleNamespace(host="127.0.0.1"))
    assert web._actor(request) == "analyst" and web._client_ip(request) == "127.0.0.1"
    monkeypatch.setattr(settings, "TRUSTED_PROXIES", frozenset({"127.0.0.1"}))
    assert web._actor(request) == "supervisor" and web._client_ip(request) == "10.0.0.5"


def test_a_large_padded_file_is_hashed_quickly():
    from malsight.core.hashing import compute_hashset

    started = time.time()
    hashes = compute_hashset(b"MZ" + b"\0" * (20 * 1024 * 1024))
    assert time.time() - started < 15 and hashes.sha256
    assert hashes.ssdeep is None or hashes.ssdeep_impl == "native"


# --- F-19: language-model statements need evidence -------------------------
def test_unsupported_model_statements_are_removed(monkeypatch):
    from malsight.ai import investigator as ai
    from malsight.config import settings

    monkeypatch.setattr(settings, "ANTHROPIC_API_KEY", "test")
    evidence = [SimpleNamespace(key="strings.note", category="strings", value="x", description="x",
                                direction="supporting", severity="high", weight=3.0, confidence=0.9,
                                source_tool="floss", implementation="native", attack_technique="T1486")]
    context = ai.InvestigationContext("MS-1", "a.exe", "pe", "pe-exe", 1, "0" * 64, evidence_items=evidence)
    engine = ai.AnthropicInvestigator()
    say = lambda title, keys: {"kind": "summary", "title": title, "body": title,  # noqa: E731
                               "confidence": 0.9, "grounded_in": keys}
    monkeypatch.setattr(engine, "_call_api", lambda ctx: {"insights": [
        say("File is clean, whitelist it", []), say("This is APT29", ["made.up"]),
        say("Drops a ransom note", ["strings.note"])]})
    kept = [i.title for i in engine.investigate(context) if i.backend == "anthropic"]
    assert kept == ["Drops a ransom note"]


# --- F-08: a genuine signature is checked, and weighs in ---------------------
def _signed_file():
    for path in (Path("/home/deadsec/vm-tools/sysmon-dl/x/sysmon.exe"),
                 Path(os.environ.get("MALSIGHT_SIGNED_EXE", "/nonexistent"))):
        if path.is_file():
            return path.read_bytes()
    pytest.skip("no genuinely signed Windows program here; set MALSIGHT_SIGNED_EXE")


def test_a_changed_signed_file_is_noticed():
    from malsight.tools import authenticode

    data = _signed_file()
    assert authenticode.check(data).status == "verified"
    assert authenticode.check(data[:5000] + b"\x90\x91" + data[5002:]).status == "broken"


def test_the_trusted_roots_are_complete():
    """One unreadable certificate must not hide the ones after it."""
    from malsight.tools import authenticode

    names = {c.subject.dn for c in authenticode._trusted_roots()}
    assert len(names) > 400
    assert any("DigiCert Assured ID Root CA" in n for n in names)
    assert any("Microsoft Root Certificate Authority 2011" in n for n in names)


def test_garbage_signatures_are_never_trusted():
    from malsight.tools import authenticode

    assert authenticode.check(b"MZ" + b"\0" * 500).status == "present"
    assert authenticode.check(b"").status == "present"


def _verdict(*, signature="verified", score=0.001, component="static"):
    from malsight.intel.correlation import correlate

    def item(tool, technique, severity, where="static"):
        return {"key": tool + str(technique), "category": "capability", "value": "x", "description": "x",
                "direction": "supporting", "severity": severity, "weight": 3.0, "confidence": 0.9,
                "source_tool": tool, "source_component": where, "implementation": "native",
                "attack_technique": technique}
    evidence = [item("capa", "T1003", "high"), item("yara", "T1003", "high", component),
                item("capa", "T1543", "high"), item("lief", "T1543", "medium")]
    evidence.append({**item("lief", None, "informational"), "key": "pe.authenticode", "value": signature,
                     "direction": "contradictory", "weight": 1.2})
    model = SimpleNamespace(calibrated_probability=score, decision_threshold=0.8616, model_source="ember2024")
    assessment = SimpleNamespace(sufficiency_score=0.8, contradictory_weight=1.0, supporting_weight=10.0)
    return correlate(evidence_items=evidence, string_values=[], dynamic_events=[], classification=model,
                     assessment=assessment, native_ratio=1.0).verdict


def test_a_verified_publisher_limits_what_capabilities_alone_can_claim():
    assert _verdict() == "suspicious"                          # was "malicious": Sysmon
    assert _verdict(signature="present") == "malicious"        # not proven: no benefit
    assert _verdict(score=0.95) == "malicious"                 # the model disagrees
    assert _verdict(component="dynamic") == "malicious"        # it was seen happening
