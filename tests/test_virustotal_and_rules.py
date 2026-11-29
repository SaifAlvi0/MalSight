"""VirusTotal comparison (against a fake VirusTotal - no network, no key) and
the capability rules that a real trojan showed to be too loose or too narrow:
hollowing without an unmap, a raw-socket channel to a hard-coded address,
virtual-machine checks by guest-addition file name, and the family class."""
from __future__ import annotations

import hashlib

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from malsight.config import settings
from malsight.db import repository as repo
from malsight.db.base import get_session
from malsight.db.models import AnalysisRun, Base, Sample
from malsight.intel import virustotal
from malsight.intel.correlation import CorrelationResult, infer_family
from malsight.tools.capa_tool import CAPABILITY_RULES, _evaluate
from malsight.web.app import create_app

SHA = hashlib.sha256(b"malsight-vt-test").hexdigest()

REPORT = {"data": {"attributes": {
    "last_analysis_stats": {"malicious": 14, "suspicious": 0, "undetected": 52, "harmless": 0,
                            "type-unsupported": 4},
    "last_analysis_results": {
        "Microsoft": {"category": "malicious", "result": "Trojan:Win32/Wacatac.B!ml"},
        "ESET-NOD32": {"category": "malicious", "result": "Win64/Agent_AGen.QCG Trojan"},
        "ClamAV": {"category": "undetected", "result": None},
        "Avast-Mobile": {"category": "type-unsupported", "result": None},
    },
    "popular_threat_classification": {"suggested_threat_label": "trojan.misc",
                                      "popular_threat_category": [{"value": "trojan", "count": 9}],
                                      "popular_threat_name": [{"value": "misc", "count": 3}]},
    "tags": ["peexe", "detect-debug-environment", "long-sleeps"],
    "first_submission_date": 1795800000, "last_analysis_date": 1795800100,
}}}


def _fake(status=200, body=None, seen=None):
    def handler(request: httpx.Request):
        if seen is not None:
            seen.append(request)
        return httpx.Response(status, json=body if body is not None else {})
    return httpx.Client(transport=httpx.MockTransport(handler))


# ---------------------------------------------------------------- VirusTotal
def test_only_the_hash_and_key_are_sent():
    seen = []
    result = virustotal.lookup(SHA, api_key="k", client=_fake(body=REPORT, seen=seen))
    assert result["status"] == "found"
    request = seen[0]
    assert request.method == "GET" and request.url.path.endswith("/files/" + SHA)
    assert request.content == b"" and request.headers["x-apikey"] == "k"


def test_report_is_summarised_for_comparison():
    result = virustotal.lookup(SHA, api_key="k", client=_fake(body=REPORT))
    s = result["summary"]
    assert (s["flagged"], s["engines"], s["abstained"]) == (14, 66, 1)
    assert s["label"] == "trojan.misc" and s["families"] == ["misc"]
    assert [d["engine"] for d in result["detections"]] == ["ESET-NOD32", "Microsoft"]
    assert "Agreement" in virustotal.comparison(s, "malicious")
    assert "Disagreement" in virustotal.comparison(s, "benign")


@pytest.mark.parametrize("status, expected", [(404, "not_found"), (401, "error"), (429, "error"), (500, "error")])
def test_failures_become_plain_messages(status, expected):
    result = virustotal.lookup(SHA, api_key="k", client=_fake(status=status))
    assert result["status"] == expected
    if expected == "error":
        assert result["error"]


def test_no_key_and_bad_hash_never_reach_the_network():
    assert virustotal.lookup(SHA, api_key="")["status"] == "error"
    assert virustotal.lookup("not-a-hash", api_key="k")["status"] == "error"


def test_lookup_from_the_page_is_stored_audited_and_leaves_the_verdict_alone(monkeypatch):
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory() as session:
        sample = Sample(sample_id="MS-2026-VTCMP", original_filename="x.exe", safe_filename="x.exe",
                        size=1, md5="a" * 32, sha1="a" * 40, sha256=SHA, vault_path="v", defang_method="aes")
        session.add(sample)
        session.flush()
        run = AnalysisRun(run_id="RUN-vtcompare01", sample=sample, status="completed",
                          verdict="malicious", threat_score=67, severity="medium")
        session.add(run)
        session.commit()

    monkeypatch.setattr(settings, "VT_API_KEY", "k")
    monkeypatch.setattr(virustotal, "lookup", lambda sha: virustotal.LookupResult(
        status="found", error=None, **dict(zip(("summary", "detections"), virustotal.parse(sha, REPORT["data"]["attributes"])))))
    app = create_app()

    def _session():
        with factory() as s:
            yield s

    app.dependency_overrides[get_session] = _session
    client = TestClient(app)
    page = client.get("/run/RUN-vtcompare01")
    assert "Look up the hash on VirusTotal" in page.text
    client.post("/run/RUN-vtcompare01/virustotal", follow_redirects=False)
    page = client.get("/run/RUN-vtcompare01").text
    assert "14</span><small> of 66 engines flag it" in page and "Wacatac" in page
    with factory() as session:
        run = repo.get_run(session, "RUN-vtcompare01")
        assert run.verdict == "malicious" and run.threat_score == 67
        entry = next(e for e in repo.recent_audit(session, limit=5)
                     if e.action == "intel.virustotal.lookup")
        assert entry.detail["sent"] == "sha256 only" and entry.detail["flagged"] == 14
    assert client.get("/api/sample/MS-2026-VTCMP/virustotal").json()["summary"]["flagged"] == 14


# ---------------------------------------------------------------- rules
def _rule(name):
    return next(r for r in CAPABILITY_RULES if r.name == name)


def test_hollowing_needs_an_unmap_and_thread_hijacking_is_named_for_what_it_is():
    thread_only = {"GetThreadContext", "SetThreadContext", "ResumeThread", "VirtualAllocEx"}
    assert _evaluate(_rule("hollow a process"), thread_only, "", {}) is None
    assert _evaluate(_rule("hijack a thread's execution"), thread_only, "", {})
    assert _evaluate(_rule("hollow a process"), thread_only | {"NtUnmapViewOfSection"}, "", {})
    # A crash reporter or debugger suspends and reads threads but allocates
    # nothing in another process (Firefox crashhelper, mscordbi, vlc).
    debugger = {"GetThreadContext", "SetThreadContext", "ResumeThread", "SuspendThread",
                "OpenThread", "ReadProcessMemory", "WriteProcessMemory"}
    assert _evaluate(_rule("hijack a thread's execution"), debugger, "", {}) is None


@pytest.mark.parametrize("text, fires", [
    ("connect to 154.58.228.74", True), ("server 198.51.100.7:4444", True),
    ("FileVersion 6.1.7600.16385", False), ("1.0.0.0", False), ("127.0.0.1", False),
    ("OID 2.5.4.3", False), ("0.0.0.0", False)])
def test_raw_socket_channel_needs_a_public_address(text, fires):
    apis = {"socket", "connect", "send", "WSAStartup"}
    assert bool(_evaluate(_rule("talk to a hard-coded address over a raw socket"), apis, text, {})) == fires
    assert _evaluate(_rule("talk to a hard-coded address over a raw socket"), {"socket"}, "154.58.228.74", {}) is None


def test_guest_addition_file_names_count_as_vm_checks():
    blob = "vmwarebase.dll\nvboxmrxnp.dll\nC:\\Windows\\explorer.exe"
    assert _evaluate(_rule("detect a virtual machine"), set(), blob, {})
    assert _evaluate(_rule("detect a virtual machine"), set(), "VMware Tools license", {}) is None


def _ev(key, technique=None, namespace=None, weight=2.0):
    return {"key": key, "direction": "supporting", "weight": weight, "attack_technique": technique,
            "context": {"namespace": namespace} if namespace else {}}


def test_a_command_channel_with_collection_and_injection_is_a_rat_not_a_keylogger():
    trojan = [_ev("capa.hijack", "T1055.003", "host-interaction/process/inject"),
              _ev("capa.capture_the_screen", "T1113", "collection/screenshot"),
              _ev("capa.read_the_clipboard", "T1115", "collection/clipboard"),
              _ev("import.api.GetAsyncKeyState", "T1056.001"),
              _ev("capa.raw_socket", "T1095", "communication/c2/socket")]
    assert infer_family(trojan, CorrelationResult())[0] == "Remote access trojan"
    # Without the channel the same collection is spyware.
    assert infer_family(trojan[1:4], CorrelationResult())[0] == "Keylogger / spyware"


def test_native_capa_tcp_client_with_a_hard_coded_public_ip_is_a_command_channel():
    from malsight.intel.ioc import Indicator

    collection = [_ev("capa.use process replacement", "T1055.012", "host-interaction/process/inject"),
                  _ev("capa.capture screenshot", "T1113", "collection/screenshot"),
                  _ev("capa.log keystrokes via polling", "T1056.001", "collection/keylog")]
    tcp_client = {"key": "capa.act as TCP client", "direction": "neutral", "weight": 0.0,
                  "context": {"namespace": "communication/tcp/client"}}
    found = CorrelationResult()
    found.indicators = [Indicator(ioc_type="ipv4", value="154.58.228.74")]
    assert infer_family(collection + [tcp_client], found)[0] == "Remote access trojan"
    # A documentation-range or private address is not a command channel.
    found.indicators = [Indicator(ioc_type="ipv4", value="198.51.100.7")]
    assert infer_family(collection + [tcp_client], found)[0] != "Remote access trojan"
