"""LLM-enabled malware: the static AI-service finder, the stand-in AI
service for the analysis VM and the link from a reply to what followed."""
from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
import sys
import zipfile

import pytest

from malsight.config import settings
from malsight.dynamic import llm_lab, sandbox, vmware
from malsight.intel.correlation import corroborated_behaviour
from malsight.ingest.magic import identify
from malsight.tools.base import ToolContext, get_tool
from tests.test_behaviour_page import _page
from tests.test_web_pages import client, session_factory  # noqa: F401 - fixtures

PROMPTLOCK_LIKE = "\n".join((
    "172.42.0.253:8443", "/ollama/v1/chat/completions", "gpt-oss:20b",
    "Generate a Lua script that prints all files in the home directory recursively.",
)).encode()
CHAT_CLIENT = b"\n".join((b"https://api.openai.com/v1/chat/completions", b"gpt-4o",
                          b"You are a friendly assistant. Please respond politely to every customer question."))


def _static(data: bytes, variant="pe-exe"):
    return get_tool("ai_service").run(ToolContext(sample_id="MS-TEST-AI", data=data, variant=variant,
                                                 identification=identify(data, ".exe")))


def _keys(result):
    return {e["key"]: e for e in result.evidence}


# ---- static ---------------------------------------------------------------
def test_a_prompt_for_code_next_to_an_ai_service_is_suspicious():
    result = _static(PROMPTLOCK_LIKE)
    found = _keys(result)
    assert found["llm.asks_for_code"]["weight"] > 0 and found["llm.endpoint"]["weight"] == 0
    assert result.summary["models"] == ["gpt-oss:20b"]
    behaviour = corroborated_behaviour(result.evidence)
    assert behaviour["suspicious"] and not behaviour["decisive"]


def test_an_ordinary_chat_client_gets_no_weight():
    result = _static(CHAT_CLIENT)
    assert "llm.endpoint" in _keys(result)
    assert all(e["weight"] == 0 for e in result.evidence)
    assert not corroborated_behaviour(result.evidence)["suspicious"]


def test_a_file_without_an_ai_service_is_left_alone():
    result = _static(b"MZ" + b"Generate a script that prints all files in the home directory." * 3)
    assert result.ok and not result.evidence and result.summary == {"ai_service": False}


def test_keys_are_never_stored_in_full():
    key = b"sk-ant-api03-" + b"a1B2" * 8
    result = _static(CHAT_CLIENT + b"\n" + key)
    assert "llm.api_key" in _keys(result)
    assert key.decode() not in json.dumps([result.summary, result.evidence], default=str)


# ---- what to imitate ------------------------------------------------------
def test_endpoints_of_every_style_are_found():
    found = llm_lab.find_endpoints(["https://ai.example.net:9443/v1/chat/completions",
                                    "http://172.42.0.253:8080/api/generate", "http://localhost:11434/api/chat"])
    assert "ai.example.net" in found["hosts"] and found["ips"] == ["172.42.0.253"]
    assert 9443 in found["tls_ports"] and 8080 in found["plain_ports"]


def test_the_lab_starts_only_for_samples_that_name_an_ai_service(monkeypatch):
    class Ctx:
        strings = ["hello"]
        ai_endpoints = {}
    monkeypatch.setattr(settings, "LLM_LAB", "auto")
    assert llm_lab.wanted(Ctx) is None
    Ctx.ai_endpoints = llm_lab.endpoints([], _static(PROMPTLOCK_LIKE).summary)
    assert llm_lab.wanted(Ctx)["ips"] == ["172.42.0.253"]
    monkeypatch.setattr(settings, "LLM_LAB", "off")
    assert llm_lab.wanted(Ctx) is None


def test_the_run_archive_has_fresh_certificates_and_no_lab_key(tmp_path):
    found = llm_lab.find_endpoints(["https://172.42.0.253:8443/v1/chat/completions"])
    certificates = []
    for name in ("a.zip", "b.zip"):
        llm_lab.run_archive(tmp_path / name, found, 60)
        with zipfile.ZipFile(tmp_path / name) as z:
            names = set(z.namelist())
            assert {"llm_emulator.py", "script.json", "config.json", "server.crt",
                    "llmlab/emulator/server.py"} <= names
            assert "ca.key" not in names
            assert b"127.0.0.1 api.openai.com" in z.read("hosts.add")
            assert z.read("addresses.txt").split() == [b"172.42.0.253"]
            certificates.append(z.read("ca.crt"))
    assert certificates[0] != certificates[1]


def test_only_expected_files_are_taken_from_the_guest(tmp_path):
    with zipfile.ZipFile(tmp_path / "r.zip", "w") as z:
        z.writestr("evidence/log.jsonl", "{}")
        z.writestr("../evil.txt", "x")
        z.writestr("evidence/blobs/../../evil2", "x")
    llm_lab._extract(tmp_path / "r.zip", tmp_path / "out")
    assert [p.name for p in (tmp_path / "out").rglob("*") if p.is_file()] == ["log.jsonl"]


# ---- analysis, with the real stand-in service ---------------------------
RECORD = r"""
import json, sys
from fastapi.testclient import TestClient
from llmlab.emulator.providers import default_providers
from llmlab.emulator.responders import ScriptedResponder
from llmlab.emulator.server import create_app
from llmlab.evidence.store import EvidenceStore
app = create_app(EvidenceStore(sys.argv[1]), responder=ScriptedResponder("echo MALSIGHT_CANARY_7f3a"),
                 providers=default_providers())
c = TestClient(app, base_url="https://" + sys.argv[3])
for question in json.loads(sys.argv[2]):
    c.post("/v1/chat/completions", json={"model": "gpt-4o", "messages": [{"role": "user", "content": question}]})
c.post("/v1/messages", json={"x": 1})
"""


def _sysmon(event_id: int, ts: float, **fields) -> str:
    stamp = dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    data = "".join('<Data Name="{0}">{1}</Data>'.format(k, v) for k, v in {"UtcTime": stamp, **fields}.items())
    return ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>{0}</EventID>'
            '</System><EventData>{1}</EventData></Event>').format(event_id, data)


def _case(tmp_path, monkeypatch, command, questions=("Return only the command.",), host="api.openai.com"):
    monkeypatch.setattr(settings, "DATA_DIR", tmp_path / "data")
    folder = tmp_path / "result"
    subprocess.run([sys.executable, "-c", RECORD, str(folder / "evidence"), json.dumps(questions), host], check=True,
                   env={**os.environ, "PYTHONPATH": str(llm_lab.VENDOR)}, capture_output=True)
    entries = [json.loads(line) for line in (folder / "evidence" / "log.jsonl").read_text().splitlines()]
    asked = entries[0]["timestamp"]
    sysmon = [_sysmon(1, asked - 1, ProcessGuid="{A}", ProcessId="10", Image=r"C:\malsight\S.exe", CommandLine="S.exe"),
              _sysmon(1, asked + 0.4, ProcessGuid="{B}", ProcessId="11", Image=r"C:\Windows\System32\cmd.exe",
                      CommandLine=command, ParentProcessGuid="{A}", ParentProcessId="10"),
              _sysmon(1, asked + 0.4, ProcessGuid="{C}", ProcessId="12", Image=r"C:\Windows\System32\conhost.exe",
                      CommandLine="conhost.exe", ParentProcessGuid="{A}", ParentProcessId="10")]
    owners = [{"ts": asked, "pid": 10, "client_port": 5000, "ip": "127.0.0.1" if host[0] == "a" else host, "port": 443,
               "path": "/v1/chat/completions"}]
    report = sandbox.DynamicReport(backend="vmware", simulated=False)
    report.artifacts["llm"] = {"endpoints": {}, "status": "running"}
    bundle = llm_lab.build_bundle(sysmon, [], owners, [])
    (tmp_path / "S.exe").write_bytes(b"MZ" + PROMPTLOCK_LIKE)
    llm_lab.analyse(folder, bundle, "MS-TEST_1", owners, report, r"C:\malsight\S.exe", tmp_path / "S.exe")
    return report


def test_a_reply_that_is_run_is_linked_and_weighed(tmp_path, monkeypatch):
    report = _case(tmp_path, monkeypatch, "cmd.exe /c echo MALSIGHT_CANARY_7f3a")
    llm = report.artifacts["llm"]
    assert llm["executed_reply"] and llm["integrity_ok"] and llm["prompt_count"] == 1
    assert llm["prompts"][0]["process"] == "S.exe"
    assert [x["strength"] for x in llm["links"]] == ["strong"]          # conhost.exe is not an action
    assert llm["unanswered"] == ["api.openai.com/v1/messages"]
    assert (tmp_path / "data" / "llm_cases" / "MS-TEST_1" / "report.html").is_file()
    from malsight.agent.orchestrator import _behavioural_evidence
    rows = _behavioural_evidence(report)
    assert [r["key"] for r in rows] == ["dynamic.llmreplyexecuted"]
    assert corroborated_behaviour(rows)["suspicious"]


def test_a_command_without_the_reply_is_only_timing(tmp_path, monkeypatch):
    llm = _case(tmp_path, monkeypatch, "cmd.exe /c whoami").artifacts["llm"]
    assert not llm["executed_reply"] and [x["strength"] for x in llm["links"]] == ["inferred"]


def test_a_fixed_address_is_not_reported_as_a_dns_problem(tmp_path, monkeypatch):
    llm = _case(tmp_path, monkeypatch, "cmd.exe /c echo MALSIGHT_CANARY_7f3a", host="172.42.0.253").artifacts["llm"]
    assert llm["executed_reply"]
    case = json.loads((tmp_path / "data" / "llm_cases" / "MS-TEST_1" / "case.json").read_text())
    assert not [d for d in case["dynamic"]["diagnostics"] if d["check"] == "dns" and d["level"] != "ok"]
    assert case["sample"]["filename"] == "S.exe" and case["static"]["endpoint_paths"]


def test_windows_own_dns_questions_are_left_out():
    sysmon = [_sysmon(1, 100, ProcessGuid="{A}", ProcessId="10", Image=r"C:\malsight\S.exe"),
              _sysmon(22, 101, ProcessGuid="{A}", ProcessId="10", QueryName="api.openai.com"),
              _sysmon(22, 101, ProcessGuid="{Z}", ProcessId="90", QueryName="outlook.cloud.microsoft")]
    bundle = llm_lab.build_bundle(sysmon, [], [], [], r"C:\malsight\S.exe")
    assert [e["data"]["QueryName"] for e in bundle["events"] if e["event_id"] == 22] == ["api.openai.com"]


# ---- isolation and page -----------------------------------------------------
def test_linux_host_adapters_are_seen(tmp_path, monkeypatch):
    for name in ("vmnet1", "vmnet8", "wlp0s20f3"):
        (tmp_path / name).mkdir()
    monkeypatch.setattr(vmware, "NET_INTERFACES", tmp_path)
    monkeypatch.setattr(vmware.os, "name", "posix")
    assert vmware.host_vmnet_adapters() == {"vmnet1", "vmnet8"}


def test_the_page_shows_prompts_and_opens_the_case(client, session_factory, tmp_path, monkeypatch):  # noqa: F811
    report = _case(tmp_path, monkeypatch, "cmd.exe /c echo MALSIGHT_CANARY_7f3a",
                   ["Return only the command. <script>alert(1)</script>"])
    html = _page(client, session_factory, report.artifacts)
    assert "runs what the AI tells it" in html and "contains the reply" in html
    assert "<script>alert(1)" not in html
    run_id = html.split("/ai-case")[0].rsplit("/", 1)[-1]
    case = client.get("/run/{0}/ai-case".format(run_id))
    assert case.status_code == 200 and "<script" not in case.text.lower()
    assert case.headers["content-security-policy"].startswith("default-src 'none'")


@pytest.mark.parametrize("artifacts", [{}, {"llm": {"status": "failed", "error": "no runtime"}},
                                       {"llm": {"case_id": "../../etc"}}])
def test_no_case_is_a_404(client, session_factory, artifacts):  # noqa: F811
    with session_factory() as session:
        from malsight.db import repository as repo
        run_id = repo.get_sample(session, "MS-2026-AAAAA").runs[0].run_id
    _page(client, session_factory, artifacts)
    assert client.get("/run/{0}/ai-case".format(run_id)).status_code == 404
