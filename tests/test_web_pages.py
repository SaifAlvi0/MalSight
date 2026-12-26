"""Web layer: the navigation pages, the top-bar search, and the cross-sample
queries behind them, run against an in-memory database."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from malsight.core.ids import generate_run_id
from malsight.db import repository as repo
from malsight.db.base import get_session
from malsight.db.models import AgentStep, AnalysisRun, AttackMapping, Base, Ioc, Sample
from malsight.intel.ioc import extract_from_strings
from malsight.web.app import _refang, create_app


def _sample(sample_id: str, name: str, fill: str) -> Sample:
    return Sample(sample_id=sample_id, original_filename=name, safe_filename=name,
                  size=1024, md5=fill * 32, sha1=fill * 40, sha256=fill * 64,
                  vault_path="vault/" + sample_id, defang_method="aes")


def _run(sample: Sample, verdict: str, score: float) -> AnalysisRun:
    return AnalysisRun(run_id=generate_run_id(), sample=sample, status="completed",
                       verdict=verdict, threat_score=score, severity="high",
                       stop_reason="conclude", iterations=2)


@pytest.fixture()
def session_factory():
    engine = create_engine("sqlite://", poolclass=StaticPool,
                           connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)

    with factory() as session:
        stealer = _sample("MS-2026-AAAAA", "stealer.exe", "a")
        tool = _sample("MS-2026-BBBBB", "tool.exe", "b")
        first = _run(stealer, "malicious", 82)
        # tool.exe was malicious once and benign on re-analysis: only the
        # latest run may count.
        _run(tool, "malicious", 75)
        session.add_all([stealer, tool, first])
        session.flush()
        latest = _run(tool, "benign", 12)
        session.add(latest)
        session.flush()

        session.add_all([
            AgentStep(run=first, step_index=1, phase="collect", action="run_tool", target="capa"),
            AgentStep(run=first, step_index=2, phase="escalate", action="run_tool", target="ghidra"),
            AgentStep(run=first, step_index=3, phase="conclude", action="finalise"),
            AttackMapping(run=first, tactic_id="TA0005", tactic_name="Defense Evasion",
                          technique_id="T1027", technique_name="Obfuscated Files or Information"),
        ])
        for run, sample in ((first, stealer), (latest, tool)):
            session.add(Ioc(run=run, sample=sample, ioc_type="domain", value="evil.example.org",
                            defanged_value="evil[.]example[.]org", confidence=0.8))
        repo.audit(session, action="sample.upload", target_type="sample",
                   target_id="MS-2026-AAAAA", detail={"filename": "stealer.exe"})
        session.commit()
    return factory


@pytest.fixture()
def client(session_factory):
    app = create_app()

    def _session():
        with session_factory() as session:
            yield session

    app.dependency_overrides[get_session] = _session
    return TestClient(app)


# --------------------------------------------------------------------------
@pytest.mark.parametrize("path", [
    "/", "/submit", "/samples", "/agent", "/intel", "/intel?view=attack",
    "/intel?view=similar", "/intel?view=families", "/intel?q=hxxp&benign=1",
    "/audit", "/audit?action=sample.upload", "/search?q=stealer", "/dynamic",
])
def test_pages_render(client, path):
    response = client.get(path, headers={"accept": "text/html"})
    assert response.status_code == 200, path
    assert 'class="topsearch"' in response.text


def test_navigation_lists_every_section(client):
    html = client.get("/").text
    for label in ("Dashboard", "Static analysis", "Dynamic analysis", "Investigations",
                  "Reports", "Detections", "Rules", "ML model", "ATT&amp;CK matrix", "Malware families",
                  "Indicators", "Similar samples", "Audit logs", "System", "API"):
        assert ">{0}</span></a>".format(label) in html


def test_verdicts_count_each_sample_once(session_factory):
    with session_factory() as session:
        stats = repo.dashboard_stats(session)
        assert (stats["malicious"], stats["benign"]) == (1, 1)
        _, total = repo.list_samples(session, verdict="malicious")
        assert total == 1


def test_indicator_rollup_counts_distinct_samples(session_factory):
    with session_factory() as session:
        rows, total = repo.ioc_rollup(session)
    assert total == 1
    assert rows[0]["samples"] == 2
    assert rows[0]["value"] == "evil[.]example[.]org"      # never the live value


def test_agent_overview_separates_baseline_from_escalation(session_factory):
    with session_factory() as session:
        overview = repo.agent_overview(session)
    tools = {t["tool"]: t for t in overview["tools"]}
    assert tools["capa"]["baseline"] == 1 and tools["capa"]["escalation"] == 0
    assert tools["ghidra"]["escalation"] == 1
    assert overview["escalated_runs"] == 1


def test_search_jumps_to_a_sample_by_id_or_hash(client):
    for term in ("MS-2026-AAAAA", "ms-2026-aaaaa", "a" * 64):
        response = client.get("/search", params={"q": term}, follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"] == "/sample/MS-2026-AAAAA"


def test_search_accepts_a_defanged_indicator(client):
    html = client.get("/search", params={"q": "hxxp://evil[.]example[.]org"}).text
    assert "stealer.exe" in html and "tool.exe" in html
    assert "evil.example.org" not in html                  # rendered defanged only


def test_archive_upload_keeps_good_members_when_one_is_rejected(client, monkeypatch):
    import io
    from types import SimpleNamespace

    import pyzipper

    from malsight.core.exceptions import MalformedSampleError
    from malsight.web import app as web_app

    def fake_ingest(session, *, filename, data, **_):
        if not data:
            raise MalformedSampleError("Empty upload")
        sample = SimpleNamespace(sample_id="MS-2026-CCCCC")
        return SimpleNamespace(sample=sample, is_duplicate=False,
                               to_dict=lambda: {"sample_id": sample.sample_id})

    monkeypatch.setattr(web_app, "ingest_sample", fake_ingest)
    buffer = io.BytesIO()
    with pyzipper.AESZipFile(buffer, "w", encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(b"infected")
        zf.writestr("good.exe", b"MZ" + b"\x00" * 200)
        zf.writestr("empty.exe", b"")

    response = client.post("/upload", data={"analyze": "0", "archive_password": "infected"},
                           files={"file": ("set.zip", buffer.getvalue(), "application/zip")},
                           follow_redirects=False)
    assert response.status_code == 303
    assert "accepted=1" in response.headers["location"]
    assert "rejected=empty.exe" in response.headers["location"]
    page = client.get(response.headers["location"]).text
    assert "1 file accepted" in page and "empty.exe" in page


def test_refang():
    assert _refang("hxxps://evil[.]com/a") == "https://evil.com/a"
    assert _refang("user[@]mail(.)ru") == "user@mail.ru"


def test_certificate_tail_is_trimmed_from_urls():
    found = {(i.ioc_type, i.value): i for i in extract_from_strings(
        ["http://ocsp.digicert.com0A", "http://evil.example.org/gate.php"])}
    ocsp = found[("url", "http://ocsp.digicert.com")]
    assert ocsp.known_benign
    assert ("url", "http://evil.example.org/gate.php") in found


# --------------------------------------------------------------------------
# Cross-site request forgery: another website must not drive MalSight
# --------------------------------------------------------------------------
@pytest.mark.parametrize("headers", [
    {"Origin": "http://evil.example"},
    {"Origin": "null"},
    {"Sec-Fetch-Site": "cross-site"},
    {"Sec-Fetch-Site": "same-site"},           # another port on localhost
    {"Origin": "http://testserver:8001", "Sec-Fetch-Site": "same-site"},
])
def test_cross_site_post_is_refused(client, headers):
    response = client.post("/model/retrain", headers=headers)
    assert response.status_code == 403
    assert "Cross-site request refused" in response.json()["detail"]


def test_same_origin_and_non_browser_posts_are_allowed(client):
    from malsight.web.app import cross_site_reason

    assert cross_site_reason({"origin": "http://testserver", "host": "testserver",
                              "sec-fetch-site": "same-origin"}) is None
    assert cross_site_reason({"host": "localhost:8000"}) is None          # curl, sensor
    assert cross_site_reason({"sec-fetch-site": "none", "host": "x"}) is None  # typed URL
    # A real same-origin POST reaches the route (whatever the route answers).
    response = client.post("/alert/does-not-exist/status",
                           headers={"Origin": "http://testserver",
                                    "Sec-Fetch-Site": "same-origin"},
                           data={"status": "closed"})
    assert response.status_code != 403


def test_cross_site_get_still_works(client):
    assert client.get("/", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 200


# --------------------------------------------------------------------------
# Static and dynamic sections: choosing dynamic analysis is the approval.
class _Runner:
    def __init__(self):
        self.calls = []

    def submit(self, sample_id, run_id, approved_by=None):
        self.calls.append((sample_id, run_id, approved_by))


@pytest.fixture()
def runner(monkeypatch):
    from malsight.web import app as web_app
    fake = _Runner()
    monkeypatch.setattr(web_app, "get_runner", lambda: fake)
    return fake


def _upload(client, **fields):
    return client.post("/upload", data=fields, follow_redirects=False,
                       files={"file": ("tool.exe", b"MZ" + b"\x00" * 200,
                                       "application/octet-stream")})


def _fake_ingest(monkeypatch, session_factory):
    from types import SimpleNamespace

    from malsight.web import app as web_app

    def ingest(session, **_):
        sample = session.query(Sample).filter_by(sample_id="MS-2026-BBBBB").one()
        return SimpleNamespace(sample=sample, is_duplicate=True,
                               to_dict=lambda: {"sample_id": sample.sample_id})
    monkeypatch.setattr(web_app, "ingest_sample", ingest)


def test_static_upload_never_approves_a_run(client, runner, monkeypatch, session_factory):
    _fake_ingest(monkeypatch, session_factory)
    response = _upload(client, analyze="1")
    assert response.status_code == 303
    # The completed static result of a duplicate is reused; nothing is run.
    assert all(call[2] is None for call in runner.calls)


def test_dynamic_upload_records_the_approval(client, runner, monkeypatch, session_factory):
    _fake_ingest(monkeypatch, session_factory)
    response = _upload(client, dynamic="1", confirm_vm="1")
    assert response.status_code == 303
    (sample_id, run_id, approved_by), = runner.calls
    assert sample_id == "MS-2026-BBBBB" and "dynamic analysis page" in approved_by
    assert response.headers["location"] == "/run/" + run_id
    with session_factory() as session:
        run = session.query(AnalysisRun).filter_by(run_id=run_id).one()
        assert run.dynamic_requested
        entry = [a for a in repo.list_audit(session, limit=5)[0] if a.action == "dynamic.request"]
        assert entry and entry[0].target_id == run_id


def test_dynamic_upload_needs_the_confirmation(client, runner, monkeypatch, session_factory):
    _fake_ingest(monkeypatch, session_factory)
    response = _upload(client, dynamic="1")
    assert response.status_code == 400
    assert runner.calls == []


def test_dynamic_button_works_without_a_note(client, runner, session_factory):
    with session_factory() as session:
        run_id = session.query(AnalysisRun).first().run_id
    response = client.post("/run/{0}/dynamic".format(run_id), data={"approve": ""},
                           follow_redirects=False)
    assert response.status_code == 303
    (_, new_run, approved_by), = runner.calls
    assert approved_by and "investigation page" in approved_by


def test_dynamic_page_shows_the_vm_state(client):
    html = client.get("/dynamic").text
    assert "Start dynamic analysis" in html and 'name="confirm_vm"' in html
    assert "Recent dynamic runs" in html
