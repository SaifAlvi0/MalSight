"""Transparency of the agent: every step records what was chosen, why, which
command ran and what it found, and the trace can be watched while a run is in
flight. Uses an inert script from tests/script_corpus, analysed end to end."""
from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from malsight.agent.orchestrator import OrchestratorAgent
from malsight.db import repository as repo
from malsight.db.base import get_session
from malsight.db.models import Base, Sample
from malsight.tools.base import all_tools
from malsight.web.app import create_app

_spec = importlib.util.spec_from_file_location("script_build", Path(__file__).parent / "script_corpus" / "build.py")
build = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build)


@pytest.fixture(scope="module")
def traced():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    data = build.files()["s_nested.ps1"]
    with factory() as session:
        digest = hashlib.sha256(data).hexdigest()
        sample = Sample(sample_id="MS-2026-TRACE", original_filename="s_nested.ps1",
                        safe_filename="s_nested.ps1", extension=".ps1", size=len(data),
                        md5=hashlib.md5(data).hexdigest(), sha1=hashlib.sha1(data).hexdigest(),
                        sha256=digest, vault_path="vault/MS-2026-TRACE", defang_method="aes")
        session.add(sample)
        session.flush()
        run = repo.create_run(session, sample, pipeline="script")
        session.commit()
        OrchestratorAgent(session).run(sample, run, data)
        run_id = run.run_id
    return factory, run_id


def _steps(factory, run_id):
    with factory() as session:
        return [s.to_dict() for s in repo.get_run(session, run_id).steps]


def test_the_plan_lists_used_and_unused_tools_with_reasons(traced):
    route = next(s for s in _steps(*traced) if s["action"] == "select_pipeline")
    delta = route["state_delta"]
    planned = {p["tool"] for p in delta["plan"]}
    unused = {u["tool"] for u in delta["not_used"]}
    assert "script" in planned and all(p["purpose"] for p in delta["plan"])
    # Every registered tool is accounted for: planned or left out with a reason.
    assert planned | unused == set(all_tools())
    assert {"capa", "ghidra", "floss"} <= unused and all(u["reason"] for u in delta["not_used"])


def test_every_tool_step_says_why_what_ran_and_what_it_found(traced):
    tools = [s for s in _steps(*traced) if s["action"] == "run_tool"]
    assert tools
    for step in tools:
        delta = step["state_delta"]
        assert step["status"] in ("completed", "failed"), "no step may be left running"
        assert delta["why"] and delta["purpose"] and delta["command"]
        assert delta["implementation"] in ("native", "library", "fallback")
        assert delta["evidence_added"] == len(delta["findings"]) or len(delta["findings"]) == 5
    script = next(s for s in tools if s["target"] == "script")
    assert script["state_delta"]["findings"], "the script tool's findings appear in the trace"


def test_escalation_records_each_gap_and_the_decision_on_it(traced):
    steps = _steps(*traced)
    choices = [s for s in steps if s["action"] == "choose_tools"]
    assert choices
    for choice in choices:
        for entry in choice["state_delta"]["considered"]:
            assert entry["gap"] and entry["reason"]
            assert entry["outcome"] in ("chosen", "skipped", "deferred", "dynamic", "none")
    escalated = [s for s in steps if s["action"] == "run_tool" and s["phase"] == "escalate"]
    for step in escalated:
        assert step["state_delta"]["why"].startswith("Chosen to close")


def test_assessment_says_exactly_why_it_is_not_enough(traced):
    for step in _steps(*traced):
        if step["action"] != "evaluate_sufficiency" or step["decision"] == "conclude":
            continue
        delta = step["state_delta"]
        assert delta["shortfalls"], "a 'not enough' decision must name its reason"
        if delta["sufficiency"] >= delta["threshold"]:
            assert "below the" not in step["rationale"]


def test_trace_is_served_for_live_viewing(traced):
    factory, run_id = traced
    app = create_app()

    def _session():
        with factory() as session:
            yield session

    app.dependency_overrides[get_session] = _session
    client = TestClient(app)
    trace = client.get("/run/{0}/trace".format(run_id))
    assert trace.status_code == 200 and "Why" in trace.text
    # The live view leads with what MalSight is doing and still names the source.
    assert "Decoding the script layer by layer" in trace.text
    assert '<span class="mono">script</span>' in trace.text
    status = client.get("/api/run/{0}/status".format(run_id)).json()
    assert status["done"] and status["trace"].endswith("-0")
    page = client.get("/run/{0}".format(run_id))
    assert page.status_code == 200 and "Agent trace" in page.text
    assert "Run script" in page.text, "the full trace keeps the tool names"
    assert "liveTrace" not in page.text, "a finished run does not poll"

    # While the run is in flight the page carries the live console and its poller.
    with factory() as session:
        repo.get_run(session, run_id).status = "running"
        session.commit()
    live = client.get("/run/{0}".format(run_id)).text
    assert 'id="liveTrace"' in live and "/run/{0}/trace".format(run_id) in live
    assert "getElementById('liveNow')" in live
    assert "Analysing the sample" in live and "Agent at work" not in live
    with factory() as session:
        repo.get_run(session, run_id).status = "completed"
        session.commit()


def test_a_restart_closes_queued_and_stale_runs_but_not_active_ones():
    import datetime as dt

    from malsight.db.models import AgentStep

    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    with sessionmaker(bind=engine, expire_on_commit=False)() as session:
        runs = {}
        for name, fill in (("queued", "a"), ("stale", "b"), ("active", "c")):
            sample = Sample(sample_id="MS-2026-" + name.upper()[:5], original_filename=name,
                            safe_filename=name, size=1, md5=fill * 32, sha1=fill * 40,
                            sha256=fill * 64, vault_path="v", defang_method="aes")
            session.add(sample)
            session.flush()
            runs[name] = repo.create_run(session, sample)
        old = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=2)
        for name in ("stale", "active"):
            runs[name].status = "running"
            moment = old if name == "stale" else dt.datetime.now(dt.timezone.utc)
            runs[name].started_at = moment.replace(tzinfo=None)   # as SQLite returns it
        session.add(AgentStep(run=runs["stale"], step_index=0, phase="collect", action="run_tool",
                              target="ghidra", status="running", created_at=old))
        session.commit()

        assert repo.recover_interrupted_runs(session) == 2
        assert runs["queued"].status == "failed" and "Re-analyse" in runs["queued"].error
        assert runs["stale"].status == "failed" and runs["stale"].steps[0].status == "failed"
        assert runs["active"].status == "running"
