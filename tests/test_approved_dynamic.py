"""An analyst-approved detonation after the static evidence was already
sufficient must still count: the record is re-assessed with the observed
behaviour in it before the verdict is synthesised."""
from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from malsight.agent.orchestrator import OrchestratorAgent
from malsight.config import settings
from malsight.db import repository as repo
from malsight.db.models import Base, Sample

FIXTURES = Path(__file__).resolve().parent.parent / "samples"


def _analyse(name: str, approved_by: str | None):
    path = FIXTURES / name
    if not path.is_file():
        pytest.skip("fixtures not generated; run: python tests/make_fixtures.py")
    data = path.read_bytes()
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory() as session:
        sample = Sample(sample_id="MS-2026-APPR1", original_filename=name, safe_filename=name,
                        extension=".exe", size=len(data), md5=hashlib.md5(data).hexdigest(),
                        sha1=hashlib.sha1(data).hexdigest(), sha256=hashlib.sha256(data).hexdigest(),
                        vault_path="vault/MS-2026-APPR1", defang_method="aes")
        session.add(sample)
        session.flush()
        run = repo.create_run(session, sample, pipeline="pe")
        session.commit()
        OrchestratorAgent(session, approved_by=approved_by).run(sample, run, data)
        run = repo.get_run(session, run.run_id)
        return [s.action for s in run.steps], run


def test_the_record_is_reassessed_after_an_approved_detonation(monkeypatch):
    monkeypatch.setattr(settings, "DYNAMIC_BACKEND", "projection")
    actions, run = _analyse("ransomware_sim.exe", approved_by="analyst: test")
    if "analyst_requested_dynamic" not in actions:
        pytest.skip("the agent already escalated to dynamic inside its loop for this fixture")
    after = actions[actions.index("analyst_requested_dynamic") + 1:]
    assert "evaluate_sufficiency" in after, "the verdict must see the VM run"
    assert run.dynamic_performed


def test_an_approved_driver_is_not_sent_to_the_vm(monkeypatch):
    """A kernel driver cannot run in the analysis VM: the trace says "not
    applicable" instead of showing a failed dynamic step."""
    from malsight.router import analysis_router

    real_route = analysis_router.route

    def as_driver(identification):
        decision = real_route(identification)
        decision.variant = "pe-driver"
        return decision

    monkeypatch.setattr(analysis_router, "route", as_driver)
    monkeypatch.setattr(settings, "DYNAMIC_BACKEND", "projection")
    actions, run = _analyse("ransomware_sim.exe", approved_by="analyst: test")
    assert "dynamic_not_applicable" in actions
    assert not any(a in actions for a in ("dynamic_failed", "analyst_requested_dynamic",
                                          "escalate_to_dynamic"))
    assert not run.dynamic_performed
    assert "driver" in (run.dynamic_reason or "")
