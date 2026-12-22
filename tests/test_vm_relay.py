"""The analysis VM's file changes reach the Monitor (sensor win10-sandbox).

The VM has no network, so a run's changes are relayed after the run. They
must be judged by their own times: a run collected minutes later still shows
the time to detect of the run itself.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from malsight.db.models import Base, MonitorAlert, MonitorEvent, MonitorSensor
from malsight.dynamic import guest_fim as g
from malsight.monitor import relay
from malsight.monitor import service as service_module

from tests.test_guest_fim import START, VSS, _before, _ransomware


@pytest.fixture()
def factory(monkeypatch):
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    monkeypatch.setattr(service_module, "_service", None)
    return sessionmaker(bind=engine, expire_on_commit=False)


def _run(mode: str = "full"):
    files = g.lab_files()
    after_files, mtime = _ransomware(files, mode)
    before = _before(files)
    after = g.scan_from_files(after_files, mtime=mtime, scanned_at=START + 60)
    result = g.analyse(before, after, commands=VSS, sample_started=START)
    return before, result


def test_payload_is_time_ordered_and_counts_the_baseline():
    before, result = _run()
    payload = g.monitor_relay(before, result, VSS)
    times = [e["fim"]["timestamp"] if e["kind"] == "file" else e["timestamp"] for e in payload["events"]]
    assert times == sorted(times)
    assert payload["baseline_files"] == len(before.files)
    assert payload["decoys"] == sum(1 for r in before.files.values() if r.decoy) > 0
    assert len(payload["baseline_digest"]) == 64
    assert any(e["kind"] == "command" and "vssadmin" in e["command"] for e in payload["events"])


def _in_the_past(payload: dict, days: float = 3.0) -> dict:
    """Move a run into the past, as if it was relayed long after it happened."""
    shift = days * 86400 + (START - __import__("time").time())
    for event in payload["events"]:
        if event["kind"] == "file":
            event["fim"]["timestamp"] -= shift
        else:
            event["timestamp"] -= shift
    return payload


def test_a_vm_run_raises_the_ransomware_alert_on_the_monitor(factory):
    before, result = _run()
    payload = _in_the_past(g.monitor_relay(before, result, VSS))
    with factory() as session:
        out = relay.relay_vm_run(session, payload, sample_id="MS-2026-TEST1", run_id="RUN-relay000001")
        assert out["stored"] == len(payload["events"])
        alert = session.execute(select(MonitorAlert).where(MonitorAlert.engine == "ransomware")).scalar_one()
        assert alert.title == "Ransomware behaviour on analysis VM (MS-2026-TEST1)"
        # Judged by the events' own times, not by when they were relayed.
        assert alert.incident["time_to_detect_s"] is not None and alert.incident["time_to_detect_s"] < 10
        assert alert.incident["files_lost_before_alert"] <= 5
        assert session.execute(select(MonitorEvent)).scalars().first().sensor.sensor_id == relay.SENSOR_ID
        view = service_module.overview(session)
        assert [s.status for s in view["sensors"]] == ["vm relay"]


def test_a_new_baseline_for_every_run_is_not_tampering(factory):
    before, result = _run()
    first = g.monitor_relay(before, result, VSS)
    second = dict(first, baseline_digest="f" * 64, events=[])
    with factory() as session:
        relay.relay_vm_run(session, first, sample_id="MS-2026-TEST1", run_id="RUN-relay000001")
        relay.relay_vm_run(session, second, sample_id="MS-2026-TEST2", run_id="RUN-relay000002")
        engines = session.execute(select(MonitorAlert.engine)).scalars().all()
        assert "baseline" not in engines
        sensor = session.execute(select(MonitorSensor)).scalar_one()
        assert sensor.hostname == "analysis VM (MS-2026-TEST2)"


def test_a_quiet_run_raises_nothing(factory):
    files = g.lab_files()
    before = _before(files)
    after = g.scan_from_files(files, mtime=START - 105, scanned_at=START + 60)
    result = g.analyse(before, after, sample_started=START)
    with factory() as session:
        relay.relay_vm_run(session, g.monitor_relay(before, result), sample_id="MS-2026-TEST3",
                           run_id="RUN-relay000003")
        assert session.execute(select(MonitorAlert)).scalars().all() == []


def test_the_orchestrator_skips_projections_and_survives_a_failure(monkeypatch):
    from malsight.agent.orchestrator import OrchestratorAgent as Orchestrator

    calls = []
    monkeypatch.setattr(relay, "relay_vm_run", lambda *a, **k: calls.append(k) or (_ for _ in ()).throw(RuntimeError("db down")))
    rolled = []
    fake = SimpleNamespace(session=SimpleNamespace(rollback=lambda: rolled.append(1)))
    sample, run = SimpleNamespace(sample_id="MS-2026-TEST4"), SimpleNamespace(run_id="RUN-relay000004")
    Orchestrator._relay_to_monitor(fake, SimpleNamespace(monitor_relay={"events": []}, simulated=True), sample, run)
    assert calls == []                                    # a projection executed nothing
    Orchestrator._relay_to_monitor(fake, SimpleNamespace(monitor_relay={"events": []}, simulated=False), sample, run)
    assert calls and rolled == [1]                        # failure only rolls back and logs


@pytest.mark.parametrize("new,alerts", [
    (("h1", "sc.exe start sppsvc"), 0),     # Windows updated its own task: routine
    (("h2", "evil.exe"), 1)])               # the task now runs something else
def test_routine_task_updates_raise_no_location_alert(factory, new, alerts):
    from tests.test_guest_fim import TestScheduledTasks

    files = g.lab_files()
    first = _before(files)
    after = g.scan_from_files(files, mtime=START - 105, scanned_at=START + 60)
    path = TestScheduledTasks.PATH
    for scan, task, sha, when in ((first, ("h1", "sc.exe start sppsvc"), "aa", START - 105),
                                  (after, new, "bb", START + 2)):
        scan.files[path] = g.FileRecord(path=path, size=4000, mtime=when, mode=0, uid=0, gid=0,
                                        sha256=sha * 32, entropy=4.0, real_type="data",
                                        header="fffe", head_entropy=4.0)
        scan.tasks[path] = task
    result = g.analyse(first, after, commands=[(START, "S.exe")], sample_started=START)
    with factory() as session:
        relay.relay_vm_run(session, g.monitor_relay(first, result), sample_id="MS-2026-TEST5",
                           run_id="RUN-relay000005")
        fim_alerts = session.execute(select(MonitorAlert).where(MonitorAlert.engine == "fim")).scalars().all()
        assert len(fim_alerts) == alerts
        assert session.execute(select(MonitorEvent).where(MonitorEvent.path == path)).scalar_one()


def test_vm_only_hides_host_sensors_without_deleting_them(factory, monkeypatch):
    """MALSIGHT_MONITOR_VM_ONLY: the Monitor shows only the analysis VM; a host
    sensor's rows stay in the database and come back when the setting is off."""
    from malsight.config import settings

    before, result = _run()
    with factory() as session:
        relay.relay_vm_run(session, g.monitor_relay(before, result, VSS), sample_id="MS-2026-TEST6",
                           run_id="RUN-relay000006")
        service = service_module.get_service()
        service.register(session, {"sensor_id": "host-1", "hostname": "host", "baseline_digest": "ab" * 32,
                                   "baseline_files": 10, "decoys": 2})
        host = session.execute(select(MonitorSensor).where(MonitorSensor.sensor_id == "host-1")).scalar_one()
        session.add(MonitorEvent(sensor_pk=host.id, event_time=service_module._now(), category="file",
                                 action="modified", path="/lab/a.txt"))
        service._new_alert(session, host, engine="fim", severity_="medium", score=0.5, title="host alert",
                           summary="", attack=[], signals={}, incident={})
        session.commit()

        everything = service_module.overview(session)
        all_events = everything["events_total"]
        assert {s.sensor_id for s in everything["sensors"]} == {"win10-sandbox", "host-1"}

        monkeypatch.setattr(settings, "MONITOR_VM_ONLY", True)
        vm = service_module.overview(session)
        assert [s.sensor_id for s in vm["sensors"]] == ["win10-sandbox"]
        assert vm["events_total"] == all_events - 1
        assert all(a.sensor.sensor_id == "win10-sandbox" for a in service_module.list_alerts(session))
        assert all(e.sensor_pk != host.id for e in service_module.recent_events(session, limit=1000))
        assert session.execute(select(MonitorSensor).where(MonitorSensor.sensor_id == "host-1")).scalar_one()
