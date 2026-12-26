"""Behaviour monitoring: the FIM engine, the ransomware engine, the harmless
simulator, the sensor (real inotify watcher) and the server API / pages."""
from __future__ import annotations

import base64
import gzip
import io
import json
import os
import time
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from malsight.config import settings
from malsight.db.base import get_session
from malsight.db.models import Base, MonitorAlert, MonitorEvent
from malsight.monitor import simulator as sim
from malsight.monitor.fim import (
    Baseline,
    BaselineTampered,
    FimEvent,
    attack_for,
    compare,
    derive_key,
    entropy,
    pair_renames,
    real_type,
    snapshot,
)
from malsight.monitor.ransomware import (
    RansomwareDetector,
    encryption_strength,
    entropy_only,
    recovery_inhibition,
)
from malsight.monitor.sensor import LocalSink, Sensor, plant_decoys, sensor_key

KEY = derive_key("unit-test")


def _docx(text: str = "hello") -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", "<w>" + text * 200 + "</w>")
    return buffer.getvalue()


def _pdf() -> bytes:
    return b"%PDF-1.7\n" + b"Quarterly figures and notes for the board. " * 300


# --------------------------------------------------------------------------
# FIM
# --------------------------------------------------------------------------
def test_real_type_comes_from_content_not_extension():
    assert real_type(b"%PDF-1.7") == "pdf"
    assert real_type(_docx()[:16]) == "zip"
    assert real_type(b"MZ\x90\x00") == "pe"
    assert real_type(b"\x7fELF\x02") == "elf"
    assert real_type(os.urandom(16) .replace(b"%", b"x").replace(b"P", b"x")) in ("data", "text")
    assert real_type(b"") == "empty"


def test_entropy_separates_text_from_random():
    assert entropy(b"aaaa" * 1000) == 0.0
    assert entropy(b"plain english text " * 100) < 5.0
    assert entropy(os.urandom(64 * 1024)) > 7.9


def test_baseline_detects_changes_and_tampering(tmp_path):
    root = tmp_path / "watched"
    root.mkdir()
    (root / "a.pdf").write_bytes(_pdf())
    (root / "b.txt").write_text("notes " * 100)
    baseline = Baseline.build(root, decoys=set(), host="test")
    path = tmp_path / "state" / "baseline.json"
    baseline.save(path, KEY)
    assert oct(path.stat().st_mode & 0o777) == "0o600"

    loaded = Baseline.load(path, KEY)
    assert loaded.digest() == baseline.digest()

    (root / "a.pdf").write_bytes(os.urandom(12000))
    (root / "b.txt").unlink()
    (root / "c.sh").write_text("echo hi\n")
    actions = {Path(e.path).name: e.action for e in loaded.diff()}
    assert actions == {"a.pdf": "modified", "b.txt": "deleted", "c.sh": "created"}

    # Someone hides a change by editing the stored baseline: refused.
    document = json.loads(path.read_text())
    first = next(iter(document["records"]))
    document["records"][first]["sha256"] = "0" * 64
    path.write_text(json.dumps(document))
    with pytest.raises(BaselineTampered):
        Baseline.load(path, KEY)
    # ... and a baseline re-signed with another key is refused too.
    baseline.save(path, KEY)
    with pytest.raises(BaselineTampered):
        Baseline.load(path, derive_key("attacker"))


def test_rename_pairing_keeps_the_original_record(tmp_path):
    (tmp_path / "report.pdf").write_bytes(_pdf())
    before = snapshot(tmp_path, tmp_path / "report.pdf")
    (tmp_path / "report.pdf").rename(tmp_path / "report.pdf.locked")
    (tmp_path / "report.pdf.locked").write_bytes(os.urandom(13000))
    after = snapshot(tmp_path, tmp_path / "report.pdf.locked")
    events = pair_renames([compare(before, None, timestamp=1.0),
                           compare(None, after, timestamp=1.0)])
    assert len(events) == 1 and events[0].action == "renamed"
    assert events[0].before.real_type == "pdf" and events[0].after.real_type == "data"


@pytest.mark.parametrize("path, technique", [
    ("/etc/cron.d/backdoor", "T1053.003"),
    ("/home/u/.ssh/authorized_keys", "T1098.004"),
    ("/etc/systemd/system/evil.service", "T1543.002"),
    ("/etc/hosts", "T1565.001"),
    ("/home/u/.bashrc", "T1546.004"),
    (r"C:/Users/u/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/x.lnk", "T1547.001"),
])
def test_sensitive_locations_map_to_attack(path, technique):
    assert technique in [a["technique_id"] for a in attack_for(path, "created")]


def test_ordinary_documents_map_to_nothing():
    assert attack_for("/home/u/Documents/report.pdf", "modified") == []


# --------------------------------------------------------------------------
# Ransomware engine
# --------------------------------------------------------------------------
def _event(tmp_path, name, before_bytes, after_bytes, *, rename_to=None, ts=0.0):
    path = tmp_path / name
    before = None
    if before_bytes is not None:
        path.write_bytes(before_bytes)
        before = snapshot(tmp_path, path)
    target = tmp_path / (rename_to or name)
    if after_bytes is None:
        path.unlink()
        return compare(before, None, timestamp=ts)
    if rename_to:
        path.unlink(missing_ok=True)
    target.write_bytes(after_bytes)
    after = snapshot(tmp_path, target)
    if rename_to and before is not None:
        return FimEvent("renamed", str(target), ts, before=before, after=after,
                        old_path=str(path), changed=["path", "sha256"])
    return compare(before, after, timestamp=ts)


def test_encryption_strength_rewards_header_loss_not_entropy(tmp_path):
    encrypted = _event(tmp_path, "a.pdf", _pdf(), os.urandom(14000))
    archive = _event(tmp_path, "b.gz", None, gzip.compress(os.urandom(14000)))
    office = _event(tmp_path, "c.docx", _docx("a"), _docx("b"))
    assert encryption_strength(encrypted) == 1.0
    assert encryption_strength(archive) == 0.0
    assert encryption_strength(office) == 0.0
    # The naive baseline cannot tell them apart.
    assert entropy_only(encrypted) and entropy_only(archive)


def test_partial_encryption_is_caught_by_head_entropy(tmp_path):
    original = _pdf() * 3
    partial = os.urandom(4096) + original[4096:]
    event = _event(tmp_path, "big.pdf", original, partial)
    assert encryption_strength(event) == 1.0


def test_detector_alerts_on_encryption_and_reports_metrics(tmp_path):
    detector = RansomwareDetector()
    updates = [detector.observe(_event(tmp_path, "doc{0}.pdf".format(i), _pdf(), os.urandom(12000),
                                       rename_to="doc{0}.pdf.locked".format(i), ts=100 + i * 0.1))
               for i in range(25)]
    alerts = [u for u in updates if u.new_alert]
    assert len(alerts) == 1, "one alert per incident"
    incident = alerts[0].incident
    assert incident.time_to_detect is not None and incident.time_to_detect < 2.0
    assert 1 <= incident.files_lost_before_alert < 10
    assert {"encrypted_content", "extension_cluster"} <= set(alerts[0].signals)


def test_detector_stays_quiet_on_gzip_in_place(tmp_path):
    detector = RansomwareDetector()
    for i in range(30):
        text = ("log line {0} ".format(i) * 2000).encode()
        gone = _event(tmp_path, "app{0}.log".format(i), text, None, ts=10 + i * 0.05)
        new = _event(tmp_path, "app{0}.log.gz".format(i), None, gzip.compress(text), ts=10 + i * 0.05)
        assert not detector.observe(gone).new_alert
        assert not detector.observe(new).new_alert


def test_a_touched_decoy_alerts_on_its_own(tmp_path):
    detector = RansomwareDetector()
    (tmp_path / "!0000_Finance.xlsx").write_bytes(_docx())
    before = snapshot(tmp_path, tmp_path / "!0000_Finance.xlsx", decoy=True)
    (tmp_path / "!0000_Finance.xlsx").write_bytes(os.urandom(9000))
    after = snapshot(tmp_path, tmp_path / "!0000_Finance.xlsx", decoy=True)
    update = detector.observe(compare(before, after, timestamp=5.0))
    assert update.new_alert and "decoy_touched" in update.signals


@pytest.mark.parametrize("command", [
    "vssadmin.exe Delete Shadows /All /Quiet",
    "wmic shadowcopy delete",
    "bcdedit /set {default} recoveryenabled No",
    "wbadmin DELETE CATALOG -quiet",
    "powershell Get-WmiObject Win32_ShadowCopy | ForEach-Object { $_.Delete() }",
])
def test_recovery_inhibition_commands(command):
    assert recovery_inhibition(command)


def test_ordinary_admin_commands_are_not_recovery_inhibition():
    for command in ("vssadmin list shadows", "wbadmin start backup", "bcdedit /enum"):
        assert not recovery_inhibition(command)


# --------------------------------------------------------------------------
# Simulator
# --------------------------------------------------------------------------
def test_simulator_refuses_folders_that_are_not_a_lab(tmp_path):
    (tmp_path / "precious.docx").write_bytes(_docx())
    with pytest.raises(sim.LabError):
        sim.ransim(tmp_path, log=lambda m: None)
    with pytest.raises(sim.LabError):
        sim.create_lab(tmp_path)          # not empty, not a lab
    with pytest.raises(sim.LabError):
        sim.benign(tmp_path, "gzip", log=lambda m: None)


def test_ransim_is_fully_reversible(tmp_path):
    lab = tmp_path / "lab"
    sim.create_lab(lab, files=20)
    original = {p: p.read_bytes() for p in sim.lab_files(lab)}
    for mode in ("full", "partial"):
        result = sim.ransim(lab, rate=0, mode=mode, inhibit=True, payload=True, log=lambda m: None)
        assert result["encrypted"] == 20
        assert not any(p.exists() for p in original)
        sim.restore(lab, log=lambda m: None)
        assert {p: p.read_bytes() for p in sim.lab_files(lab)} == original


# --------------------------------------------------------------------------
# Sensor with the real watcher
# --------------------------------------------------------------------------
def test_sensor_detects_simulated_ransomware_live(tmp_path):
    lab = tmp_path / "lab"
    sim.create_lab(lab, files=40)
    sink = LocalSink()
    sensor = Sensor([lab], sink, key=sensor_key("t"), state_dir=tmp_path / "state",
                    rescan_seconds=3600, log=lambda m: None)
    sensor.prepare()
    sensor.start()
    try:
        time.sleep(0.3)
        sim.ransim(lab, rate=50, skip_decoys=True, log=lambda m: None)
        sensor.drain(10)
    finally:
        sensor.stop()
    assert sink.alerts, "simulated ransomware must raise an alert"
    _, update = sink.alerts[0]
    assert update.incident.files_lost_before_alert < 20


def test_sensor_hands_off_dropped_programs_and_flags_scripts(tmp_path):
    lab = tmp_path / "lab"
    sim.create_lab(lab, files=10)
    sink = LocalSink()
    sensor = Sensor([lab], sink, key=sensor_key("t"), state_dir=tmp_path / "state",
                    rescan_seconds=3600, log=lambda m: None)
    sensor.prepare()
    sensor.start()
    try:
        time.sleep(0.3)
        (lab / "Documents" / "tool.exe").write_bytes(b"MZ" + b"\x00" * 2000)
        (lab / "Documents" / "clean.bat").write_text(sim.INHIBIT_SCRIPT)
        sensor.drain(5)
        time.sleep(0.5)
    finally:
        sensor.stop()
    assert {Path(p).name for p, _ in sink.handoffs} == {"tool.exe", "clean.bat"}
    commands = [e for e in sink.events if e.get("kind") == "command"]
    assert commands and "vssadmin" in commands[0]["command"]


def test_sensor_refuses_a_tampered_baseline(tmp_path):
    root = tmp_path / "w"
    root.mkdir()
    (root / "f.txt").write_text("x" * 100)
    sensor = Sensor([root], LocalSink(), key=sensor_key("t"), state_dir=tmp_path / "s",
                    log=lambda m: None)
    sensor.prepare()
    baseline_file = next((tmp_path / "s").glob("baseline-*.json"))
    baseline_file.write_text(baseline_file.read_text().replace('"size": 100', '"size": 101'))
    again = Sensor([root], LocalSink(), key=sensor_key("t"), state_dir=tmp_path / "s",
                   log=lambda m: None)
    with pytest.raises(BaselineTampered):
        again.prepare()


def test_decoys_are_planted_once(tmp_path):
    (tmp_path / "Docs").mkdir()
    first = plant_decoys(tmp_path)
    assert len(first) == 4 and all((tmp_path / p).is_file() for p in first)
    stamp = {p: (tmp_path / p).stat().st_mtime_ns for p in first}
    assert plant_decoys(tmp_path) == first
    assert {p: (tmp_path / p).stat().st_mtime_ns for p in first} == stamp


# --------------------------------------------------------------------------
# Server API and pages
# --------------------------------------------------------------------------
@pytest.fixture()
def monitor_client(monkeypatch):
    from malsight.monitor import service as service_module
    from malsight.web import app as app_module
    from malsight.web import monitor_routes

    engine = create_engine("sqlite://", poolclass=StaticPool,
                           connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(monitor_routes, "SessionLocal", factory)
    monkeypatch.setattr(settings, "SENSOR_TOKEN", "test-token")
    monkeypatch.setattr(service_module, "_service", None)
    app = app_module.create_app()

    def _session():
        with factory() as session:
            yield session

    app.dependency_overrides[get_session] = _session
    return TestClient(app), factory


HEADERS = {"X-MalSight-Sensor-Token": "test-token"}


def _register(client, digest="a" * 64, **extra):
    return client.post("/api/monitor/register", headers=HEADERS, json={
        "sensor_id": "lab-01", "hostname": "lab", "platform": "Linux", "roots": ["/lab"],
        "baseline_digest": digest, "baseline_files": 10, "decoys": 2, **extra})


def test_sensor_api_requires_the_token(monitor_client, monkeypatch):
    client, _ = monitor_client
    assert client.post("/api/monitor/register", json={"sensor_id": "x"}).status_code == 401
    assert client.post("/api/monitor/register", json={"sensor_id": "x"},
                       headers={"X-MalSight-Sensor-Token": "wrong"}).status_code == 401
    monkeypatch.setattr(settings, "SENSOR_TOKEN", "")
    assert client.post("/api/monitor/register", headers=HEADERS,
                       json={"sensor_id": "x"}).status_code == 503


def test_events_raise_a_ransomware_alert_with_evidence(monitor_client, tmp_path):
    client, factory = monitor_client
    assert _register(client).status_code == 200
    events = []
    for i in range(25):
        event = _event(tmp_path, "d{0}.pdf".format(i), _pdf(), os.urandom(12000),
                       rename_to="d{0}.pdf.locked".format(i), ts=time.time() + i * 0.05)
        events.append({"kind": "file", "fim": event.to_dict()})
    events.append({"kind": "command", "command": "vssadmin delete shadows /all /quiet",
                   "timestamp": time.time() + 2, "source": "script:x.bat"})
    reply = client.post("/api/monitor/events", headers=HEADERS,
                        json={"sensor_id": "lab-01", "events": events})
    assert reply.status_code == 200, reply.text
    assert len(reply.json()["alerts"]) == 1
    with factory() as session:
        alert = session.query(MonitorAlert).one()
        assert alert.engine == "ransomware" and alert.score >= 0.6
        techniques = {a["technique_id"] for a in alert.attack}
        assert {"T1486", "T1490"} <= techniques
        assert alert.incident["files_lost_before_alert"] >= 1
        assert session.query(MonitorEvent).filter(MonitorEvent.alert_pk == alert.id).count() >= 20
        alert_id = alert.alert_id
    page = client.get("/alert/" + alert_id, headers={"accept": "text/html"})
    assert page.status_code == 200 and "Files lost before the alert" in page.text
    assert client.get("/monitor", headers={"accept": "text/html"}).status_code == 200
    assert client.get("/api/alert/" + alert_id).json()["events"]
    moved = client.post("/alert/{0}/status".format(alert_id), data={"status": "contained"},
                        follow_redirects=False)
    assert moved.status_code == 303
    assert client.get("/api/monitor/alerts?status=contained").json()[0]["alert_id"] == alert_id


def test_a_replaced_baseline_raises_a_tamper_alert(monitor_client):
    client, _ = monitor_client
    _register(client, digest="a" * 64)
    assert _register(client, digest="a" * 64).json()["alert_id"] is None
    tampered = _register(client, digest="b" * 64).json()
    assert tampered["alert_id"]
    approved = _register(client, digest="c" * 64, rebaseline=True).json()
    assert approved["alert_id"] is None
    alerts = client.get("/api/monitor/alerts").json()
    assert [a["engine"] for a in alerts] == ["baseline"]
    assert alerts[0]["attack"][0]["technique_id"] == "T1562.001"


def test_persistence_locations_raise_fim_alerts(monitor_client, tmp_path):
    client, _ = monitor_client
    _register(client)
    cron = tmp_path / "etc" / "cron.d"
    cron.mkdir(parents=True)
    (cron / "job").write_text("* * * * * root /tmp/x\n")
    event = compare(None, snapshot(tmp_path, cron / "job"), timestamp=time.time())
    event.path = "/etc/cron.d/job"
    event.attack = attack_for(event.path, event.action)
    reply = client.post("/api/monitor/events", headers=HEADERS,
                        json={"sensor_id": "lab-01", "events": [{"kind": "file", "fim": event.to_dict()}]})
    assert reply.json()["alerts"]
    assert client.get("/api/monitor/alerts").json()[0]["attack"][0]["technique_id"] == "T1053.003"


def test_handoff_seals_the_file_and_queues_the_agent(monitor_client, monkeypatch):
    client, _ = monitor_client
    submitted = []

    class _Runner:
        def submit(self, sample_id, run_id):
            submitted.append((sample_id, run_id))

    monkeypatch.setattr("malsight.agent.runner.get_runner", lambda: _Runner())
    _register(client)
    data = (Path(__file__).resolve().parents[1] / "samples" / "ransomware_sim.exe").read_bytes()
    reply = client.post("/api/monitor/handoff", headers=HEADERS, json={
        "sensor_id": "lab-01", "path": "/lab/Documents/svc_update.exe",
        "filename": "svc_update.exe", "content_b64": base64.b64encode(data).decode()})
    assert reply.status_code == 200, reply.text
    body = reply.json()
    assert body["run_id"] and body["alert_id"] and submitted == [(body["sample_id"], body["run_id"])]
    alert = client.get("/api/alert/" + body["alert_id"]).json()
    assert alert["handoffs"][0]["run_id"] == body["run_id"]
    assert alert["attack"][0]["technique_id"] == "T1105"


def test_monitor_page_renders_empty_and_in_navigation(monitor_client):
    client, _ = monitor_client
    html = client.get("/monitor", headers={"accept": "text/html"}).text
    assert "No alerts" in html and ">Detections</span></a>" in html
    assert client.get("/alert/AL-2026-ZZZZZ", headers={"accept": "text/html"}).status_code == 404


def test_a_dropper_seen_before_the_encryption_joins_the_ransomware_alert(
        monitor_client, monkeypatch, tmp_path):
    client, _ = monitor_client

    class _Runner:
        def submit(self, sample_id, run_id):
            pass

    monkeypatch.setattr("malsight.agent.runner.get_runner", lambda: _Runner())
    _register(client)
    data = (Path(__file__).resolve().parents[1] / "samples" / "ransomware_sim.exe").read_bytes()
    drop = client.post("/api/monitor/handoff", headers=HEADERS, json={
        "sensor_id": "lab-01", "path": "/lab/svc_update.exe", "filename": "svc_update.exe",
        "content_b64": base64.b64encode(data).decode()}).json()
    events = [{"kind": "file", "fim": _event(
        tmp_path, "d{0}.pdf".format(i), _pdf(), os.urandom(12000),
        rename_to="d{0}.pdf.locked".format(i), ts=time.time() + i * 0.05).to_dict()}
        for i in range(25)]
    client.post("/api/monitor/events", headers=HEADERS, json={"sensor_id": "lab-01", "events": events})
    alerts = {a["engine"]: a for a in client.get("/api/monitor/alerts").json()}
    ransomware = alerts["ransomware"]
    assert [h["run_id"] for h in ransomware["handoffs"]] == [drop["run_id"]]
    assert "T1105" in [t["technique_id"] for t in ransomware["attack"]]
    assert alerts["fim"]["status"] == "closed"


def test_a_file_dropped_during_the_incident_joins_the_ransomware_alert(
        monitor_client, monkeypatch, tmp_path):
    client, _ = monitor_client

    class _Runner:
        def submit(self, sample_id, run_id):
            pass

    monkeypatch.setattr("malsight.agent.runner.get_runner", lambda: _Runner())
    _register(client)
    events = [{"kind": "file", "fim": _event(
        tmp_path, "d{0}.pdf".format(i), _pdf(), os.urandom(12000),
        rename_to="d{0}.pdf.locked".format(i), ts=time.time() + i * 0.05).to_dict()}
        for i in range(25)]
    client.post("/api/monitor/events", headers=HEADERS, json={"sensor_id": "lab-01", "events": events})
    client.post("/api/monitor/events", headers=HEADERS, json={"sensor_id": "lab-01", "events": [
        {"kind": "command", "command": "vssadmin delete shadows /all", "timestamp": time.time() + 2,
         "source": "script:c.bat"}]})
    reply = client.post("/api/monitor/handoff", headers=HEADERS, json={
        "sensor_id": "lab-01", "path": "/lab/c.bat", "filename": "c.bat",
        "content_b64": base64.b64encode(sim.INHIBIT_SCRIPT.encode() * 4).decode()})
    assert reply.status_code == 200, reply.text
    reply = reply.json()
    alerts = client.get("/api/monitor/alerts").json()
    assert [a["engine"] for a in alerts] == ["ransomware"]
    assert alerts[0]["alert_id"] == reply["alert_id"]


def test_an_idle_sensor_keeps_checking_in(tmp_path):
    lab = tmp_path / "lab"
    sim.create_lab(lab, files=5)
    sink = LocalSink()
    sensor = Sensor([lab], sink, key=sensor_key("t"), state_dir=tmp_path / "state",
                    rescan_seconds=3600, heartbeat_seconds=0.1, log=lambda m: None)
    sensor.prepare()
    sensor.start()
    try:
        time.sleep(0.6)
    finally:
        sensor.stop()
    assert not sink.events and not sink.alerts, "a heartbeat carries no events"
    assert sink.info, "the sensor registered"


def test_a_heartbeat_brings_an_offline_sensor_back_online(monitor_client):
    import datetime as dt

    from sqlalchemy import select

    from malsight.db.models import MonitorSensor
    from malsight.monitor import service as service_module

    client, factory = monitor_client
    assert _register(client).status_code == 200
    with factory() as session:          # three minutes of silence
        sensor = session.execute(select(MonitorSensor)).scalar_one()
        sensor.last_seen = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=3)
        session.commit()
        assert service_module.overview(session)["sensors"][0].status == "offline"
        session.commit()
    beat = client.post("/api/monitor/events", headers=HEADERS,
                       json={"sensor_id": "lab-01", "events": []})
    assert beat.status_code == 200
    with factory() as session:
        assert service_module.overview(session)["sensors"][0].status == "online"
