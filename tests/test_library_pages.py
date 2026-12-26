"""Detections, Reports, Rules, ML model pages and the exports: every row comes
from stored records, and exported indicators are safe to open and import."""
from __future__ import annotations

import csv
import io

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from malsight.db.base import get_session
from malsight.db.models import (AnalysisRun, AttackMapping, Base, DynamicEvent, DynamicRun, Ioc, Report, Sample)
from malsight.web import library
from malsight.web.app import create_app


@pytest.fixture()
def factory():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    make = sessionmaker(bind=engine, expire_on_commit=False)
    with make() as s:
        sample = Sample(sample_id="MS-2026-AAAAA", original_filename="locker.exe", safe_filename="locker.exe",
                        extension=".exe", size=10, md5="0" * 32, sha1="0" * 40, sha256="0" * 64,
                        vault_path="v", defang_method="aes")
        s.add(sample)
        s.flush()
        runs = [AnalysisRun(run_id="RUN-00000000000" + str(i), sample_pk=sample.id, status="completed",
                            verdict="malicious", threat_score=80) for i in range(2)]
        s.add_all(runs)
        s.flush()
        real = DynamicRun(run_pk=runs[0].id, backend="vmware", simulated=False)
        projected = DynamicRun(run_pk=runs[1].id, backend="projection", simulated=True)
        s.add_all([real, projected])
        s.flush()
        for dynamic in (real, projected):
            s.add_all([
                DynamicEvent(dynamic_run_pk=dynamic.id, source="fim", operation="RansomwareBehaviour",
                             target="x", severity="critical",
                             detail={"attack_technique": "T1486", "time_to_detect_s": 5.1,
                                     "files_lost_before_alert": 4}),
                DynamicEvent(dynamic_run_pk=dynamic.id, source="behaviour", operation="RuleAlert",
                             event_code="RDX-004", target="RDX-004 Shadow copy deletion",
                             detail={"attack_technique": "T1490", "rule_severity": "high"}),
                DynamicEvent(dynamic_run_pk=dynamic.id, source="sysmon", operation="ProcessCreate", target="a")])
        for kind, value, context in (
                ("domain", "evil-panel.cc", "Domain recovered from strings"),
                ("domain", "panicking.rs", "Domain recovered from strings"),
                ("url", "http://evil-panel.cc/a'b", "URL recovered from strings"),
                ("mutex", '=HYPERLINK("http://x")', "")):
            s.add(Ioc(run_pk=runs[0].id, sample_pk=sample.id, ioc_type=kind, value=value,
                      defanged_value=value.replace(".", "[.]"), context=context, confidence=0.6))
        s.add(AttackMapping(run_pk=runs[0].id, tactic_id="TA0040", tactic_name="Impact", technique_id="T1486",
                            technique_name="Data Encrypted for Impact"))
        s.add(Report(report_id="RPT-2026-AAAAA", run_pk=runs[0].id, sample_pk=sample.id, fmt="pdf", path="p",
                     size=2048, sha256="a" * 64))
        s.commit()
    return make


@pytest.fixture()
def client(factory):
    app = create_app()

    def session():
        with factory() as s:
            yield s
    app.dependency_overrides[get_session] = session
    with TestClient(app) as c:
        yield c


def test_a_detection_is_one_row_per_real_vm_run(factory):
    with factory() as s:
        (row,) = library.detections(s)              # the projection never ran, so it detected nothing
    assert row["run_id"] == "RUN-000000000000" and row["severity"] == "critical"
    assert row["findings"] == ["Ransomware behaviour"] and [r["id"] for r in row["rules"]] == ["RDX-004"]
    assert (row["time_to_detect"], row["files_lost"]) == (5.1, 4)
    assert row["techniques"] == ["T1486", "T1490"]


@pytest.mark.parametrize("path, expected", [
    ("/detections", "Ransomware behaviour"), ("/reports", "RPT-2026-AAAAA"), ("/rules", "RDX-015"),
    ("/model", "Machine-learning model"), ("/intel", "evil-panel"), ("/intel?view=attack", "T1486")])
def test_pages_show_stored_data(client, path, expected):
    reply = client.get(path, headers={"accept": "text/html"})
    assert reply.status_code == 200 and expected in reply.text


def test_monitor_left_the_menu_but_still_answers(client):
    page = client.get("/detections").text
    assert 'href="/monitor"' not in page and 'href="/detections" class="active"' in page
    assert client.get("/monitor").status_code == 200


def test_source_file_names_are_hidden_everywhere(client):
    assert "panicking" not in client.get("/intel").text
    assert "panicking" not in client.get("/intel/export/json").text


def test_csv_export_cannot_run_a_formula(client):
    rows = list(csv.reader(io.StringIO(client.get("/intel/export/csv").text)))
    assert ["mutex", "'=HYPERLINK(\"http://x\")"] in [r[:2] for r in rows]
    assert not any(cell[:1] in "=+-@" for row in rows for cell in row if cell)


def test_stix_export_is_a_stable_valid_bundle(client):
    first, second = client.get("/intel/export/stix").json(), client.get("/intel/export/stix").json()
    assert first == second and first["type"] == "bundle"
    patterns = {o["pattern"] for o in first["objects"] if o["type"] == "indicator"}
    assert "[domain-name:value = 'evil-panel.cc']" in patterns
    assert "[url:value = 'http://evil-panel.cc/a\\'b']" in patterns
    ids = [o["id"] for o in first["objects"]]
    assert len(ids) == len(set(ids))


def test_navigator_layer_counts_samples(client):
    layer = client.get("/intel/export/navigator").json()
    assert layer["domain"] == "enterprise-attack"
    assert layer["techniques"] == [{"techniqueID": "T1486", "score": 1, "comment": "1 sample(s)"}]
    assert client.get("/intel/export/xml").status_code == 404


def test_each_model_figure_carries_its_threshold():
    points = library.operating_points({
        "true_neg": 74092, "false_pos": 1262, "false_neg": 2666, "true_pos": 72336,
        "threshold_1pct": 0.8616, "recall_at_1pct": 0.9442, "real_false_alarms_1pct": 0.0084})
    textbook, used = points
    assert textbook["threshold"] == 0.5 and round(textbook["accuracy"], 4) == 0.9739
    assert used["used"] and round(used["accuracy"], 4) == 0.9679
    assert round(used["precision"][0.01], 2) == 0.53
