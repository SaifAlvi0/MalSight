"""Alert export for Wazuh: one JSON line per event, ranked by rules whose
fields really exist in what MalSight writes."""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from malsight.config import settings
from malsight.db.models import AnalysisRun
from malsight.integrations import wazuh
from tests.test_library_pages import factory  # noqa: F401 - fixture

RULES = Path(__file__).resolve().parent.parent / "integrations" / "wazuh" / "malsight_rules.xml"


@pytest.fixture()
def log(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "WAZUH_LOG", str(tmp_path / "logs" / "wazuh.json"))
    monkeypatch.setattr(settings, "WAZUH_EXPORT", True)
    return tmp_path / "logs" / "wazuh.json"


def _lines(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def _level(event: dict) -> tuple[int, str]:
    """Apply the rule file the way Wazuh does: from the root rule down into
    the deepest child whose field conditions all match."""
    def field(name):
        value = event
        for part in name.split("."):
            value = value.get(part, "") if isinstance(value, dict) else ""
        return str(value)

    rules = ET.fromstring(RULES.read_text()).findall("rule")

    def hits(rule):
        return all(re.search(f.text, field(f.get("name"))) for f in rule.findall("field"))

    current = next(r for r in rules if r.get("id") == "100500")
    assert hits(current)
    while True:
        children = [r for r in rules if r.findtext("if_sid") == current.get("id") and hits(r)]
        if not children:
            return int(current.get("level")), current.get("id")
        current = max(children, key=lambda r: int(r.get("level")))


def test_a_finished_run_is_exported_as_verdict_and_detection(factory, log):  # noqa: F811
    with factory() as session:
        wazuh.export_run(session, "RUN-000000000000")
    verdict, detection = _lines(log)
    assert verdict["integration"] == "malsight" and verdict["malsight"]["verdict"] == "malicious"
    assert verdict["malsight"]["techniques"] == ["T1486"]
    assert detection["malsight"]["findings"] == "Ransomware behaviour"
    assert detection["malsight"]["files_lost_before_alert"] == 4
    assert _level(verdict) == (12, "100503") and _level(detection) == (14, "100513")


def test_nothing_is_written_when_switched_off(factory, log, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "WAZUH_EXPORT", False)
    with factory() as session:
        wazuh.export_run(session, "RUN-000000000000")
    assert not log.exists()


def test_a_failing_export_never_reaches_the_analysis(factory, monkeypatch, tmp_path):  # noqa: F811
    blocker = tmp_path / "file"
    blocker.write_text("not a folder")
    monkeypatch.setattr(settings, "WAZUH_EXPORT", True)
    monkeypatch.setattr(settings, "WAZUH_LOG", str(blocker / "wazuh.json"))
    with factory() as session:
        wazuh.export_run(session, "RUN-000000000000")


def test_hostile_file_names_stay_on_one_line(factory, log):  # noqa: F811
    with factory() as session:
        run = session.query(AnalysisRun).filter_by(run_id="RUN-000000000000").one()
        run.sample.safe_filename = 'x"}\n{"integration":"fake"}\u2028.exe'
        wazuh.write([wazuh.verdict_event(run, run.sample)])
    (event,) = _lines(log)
    assert event["integration"] == "malsight"


def test_monitor_alerts_wait_for_the_commit(log):
    from types import SimpleNamespace

    alert = SimpleNamespace(detected_at=None, alert_id="AL-1", engine="ransomware", severity="critical",
                            title="Ransomware behaviour", summary="s", attack=[{"technique_id": "T1486"}])
    session = SimpleNamespace(info={})
    wazuh.queue_alert(session, alert, SimpleNamespace(hostname="pc-1", sensor_id="s"))
    assert not log.exists()
    wazuh.flush_alerts(session)
    (event,) = _lines(log)
    assert _level(event) == (14, "100522") and event["malsight"]["host"] == "pc-1"


def test_the_log_starts_again_when_it_is_full(log, monkeypatch):
    monkeypatch.setattr(wazuh, "MAX_LOG_BYTES", 400)
    for i in range(10):
        wazuh.write([wazuh._event("verdict", None, file="f{0}".format(i))])
    assert log.stat().st_size <= 400 and log.with_suffix(".json.1").exists()


def test_every_rule_field_is_one_malsight_writes():
    fields = {f.get("name") for r in ET.fromstring(RULES.read_text()).findall("rule") for f in r.findall("field")}
    text = RULES.read_text()
    used = fields | set(re.findall(r"\$\(([\w.]+)\)", text))
    known = {"integration"} | {"malsight." + n for n in (
        "kind", "verdict", "severity", "findings", "file", "threat_score", "host", "title")}
    assert used <= known
    ids = re.findall(r'<rule id="(\d+)"', text)
    assert len(ids) == len(set(ids)) and all(100500 <= int(i) <= 100529 for i in ids)
