"""The Behaviour tab shows the risk score, rules and process tree, all taken
from the stored result (no fixed or example values in the template)."""
from __future__ import annotations

import json

import pytest

from malsight.db import repository as repo
from malsight.dynamic import guest_fim as g
from tests.test_behaviour import Run, attack
from tests.test_web_pages import client, session_factory  # noqa: F401 - fixtures


def _page(client, session_factory, artifacts) -> str:  # noqa: F811
    with session_factory() as session:
        run = repo.get_sample(session, "MS-2026-AAAAA").runs[0]
        repo.create_dynamic_run(session, run, backend="vmware", simulated=False, status="completed",
                                approved_by="test", vm_name="vm", snapshot="clean", reverted=True,
                                artifacts=json.loads(json.dumps(artifacts)))
        session.commit()
        run_id = run.run_id
    response = client.get("/run/" + run_id)
    assert response.status_code == 200
    return response.text


def test_attack_is_shown_with_its_evidence(client, session_factory):  # noqa: F811
    result = attack("B").result()
    html = _page(client, session_factory, {"behaviour": result, "guest_defender": "off"})
    for text in ("Ransomware risk score", "moves, encrypts, moves back", "RDX-001", "RDX-003",
                 "Canary file tampered", "SAMPLE.exe", "RDX-014 could not be evaluated",
                 "Defender in the VM: off"):
        assert text in html, text
    assert "{0}<small> / 100".format(result["score"]) in html
    assert html.count("<rect") >= 2
    for row in result["breakdown"]:
        assert row["label"].replace("+", "&#43;") in html or row["label"] in html


@pytest.mark.parametrize("drop_end", [False, True])
def test_quiet_and_interrupted_runs_say_so(client, session_factory, drop_end):  # noqa: F811
    result = Run(g.lab_files()).result(end=not drop_end)
    html = _page(client, session_factory, {"behaviour": result})
    assert result["verdict"] in html and "Where the score comes from" not in html
    assert ("The collector was interrupted" in html) == drop_end
