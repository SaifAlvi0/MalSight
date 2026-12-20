"""Classification engine: category and family decided separately, from evidence.

Unit tests build evidence in the same shape the tools produce (capa
namespaces, YARA rule names, evidence keys, ATT&CK ids); the end-to-end test
runs the real orchestrator on an inert script and checks that the result
reaches the database, the agent trace and the report. No malware is used.
"""
from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from malsight.intel.classifier import (BANDS, classify, decide_family, family_candidates,
                                       load_rules)


# ---------------------------------------------------------------- helpers
def capa(name, namespace, attack=None, weight=1.5):
    return {"key": "capa." + name, "value": name, "category": "capability", "source_tool": "capa",
            "source_component": "static", "direction": "supporting", "weight": weight,
            "attack_technique": attack, "context": {"namespace": namespace}}


def yara(rule, *, community=True, description="", attack=None, weight=1.8, family=None):
    return {"key": "yara." + rule, "value": rule, "category": "signature", "source_tool": "yara",
            "source_component": "static", "direction": "supporting", "weight": weight,
            "attack_technique": attack, "description": description,
            "context": {"rule": rule, "family": family, "tags": [],
                        "namespace": "community_yara-forge-core" if community else "malsight_builtin"}}


def item(key, *, tool="lief", category="import", component="static", attack=None,
         weight=1.0, direction="supporting", value=""):
    return {"key": key, "value": value, "category": category, "source_tool": tool,
            "source_component": component, "direction": direction, "weight": weight,
            "attack_technique": attack, "context": {}}


ENCRYPT = capa("encrypt data using AES", "impact/encrypt", "T1486")
SHADOWS = capa("delete volume shadow copies", "impact/inhibit-system-recovery", "T1490", 3.0)
SHADOWS_YARA = yara("MalSight_Ransomware_ShadowDeletion", community=False, attack="T1490", weight=4.0)
NOTE = yara("MalSight_Ransomware_Note", community=False, attack="T1486", weight=3.8)
CREDS = capa("steal browser credentials", "collection/credential-access", "T1555")
BROWSER = capa("access browser cookies", "collection/browser", "T1539")
EXFIL = capa("send file to server", "communication/c2/file-transfer", "T1041")
C2 = capa("receive commands from C2", "communication/c2", "T1071")
SCREEN = capa("capture screenshot", "collection/screenshot", "T1113")
KEYLOG = capa("log keystrokes via polling", "collection/keylog", "T1056.001")
SHELL = capa("create reverse shell", "execution/shell", "T1059")
PERSIST = capa("persist via Run registry key", "persistence/registry/run", "T1547.001")
DOWNLOAD = capa("download URL to file", "communication/http/client/download", "T1105")
HTTP = capa("send HTTP request", "communication/http/client")
INJECT = capa("inject APC", "host-interaction/process/inject", "T1055.004")
SHELLCODE = capa("execute shellcode via indirect call", "load-code/shellcode")
EMBEDDED = capa("contain an embedded PE file", "defense-evasion/embedded-payload")
LSASS = yara("MalSight_LSASSAccess", community=False, attack="T1003.001", weight=2.5)
ANTIVM = capa("check for VMware", "anti-analysis/anti-vm/vm-detection", "T1497.001")
RUNTIME = capa("link function at runtime", "linking/runtime-linking")


def result(evidence, verdict="malicious", **kw):
    return classify(evidence, verdict=verdict, **kw)


# ---------------------------------------------------------------- rule files
def test_rule_files_load_and_validate():
    rs = load_rules()
    ids = [r["id"] for r in rs.rules]
    assert len(ids) == len(set(ids)) and all(i.startswith("MS-CLS-") for i in ids)
    assert {"ransomware", "information_stealer", "rat", "banking_trojan", "downloader",
            "dropper", "loader", "backdoor", "keylogger", "spyware", "botnet", "cryptominer",
            "worm", "rootkit", "wiper", "trojan", "file_infector", "exploit", "other",
            "unknown", "credential_stealer"} <= set(rs.categories)
    covered = {r["category"] for r in rs.rules}
    assert set(rs.categories) - covered == {"unknown"}       # unknown is the engine's answer


# ---------------------------------------------------------------- categories
def test_ransomware_from_independent_capabilities_family_unknown():
    r = result([ENCRYPT, SHADOWS, NOTE])
    assert r.category_id == "ransomware" and r.family == "Unknown" and r.family_id is None
    assert r.category_confidence == "high"          # 3 indicators, 2 layers
    assert {"T1486", "T1490"} <= set(r.attack)
    assert "MS-CLS-RAN-001" in [m["id"] for m in r.to_dict()["matched_rules"]]


def test_information_stealer_without_a_family():
    r = result([CREDS, BROWSER, EXFIL])
    assert r.category_id == "information_stealer" and r.family == "Unknown"
    assert r.family_confidence == "insufficient_evidence"


def test_rat_needs_c2_and_surveillance():
    assert result([C2, SCREEN, KEYLOG, PERSIST]).category_id == "rat"
    # Surveillance with no channel back is not a RAT.
    assert result([SCREEN, KEYLOG]).category_id != "rat"


def test_downloader_and_loader():
    assert result([DOWNLOAD, HTTP, SHELL]).category_id == "downloader"
    assert result([INJECT, SHELLCODE, EMBEDDED, ANTIVM]).category_id == "loader"


def test_credential_dumping_is_its_own_category():
    assert result([LSASS]).category_id == "credential_stealer"


def test_a_single_weak_indicator_gives_low_confidence_and_no_family():
    r = result([item("capa.keylog", tool="floss", category="string", attack="T1056.001")])
    assert r.category_id == "keylogger" and r.category_confidence == "low"
    assert r.family_id is None


def test_more_independent_indicators_raise_confidence():
    one = result([ENCRYPT, NOTE])
    more = result([ENCRYPT, NOTE, SHADOWS, PERSIST])
    assert BANDS.index(more.category_confidence) >= BANDS.index(one.category_confidence)
    assert more.category_score > one.category_score


def test_the_same_strings_seen_by_two_tools_count_once():
    once = result([ENCRYPT, SHADOWS])
    twice = result([ENCRYPT, SHADOWS, SHADOWS_YARA])
    assert twice.category_score == pytest.approx(once.category_score + 3.0 * (0.9 - 0.8))


def test_contradicting_evidence_lowers_confidence():
    plain = result([C2, SCREEN, KEYLOG, PERSIST])
    signed = result([C2, SCREEN, KEYLOG, PERSIST,
                     item("lief.authenticode", category="signature_info", value="valid",
                          direction="contradictory", weight=1.5)])
    assert signed.category_score < plain.category_score and signed.contradictory


def test_weak_generic_evidence_is_unknown_malware():
    r = result([ANTIVM, RUNTIME])                 # packed-looking, nothing specific
    assert r.status == "unknown_malware" and r.category == "Unknown malware"
    assert r.family == "Unknown"


def test_no_evidence_at_all_is_unknown_malware_not_a_guess():
    assert result([]).status == "unknown_malware"


def test_a_suspicious_file_with_no_category_is_not_called_malware():
    r = result([ANTIVM], verdict="suspicious")
    assert r.status == "unclassified" and r.display_label is None and r.family == "Unknown"


def test_benign_files_get_no_category_or_family_despite_suspicious_apis():
    r = result([INJECT, SHELLCODE, C2, SCREEN, KEYLOG,
                yara("DITEKSHEN_MALWARE_Win_Asyncrat", description="Detects AsyncRAT")],
               verdict="benign")
    assert r.status == "not_classified" and r.display_label is None
    assert r.family == "Unknown" and r.family_id is None


# ---------------------------------------------------------------- families
def test_one_family_rule_gives_a_moderate_family():
    r = result([yara("DITEKSHEN_MALWARE_Win_Akira", description="Detects Akira Ransomware Windows")])
    assert (r.category_id, r.family, r.family_confidence) == ("ransomware", "Akira", "moderate")
    assert r.display_label == "Akira (Ransomware)"


def test_two_independent_rule_authors_give_a_high_family():
    r = result([yara("DITEKSHEN_MALWARE_Win_Medusalocker", description="Detects MedusaLocker ransomware"),
                yara("MALPEDIA_Win_Medusalocker_Auto", family="Medusalocker"),
                ENCRYPT, SHADOWS])
    assert r.family == "MedusaLocker" and r.family_confidence == "high"
    assert r.category_confidence == "high"


def test_two_rules_from_one_author_are_one_source():
    rs = load_rules()
    cands = family_candidates([yara("SIGNATURE_BASE_Mal_Lockbit4_Packed_Feb24"),
                               yara("SIGNATURE_BASE_Mal_Lockbit4_Rc4_Win_Feb24")], rs)
    assert cands[0].family_id == "lockbit" and len(cands[0].sources) == 1
    assert decide_family(cands)[1] == "moderate"


def test_conflicting_families_with_equal_support_report_unknown():
    r = result([yara("DITEKSHEN_MALWARE_Win_Babuk", description="Detects Babuk ransomware"),
                yara("SEKOIA_Ransomware_Win_Agenda"), ENCRYPT, SHADOWS])
    assert r.category_id == "ransomware"            # the category still stands
    assert r.family == "Unknown" and r.family_confidence == "low"
    assert {c["family"] for c in r.candidates} == {"Babuk", "Qilin"}


def test_hunting_and_generic_rules_never_name_a_family():
    r = result([yara("SECUINFRA_SUSP_DOTNET_PE_List_AV"), yara("SIGNATURE_BASE_HKTL_Lockbit_Tool"),
                ENCRYPT, SHADOWS])
    assert r.family == "Unknown" and not r.candidates


def test_capabilities_alone_never_name_a_family():
    r = result([CREDS, BROWSER, EXFIL, C2, PERSIST, ANTIVM])
    assert r.family == "Unknown" and r.family_id is None and not r.candidates


def test_the_family_signature_sets_the_category_over_a_capability_ranking():
    # Umbral: capability evidence alone ranks RAT first; its own rule says stealer.
    r = result([C2, SCREEN, KEYLOG, PERSIST,
                yara("DITEKSHEN_MALWARE_Win_Umbralstealer", description="Detects Umbral infostealer")])
    assert r.category_id == "information_stealer" and r.family == "Umbral Stealer"
    assert any(s["category"] == "Remote access trojan" for s in r.secondary)


def test_a_threat_intel_label_alone_does_not_establish_a_family(tmp_path):
    rs = load_rules()
    rs = type(rs)(**{**rs.__dict__, "intel": {"ab" * 32: {"family": "Lumma", "source": "test"}}})
    r = classify([CREDS, BROWSER], verdict="malicious", sha256="ab" * 32, rules=rs)
    assert r.family == "Unknown" and r.family_confidence == "low"
    with_rule = classify([CREDS, BROWSER, yara("ELASTIC_MALWARE_Win_Lumma")],
                         verdict="malicious", sha256="ab" * 32, rules=rs)
    assert with_rule.family == "Lumma Stealer" and with_rule.family_confidence == "high"


# ---------------------------------------------------------------- dynamic / ML honesty
def test_projected_behaviour_is_never_counted_as_observed():
    projected = item("dynamic.ransomwarebehaviour", tool="projection", category="behaviour",
                     component="dynamic-simulated", attack="T1486", weight=5.0)
    r = result([projected])
    assert r.status == "unknown_malware" and r.not_counted
    observed = dict(projected, source_component="dynamic", source_tool="fim")
    r = result([observed, SHADOWS])
    assert r.category_id == "ransomware" and r.category_confidence == "high"
    assert any("observed" in s["layer"].lower() for s in r.supporting)


def test_plain_sysmon_events_are_not_ransomware_observations():
    proc = item("dynamic.processcreate", tool="sysmon", category="behaviour",
                component="dynamic", weight=0.6)
    assert result([proc, proc]).category_id != "ransomware"


def test_ml_is_reported_beside_the_classification_not_as_a_category():
    class Prediction:
        model_name, model_source, calibrated_probability, label = (
            "xgboost-ember2024", "ember2024", 0.99, "malicious")
    r = classify([ANTIVM], verdict="malicious", classification=Prediction())
    assert r.ml["applicable"] and r.status == "unknown_malware"
    script = classify([ANTIVM], verdict="malicious", classification=None, file_type="script")
    assert script.ml["applicable"] is False


# ---------------------------------------------------------------- end to end
_spec = importlib.util.spec_from_file_location(
    "script_build", Path(__file__).parent / "script_corpus" / "build.py")
build = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build)


@pytest.fixture(scope="module")
def analysed():
    from malsight.agent.orchestrator import OrchestratorAgent
    from malsight.db import repository as repo
    from malsight.db.models import Base, Sample
    engine = create_engine("sqlite://", poolclass=StaticPool,
                           connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    data = build.files()["s_nested.ps1"]
    with factory() as session:
        sample = Sample(sample_id="MS-2026-CLASS", original_filename="s_nested.ps1",
                        safe_filename="s_nested.ps1", extension=".ps1", size=len(data),
                        md5=hashlib.md5(data).hexdigest(), sha1=hashlib.sha1(data).hexdigest(),
                        sha256=hashlib.sha256(data).hexdigest(),
                        vault_path="vault/MS-2026-CLASS", defang_method="aes")
        session.add(sample)
        session.flush()
        run = repo.create_run(session, sample, pipeline="script")
        session.commit()
        OrchestratorAgent(session).run(sample, run, data)
        run_id = run.run_id
    return factory, run_id


def test_a_real_investigation_saves_the_classification(analysed):
    from malsight.db import repository as repo
    factory, run_id = analysed
    with factory() as session:
        run = repo.get_run(session, run_id)
        saved = repo.get_malware_classification(session, run)
        assert saved and saved["engine_version"] and saved["sample_sha256"] == run.sample.sha256
        assert saved["machine_learning"]["applicable"] is False      # a script: no PE model
        assert run.malware_family == saved["display_label"]
        step = next(s for s in run.steps if s.action == "classify_malware")
        assert step.rationale == saved["classification_reason"]


def test_the_report_shows_the_classification_and_its_evidence(analysed):
    from malsight.db import repository as repo
    from malsight.reporting.builder import build_payload
    from malsight.reporting.renderers import render_html
    factory, run_id = analysed
    with factory() as session:
        run = repo.get_run_full(session, run_id)
        payload = build_payload(run, tier="full") if "tier" in build_payload.__code__.co_varnames \
            else build_payload(run)
        mc = payload["malware_classification"]
        assert mc and mc["classification_reason"]
        html = render_html(payload).decode()
        assert "Malware classification" in html
        for row in mc["supporting_evidence"]:
            assert row["evidence"]                      # every claim points at evidence


# ---------------------------------------------------------------- robustness
def test_a_classification_error_never_fails_the_run(monkeypatch):
    import malsight.intel.classifier as classifier

    def broken(*_a, **_k):
        raise RuntimeError("unexpected evidence shape")
    monkeypatch.setattr(classifier, "evaluate_rule", broken)
    r = classify([ENCRYPT, SHADOWS], verdict="malicious")
    assert r.status == "not_classified" and r.display_label is None
    assert "could not be completed" in r.reason


def test_odd_evidence_records_are_tolerated():
    odd = [{"key": None, "weight": "2", "direction": "supporting", "context": "not a dict"},
           {"weight": None}, {}, item("capa.x", tool="capa", category="capability", weight=1.0)]
    r = classify(odd + [ENCRYPT, SHADOWS], verdict="malicious")
    assert r.category_id == "ransomware"


def test_correlate_completes_when_the_classifier_breaks(monkeypatch):
    import malsight.intel.classifier as classifier
    from malsight.intel.correlation import correlate

    def broken(*_a, **_k):
        raise RuntimeError("boom")
    monkeypatch.setattr(classifier, "classify", broken)
    out = correlate(evidence_items=[ENCRYPT, SHADOWS], string_values=[], dynamic_events=[],
                    classification=None, assessment=None)
    assert out.verdict and out.malware_family is None and out.classification == {}
