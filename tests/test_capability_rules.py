"""The capability rules that a real trojan showed to be too loose or too narrow:
hollowing without an unmap, a raw-socket channel to a hard-coded address,
virtual-machine checks by guest-addition file name, and the family class."""

from __future__ import annotations

import pytest

from malsight.intel.correlation import CorrelationResult, infer_family
from malsight.tools.capa_tool import CAPABILITY_RULES, _evaluate


# ---------------------------------------------------------------- rules
def _rule(name):
    return next(r for r in CAPABILITY_RULES if r.name == name)


def test_hollowing_needs_an_unmap_and_thread_hijacking_is_named_for_what_it_is():
    thread_only = {"GetThreadContext", "SetThreadContext", "ResumeThread", "VirtualAllocEx"}
    assert _evaluate(_rule("hollow a process"), thread_only, "", {}) is None
    assert _evaluate(_rule("hijack a thread's execution"), thread_only, "", {})
    assert _evaluate(_rule("hollow a process"), thread_only | {"NtUnmapViewOfSection"}, "", {})
    # A crash reporter or debugger suspends and reads threads but allocates
    # nothing in another process (Firefox crashhelper, mscordbi, vlc).
    debugger = {"GetThreadContext", "SetThreadContext", "ResumeThread", "SuspendThread",
                "OpenThread", "ReadProcessMemory", "WriteProcessMemory"}
    assert _evaluate(_rule("hijack a thread's execution"), debugger, "", {}) is None


@pytest.mark.parametrize("text, fires", [
    ("connect to 154.58.228.74", True), ("server 198.51.100.7:4444", True),
    ("FileVersion 6.1.7600.16385", False), ("1.0.0.0", False), ("127.0.0.1", False),
    ("OID 2.5.4.3", False), ("0.0.0.0", False)])
def test_raw_socket_channel_needs_a_public_address(text, fires):
    apis = {"socket", "connect", "send", "WSAStartup"}
    assert bool(_evaluate(_rule("talk to a hard-coded address over a raw socket"), apis, text, {})) == fires
    assert _evaluate(_rule("talk to a hard-coded address over a raw socket"), {"socket"}, "154.58.228.74", {}) is None


def test_guest_addition_file_names_count_as_vm_checks():
    blob = "vmwarebase.dll\nvboxmrxnp.dll\nC:\\Windows\\explorer.exe"
    assert _evaluate(_rule("detect a virtual machine"), set(), blob, {})
    assert _evaluate(_rule("detect a virtual machine"), set(), "VMware Tools license", {}) is None


def _ev(key, technique=None, namespace=None, weight=2.0):
    return {"key": key, "direction": "supporting", "weight": weight, "attack_technique": technique,
            "context": {"namespace": namespace} if namespace else {}}


def test_a_command_channel_with_collection_and_injection_is_a_rat_not_a_keylogger():
    trojan = [_ev("capa.hijack", "T1055.003", "host-interaction/process/inject"),
              _ev("capa.capture_the_screen", "T1113", "collection/screenshot"),
              _ev("capa.read_the_clipboard", "T1115", "collection/clipboard"),
              _ev("import.api.GetAsyncKeyState", "T1056.001"),
              _ev("capa.raw_socket", "T1095", "communication/c2/socket")]
    assert infer_family(trojan, CorrelationResult())[0] == "Remote access trojan"
    # Without the channel the same collection is spyware.
    assert infer_family(trojan[1:4], CorrelationResult())[0] == "Keylogger / spyware"


def test_native_capa_tcp_client_with_a_hard_coded_public_ip_is_a_command_channel():
    from malsight.intel.ioc import Indicator

    collection = [_ev("capa.use process replacement", "T1055.012", "host-interaction/process/inject"),
                  _ev("capa.capture screenshot", "T1113", "collection/screenshot"),
                  _ev("capa.log keystrokes via polling", "T1056.001", "collection/keylog")]
    tcp_client = {"key": "capa.act as TCP client", "direction": "neutral", "weight": 0.0,
                  "context": {"namespace": "communication/tcp/client"}}
    found = CorrelationResult()
    found.indicators = [Indicator(ioc_type="ipv4", value="154.58.228.74")]
    assert infer_family(collection + [tcp_client], found)[0] == "Remote access trojan"
    # A documentation-range or private address is not a command channel.
    found.indicators = [Indicator(ioc_type="ipv4", value="198.51.100.7")]
    assert infer_family(collection + [tcp_client], found)[0] != "Remote access trojan"


def _community_hit(rule, weight=1.8, direction="supporting", description=""):
    return {"key": "yara." + rule, "category": "signature", "direction": direction,
            "weight": weight, "description": description, "context": {"rule": rule, "namespace": "community_yara-forge-core",
                                          "family": None, "tags": []}}


def test_a_community_stealer_rule_names_the_class_over_the_capability_guess():
    # Umbral Stealer (d2dc0b57...): capa saw "send data to server", which alone
    # matched the RAT profile, while the family's own YARA rule had fired.
    sends_data = [_ev("capa.read and send data from client to server", None,
                      "communication/c2/file-transfer"),
                  _ev("capa.capture screenshot", "T1113", "collection/screenshot")]
    assert infer_family(sends_data, CorrelationResult())[0] == "Remote access trojan"
    umbral = sends_data + [_community_hit("DITEKSHEN_MALWARE_Win_Umbralstealer")]
    label, why = infer_family(umbral, CorrelationResult())
    assert label == "Umbral (Information stealer)"
    assert "DITEKSHEN_MALWARE_Win_Umbralstealer" in why


@pytest.mark.parametrize("rule, label", [
    ("DITEKSHEN_MALWARE_Win_Lockbit_Ransomware", "Lockbit (Ransomware)"),
    ("ELASTIC_MALWARE_Win_Asyncrat_RAT", "Asyncrat (Remote access trojan)"),
    ("DITEKSHEN_MALWARE_Win_UNK_Infostealer", "Information stealer"),  # no family named
    ("DITEKSHEN_MALWARE_Win_Generator", None),          # "rat" inside a word is no RAT
    ("SIGNATURE_BASE_HKTL_Stealer_Tool", None),          # not a malware rule
])
def test_only_malware_rule_names_give_a_class(rule, label):
    found = infer_family([_community_hit(rule)], CorrelationResult())[0]
    assert found == label


def test_a_zero_weight_community_hit_names_nothing():
    hit = _community_hit("DITEKSHEN_MALWARE_Win_Umbralstealer", weight=0.0)
    assert infer_family([hit], CorrelationResult())[0] is None


def test_the_rule_description_gives_family_and_class():
    # Akira (0c8d5f2b...): the rule name has no class word; its description
    # does. The report said "Process injector" before; ANY.RUN said Akira.
    akira = _community_hit("DITEKSHEN_MALWARE_Win_Akira",
                           description="Detects Akira Ransomware Windows. "
                                       "Matched 11 string pattern(s).")
    label, why = infer_family([akira], CorrelationResult())
    assert label == "Akira (Ransomware)"
    assert "Detects Akira Ransomware Windows" in why


@pytest.mark.parametrize("rule, description, label", [
    ("DITEKSHEN_MALWARE_Win_Arrowrat", "Detects ArrowRAT. Matched 14",
     "ArrowRAT (Remote access trojan)"),
    ("DITEKSHEN_MALWARE_Win_Medusalocker", "Detects MedusaLocker ransomware. Matched 18",
     "MedusaLocker (Ransomware)"),
    ("DITEKSHEN_MALWARE_Win_Generator", "Detects Generator. Matched 2", None),
])
def test_description_cases(rule, description, label):
    hit = _community_hit(rule, description=description)
    assert infer_family([hit], CorrelationResult())[0] == label
