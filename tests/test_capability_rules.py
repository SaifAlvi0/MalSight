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
