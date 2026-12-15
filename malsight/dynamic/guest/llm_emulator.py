"""Runs MalSight's stand-in AI service inside the analysis VM.

    python.exe llm_emulator.py <folder>

The guest has no network. The names of AI services point to the guest itself,
so a sample that asks an AI model for instructions talks to this program. Every
prompt and reply goes into a hash-chained evidence store. One process
serves all ports, so there is one store and one unbroken chain.

It also notes which process owns each connection, from Windows' own TCP table:
the guest's Sysmon configuration does not log connections inside the machine.
"""
import asyncio
import ctypes
import json
import os
import struct
import sys
import time
from pathlib import Path

ROOT = Path(sys.argv[1])
CONFIG = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
os.environ["LLMLAB_PROVIDERS"] = "openai,ollama"
os.environ["LLMLAB_EVIDENCE"] = str(ROOT / "evidence")
os.environ["LLMLAB_SCRIPT"] = str(ROOT / "script.json")
os.environ["LLMLAB_OLLAMA_MODELS"] = ",".join(CONFIG.get("models", []))
sys.path.insert(0, str(ROOT))

import uvicorn  # noqa: E402
from llmlab.emulator.server import create_app  # noqa: E402


def owner_of(client_port: int, server_port: int) -> int:
    """PID of the local process whose end of the connection is ``client_port``."""
    call = ctypes.windll.iphlpapi.GetExtendedTcpTable
    size = ctypes.c_ulong(0)
    call(None, ctypes.byref(size), False, 2, 4, 0)            # AF_INET, owner PID, connections
    size.value += 4096
    table = ctypes.create_string_buffer(size.value)
    if call(table, ctypes.byref(size), False, 2, 4, 0):
        return 0
    for i in range(struct.unpack_from("<I", table.raw, 0)[0]):
        _state, _la, lport, _ra, rport, pid = struct.unpack_from("<6I", table.raw, 4 + 24 * i)
        if socket_port(lport) == client_port and socket_port(rport) == server_port:
            return pid
    return 0


def socket_port(value: int) -> int:
    return ((value & 0xFF) << 8) | ((value >> 8) & 0xFF)


class RecordOwner:
    """ASGI wrapper: one line in owners.jsonl for every request."""

    def __init__(self, app):
        self.app = app
        self.log = open(ROOT / "owners.jsonl", "a", encoding="utf-8")

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            client, server = scope.get("client") or ("", 0), scope.get("server") or ("", 0)
            try:
                pid = owner_of(client[1], server[1])
            except Exception:  # noqa: BLE001 - the answer to the sample matters more
                pid = 0
            self.log.write(json.dumps({"ts": time.time(), "pid": pid, "client_port": client[1],
                                       "ip": server[0], "port": server[1], "path": scope["path"]}) + "\n")
            self.log.flush()
        await self.app(scope, receive, send)


async def main():
    app = RecordOwner(create_app())
    servers = []
    for port in CONFIG["tls_ports"] + CONFIG["plain_ports"]:
        tls = {"ssl_certfile": str(ROOT / "server.crt"), "ssl_keyfile": str(ROOT / "server.key")} \
            if port in CONFIG["tls_ports"] else {}
        servers.append(uvicorn.Server(uvicorn.Config(app, host="0.0.0.0", port=port, log_level="warning",  # noqa: S104
                                                     lifespan="off", **tls)))
    tasks = [asyncio.create_task(s.serve()) for s in servers]
    deadline = time.time() + CONFIG["max_seconds"]
    while not all(s.started for s in servers):
        if any(t.done() for t in tasks) or time.time() > deadline:
            raise SystemExit("a port could not be opened")
        await asyncio.sleep(0.1)
    (ROOT / "ready").write_text("ready")
    while not (ROOT / "stop").exists() and time.time() < deadline:
        await asyncio.sleep(0.3)
    for s in servers:
        s.should_exit = s.force_exit = True
    await asyncio.wait(tasks, timeout=5)
    (ROOT / "done").write_text("done")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except BaseException as exc:  # noqa: BLE001 - leave the reason where the host can read it
        (ROOT / "error.txt").write_text("{0}: {1}".format(type(exc).__name__, exc))
        raise
