"""Telemetry: one event schema, one process table, exact attribution."""
from __future__ import annotations

import bisect
import json
from dataclasses import dataclass, field

# Telemetry kinds a rule can require.
KINDS = ("file", "entropy", "process", "command_line", "registry", "network",
         "network_volume", "canary")


def norm(path: str) -> str:
    """Windows paths compare case-insensitively; slashes are unified."""
    return (path or "").replace("\\", "/").rstrip("/").lower()


@dataclass
class Event:
    id: int
    ts: float
    op: str          # create write read rename delete list measure crypto_dll registry dns connect command
    pid: int
    path: str = ""
    to: str = ""
    guid: str = ""   # process that did it, resolved from pid + time
    data: dict = field(default_factory=dict)


@dataclass
class Process:
    guid: str
    pid: int
    ppid: int
    start: float
    image: str = ""
    command: str = ""
    parent: str = ""                 # parent guid
    stop: float | None = None
    user: str = ""
    integrity: str = ""
    in_tree: bool = False

    def to_dict(self) -> dict:
        return {"guid": self.guid, "pid": self.pid, "ppid": self.ppid, "parent": self.parent,
                "image": self.image, "command": self.command, "start": self.start,
                "stop": self.stop, "user": self.user, "integrity": self.integrity,
                "in_tree": self.in_tree}


@dataclass
class Telemetry:
    events: list = field(default_factory=list)          # Event, time-ordered
    processes: dict = field(default_factory=dict)       # guid -> Process
    collected: set = field(default_factory=set)         # subset of KINDS
    lost: int = 0
    raw_events: int = 0
    started: float | None = None                        # the sample's process start
    unresolved: int = 0
    interrupted: bool = False


def parse_collector(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:      # a line cut off when the guest was stopped
                continue
    return out


def build(records: list[dict], sysmon: list[dict] | None, sample_image: str) -> Telemetry:
    """Join collector records with Sysmon's process / registry / network records.

    ``sysmon`` holds dicts with ``kind`` (``process``, ``registry``, ``dns``,
    ``connect``), ``ts``, ``pid`` and the kind's own fields (see
    :func:`malsight.dynamic.vmware.sysmon_records`).
    """
    t = Telemetry()
    sysmon = sysmon or []
    for r in sysmon:
        if r["kind"] == "process":
            t.processes[r["guid"]] = Process(
                guid=r["guid"], pid=r["pid"], ppid=r["ppid"], start=r["ts"], image=r["image"],
                command=r["command"], parent=r.get("parent_guid", ""), user=r.get("user", ""),
                integrity=r.get("integrity", ""))
    known = {}
    for p in t.processes.values():
        known.setdefault(p.pid, []).append(p)
    for r in records:
        if r["op"] == "start_process" and not any(abs(p.start - r["ts"]) < 2.0
                                                  for p in known.get(r["pid"], [])):
            guid = "etw-{0}-{1:.4f}".format(r["pid"], r["ts"])
            p = Process(guid=guid, pid=r["pid"], ppid=r["ppid"], start=r["ts"], image=r["image"])
            t.processes[guid] = p
            known.setdefault(p.pid, []).append(p)
    for group in known.values():
        group.sort(key=lambda p: p.start)
    starts = {pid: [p.start for p in group] for pid, group in known.items()}

    def resolve(pid: int, ts: float) -> Process | None:
        # The newest process with this pid that had started by then. ETW and
        # Sysmon stamp a start a few milliseconds apart.
        if pid not in known:
            return None
        i = bisect.bisect_right(starts[pid], ts + 0.25) - 1
        return known[pid][i] if i >= 0 else None

    for r in records:
        if r["op"] == "stop_process":
            p = resolve(r["pid"], r["ts"])
            if p is not None and p.stop is None:
                p.stop = r["ts"]
    for p in t.processes.values():
        if not p.parent:
            parent = resolve(p.ppid, p.start)
            if parent is not None and parent is not p:
                p.parent = parent.guid

    # The sample's process tree. Dead parents stay in the table, so a child
    # that outlives its parent is still attributed to the sample.
    name = norm(sample_image).rsplit("/", 1)[-1]
    for p in sorted(t.processes.values(), key=lambda p: p.start):
        parent = t.processes.get(p.parent)
        if norm(p.image).rsplit("/", 1)[-1] == name or (parent is not None and parent.in_tree):
            p.in_tree = True
            t.started = p.start if t.started is None else min(t.started, p.start)

    next_id = max([r.get("id", 0) for r in records] + [0])
    for r in records:
        if r["op"] in ("start", "end", "error", "start_process", "stop_process"):
            if r["op"] == "end":
                t.lost, t.raw_events = r.get("lost", 0), r.get("events", 0)
            continue
        e = Event(id=r["id"], ts=r["ts"], op=r["op"], pid=r["pid"], path=r.get("path", ""),
                  to=r.get("to", ""), data=r)
        if e.op == "measure":
            e.ts = max(r["ts"], r.get("at", r["ts"]))     # known only once it was measured
        owner = resolve(e.pid, r["ts"])
        if owner is not None:
            e.guid = owner.guid
        else:
            t.unresolved += 1
        t.events.append(e)
    for r in sysmon:
        next_id += 1
        owner = t.processes.get(r.get("guid", ""))
        op = "command" if r["kind"] == "process" else r["kind"]
        t.events.append(Event(id=next_id, ts=r["ts"], op=op, pid=r["pid"],
                              path=r.get("target", ""), guid=owner.guid if owner else "", data=r))
    t.events.sort(key=lambda e: (e.ts, e.id))

    # A collector that never wrote its closing record died or was killed. What
    # it saw still counts, but with no file event at all nothing was observed,
    # and "nothing observed" must never read as "nothing happened".
    ended = any(r["op"] == "end" for r in records)
    t.interrupted = not ended
    saw_files = any(r["op"] in ("create", "write", "rename", "delete", "read") for r in records)
    if any(r["op"] == "start" for r in records) and (ended or saw_files):
        t.collected |= {"file", "process", "registry", "canary"}
        wrote = any(r["op"] == "write" for r in records)
        if any(r["op"] == "measure" for r in records) or not wrote:
            t.collected.add("entropy")
    if sysmon:
        t.collected |= {"process", "command_line", "registry", "network"}
    return t
