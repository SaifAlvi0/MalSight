"""
MalSight :: monitoring sensor.

Runs on the machine being watched (Linux here; the same code runs on the
Windows analysis VM) and streams what happens in its folders to the MalSight
server:

1. **Decoys** - a few realistic-looking documents are planted in every watched
   folder. Nobody has a reason to touch them; ransomware that enumerates the
   folder does.
2. **Baseline** - every file is fingerprinted (:mod:`malsight.monitor.fim`)
   and the baseline is HMAC-signed, outside the watched folders. A baseline
   that fails verification stops the sensor instead of being trusted.
3. **Real-time events** - the operating system reports changes (inotify on
   Linux, ReadDirectoryChangesW on Windows, through ``watchdog``); each
   changed file is fingerprinted again and compared, and the difference is
   sent as an event. A periodic full rescan catches anything missed.
4. **Hand-off** - executables and scripts that appear are uploaded for an
   agent investigation; scripts are also checked for recovery-inhibition
   commands (T1490).

Events go to a *sink*: :class:`HttpSink` (the MalSight server) or
:class:`LocalSink` (an in-process detector, used by the evaluation and tests).
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import platform
import queue
import socket
import threading
import time
import urllib.error
import urllib.request
import zipfile
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from malsight.monitor.fim import (
    format_broken,
    EXECUTABLE_FORMATS,
    SCRIPT_EXTENSIONS,
    SKIP_DIRS,
    Baseline,
    BaselineError,
    FimEvent,
    attack_for,
    compare,
    derive_key,
    pair_renames,
    snapshot,
    walk,
)
from malsight.monitor.ransomware import RansomwareDetector, recovery_inhibition

import logging

# watchdog logs every inotify event at DEBUG; that is noise, not evidence.
logging.getLogger("watchdog").setLevel(logging.WARNING)

SENSOR_VERSION = "1.0"
SCRIPT_SCAN_MAX = 256 * 1024
HANDOFF_MAX = 32 * 1024 * 1024
# Names chosen to sort first and last: ransomware usually walks a folder in
# directory order, so it reaches a decoy before most real files.
DECOY_NAMES = ("!0000_Finance_Records_2026.xlsx", "zzzz_Backup_Keys.docx")


def default_state_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA") if os.name == "nt" else os.environ.get("XDG_STATE_HOME")
    return Path(base) / "malsight-sensor" if base else Path.home() / ".malsight-sensor"


def _office_document(kind: str, text: str) -> bytes:
    """A small, valid OOXML document - indistinguishable from a real one."""
    buffer = io.BytesIO()
    main = "word/document.xml" if kind == "docx" else "xl/worksheets/sheet1.xml"
    ctype = ("application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
             if kind == "docx" else
             "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml")
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml",
                    '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/'
                    'package/2006/content-types"><Override PartName="/{0}" ContentType="{1}"/>'
                    '</Types>'.format(main, ctype))
        zf.writestr(main, "<?xml version=\"1.0\"?><root>{0}</root>".format(text * 40))
    return buffer.getvalue()


def plant_decoys(root: Path, *, per_folder: int = 2, max_folders: int = 10) -> set[str]:
    """Create decoy files in ``root`` and its first-level folders. Returns the
    decoys' paths relative to ``root`` (existing decoys are kept as they are)."""
    root = Path(root)
    folders = [root] + sorted(p for p in root.iterdir()
                              if p.is_dir() and not p.is_symlink()   # never outside the root
                              and p.name not in SKIP_DIRS)[:max_folders - 1]
    planted = set()
    for folder in folders:
        for name in DECOY_NAMES[:per_folder]:
            path = folder / name
            if not path.exists():
                kind = "xlsx" if name.endswith(".xlsx") else "docx"
                path.write_bytes(_office_document(kind, "Account ledger and recovery codes. "))
            planted.add(path.relative_to(root).as_posix())
    return planted


# --------------------------------------------------------------------------
# Sinks
# --------------------------------------------------------------------------
class HttpSink:
    """Sends everything to the MalSight server's monitoring API."""

    def __init__(self, server: str, token: str, *, timeout: float = 15.0) -> None:
        self.server = server.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.sensor_id = ""

    def _post(self, path: str, payload: dict) -> dict:
        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            self.server + path, data=body, method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json",
                     "X-MalSight-Sensor-Token": self.token,
                     "User-Agent": "malsight-sensor/" + SENSOR_VERSION})
        last_error = None
        for attempt in range(5):
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    return json.loads(response.read() or b"{}")
            except urllib.error.HTTPError as exc:
                detail = exc.read()[:300].decode("utf-8", "replace")
                if exc.code in (400, 401, 403, 404, 413, 422):
                    raise RuntimeError("Server refused {0} ({1}): {2}".format(
                        path, exc.code, detail)) from exc
                last_error = exc
            except (urllib.error.URLError, OSError) as exc:
                last_error = exc
            time.sleep(min(8.0, 0.5 * 2 ** attempt))
        raise RuntimeError("Server unreachable at {0}: {1}".format(self.server, last_error))

    def register(self, info: dict) -> dict:
        self.sensor_id = info["sensor_id"]
        return self._post("/api/monitor/register", info)

    def send(self, events: list[dict]) -> dict:
        return self._post("/api/monitor/events", {"sensor_id": self.sensor_id, "events": events})

    def handoff(self, path: str, data: bytes) -> dict:
        return self._post("/api/monitor/handoff", {
            "sensor_id": self.sensor_id, "path": path, "filename": Path(path).name,
            "content_b64": base64.b64encode(data).decode("ascii")})


@dataclass
class LocalSink:
    """Runs the detector in-process and records what it decided, with the
    time of every alert. Used by the evaluation harness and the tests."""

    detector: RansomwareDetector = field(
        default_factory=lambda: RansomwareDetector(clock=time.time))
    events: list = field(default_factory=list)
    alerts: list = field(default_factory=list)          # (wall time, Update)
    handoffs: list = field(default_factory=list)
    info: dict = field(default_factory=dict)

    def register(self, info: dict) -> dict:
        self.info = info
        return {"accepted": True}

    def send(self, events: list[dict]) -> dict:
        for item in events:
            if item.get("kind") == "command":
                update = self.detector.observe_command(item["command"], item["timestamp"],
                                                       item.get("source", ""))
            else:
                update = self.detector.observe(FimEvent.from_dict(item["fim"]))
            self.events.append(item)
            if update.new_alert:
                self.alerts.append((time.time(), update))
        return {"stored": len(events)}

    def handoff(self, path: str, data: bytes) -> dict:
        self.handoffs.append((path, hashlib.sha256(data).hexdigest()))
        return {"queued": True}


# --------------------------------------------------------------------------
# The sensor
# --------------------------------------------------------------------------
SEND_BATCH = 2000          # events per request (the server takes 5,000)
MAX_UNSENT = 100_000       # kept while the server is unreachable; oldest dropped first


class Sensor:
    def __init__(self, roots: list, sink, *, key: bytes, state_dir: Path | None = None,
                 sensor_id: str | None = None, decoys: int = 2, rescan_seconds: float = 300.0,
                 heartbeat_seconds: float = 30.0,
                 web_roots: tuple = (), handoff: bool = True, debounce: float = 0.25,
                 log=None) -> None:
        self.roots = [Path(r).resolve() for r in roots]
        for root in self.roots:
            if not root.is_dir():
                raise BaselineError("Not a folder: {0}".format(root))
        self.sink = sink
        self.key = key
        self.state_dir = Path(state_dir or default_state_dir())
        self.decoys = decoys
        self.rescan_seconds = rescan_seconds
        # A quiet folder sends nothing, so the sensor checks in on its own;
        # the server shows a sensor offline after two minutes of silence.
        self.heartbeat_seconds = heartbeat_seconds
        self.web_roots = [Path(w).resolve() for w in web_roots]
        self.handoff_enabled = handoff
        self.debounce = debounce
        self.log = log or (lambda message: print(message, flush=True))
        joined = "|".join(str(r) for r in self.roots)
        self.sensor_id = sensor_id or "{0}-{1}".format(
            socket.gethostname().split(".")[0][:40], hashlib.sha1(joined.encode()).hexdigest()[:8])
        self.baselines: dict[Path, Baseline] = {}
        self.state: dict[str, object] = {}            # absolute path -> FileRecord
        self._lock = threading.RLock()
        self._queue: queue.Queue = queue.Queue()
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._observer = None
        self._handed: set[str] = set()
        self._handoff_queue: queue.Queue = queue.Queue()
        self.stats = {"events": 0, "batches": 0, "handoffs": 0, "rescans": 0}
        self._send_lock = threading.Lock()
        self._unsent: deque = deque(maxlen=MAX_UNSENT)

    # -- baseline ---------------------------------------------------------
    def _baseline_path(self, root: Path) -> Path:
        return self.state_dir / "baseline-{0}.json".format(
            hashlib.sha256(str(root).encode()).hexdigest()[:16])

    def prepare(self, *, rebaseline: bool = False) -> None:
        """Plant decoys, then load and verify (or build) each root's baseline."""
        self.state_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.state_dir, 0o700)
        except OSError:
            pass
        for root in self.roots:
            path = self._baseline_path(root)
            if path.exists() and not rebaseline:
                baseline = Baseline.load(path, self.key)    # raises BaselineTampered
                self.log("[baseline] verified {0} ({1} files, {2} decoys)".format(
                    root, len(baseline.records), len(baseline.decoys)))
            else:
                decoys = plant_decoys(root, per_folder=self.decoys) if self.decoys else set()
                baseline = Baseline.build(root, decoys=decoys, host=socket.gethostname())
                baseline.save(path, self.key)
                self.log("[baseline] built and signed {0} ({1} files, {2} decoys)".format(
                    root, len(baseline.records), len(decoys)))
            self.baselines[root] = baseline
            for relative, record in baseline.records.items():
                self.state[str(root / relative)] = record
        self._rebaseline = rebaseline

    def digest(self) -> str:
        joined = "|".join(self.baselines[r].digest() for r in self.roots)
        return hashlib.sha256(joined.encode()).hexdigest()

    # -- life cycle -------------------------------------------------------
    def start(self) -> None:
        from watchdog.observers import Observer

        self.sink.register({
            "sensor_id": self.sensor_id, "hostname": socket.gethostname(),
            "platform": "{0} {1}".format(platform.system(), platform.release())[:64],
            "roots": [str(r) for r in self.roots], "baseline_digest": self.digest(),
            "baseline_files": sum(len(b.records) for b in self.baselines.values()),
            "decoys": sum(len(b.decoys) for b in self.baselines.values()),
            "rebaseline": getattr(self, "_rebaseline", False), "version": SENSOR_VERSION,
            "rescan_s": self.rescan_seconds, "web_roots": [str(w) for w in self.web_roots]})
        # Changes made while the sensor was not running.
        offline = self.rescan(send=False)
        if offline:
            self.log("[rescan] {0} change(s) since the baseline".format(len(offline)))
            self._emit(offline)
        handler = _Handler(self._queue)
        self._observer = Observer()
        for root in self.roots:
            self._observer.schedule(handler, str(root), recursive=True)
        self._observer.start()
        for target in (self._worker, self._rescanner, self._handoff_worker, self._heartbeat):
            thread = threading.Thread(target=target, daemon=True, name="sensor-" + target.__name__)
            thread.start()
            self._threads.append(thread)

    def stop(self) -> None:
        self._stop.set()
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout=5)
        for thread in self._threads:
            thread.join(timeout=5)

    def drain(self, timeout: float = 5.0) -> None:
        """Wait until every queued change has been processed and sent."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self._queue.empty() and self._handoff_queue.empty():
                time.sleep(self.debounce + 0.3)
                if self._queue.empty():
                    return
            time.sleep(0.05)

    # -- processing ------------------------------------------------------
    def _root_of(self, path: Path) -> Path | None:
        for root in self.roots:
            try:
                path.relative_to(root)
                return root
            except ValueError:
                continue
        return None

    def _skip(self, path: Path, root: Path) -> bool:
        parts = path.relative_to(root).parts
        return any(part in SKIP_DIRS for part in parts[:-1]) or path.name.endswith(".tmp~")

    def _is_web(self, path: Path) -> bool:
        return any(str(path).startswith(str(w)) for w in self.web_roots)

    def _snapshot(self, path: Path):
        root = self._root_of(path)
        if root is None or self._skip(path, root):
            return None, root
        record = snapshot(root, path, decoy=getattr(self.state.get(str(path)), "decoy", False))
        if record is not None:
            record.path = str(path)
            before = self.state.get(str(path))
            if before is not None and before.sha256 != record.sha256 \
                    and format_broken(path, record.real_type):
                record.real_type = "data"
        return record, root

    def _finish(self, event: FimEvent | None) -> FimEvent | None:
        if event is not None:
            event.attack = attack_for(event.path, event.action, web_root=self._is_web(Path(event.path)))
            # The OS reports changes in bursts (watchdog holds inotify events
            # up to 0.5 s to pair renames). The file's own mtime says when it
            # was really written; trust it only within 30 s before the report,
            # because malware can forge mtimes.
            after = event.after
            if after is not None and event.action in ("created", "modified", "renamed") \
                    and event.timestamp - 30.0 <= after.mtime <= event.timestamp + 0.01:
                event.timestamp = after.mtime
        return event

    def _process(self, kind: str, src: str, dest: str | None, ts: float) -> list[FimEvent]:
        out = []
        with self._lock:
            if kind == "moved" and dest:
                before = self.state.pop(src, None)
                after, root = self._snapshot(Path(dest))
                if after is not None:
                    if before is not None:
                        after.decoy = before.decoy
                        self.state[dest] = after
                        changed = ["path"] + [n for n in ("sha256", "size", "real_type")
                                              if getattr(before, n) != getattr(after, n)]
                        out.append(self._finish(FimEvent("renamed", dest, ts, before=before,
                                                         after=after, old_path=src,
                                                         changed=changed)))
                    else:
                        self.state[dest] = after
                        out.append(self._finish(compare(None, after, timestamp=ts)))
                elif before is not None:
                    out.append(self._finish(compare(before, None, timestamp=ts)))
            elif kind == "dir":
                out.extend(self._rescan_tree(Path(src), ts))
            else:
                before = self.state.get(src)
                after, root = self._snapshot(Path(src))
                if root is None:
                    return out
                if after is None and kind == "modified":
                    # Written, then renamed or deleted before we looked: the
                    # move / delete event that follows carries the change, with
                    # the original record still in place as "before".
                    return out
                event = compare(before, after, timestamp=ts)
                if after is None:
                    self.state.pop(src, None)
                else:
                    self.state[src] = after
                if event is not None:
                    out.append(self._finish(event))
        return [e for e in out if e is not None]

    def _worker(self) -> None:
        pending: dict = {}
        while not self._stop.is_set():
            # Drain for at most 100 ms per cycle: under a steady stream of
            # changes (an attack in progress) an unbounded drain would never
            # get round to processing them.
            cycle_end = time.time() + 0.1
            try:
                while time.time() < cycle_end:
                    kind, src, dest, ts = self._queue.get(timeout=0.05)
                    key = (kind, src, dest) if kind in ("moved", "deleted", "dir") else ("file", src, None)
                    first = pending.get(key, (ts,))[0]
                    pending[key] = (first, kind, ts)
            except queue.Empty:
                pass
            now = time.time()
            ready = sorted((v[0], k, v[1]) for k, v in pending.items() if now - v[2] >= self.debounce)
            events = []
            for first_ts, key, kind in ready:
                pending.pop(key, None)
                _, src, dest = key
                events.extend(self._process(kind if kind != "file" else "modified", src, dest, first_ts))
            if events:
                self._emit(events)

    def _emit(self, events: list[FimEvent]) -> None:
        payload = []
        for event in events:
            payload.append({"kind": "file", "fim": event.to_dict()})
            payload.extend(self._inspect(event))
        self._deliver(payload)

    def _deliver(self, payload: list[dict]) -> None:
        """Send events, oldest first, keeping what the server did not take.

        The sensor's own state has already moved on, so a batch dropped here
        would never be reported again: a change made while the server was
        unreachable was lost for good (audit F-12, 25 Dec 2026). The queue is
        in memory; a full rescan at the next start covers a sensor restart.
        """
        with self._send_lock:
            self._unsent.extend(payload)
            while self._unsent:
                batch = [self._unsent[i] for i in range(min(len(self._unsent), SEND_BATCH))]
                try:
                    self.sink.send(batch)
                except Exception as exc:  # noqa: BLE001 - keep watching even if the server is down
                    self.log("[warn] could not send; {0} event(s) kept for later: {1}".format(
                        len(self._unsent), exc))
                    return
                for _ in batch:
                    self._unsent.popleft()
                self.stats["events"] += len(batch)
                self.stats["batches"] += 1

    def _inspect(self, event: FimEvent) -> list[dict]:
        """Script content checks and hand-off scheduling for one change."""
        after = event.after
        if event.action == "deleted" or after is None:
            return []
        path = Path(event.path)
        extras = []
        is_script = path.suffix.lower() in SCRIPT_EXTENSIONS
        if (is_script or after.real_type == "text") and after.size <= SCRIPT_SCAN_MAX:
            try:
                text = path.read_text("utf-8", errors="replace")
            except OSError:
                text = ""
            hits = recovery_inhibition(text)
            if hits:
                lines = [line.strip()[:200] for line in text.splitlines()
                         if recovery_inhibition(line)][:5]
                extras.append({"kind": "command", "action": "script-content",
                               "command": " | ".join(lines) or "; ".join(hits),
                               "path": str(path), "timestamp": event.timestamp,
                               "source": "script:" + path.name})
        if self.handoff_enabled and (is_script or after.real_type in EXECUTABLE_FORMATS) \
                and 0 < after.size <= HANDOFF_MAX and after.sha256 \
                and after.sha256 not in self._handed and not after.decoy:
            self._handed.add(after.sha256)
            self._handoff_queue.put(str(path))
        return extras

    def _handoff_worker(self) -> None:
        while not self._stop.is_set():
            try:
                path = self._handoff_queue.get(timeout=0.2)
            except queue.Empty:
                continue
            try:
                data = Path(path).read_bytes()
                reply = self.sink.handoff(path, data)
                self.stats["handoffs"] += 1
                self.log("[hand-off] {0} -> {1}".format(path, reply.get("run_id", "queued")))
            except Exception as exc:  # noqa: BLE001
                self.log("[warn] hand-off of {0} failed: {1}".format(path, exc))

    # -- rescans -----------------------------------------------------------
    def _rescan_tree(self, top: Path, ts: float) -> list[FimEvent]:
        events, seen = [], set()
        root = self._root_of(top)
        if root is None:
            return events
        if top.is_dir():
            for path in walk(top):
                after, _ = self._snapshot(path)
                if after is None:
                    continue
                seen.add(str(path))
                event = compare(self.state.get(str(path)), after, timestamp=ts)
                self.state[str(path)] = after
                if event:
                    events.append(event)
        prefix = str(top) + os.sep
        for path in [p for p in self.state if p.startswith(prefix) and p not in seen]:
            event = compare(self.state.pop(path), None, timestamp=ts)
            if event:
                events.append(event)
        return [self._finish(e) for e in pair_renames(events)]

    def rescan(self, *, send: bool = True) -> list[FimEvent]:
        ts = time.time()
        with self._lock:
            events = []
            for root in self.roots:
                events.extend(self._rescan_tree(root, ts))
        self.stats["rescans"] += 1
        if send and events:
            self._emit(events)
        return events

    def _heartbeat(self) -> None:
        """Send an empty batch now and then, so the server knows the sensor
        is alive while nothing changes. Errors are logged once per outage."""
        failing = False
        while not self._stop.wait(self.heartbeat_seconds):
            try:
                self.sink.send([])
                if self._unsent:
                    self._deliver([])
                if failing:
                    self.log("[heartbeat] server reachable again")
                failing = False
            except Exception as exc:  # noqa: BLE001 - keep watching even if the server is down
                if not failing:
                    self.log("[warn] heartbeat failed: {0}".format(exc))
                failing = True

    def _rescanner(self) -> None:
        while not self._stop.wait(self.rescan_seconds):
            events = self.rescan()
            if events:
                self.log("[rescan] caught {0} change(s) the live watcher missed".format(len(events)))


class _Handler:
    """watchdog callback: only queues, never blocks the observer thread."""

    def __init__(self, sink_queue: queue.Queue) -> None:
        self.q = sink_queue

    def dispatch(self, event) -> None:
        ts = time.time()
        kind = event.event_type
        if event.is_directory:
            if kind in ("moved", "deleted"):
                self.q.put(("dir", event.src_path, None, ts))
                if kind == "moved":
                    self.q.put(("dir", event.dest_path, None, ts))
            return
        if kind == "moved":
            self.q.put(("moved", event.src_path, event.dest_path, ts))
        elif kind == "deleted":
            self.q.put(("deleted", event.src_path, None, ts))
        elif kind in ("created", "modified", "closed"):
            self.q.put(("file", event.src_path, None, ts))


def sensor_key(token: str) -> bytes:
    return derive_key(token, "fim-baseline")
