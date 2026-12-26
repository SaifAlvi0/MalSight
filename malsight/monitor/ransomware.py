"""
MalSight :: behaviour-based ransomware detection.

Consumes the FIM event stream of one monitored machine and keeps a weighted
score over a sliding time window. No single signal decides (except a touched
decoy, which no legitimate activity explains):

=====================  ======  ==========================================
Signal                 Weight  Fires when (inside the window)
=====================  ======  ==========================================
encrypted_content      0.45    files lose their real header (a PDF stops
                               starting with ``%PDF``) and become random-
                               looking (entropy >= 7.2 bits/byte, whole file
                               or first 4 KB) - scaled to 5 files
mass_modification      0.20    many existing files modified, renamed or
                               deleted - scaled to 20 files
extension_cluster      0.15    several files get the same new extension that
                               is not a known everyday format - scaled to 5
ransom_note            0.15    the same small text file appears in several
                               folders - scaled to 3 folders
recovery_inhibition    0.30    shadow-copy / backup deletion commands seen
                               (T1490), in a command line or a dropped script
decoy_touched          0.70    a planted decoy file changed or vanished
=====================  ======  ==========================================

An alert is raised at a score of 0.60. The weights are chosen so that the
benign activities that look most like ransomware stay below it: archiving
(new high-entropy files, but with a valid header), gzip in place (deletions
plus a shared extension, but a known one with a valid header), saving
Office documents (already high-entropy, header kept) and bulk moves or
deletions (mass modification alone). Encryption plus mass modification
crosses it; so does encryption with renaming or ransom notes.

Every alert records the evidence behind each signal, the time from the first
suspicious change to the alert (*time to detect*) and the number of files that
had already been encrypted when it fired (*files lost before the alert*).
"""
from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from malsight.core.commands import RECOVERY_INHIBITION, recovery_inhibition  # noqa: F401 - re-exported
from malsight.monitor.fim import COMPRESSED_FORMATS, FimEvent

WEIGHTS = {
    "encrypted_content": 0.45,
    "mass_modification": 0.20,
    "extension_cluster": 0.15,
    "ransom_note": 0.15,
    "recovery_inhibition": 0.30,
    "decoy_touched": 0.70,
}
SCALE = {"encrypted_content": 5.0, "mass_modification": 20.0, "extension_cluster": 5.0,
         "ransom_note": 3.0}
ALERT_THRESHOLD = 0.60
CRITICAL_THRESHOLD = 0.85
WINDOW_SECONDS = 10.0
# An incident ends after this long without a suspicious change.
QUIET_SECONDS = 30.0

HIGH_ENTROPY = 7.2
# Intermittent encryption (LockFile encrypts every other 16 bytes; BlackCat's
# "dot pattern" modes) keeps the whole-file entropy below HIGH_ENTROPY on
# purpose: a 30 KB text file measured 3.96 -> 6.79 bits/byte. What it cannot
# avoid is destroying the file's header and raising its entropy sharply, so
# that pair counts as encryption too.
INTERMITTENT_JUMP = 1.5
MIN_ENCRYPTED_SIZE = 256
NOTE_MAX_BYTES = 64 * 1024

# Everyday extensions a bulk operation may legitimately give many files.
KNOWN_EXTENSIONS = frozenset({
    ".gz", ".zip", ".7z", ".rar", ".xz", ".bz2", ".zst", ".tar", ".tgz", ".bak", ".old",
    ".tmp", ".orig", ".swp", ".part", ".crdownload", ".txt", ".log", ".csv", ".json",
    ".pdf", ".docx", ".xlsx", ".pptx", ".doc", ".xls", ".ppt", ".odt", ".jpg", ".jpeg",
    ".png", ".gif", ".mp3", ".mp4", ".html", ".md", ".py", ".c", ".h",
})

_NOTE_NAME = re.compile(r"(readme|read_me|decrypt|restore|recover|ransom|how.?to|help|"
                        r"instruction|!!!|unlock)", re.I)


def encryption_strength(event: FimEvent) -> float:
    """How strongly one change looks like encryption: 1.0, 0.5 or 0.0.

    1.0 - an existing file of a known type lost its header and became random
          (whole file or its first 4 KB): what ransomware does. Also when it
          lost its header and its entropy rose by INTERMITTENT_JUMP or more
          without reaching HIGH_ENTROPY: intermittent encryption.
    0.5 - a new or untyped file that is random and has no known format: what
          ransomware that writes a new file and deletes the original does, but
          also what other encryption tools produce.
    0.0 - anything else. A new *archive* is high-entropy too, but it carries a
          valid header - entropy alone would call it ransomware.
    """
    after = event.after
    if event.action == "deleted" or after is None or after.size < MIN_ENCRYPTED_SIZE:
        return 0.0
    before = event.before
    random_looking = max(after.entropy, after.head_entropy) >= HIGH_ENTROPY
    if after.real_type != "data":
        return _disguised_encryption(event)
    if not random_looking:
        if before is not None and before.real_type not in ("data", "empty") \
                and after.entropy - before.entropy >= INTERMITTENT_JUMP:
            return 1.0
        return 0.0
    if before is not None and before.real_type not in ("data", "empty"):
        return 1.0
    if before is not None and before.real_type == "data" \
            and after.entropy - before.entropy >= 1.5:
        return 1.0
    return 0.5


# Text cannot carry this much entropy: 95 printable characters allow at most
# 6.57 bits/byte, and real text stays near 4-5.
TEXT_CEILING = 7.0
# base64 of random bytes measures 5.9-6.1 bits/byte; ordinary text does not.
ENCODED = (5.8, 6.3)


def _disguised_encryption(event: FimEvent) -> float:
    """Encryption that keeps or fakes a file header (audit F-06, 25 Dec 2026).

    An existing file, changed in place, whose header still looks fine but
    whose content does not fit it: "text" as random as ciphertext (the first
    bytes were left alone), or a document that became one long base64 string.
    A kept or faked zip / PDF header is caught by the sensor, which checks
    that a changed zip or PDF is still complete (``fim.format_broken``).
    """
    before, after = event.before, event.after
    if before is None or event.action != "modified" or before.real_type in ("data", "empty"):
        return 0.0
    if after.real_type == "text":
        if after.entropy >= TEXT_CEILING:
            return 1.0
        rose = after.entropy - before.entropy >= INTERMITTENT_JUMP
        return 1.0 if ENCODED[0] <= after.entropy <= ENCODED[1] and (
            rose or before.real_type != "text") else 0.0
    return 0.0


def entropy_only(event: FimEvent) -> bool:
    """Would a detector that looks at entropy alone call this encryption?
    Recorded for the evaluation: it is the false-alarm baseline."""
    after = event.after
    return (event.action != "deleted" and after is not None
            and after.size >= MIN_ENCRYPTED_SIZE and after.entropy >= HIGH_ENTROPY)


# --------------------------------------------------------------------------
@dataclass
class Incident:
    started: float                       # timestamp of the first suspicious change
    last_activity: float
    alerted_at: float | None = None
    score_at_alert: float = 0.0
    peak_score: float = 0.0
    encrypted_files: set = field(default_factory=set)
    files_lost_before_alert: int = 0
    affected_paths: list = field(default_factory=list)
    signals: dict = field(default_factory=dict)
    first_paths: list = field(default_factory=list)

    @property
    def time_to_detect(self) -> float | None:
        return None if self.alerted_at is None else round(self.alerted_at - self.started, 3)

    def to_dict(self) -> dict:
        return {
            "started": self.started, "alerted_at": self.alerted_at,
            "time_to_detect_s": self.time_to_detect,
            "score_at_alert": round(self.score_at_alert, 3),
            "peak_score": round(self.peak_score, 3),
            "files_encrypted": len(self.encrypted_files),
            "files_lost_before_alert": self.files_lost_before_alert,
            "signals": self.signals,
            "sample_paths": self.first_paths[:20],
        }


@dataclass
class Update:
    """What one observation changed."""
    score: float
    signals: dict
    new_alert: bool = False
    incident: Incident | None = None


class RansomwareDetector:
    """Sliding-window ransomware scoring for one monitored machine.

    Feed it events in time order with :meth:`observe`; it returns the current
    score and whether this event raised a new alert. Deterministic and free of
    I/O, so it is unit-tested with synthetic event streams.
    """

    def __init__(self, *, window: float = WINDOW_SECONDS, threshold: float = ALERT_THRESHOLD,
                 known_extensions: frozenset = KNOWN_EXTENSIONS, clock=None) -> None:
        self.window = window
        # The alert is stamped with the wall-clock time the engine decided
        # (``clock``), so time to detect includes every real delay: the OS,
        # the watcher, the network. Without a clock (unit tests with
        # synthetic timestamps) the triggering event's time is used.
        self.clock = clock
        self.threshold = threshold
        self.known_extensions = known_extensions
        self._events: deque = deque()            # (timestamp, kind, key, detail)
        self.incident: Incident | None = None
        self.closed: list[Incident] = []

    # -- inputs ----------------------------------------------------------
    def observe(self, event: FimEvent) -> Update:
        ts = event.timestamp
        suspicious = False
        if event.decoy and event.action in ("modified", "renamed", "deleted"):
            self._push(ts, "decoy_touched", event.path,
                       "decoy {0} was {1}".format(event.path, event.action))
            suspicious = True
        if event.action in ("modified", "renamed", "deleted"):
            self._push(ts, "mass_modification", event.path, event.action)
        strength = encryption_strength(event)
        if strength:
            self._push(ts, "encrypted_content", event.path, strength)
            suspicious = True
        if event.action in ("renamed", "created") and event.after is not None:
            new_ext = PurePosixPath(event.path).suffix.lower()
            old_ext = PurePosixPath(event.old_path).suffix.lower() if event.old_path else None
            unknown_format = event.after.real_type not in COMPRESSED_FORMATS
            if new_ext and new_ext != old_ext and new_ext not in self.known_extensions \
                    and unknown_format and (event.action == "renamed" or strength):
                self._push(ts, "extension_cluster", new_ext, event.path)
                suspicious = suspicious or event.action == "renamed"
        if event.action == "created" and event.after is not None \
                and event.after.real_type == "text" and 0 < event.after.size <= NOTE_MAX_BYTES:
            path = PurePosixPath(event.path)
            self._push(ts, "note_candidate", (path.name.lower(), event.after.sha256),
                       str(path.parent))
        return self._evaluate(ts, event if suspicious else None, strength)

    def observe_command(self, command: str, timestamp: float, source: str = "process") -> Update:
        """A command line from a process sensor (Sysmon on Windows), or the
        text of a script written into a monitored folder."""
        hits = recovery_inhibition(command)
        for why in hits:
            self._push(timestamp, "recovery_inhibition", why, "{0}: {1}".format(source, why))
        return self._evaluate(timestamp, "command" if hits else None, 0.0)

    # -- scoring ---------------------------------------------------------
    def _push(self, ts: float, kind: str, key, detail) -> None:
        self._events.append((ts, kind, key, detail))

    def _expire(self, now: float) -> None:
        while self._events and self._events[0][0] < now - self.window:
            self._events.popleft()

    def signals(self, now: float) -> dict:
        self._expire(now)
        by_kind = defaultdict(list)
        for _, kind, key, detail in self._events:
            by_kind[kind].append((key, detail))
        out = {}

        encrypted = {}
        for key, strength in by_kind["encrypted_content"]:
            encrypted[key] = max(encrypted.get(key, 0.0), strength)
        if encrypted:
            out["encrypted_content"] = self._signal(
                "encrypted_content", sum(encrypted.values()),
                "{0} file(s) lost their header and became random".format(
                    sum(1 for v in encrypted.values() if v >= 1.0))
                + ("; {0} new random file(s) of no known type".format(
                    sum(1 for v in encrypted.values() if v < 1.0))
                   if any(v < 1.0 for v in encrypted.values()) else ""),
                sorted(encrypted)[:10])

        changed = {key for key, _ in by_kind["mass_modification"]}
        if changed:
            out["mass_modification"] = self._signal(
                "mass_modification", len(changed),
                "{0} existing file(s) modified, renamed or deleted in {1:.0f} s".format(
                    len(changed), self.window), sorted(changed)[:10])

        extensions = defaultdict(set)
        for ext, path in by_kind["extension_cluster"]:
            extensions[ext].add(path)
        if extensions:
            ext, paths = max(extensions.items(), key=lambda kv: len(kv[1]))
            if len(paths) >= 2:
                out["extension_cluster"] = self._signal(
                    "extension_cluster", len(paths),
                    "{0} file(s) got the same new extension {1}".format(len(paths), ext),
                    sorted(paths)[:10])

        folders_by_note = defaultdict(set)
        for (name, sha), folder in by_kind["note_candidate"]:
            folders_by_note[("name", name)].add(folder)
            if sha:
                folders_by_note[("sha", sha)].add(folder)
        if folders_by_note:
            (kind, value), folders = max(folders_by_note.items(), key=lambda kv: len(kv[1]))
            if len(folders) >= 2:
                label = value if kind == "name" else "identical content"
                named_like_note = kind == "name" and bool(_NOTE_NAME.search(value))
                out["ransom_note"] = self._signal(
                    "ransom_note", len(folders) + (1 if named_like_note else 0),
                    "the same text file ({0}) appeared in {1} folders".format(label, len(folders)),
                    sorted(folders)[:10])

        if by_kind["recovery_inhibition"]:
            reasons = sorted({detail for _, detail in by_kind["recovery_inhibition"]})
            out["recovery_inhibition"] = {
                "weight": WEIGHTS["recovery_inhibition"], "value": WEIGHTS["recovery_inhibition"],
                "count": len(reasons), "summary": "; ".join(reasons), "examples": reasons[:5],
                "attack": "T1490"}

        if by_kind["decoy_touched"]:
            details = sorted({detail for _, detail in by_kind["decoy_touched"]})
            out["decoy_touched"] = {
                "weight": WEIGHTS["decoy_touched"], "value": WEIGHTS["decoy_touched"],
                "count": len(details), "summary": "; ".join(details[:3]),
                "examples": details[:10]}
        return out

    @staticmethod
    def _signal(name: str, amount: float, summary: str, examples: list) -> dict:
        value = WEIGHTS[name] * min(1.0, amount / SCALE[name])
        return {"weight": WEIGHTS[name], "value": round(value, 4), "count": amount,
                "summary": summary, "examples": examples}

    @staticmethod
    def score_of(signals: dict) -> float:
        return round(min(1.0, sum(s["value"] for s in signals.values())), 4)

    def _evaluate(self, now: float, suspicious, strength: float) -> Update:
        if self.incident and now - self.incident.last_activity > QUIET_SECONDS:
            self.closed.append(self.incident)
            self.incident = None
        signals = self.signals(now)
        score = self.score_of(signals)
        if suspicious is not None:
            if self.incident is None:
                self.incident = Incident(started=now, last_activity=now)
            self.incident.last_activity = now
            if isinstance(suspicious, FimEvent):
                if len(self.incident.first_paths) < 50:
                    self.incident.first_paths.append(suspicious.path)
                if strength:
                    self.incident.encrypted_files.add(suspicious.path)
        new_alert = False
        if self.incident is not None:
            self.incident.peak_score = max(self.incident.peak_score, score)
            if self.incident.alerted_at is None and score >= self.threshold:
                self.incident.alerted_at = max(now, self.clock()) if self.clock else now
                self.incident.score_at_alert = score
                self.incident.files_lost_before_alert = len(self.incident.encrypted_files)
                self.incident.signals = signals
                new_alert = True
            elif self.incident.alerted_at is not None and score >= self.incident.score_at_alert:
                self.incident.signals = signals
        return Update(score=score, signals=signals, new_alert=new_alert, incident=self.incident)


def severity(score: float) -> str:
    if score >= CRITICAL_THRESHOLD:
        return "critical"
    if score >= ALERT_THRESHOLD:
        return "high"
    if score >= 0.35:
        return "medium"
    return "low"
