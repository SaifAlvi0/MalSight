"""Facts, sliding-window features and indicators for the sample's process tree."""
from __future__ import annotations

import bisect
import functools
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from malsight.behaviour.telemetry import Telemetry, norm
from malsight.core.commands import normalise, recovery_options, shadow_copies
from malsight.monitor.fim import real_type
from malsight.monitor.ransomware import ENCODED, KNOWN_EXTENSIONS, TEXT_CEILING

WINDOWS = (5, 30, 120)                 # burst, main, slow and stealthy

_SERVICE = re.compile(r"\b(net1?(\.exe)?\s+stop|sc(\.exe)?\s+(stop|config\s+\S+\s+start=\s*disabled)|"
                      r"taskkill(\.exe)?\s+.*/im)\b", re.I)
_LLM_HOST = re.compile(r"(^|\.)(api\.openai\.com|openai\.azure\.com|api\.anthropic\.com|"
                       r"generativelanguage\.googleapis\.com|api\.mistral\.ai|api\.groq\.com|"
                       r"api\.deepseek\.com|openrouter\.ai|api-inference\.huggingface\.co|"
                       r"router\.huggingface\.co|ollama\.com)$", re.I)
_LLM_PORTS = {11434, 1234}             # Ollama, LM Studio
_RUN_KEY = re.compile(r"\\currentversion\\run(once)?\\", re.I)
_SCRIPT = (".ps1", ".lua", ".vbs", ".js", ".py", ".bat", ".cmd", ".hta")
_NOTE = (".txt", ".html", ".htm", ".hta")


@functools.lru_cache(maxsize=4096)
def random_entropy(size: int) -> float:
    """Expected Shannon entropy of ``size`` truly random bytes. Small files
    cannot reach 8 bits/byte, so this is the right yardstick for them. Large
    files use the first-order bias of the estimate; for small ones that is not
    accurate enough, so the expectation is summed exactly (byte counts are
    Poisson distributed around size / 256)."""
    if size >= 16384:
        return 8.0 - 255.0 / (2.0 * size * math.log(2))
    mean = size / 256.0
    if mean <= 0:
        return 0.0
    p, expected = math.exp(-mean), 0.0
    for k in range(1, int(mean + 12 * math.sqrt(mean) + 20)):
        p *= mean / k
        expected += p * k * math.log2(k)
    return math.log2(size) - expected / mean


def content_change(before, m: dict, th: dict) -> set:
    """Which entropy indicators one measured file raises. ``before`` is the
    baseline FileRecord (or None for a file without one)."""
    size, flags = m["size"], set()
    if size < th["min_measure_bytes"]:
        return flags
    kind = real_type(bytes.fromhex(m["magic"]))
    expected = random_entropy(min(size, 8 << 20))
    is_random = m["entropy"] >= expected - th["random_margin"]
    head_random = m["head"] >= random_entropy(min(size, 4096)) - th["random_margin"]
    if kind == "data" and is_random and size >= 1280 and th["chi2_low"] <= m["chi2"] <= th["chi2_high"]:
        flags.add("UNIFORM_BYTES")
    if before is None:
        if kind == "data" and is_random:
            flags.add("HIGH_ENTROPY_NEW_FILE")
        return flags
    if before.real_type not in ("data", "empty") and kind == "data":
        flags.add("MAGIC_LOST")
    if before.entropy < th["entropy_jump_baseline"] and m["entropy"] - before.entropy >= th["entropy_jump"]:
        flags.add("ENTROPY_JUMP")
    if kind == "data" and before.entropy < th["entropy_jump_baseline"] \
            and 0 < m["random_blocks"] < m["blocks"]:
        flags.add("INTERMITTENT_BLOCKS")
    # A header that was kept or faked (audit F-06): "text" as random as
    # ciphertext, or a document that became one base64 string. A document that
    # turned into a zip is left alone: archivers do that, and whether the zip
    # is complete cannot be told from these measurements.
    if before.real_type not in ("data", "empty") and kind == "text" and (
            m["entropy"] >= TEXT_CEILING or (ENCODED[0] <= m["entropy"] <= ENCODED[1] and (
                "ENTROPY_JUMP" in flags or before.real_type != "text"))):
        flags.update(("MAGIC_LOST", "ENCRYPTED"))
    # Encrypted: the format is gone and the content looks random somewhere -
    # everywhere, at the start, in some blocks, or clearly more than before.
    # Compressed files keep a valid header, so they never get here.
    if "MAGIC_LOST" in flags and (is_random or head_random or flags & {
            "ENTROPY_JUMP", "INTERMITTENT_BLOCKS", "UNIFORM_BYTES"}):
        flags.add("ENCRYPTED")
    return flags


@dataclass
class Fact:
    ts: float
    kind: str
    key: str
    ids: tuple
    data: dict = field(default_factory=dict)


class FactBuilder:
    """Walks the events once, in time order, following each file through
    renames, and records facts about the sample's process tree."""

    def __init__(self, telemetry: Telemetry, baseline: dict, decoys: set, th: dict) -> None:
        self.t, self.th = telemetry, th
        self.base = {norm(p): r for p, r in baseline.items()}
        self.decoys = {norm(d) for d in decoys}
        self.facts: list[Fact] = []
        self.origin = {p: p for p in self.base}      # current path -> baseline path
        self.created: dict = {}                      # path -> event id
        self.encrypted_new: dict = {}                # created path -> (ts, size, measure id)
        self.by_stem = defaultdict(list)
        for p in self.base:
            self.by_stem[p.rsplit(".", 1)[0]].append(p)
        self.deleted: dict = {}                      # baseline path -> (ts, id)
        self.paired: set = set()
        self.write_state: dict = {}                  # write id -> (origin, renamed before, path)
        self.files: dict = {}                        # baseline or new path -> row for the report
        self.outsiders: dict = defaultdict(set)      # process outside the tree -> baseline files changed

    def add(self, ts, kind, key, ids, **data) -> None:
        self.facts.append(Fact(ts, kind, key, tuple(ids), data))

    def run(self) -> list[Fact]:
        for e in self.t.events:
            p = self.t.processes.get(e.guid)
            if p is None or not p.in_tree:
                self._outside(e, p)
            else:
                getattr(self, "_" + e.op, lambda *_: None)(e)
        self.facts.sort(key=lambda f: f.ts)
        return self.facts

    # -- files -------------------------------------------------------------
    def _canary(self, e, origin: str) -> None:
        if origin in self.decoys:
            self.add(e.ts, "canary", origin, [e.id], action=e.op)

    def _changed(self, e, origin: str) -> None:
        self.add(e.ts, "changed", origin, [e.id], dir=origin.rsplit("/", 1)[0])

    def _create(self, e) -> None:
        path = norm(e.path)
        if path in self.origin:
            return                                   # truncated and rewritten in place
        self.created[path] = e.id
        name = path.rsplit("/", 1)[-1]
        self.add(e.ts, "created", path, [e.id], dir=path.rsplit("/", 1)[0], name=name)

    def _write(self, e) -> None:
        path = norm(e.path)
        origin = self.origin.get(path)
        self.write_state[e.id] = (origin, origin is not None and origin != path, path)
        self.add(e.ts, "write", path, [e.id], bytes=e.data.get("bytes", 0),
                 dir=path.rsplit("/", 1)[0])
        if origin is not None:
            self._canary(e, origin)
            self._changed(e, origin)
        if path.endswith(_SCRIPT):
            self.add(e.ts, "script", path, [e.id])

    def _read(self, e) -> None:
        self.add(e.ts, "read", norm(e.path), [e.id], bytes=e.data.get("bytes", 0))

    def _list(self, e) -> None:
        self.add(e.ts, "listed", norm(e.path), [e.id])

    def _rename(self, e) -> None:
        old, new = norm(e.path), norm(e.to)
        origin = self.origin.pop(old, None)
        replaced = self.origin.get(new)
        if old in self.created:
            self.created[new] = self.created.pop(old)
        if old in self.encrypted_new:
            self.encrypted_new[new] = self.encrypted_new.pop(old)
        ext = lambda p: ("." + p.rsplit(".", 1)[-1]) if "." in p.rsplit("/", 1)[-1] else ""  # noqa: E731
        if origin is not None:
            self.origin[new] = origin
            self._canary(e, origin)
            self._changed(e, origin)
            if ext(new) != ext(origin) and ext(new) not in KNOWN_EXTENSIONS:
                self.add(e.ts, "ext_change", origin, [e.id], ext=ext(new))
        self.add(e.ts, "renamed", old, [e.id], to=new)
        if replaced is not None and origin is None and new in self.encrypted_new:
            self.deleted[replaced] = (e.ts, e.id)    # the encrypted copy replaced the original
            self._pair(replaced, new, e.ts, e.id)

    def _delete(self, e) -> None:
        path = norm(e.path)
        origin = self.origin.pop(path, None)
        self.add(e.ts, "deleted", path, [e.id])
        if origin is None:
            return
        self._canary(e, origin)
        self._changed(e, origin)
        self.deleted[origin] = (e.ts, e.id)
        copy = next((n for n in self.encrypted_new if self._mirror(n) == origin), None)
        if copy is None:                             # renamed beyond recognition: match by size
            size = self.base[origin].size
            copy = next((n for n, (ts, s, _) in self.encrypted_new.items()
                         if n not in self.paired and self._mirror(n) is None
                         and e.ts - ts <= 30 and abs(s - size) <= max(64, size * 0.05)), None)
        if copy:
            self._pair(origin, copy, e.ts, e.id)

    def _mirror(self, path: str) -> str | None:
        """The baseline file a new file copies: ``a.pdf.locked`` or ``a.locked``."""
        head = path.rsplit(".", 1)[0]
        if head in self.base:
            return head
        return next(iter(self.by_stem.get(head, [])), None)

    def _pair(self, origin: str, copy: str, ts: float, event_id: int) -> None:
        if origin in self.paired:
            return
        self.paired |= {origin, copy}
        self.add(ts, "encrypted", origin, [event_id, self.encrypted_new[copy][2]])
        self.add(ts, "class_c", origin, [event_id, self.encrypted_new[copy][2]], copy=copy)
        self._row(origin)["class"] = "C"

    def _row(self, key: str) -> dict:
        return self.files.setdefault(key, {"file": key})

    def _measure(self, e) -> None:
        state = self.write_state.get(e.data.get("of"))
        if state is None:
            return
        origin, renamed_first, path = state
        now = norm(e.path)
        source = origin or self._mirror(path)
        before = self.base.get(source) if source else None
        flags = content_change(before, e.data, self.th)
        row = self._row(source or path)
        row.update(entropy_after=round(e.data["entropy"], 2), head_after=round(e.data["head"], 2),
                   chi2_after=round(e.data["chi2"]), type_after=real_type(bytes.fromhex(e.data["magic"])),
                   path_after=now, flags=sorted(flags), blocks=e.data["blocks"],
                   random_blocks=e.data["random_blocks"], pid=e.pid)
        if before is not None:
            row.update(entropy_before=round(before.entropy, 2), type_before=before.real_type)
        for flag in flags - {"ENCRYPTED"}:
            self.add(e.ts, flag.lower(), source or path, [e.data["of"], e.id])
        self.add(e.ts, "measured", source or path, [e.id])
        encrypted = "ENCRYPTED" in flags
        if encrypted:
            self.add(e.ts, "encrypted", source, [e.data["of"], e.id])
        if origin is None:
            if encrypted or "HIGH_ENTROPY_NEW_FILE" in flags:
                self.encrypted_new[now] = (e.ts, e.data["size"], e.id)
                if source in self.deleted:
                    self._pair(source, now, e.ts, self.deleted[source][1])
        elif encrypted:
            kind = "B" if renamed_first else "A"
            row["class"] = kind
            self.add(e.ts, "class_" + kind.lower(), origin, [e.data["of"], e.id])

    # -- process, registry, network ------------------------------------------
    def _crypto_dll(self, e) -> None:
        self.add(e.ts, "crypto_dll", e.path.lower(), [e.id])

    def _command(self, e) -> None:
        text = e.data.get("command", "")
        for kind, hit in (("shadow", shadow_copies(text)), ("recovery", recovery_options(text)),
                          ("service", _SERVICE.search(normalise(text)))):
            if hit:
                self.add(e.ts, kind, text[:300], [e.id])
        lowered = norm(text)
        for f in self.facts:
            if f.kind == "script" and f.key in lowered:
                self.add(e.ts, "script_run", f.key, [*f.ids, e.id], command=text[:300])

    def _registry(self, e) -> None:
        if e.path.lower().endswith("\\wallpaper"):
            self.add(e.ts, "wallpaper", e.path, [e.id])
        elif _RUN_KEY.search(e.path):
            self.add(e.ts, "run_key", e.path, [e.id])

    def _dns(self, e) -> None:
        if _LLM_HOST.search(e.path.strip(".")):
            self.add(e.ts, "llm", e.path, [e.id])

    def _connect(self, e) -> None:
        if e.data.get("port") in _LLM_PORTS or _LLM_HOST.search(e.path):
            self.add(e.ts, "llm", "{0}:{1}".format(e.path, e.data.get("port")), [e.id])

    def _outside(self, e, process) -> None:
        """A process outside the sample's tree changing the seeded files:
        possible injection into a trusted process."""
        if e.op == "rename":
            origin = self.origin.pop(norm(e.path), None)
            if origin:
                self.origin[norm(e.to)] = origin
        elif e.op in ("write", "delete"):
            origin = self.origin.get(norm(e.path))
        else:
            return
        if origin is None or process is None or (self.t.started and e.ts < self.t.started):
            return
        self.outsiders[process.guid].add(origin)
        if len(self.outsiders[process.guid]) == 5 or origin in self.decoys:
            self.add(e.ts, "trusted_process", process.image, [e.id], pid=e.pid)


class WindowView:
    """Features of the facts that fall in ``(now - width, now]``."""

    def __init__(self, facts: list[Fact], times: list[float]) -> None:
        self.facts, self.times = facts, times

    def features(self, now: float, width: float) -> dict:
        lo, hi = bisect.bisect_right(self.times, now - width), bisect.bisect_right(self.times, now)
        by = defaultdict(dict)                 # kind -> key -> last fact (unique keys)
        count, dirs, seen_dirs, notes = Counter(), set(), set(), defaultdict(set)
        written = read = 0
        for f in self.facts[lo:hi]:
            by[f.kind][f.key] = f
            count[f.kind] += 1
            if f.kind in ("write", "changed"):
                dirs.add(f.data["dir"])
            elif f.kind == "listed":
                seen_dirs.add(f.key)
            if f.kind == "write":
                written += f.data["bytes"]
            elif f.kind == "read":
                read += f.data["bytes"]
            elif f.kind == "created" and f.data["name"].endswith(_NOTE):
                notes[f.data["name"]].add(f.data["dir"])
        exts = Counter(f.data["ext"] for f in by["ext_change"].values())
        # Encrypted copies (class C) change the extension too, without a rename.
        for f in by["class_c"].values():
            name = f.data["copy"].rsplit("/", 1)[-1]
            ext = "." + name.rsplit(".", 1)[-1] if "." in name else ""
            if f.key not in by["ext_change"] and ext not in KNOWN_EXTENSIONS:
                exts[ext] += 1
        changed, encrypted = len(by["changed"]), len(by["encrypted"])
        touched = len(set(by["changed"]) | set(by["encrypted"]))
        total_ext = sum(exts.values())
        spans = sorted(f.ts for f in by["encrypted"].values())
        return {
            "files_changed": changed, "files_created": len(by["created"]),
            "files_read": len(by["read"]), "files_deleted": count["deleted"],
            "renames": count["renamed"], "writes_per_s": round(count["write"] / width, 3),
            "bytes_written": written, "bytes_read": read, "bytes_out": 0,
            "dirs_changed": len(dirs), "dirs_visited": len(dirs | seen_dirs),
            "ext_changes": total_ext,
            "ext_uniformity": round(max(exts.values()) / total_ext, 3) if total_ext else 0.0,
            "top_extension": exts.most_common(1)[0][0] if exts else "",
            "entropy_jumps": len(by["entropy_jump"]), "uniform_bytes": len(by["uniform_bytes"]),
            "magic_lost": len(by["magic_lost"]),
            "intermittent": len(by["intermittent_blocks"]),
            "high_entropy_new": len(by["high_entropy_new_file"]),
            "transformed": encrypted,
            "transformed_share": round(encrypted / touched, 3) if touched else 0.0,
            "encryption_span_s": round(spans[-1] - spans[0], 2) if spans else 0.0,
            "class_a": len(by["class_a"]), "class_b": len(by["class_b"]),
            "class_c": len(by["class_c"]),
            "canaries": len(by["canary"]),
            "note_dirs": max((len(d) for d in notes.values()), default=0),
            "shadow_commands": len(by["shadow"]), "recovery_commands": len(by["recovery"]),
            "service_stops": len(by["service"]), "run_keys": len(by["run_key"]),
            "wallpaper": len(by["wallpaper"]), "llm_contacts": len(by["llm"]),
            "scripts_run": len(by["script_run"]), "crypto_dlls": len(by["crypto_dll"]),
            "trusted_process": len(by["trusted_process"]),
        }

    def evidence(self, now: float, width: float, kinds: tuple, limit: int = 60) -> list[int]:
        lo, hi = bisect.bisect_right(self.times, now - width), bisect.bisect_right(self.times, now)
        ids: list[int] = []
        for f in self.facts[lo:hi]:
            if f.kind in kinds:
                ids.extend(f.ids)
                if len(ids) >= limit:
                    break
        return ids[:limit]


# indicator -> (window, test(features, thresholds) -> count or 0, fact kinds that are its evidence)
INDICATORS = {
    "CANARY_TOUCHED": (120, lambda f, t: f["canaries"], ("canary",)),
    "HIGH_WRITE_RATE": (5, lambda f, t: f["files_changed"]
                        if f["files_changed"] >= t["high_write_files"] else 0, ("changed",)),
    "BROAD_TRAVERSAL": (30, lambda f, t: f["dirs_visited"]
                        if f["dirs_visited"] >= t["broad_dirs"] else 0, ("listed", "changed")),
    "MASS_EXTENSION_CHANGE": (30, lambda f, t: f["ext_changes"]
                              if f["ext_changes"] >= t["ext_changes"]
                              and f["ext_uniformity"] >= t["ext_uniformity"] else 0,
                              ("ext_change", "class_c")),
    "CONTENT_ENCRYPTED": (120, lambda f, t: f["transformed"], ("encrypted",)),
    "ENTROPY_JUMP": (120, lambda f, t: f["entropy_jumps"], ("entropy_jump",)),
    "MAGIC_LOST": (120, lambda f, t: f["magic_lost"], ("magic_lost",)),
    "UNIFORM_BYTES": (120, lambda f, t: f["uniform_bytes"], ("uniform_bytes",)),
    "INTERMITTENT_BLOCKS": (120, lambda f, t: f["intermittent"], ("intermittent_blocks",)),
    "CLASS_A_OVERWRITE": (120, lambda f, t: f["class_a"], ("class_a",)),
    "CLASS_B_MOVE": (120, lambda f, t: f["class_b"], ("class_b",)),
    "CLASS_C_PAIRS": (30, lambda f, t: f["class_c"]
                      if f["class_c"] >= t["class_c_pairs"] else 0, ("class_c",)),
    "RANSOM_NOTE_SPREAD": (120, lambda f, t: f["note_dirs"]
                           if f["note_dirs"] >= t["note_dirs"] else 0, ("created",)),
    "SHADOW_COPY_DELETE": (120, lambda f, t: f["shadow_commands"], ("shadow",)),
    "RECOVERY_DISABLED": (120, lambda f, t: f["recovery_commands"], ("recovery",)),
    "SERVICE_STOP_BURST": (30, lambda f, t: f["service_stops"]
                           if f["service_stops"] >= t["service_stops"] else 0, ("service",)),
    "RUN_KEY_WRITE": (120, lambda f, t: f["run_keys"], ("run_key",)),
    "WALLPAPER_CHANGE": (120, lambda f, t: f["wallpaper"], ("wallpaper",)),
    "LLM_CONTACT": (120, lambda f, t: f["llm_contacts"], ("llm",)),
    "SCRIPT_LINEAGE": (120, lambda f, t: f["scripts_run"], ("script_run",)),
    "READ_HEAVY": (30, lambda f, t: f["files_read"]
                   if f["files_read"] >= t["read_heavy_files"]
                   and f["files_changed"] * 5 < f["files_read"] else 0, ("read",)),
    # Nearly every Windows program loads a crypto DLL: only worth noting
    # together with a high write volume, and worth little even then.
    "CRYPTO_LIB_LOAD": (120, lambda f, t: f["crypto_dlls"]
                        if f["files_changed"] >= t["high_write_files"] else 0, ("crypto_dll",)),
    "TRUSTED_PROCESS_ANOMALY": (120, lambda f, t: f["trusted_process"], ("trusted_process",)),
}
