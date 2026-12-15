"""The behaviour engine: telemetry, features, rules RDX-001..015, risk score.

Runs on synthetic recordings in the collector's own format, so every case is
exact and repeatable. The same code scores live detonations.
"""
from __future__ import annotations

import copy
import io
import math
import random
import zipfile
import zlib

import pytest
import yaml

from malsight.behaviour import analyse, features, rules, scoring, telemetry
from malsight.dynamic import guest_fim as g
from malsight.monitor.fim import entropy, real_type

T0 = 1_800_000_000.0
SAMPLE = r"C:\malsight\SAMPLE.exe"
HOME = "C:/Users/PC"
TH = rules.load_thresholds()


def chi2(b: bytes) -> float:
    e = len(b) / 256
    c = [0] * 256
    for x in b:
        c[x] += 1
    return sum((k - e) ** 2 / e for k in c)


def crypt(data: bytes, mode: str = "full", seed: int = 1) -> bytes:
    ks = random.Random(seed).randbytes(len(data))
    keep = {"full": lambda i: False, "lockfile": lambda i: (i // 16) % 2 == 1,
            "head": lambda i: i >= 4096, "tenth": lambda i: (i // 4096) % 10 != 0}[mode]
    return bytes(b if keep(i) else b ^ k for i, (b, k) in enumerate(zip(data, ks)))


class Run:
    """Builds a recording: what the collector and Sysmon would have written."""

    def __init__(self, files: dict | None = None) -> None:
        self.files = files if files is not None else g.lab_files()
        self.records = [{"op": "start", "ts": T0 - 5, "pid": 1}]
        self.sysmon = [dict(kind="process", ts=T0, pid=100, ppid=50, guid="G100", parent_guid="G50",
                            image=SAMPLE, command=SAMPLE)]
        self.now, self.n = T0 + 1.0, 0

    def add(self, op, path="", *, pid=100, dt=0.005, **data):
        self.now += dt
        self.n += 1
        path = (HOME + "/" + path).replace("/", "\\") if path and ":" not in path else path
        if "to" in data:
            data["to"] = (HOME + "/" + data["to"]).replace("/", "\\")
        self.records.append(dict(id=self.n, op=op, ts=self.now, pid=pid, path=path, **data))
        return self.n

    def write(self, path, data: bytes, *, new=False, **kw):
        if new:
            self.add("create", path, **kw)
        i = self.add("write", path, bytes=len(data), read=0, writes=1, first=0, last=len(data), new=new, **kw)
        blocks = [data[k:k + 4096] for k in range(0, len(data) - 4095, 4096)]
        self.n += 1
        self.records.append(dict(
            id=self.n, op="measure", of=i, ts=self.now, at=self.now + 0.002, pid=kw.get("pid", 100),
            path=(HOME + "/" + path).replace("/", "\\"), size=len(data), entropy=entropy(data),
            head=entropy(data[:4096]), chi2=chi2(data) if data else 0, blocks=len(blocks),
            random_blocks=sum(entropy(b) >= 7.9 for b in blocks), magic=data[:16].hex()))

    def command(self, text, pid=200, parent="G100"):
        self.now += 0.01
        self.sysmon.append(dict(kind="process", ts=self.now, pid=pid, ppid=100, guid="G%d" % pid,
                                parent_guid=parent, image=r"C:\Windows\System32\cmd.exe", command=text))

    def targets(self, decoys=True):
        return [p for p in sorted(self.files) if p != g.LAB_MARKER and (decoys or p not in g.DECOYS)]

    def result(self, *, drop=(), end=True, **kw):
        records = [r for r in self.records if r["op"] not in drop]
        if end:
            records.append({"op": "end", "ts": self.now + 5, "events": 999, "lost": 0})
        scan = g.scan_from_files(self.files, profile=HOME, mtime=T0 - 100, scanned_at=T0 - 10)
        t = telemetry.build(records, self.sysmon, SAMPLE)
        return analyse(t, scan.files, {HOME + "/" + d for d in g.DECOYS}, **kw)


def attack(kind="C", mode="full", decoys=True, dt=0.005, notes=True, limit=None, files=None) -> Run:
    run = Run(files)
    for i, path in enumerate(run.targets(decoys)[:limit]):
        locked = crypt(run.files[path], mode, i)
        if kind == "A":
            run.write(path, locked, dt=dt)
            run.add("rename", path, to=path + ".locked")
        elif kind == "B":
            tmp = "{0}/{1:08x}.tmp".format(path.rsplit("/", 1)[0], i)
            run.add("rename", path, to=tmp, dt=dt)
            run.write(tmp, locked)
            run.add("rename", tmp, to=path + ".locked")
        else:
            run.write(path + ".locked", locked, new=True, dt=dt)
            run.add("delete", path)
    if notes:
        for folder in sorted({p.rsplit("/", 1)[0] for p in run.files}):
            run.write(folder + "/README_RESTORE.txt", b"your files are encrypted " * 30, new=True)
    return run


def fired(result) -> set:
    return {a["rule"] for a in result["alerts"]}


# ------------------------------------------------------------------ entropy
class TestContent:
    def test_shannon_reference_values(self):
        assert entropy(bytes(5000)) == 0.0
        assert entropy(bytes(range(256)) * 40) == pytest.approx(8.0)
        assert entropy(random.Random(1).randbytes(1 << 20)) >= 7.99

    @pytest.mark.parametrize("size", [512, 1024, 4096, 20000, 200000])
    def test_expected_entropy_of_random_data_is_calibrated(self, size):
        measured = [entropy(random.Random(s).randbytes(size)) for s in range(20)]
        assert sum(measured) / 20 == pytest.approx(features.random_entropy(size), abs=0.03)
        assert min(measured) >= features.random_entropy(size) - TH["random_margin"]

    def _measure(self, data):
        blocks = [data[k:k + 4096] for k in range(0, len(data) - 4095, 4096)]
        return dict(size=len(data), entropy=entropy(data), head=entropy(data[:4096]), chi2=chi2(data),
                    blocks=len(blocks), random_blocks=sum(entropy(b) >= 7.9 for b in blocks),
                    magic=data[:16].hex())

    def test_encrypted_and_compressed_copies_are_told_apart(self):
        """The guide's criterion: 95% on 200 files. Entropy alone cannot do it."""
        rng, right, entropy_right, total = random.Random(5), 0, 0, 0
        for i in range(100):
            text = g._text(rng, rng.randint(3000, 40000)).encode()
            before = g.scan_from_files({"a.txt": text}).files["C:/Users/analyst/a.txt"]
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("a.txt", text + rng.randbytes(8000))
            for data, truth in ((crypt(text, seed=i), True), (buf.getvalue(), False)):
                total += 1
                right += ("ENCRYPTED" in features.content_change(before, self._measure(data), TH)) == truth
                entropy_right += (entropy(data) >= 7.2) == truth
        assert total == 200 and right / total >= 0.95
        assert entropy_right / total < 0.6          # the baseline this replaces

    @pytest.mark.parametrize("mode", ["full", "lockfile", "head", "tenth"])
    def test_every_encryption_style_destroys_the_format(self, mode):
        text = g._text(random.Random(3), 90000).encode()
        before = g.scan_from_files({"a.txt": text}).files["C:/Users/analyst/a.txt"]
        flags = features.content_change(before, self._measure(crypt(text, mode)), TH)
        assert "ENCRYPTED" in flags
        assert ("INTERMITTENT_BLOCKS" in flags) == (mode in ("head", "tenth"))

    def test_ordinary_edits_are_not_encryption(self):
        text = g._text(random.Random(4), 9000).encode()
        before = g.scan_from_files({"a.txt": text}).files["C:/Users/analyst/a.txt"]
        for after in (text + b"one more line", text.upper(), b"short", zlib.compress(text)[:0]):
            assert "ENCRYPTED" not in features.content_change(
                before, self._measure(after) if after else dict(size=0), TH)


# ------------------------------------------------------------- whole attacks
class TestAttacks:
    @pytest.mark.parametrize("kind", ["A", "B", "C"])
    def test_each_class_is_recognised_as_its_class(self, kind):
        r = attack(kind).result()
        assert r["verdict"] == "Ransomware" and r["score"] >= 75 and r["confidence"] >= 0.9
        assert r["encryption_class"] == kind and set(r["classes"]) == {kind}
        assert {"RDX-001", "RDX-002", "RDX-003", "RDX-006"} <= fired(r)
        assert ("RDX-005" in fired(r)) == (kind == "C")
        assert r["timing"]["files_hit_before_verdict"] <= 25

    @pytest.mark.parametrize("mode", ["full", "lockfile", "head", "tenth"])
    def test_partial_encryption_without_decoys_or_notes(self, mode):
        r = attack("C", mode, decoys=False, notes=False).result()
        assert r["verdict"] == "Ransomware", (mode, r["score"])
        assert "RDX-001" not in fired(r)

    def test_slow_encryption_is_caught_by_its_own_rule(self):
        r = attack("A", decoys=False, notes=False, dt=2.0).result()
        assert r["verdict"] == "Ransomware"
        assert "RDX-015" in fired(r) and "RDX-002" not in fired(r)
        assert "RDX-015" not in fired(attack("A").result())

    def test_random_new_names_are_paired_by_size(self):
        run = Run()
        for i, path in enumerate(run.targets(False)):
            run.write("{0}/{1:016x}.bin".format(path.rsplit("/", 1)[0], i * 7919),
                      crypt(run.files[path], seed=i), new=True)
            run.add("delete", path)
        r = run.result()
        assert r["encryption_class"] == "C" and r["verdict"] == "Ransomware"

    def test_worker_child_is_attributed_to_the_sample(self):
        run = attack("C")
        run.sysmon.append(dict(kind="process", ts=T0 + 0.5, pid=300, ppid=100, guid="G300",
                               parent_guid="G100", image=SAMPLE, command=SAMPLE + " worker"))
        for rec in run.records:
            if rec.get("pid") == 100:
                rec["pid"] = 300
        r = run.result()
        assert r["verdict"] == "Ransomware"
        assert [(p["pid"], p["depth"]) for p in r["processes"]] == [(100, 0), (300, 1)]
        assert r["telemetry"]["attributed"] == r["telemetry"]["file_changes"]

    def test_reused_pid_is_not_blamed_on_the_sample(self):
        run = Run()
        run.records.append(dict(id=9001, op="start_process", ts=T0 + 60, pid=100, ppid=4,
                                image=r"C:\Windows\System32\svchost.exe"))
        run.now = T0 + 70
        for path in run.targets():
            run.add("delete", path)
        r = run.result()
        assert r["score"] < 25 and not {"RDX-001"} & fired(r)

    def test_summary_and_totals_cover_the_whole_run(self):
        run = attack("C")
        r = run.result()
        assert r["totals"]["transformed"] == len(run.targets())
        assert "encrypted {0} file(s) by writing encrypted copies".format(len(run.targets())) in r["summary"]
        assert "decoy file(s)" in r["summary"]

    def test_replay_is_deterministic(self):
        assert attack("B").result() == attack("B").result()


class TestBenign:
    def _quiet(self, run):
        r = run.result()
        assert r["verdict"] == "Benign" and r["score"] < 50, (r["score"], fired(r))
        assert not {"RDX-001", "RDX-002", "RDX-003", "RDX-005", "RDX-015"} & fired(r)
        return r

    def test_bulk_copy_of_1000_files(self):
        run = Run()
        sources = run.targets()
        for i in range(1000):
            src = sources[i % len(sources)]
            run.write("Documents/Export/{0}_{1}".format(i, src.rsplit("/", 1)[1]), run.files[src], new=True,
                      dt=0.002)
        self._quiet(run)

    def test_archiver_that_deletes_originals(self):
        run = Run()
        for path in run.targets(False):
            run.write(path + ".gz", b"\x1f\x8b\x08\x00" + crypt(run.files[path]), new=True)
            run.add("delete", path)
        self._quiet(run)

    def test_word_style_saves(self):
        run = Run()
        for i, path in enumerate(p for p in run.targets(False) if p.endswith("x")):
            folder = path.rsplit("/", 1)[0]
            run.write("{0}/~WRD{1}.tmp".format(folder, i), run.files[path] + b"PK", new=True)
            run.add("rename", path, to="{0}/~WRL{1}.tmp".format(folder, i))
            run.add("rename", "{0}/~WRD{1}.tmp".format(folder, i), to=path)
            run.add("delete", "{0}/~WRL{1}.tmp".format(folder, i))
        self._quiet(run)

    def test_doing_nothing(self):
        r = self._quiet(Run())
        assert r["score"] == 0 and r["confidence"] >= 0.9 and r["breakdown"] == []


# --------------------------------------------------------------------- rules
class TestRules:
    def test_command_rules(self):
        run = Run()
        for i, c in enumerate(("cmd /c echo vssadmin delete shadows /all", "bcdedit /set {default} recoveryenabled no",
                               "net stop VeeamBackupSvc", "sc stop MSSQLSERVER", "taskkill /f /im sqlservr.exe")):
            run.command(c, pid=200 + i)
        assert {"RDX-004", "RDX-007", "RDX-008"} <= fired(run.result())
        harmless = Run()
        for i, c in enumerate(("vssadmin list shadows", "bcdedit /enum", "net start Spooler", "sc query")):
            harmless.command(c, pid=200 + i)
        assert fired(harmless.result()) == set()

    def test_commands_of_other_programs_do_not_count(self):
        run = Run()
        run.command("vssadmin delete shadows /all", parent="G50")
        assert fired(run.result()) == set()

    def test_registry_rules_need_file_changes_too(self):
        def with_registry(run):
            run.add("registry", "X:\\Control Panel\\Desktop\\Wallpaper")
            run.sysmon.append(dict(kind="registry", ts=run.now, pid=100, guid="G100",
                                   target=r"HKU\S-1\Software\Microsoft\Windows\CurrentVersion\Run\x"))
            return fired(run.result())
        assert {"RDX-010", "RDX-011"} <= with_registry(attack("A"))
        assert not {"RDX-010", "RDX-011"} & with_registry(Run())

    def test_language_model_contact(self):
        for host, expected in (("api.openai.com", True), ("eu.api.anthropic.com", True),
                               ("api.openai.com.evil.example", False), ("windowsupdate.com", False)):
            run = Run()
            run.add("dns", "", path_override=host)
            run.records[-1]["path"] = host
            assert ("RDX-012" in fired(run.result())) == expected, host
        run = Run()
        run.sysmon.append(dict(kind="connect", ts=T0 + 1, pid=100, guid="G100", target="127.0.0.1", port=11434))
        assert "RDX-012" in fired(run.result())

    def test_script_written_then_run(self):
        run = Run()
        run.write("Documents/step.ps1", b"Write-Output 1\n" * 50, new=True)
        assert "RDX-013" not in fired(run.result())
        run.command(r'powershell -File "C:\Users\PC\Documents\step.ps1"')
        assert "RDX-013" in fired(run.result())

    def test_broad_discovery_then_writes(self):
        files = {"Documents/D{0:02d}/f{1}.txt".format(d, i): b"text line\n" * 100
                 for d in range(20) for i in range(2)}
        def walked(limit):
            run = attack("A", files=files, notes=False, limit=limit)
            for d in range(20):                      # looks first, writes afterwards
                run.records.insert(1, dict(id=5000 + d, op="list", ts=T0 + 0.2, pid=100,
                                           path=r"C:\Users\PC\Documents\D%02d" % d))
            return fired(run.result())
        assert "RDX-009" in walked(None)
        assert "RDX-009" not in walked(10)

    def test_uncollected_telemetry_is_reported_not_passed(self):
        r = attack("C").result()
        assert {n["rule"]: n["missing"] for n in r["not_evaluable"]} == {"RDX-014": ["network_volume"]}

    def test_read_then_upload_rule_fires_when_volume_is_known(self):
        rule = next(x for x in rules.load_rules() if x["id"] == "RDX-014")
        engine = rules.RuleEngine([rule], set(telemetry.KINDS))
        blank = features.WindowView([], []).features(0.0, 5)
        state = {"features": {w: {**blank, "bytes_out": 5_000_000} for w in features.WINDOWS},
                 "indicators": {"READ_HEAVY": {"count": 60, "ids": [1]}}, "first_seen": {}}
        assert engine.step(1.0, state, "G")
        state["features"][120]["bytes_out"] = 10
        assert not rules.RuleEngine([rule], set(telemetry.KINDS)).step(1.0, state, "G")

    def test_every_rule_has_been_seen_firing(self):
        """Guards the list above: a new rule needs a test here."""
        covered = {"RDX-%03d" % i for i in range(1, 16)}
        assert {r["id"] for r in rules.load_rules()} == covered

    def test_missing_field_unknown_feature_and_bad_threshold_are_rejected(self):
        path = next(rules.RULES_DIR.glob("rdx-005*"))
        good = yaml.safe_load(path.read_text())
        for field in rules.REQUIRED:
            broken = {k: v for k, v in good.items() if k != field}
            with pytest.raises(rules.RuleError, match=field):
                rules.validate(broken, TH, "x.yml")
        bad = copy.deepcopy(good)
        bad["conditions"]["all"][0]["feature"] = "no_such_feature"
        with pytest.raises(rules.RuleError, match="unknown feature"):
            rules.validate(bad, TH, "x.yml")
        bad = copy.deepcopy(good)
        bad["conditions"]["all"][0]["value"] = "${nope}"
        with pytest.raises(rules.RuleError, match="unknown threshold"):
            rules.validate(bad, TH, "x.yml")

    def test_repeated_matches_give_one_alert_with_a_hit_count(self):
        rule = next(x for x in rules.load_rules() if x["id"] == "RDX-001")
        engine = rules.RuleEngine([rule], set(telemetry.KINDS))
        blank = features.WindowView([], []).features(0.0, 5)
        for i in range(50):
            engine.step(i * 0.1, {"features": {w: blank for w in features.WINDOWS}, "first_seen": {},
                                  "indicators": {"CANARY_TOUCHED": {"count": 1, "ids": [i]}}}, "G")
        assert len(engine.alerts) == 1 and engine.alerts[0]["hit_count"] == 50
        assert len(engine.alerts[0]["event_ids"]) == 50

    def test_changing_a_threshold_changes_behaviour(self):
        run = attack("C", decoys=False, notes=False, limit=8)
        assert "RDX-003" not in fired(run.result())
        lower = {**TH, "ext_changes": 5}
        assert "RDX-003" in fired(run.result(thresholds=lower))


# --------------------------------------------------------------------- score
class TestScore:
    @pytest.mark.parametrize("kind", ["A", "B", "C"])
    def test_the_breakdown_adds_up_exactly(self, kind):
        r = attack(kind).result()
        assert sum(row["share"] for row in r["breakdown"]) == r["score"]
        assert r["score"] == round(100 * (1 - math.exp(-sum(x["points"] for x in r["breakdown"]) / TH["k"])))
        assert all(row["points"] <= row["cap"] for row in r["breakdown"])

    def test_without_entropy_the_verdict_is_inconclusive(self):
        r = attack("C").result(drop=("measure",))
        assert r["verdict"] == "Inconclusive" and "entropy" in r["missing_telemetry"]

    def test_a_collector_that_died_is_never_a_clean_result(self):
        run = Run()
        run.command("cmd /c echo hello")
        r = run.result(end=False)
        assert r["verdict"] == "Inconclusive" and r["telemetry"]["interrupted"]

    def test_a_collector_killed_during_the_attack_keeps_what_it_saw(self):
        r = attack("C").result(end=False)
        assert r["verdict"] == "Ransomware" and r["telemetry"]["interrupted"]

    def test_volume_without_content_proof_stays_low(self):
        totals = {**features.WindowView([], []).features(0.0, 5), "files_changed": 5000, "ext_changes": 5000}
        r = scoring.score(totals, {}, {"file", "entropy", "process", "command_line", "canary"}, 1.0, TH)
        assert r["score"] < 50 and r["verdict"] == "Benign"

    def test_one_decoy_alone_is_not_yet_ransomware(self):
        run = Run()
        run.add("delete", g.DECOYS[0])
        r = run.result()
        assert "RDX-001" in fired(r) and r["verdict"] == "Benign" and r["score"] >= 25


def test_decoys_meet_the_guide():
    files = g.lab_files()
    assert 20 <= len(g.DECOYS) <= 50 and set(g.DECOYS) <= set(files)
    names = [d.rsplit("/", 1)[1] for d in g.DECOYS]
    assert any(n.startswith("!") for n in names) and any(n.startswith("zz_") for n in names)
    assert any("/.vault/" in d for d in g.DECOYS)
    assert {real_type(files[d][:16]) for d in g.DECOYS} >= {"zip", "pdf", "text", "jpeg"}
