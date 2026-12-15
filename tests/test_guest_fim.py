"""FIM and ransomware detection inside the analysis VM (malsight.dynamic.guest_fim).

The guest scan is C#/PowerShell; here the same fingerprint is computed on the
host (``scan_from_files``) so the comparison and the ransomware replay are
tested with exact, synthetic before/after states of the seeded lab.
"""
from __future__ import annotations

import io
import os
import random
import zipfile

import pytest

from malsight.dynamic import guest_fim as g
from malsight.monitor.fim import FileRecord, FimEvent
from malsight.monitor.ransomware import encryption_strength

T0 = 1_800_000_000.0          # baseline scan time (epoch seconds)
START = T0 + 5                # the sample starts


def _keystream(n: int, seed: int) -> bytes:
    return random.Random(seed).randbytes(n)


def _encrypt(data: bytes, mode: str, seed: int) -> bytes:
    ks = _keystream(len(data), seed)
    if mode == "full":
        return bytes(a ^ b for a, b in zip(data, ks))
    if mode == "intermittent":            # every other 16-byte block (LockFile)
        return bytes((a ^ b) if (i // 16) % 2 == 0 else a
                     for i, (a, b) in enumerate(zip(data, ks)))
    if mode == "headonly":                # first 4 KB (BlackCat "head only")
        head = bytes(a ^ b for a, b in zip(data[:4096], ks))
        return head + data[4096:]
    raise ValueError(mode)


def _ransomware(files: dict, mode: str = "full", notes: bool = True) -> tuple:
    """What the simulator does to the lab: <name>.msenc + delete, notes."""
    out, mtime, t = {}, {}, START + 0.5
    for i, (rel, data) in enumerate(sorted(files.items())):
        if rel == g.LAB_MARKER:
            out[rel], mtime[rel] = data, T0 - 100
            continue
        t += 0.02
        out[rel + ".msenc"], mtime[rel + ".msenc"] = _encrypt(data, mode, i), t
    if notes:
        for folder in sorted({r.rsplit("/", 1)[0] for r in files}):
            t += 0.01
            note = folder + "/README_MALSIGHT_RESTORE.txt"
            out[note], mtime[note] = b"MalSight ransomware SIMULATION.", t
    return out, mtime


def _before(files: dict) -> g.GuestScan:
    return g.scan_from_files(files, mtime=T0 - 100, scanned_at=T0)


VSS = [(START + 0.2, "cmd.exe /c echo vssadmin delete shadows /all /quiet")]


# --------------------------------------------------------------------------
class TestLab:
    def test_lab_is_deterministic_and_realistic(self):
        a, b = g.lab_files(), g.lab_files()
        assert a == b
        manifest = g.lab_manifest()
        assert manifest["files"] == len(a) >= 50
        # Office documents, PDFs, text and compressed media: the benign
        # high-entropy formats an entropy-only detector confuses with ransomware.
        for kind in ("pdf", "zip", "text", "jpeg", "png"):
            assert manifest["by_type"].get(kind), kind
        assert g.LAB_MARKER in a
        for decoy in g.DECOYS:
            assert decoy in a

    def test_archive_holds_every_file(self):
        with zipfile.ZipFile(io.BytesIO(g.build_lab_archive())) as z:
            assert sorted(z.namelist()) == sorted(g.lab_files())

    def test_guest_scripts_watch_the_fim_locations(self):
        for location in ("Documents", "Desktop", "Pictures", "Startup", "System32\\Tasks",
                         "drivers\\etc\\hosts"):
            assert location in g.SCAN_PS1
        assert "Expand-Archive" in g.SEED_PS1


class TestParse:
    def test_parse_scan_reads_the_guest_format(self):
        text = ("#scan_utc\t1800000000.500\n"
                "C:/Users/pc/Documents/MalSightLab/Finance/finance_01.pdf\t1234\t1799999999.000\t"
                "ab" * 32 + "\t4.5000\t4.4000\t9000.0\t255044462d312e340a\n"
                "C:/Users/pc/Documents/MalSightLab/!000_Contracts_DO_NOT_DELETE.docx\t10\t"
                "1799999999.000\t" + "cd" * 32 + "\t7.9\t7.9\t250.0\t504b0304\n"
                "garbage line\n")
        scan = g.parse_scan(text)
        assert scan.scanned_at == 1800000000.5
        assert len(scan.files) == 2
        pdf = scan.files["C:/Users/pc/Documents/MalSightLab/Finance/finance_01.pdf"]
        assert pdf.real_type == "pdf" and pdf.size == 1234 and not pdf.decoy
        decoy = scan.files["C:/Users/pc/Documents/MalSightLab/!000_Contracts_DO_NOT_DELETE.docx"]
        assert decoy.decoy and decoy.real_type == "zip"

    def test_utc_to_epoch_handles_sysmon_formats(self):
        a = g.utc_to_epoch("2026-12-13T03:43:05.1234567Z")
        b = g.utc_to_epoch("2026-12-13 03:43:05.123")
        assert a is not None and abs(a - b) < 0.01
        assert g.utc_to_epoch("") is None and g.utc_to_epoch("not a time") is None


class TestRansomware:
    @pytest.mark.parametrize("mode", ["full", "intermittent", "headonly"])
    def test_every_encryption_style_is_detected(self, mode):
        files = g.lab_files()
        after_files, mtime = _ransomware(files, mode)
        after = g.scan_from_files(after_files, mtime=mtime, scanned_at=START + 60)
        result = g.analyse(_before(files), after, commands=VSS, sample_started=START)
        rw = result.ransomware
        assert rw["detected"], (mode, rw)
        assert rw["files_lost_before_alert"] is not None
        assert rw["files_lost_before_alert"] <= 5            # caught early, not at the end
        assert rw["time_to_detect_s"] is not None and rw["time_to_detect_s"] < 10
        assert {"encrypted_content", "decoy_touched", "ransom_note",
                "recovery_inhibition"} <= set(rw["signals"])
        assert result.summary["renamed"] == len(files) - 1
        assert result.summary["headers_lost"] >= len(files) - 10
        ops = {e["operation"]: e for e in result.dynamic_events}
        assert ops["RansomwareBehaviour"]["severity"] == "critical"
        assert ops["RansomwareBehaviour"]["detail"]["attack_technique"] == "T1486"
        assert "DecoyFileTouched" in ops and "RansomNoteDropped" in ops

    def test_without_the_command_line_encryption_alone_still_alerts(self):
        files = g.lab_files()
        after_files, mtime = _ransomware(files, "full", notes=False)
        after = g.scan_from_files(after_files, mtime=mtime, scanned_at=START + 60)
        result = g.analyse(_before(files), after)
        assert result.ransomware["detected"]
        assert "recovery_inhibition" not in result.ransomware["signals"]

    def test_file_level_events_carry_no_weight_of_their_own(self):
        files = g.lab_files()
        after_files, mtime = _ransomware(files)
        after = g.scan_from_files(after_files, mtime=mtime, scanned_at=START + 60)
        result = g.analyse(_before(files), after, commands=VSS, sample_started=START)
        per_file = [e for e in result.dynamic_events if e["operation"] == "FileEncrypted"]
        assert per_file and all(e["severity"] == "informational" for e in per_file)


class TestBenign:
    def test_nothing_changed_is_silent(self):
        files = g.lab_files()
        result = g.analyse(_before(files), g.scan_from_files(files, mtime=T0 - 100,
                                                             scanned_at=START + 60))
        assert not result.ransomware["detected"]
        assert result.events == [] and result.dynamic_events == []

    def test_backup_zip_edits_and_renames_do_not_alert(self):
        """The benign control (ms_benign_backup.exe): many new files, a new
        ZIP, appended notes, *.csv -> *.csv.bak, a deleted archive."""
        files = g.lab_files()
        after_files, mtime, t = dict(files), {k: T0 - 100 for k in files}, START
        lab = "Documents/{0}".format(g.LAB_DIR)
        for rel, data in sorted(files.items()):
            if rel.startswith(lab + "/"):
                t += 0.01
                copy = "{0}/Backup_20261213/{1}".format(lab, rel[len(lab) + 1:])
                after_files[copy], mtime[copy] = data, t
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as z:
            for rel, data in files.items():
                if "/Finance/" in rel:
                    z.writestr(rel.rsplit("/", 1)[1], data)
        t += 0.1
        after_files[lab + "/Finance_backup.zip"], mtime[lab + "/Finance_backup.zip"] = \
            zbuf.getvalue(), t
        for rel in list(files):
            if rel.endswith("_notes.txt"):
                t += 0.01
                after_files[rel], mtime[rel] = files[rel] + b"\r\nReviewed 2026-12-13\r\n", t
            if rel.endswith("_export.csv"):
                t += 0.01
                after_files[rel + ".bak"], mtime[rel + ".bak"] = after_files.pop(rel), t
        del after_files[lab + "/Archive/old_reports_2025.zip"]
        after = g.scan_from_files(after_files, mtime=mtime, scanned_at=START + 60)
        result = g.analyse(_before(files), after, sample_started=START)
        assert not result.ransomware["detected"], result.ransomware
        assert result.summary["created"] >= 30          # lots happened ...
        assert result.summary["encrypted"] == 0         # ... none of it encryption
        assert not result.summary["decoys_touched"]
        change = [e for e in result.dynamic_events if e["operation"] == "FileIntegrityChange"]
        assert change and change[0]["severity"] == "informational"   # context, no weight


class TestFimLocations:
    def test_startup_folder_drop_is_mapped_to_attack(self):
        files = g.lab_files()
        before = _before(files)
        after = g.scan_from_files(files, mtime=T0 - 100, scanned_at=START + 60)
        path = "C:/Users/analyst/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/" \
               "Startup/updater.lnk"
        after.files[path] = FileRecord(path=path, size=900, mtime=START + 2, mode=0, uid=0,
                                       gid=0, sha256="ee" * 32, entropy=4.0, real_type="data",
                                       header="4c00", head_entropy=4.0)
        result = g.analyse(before, after, sample_started=START)
        hit = [e for e in result.dynamic_events if e["detail"].get("attack_technique")]
        assert hit and hit[0]["detail"]["attack_technique"] == "T1547.001"
        assert hit[0]["severity"] == "high"
        assert "T1547.001" in result.summary["attack_locations"]


class TestScheduledTasks:
    """A task is judged by what it runs: Windows updates its own all the time."""
    PATH = "C:/Windows/System32/Tasks/Microsoft/Windows/SoftwareProtectionPlatform/SvcRestartTask"

    def _event(self, old, new, commands=(), before=True):
        files = g.lab_files()
        first = _before(files)
        after = g.scan_from_files(files, mtime=T0 - 100, scanned_at=START + 60)
        for scan, task, sha, when in ((first, old, "aa", T0 - 100), (after, new, "bb", START + 2)):
            if scan is first and not before:
                continue
            scan.files[self.PATH] = FileRecord(path=self.PATH, size=4000, mtime=when, mode=0, uid=0, gid=0,
                                               sha256=sha * 32, entropy=4.0, real_type="data", header="fffe",
                                               head_entropy=4.0)
            if task:
                scan.tasks[self.PATH] = task
        result = g.analyse(first, after, commands=[(START, c) for c in commands], sample_started=START)
        return result, next(e for e in result.dynamic_events if e["detail"].get("task"))

    def test_the_same_command_is_a_note_without_weight(self):
        result, event = self._event(("h1", "sc.exe start sppsvc"), ("h1", "sc.exe start sppsvc"), ["S.exe"])
        assert event["severity"] == "informational" and "attack_technique" not in event["detail"]
        assert "same command" in event["detail"]["task"]["why"]
        assert result.summary["attack_locations"] == [] and result.summary["routine_task_updates"] == 1

    @pytest.mark.parametrize("old,new,commands,before", [
        (("h1", "sc.exe start sppsvc"), ("h2", "evil.exe"), [], True),              # runs something else
        (("h1", "x"), ("h1", "x"), ["schtasks /change /tn X /enable"], True),       # the sample manages tasks
        (("h1", "x"), None, [], True), (None, ("h1", "x"), [], True),               # could not be read
        (None, ("h1", "x"), [], False)])                                           # new
    def test_everything_else_stays_high(self, old, new, commands, before):
        result, event = self._event(old, new, commands, before)
        assert event["severity"] == "high" and event["detail"]["attack_technique"] == "T1053.005"
        assert result.summary["attack_locations"] == ["T1053.005"]

    def test_the_scan_carries_the_task(self):
        line = "\t".join([self.PATH, "10", "1.0", "aa" * 32, "4.0", "4.0", "1.0", "fffe"])
        scan = g.parse_scan(line + "\tabc\tcmd.exe /c x\n" + line.replace("SvcRestartTask", "Other") + "\t\t")
        assert scan.tasks == {self.PATH: ("abc", "cmd.exe /c x")} and len(scan.files) == 2


class TestIntermittentRule:
    def _event(self, before_type, before_entropy, after_type, after_entropy, head=None):
        def rec(kind, ent, hd):
            return FileRecord(path="a/report.txt", size=30000, mtime=0.0, mode=0, uid=0, gid=0,
                              sha256=os.urandom(4).hex(), entropy=ent, real_type=kind,
                              header="", head_entropy=hd if hd is not None else ent)
        return FimEvent("modified", "a/report.txt", 1.0, before=rec(before_type, before_entropy,
                                                                     None),
                        after=rec(after_type, after_entropy, head))

    def test_header_loss_with_a_large_entropy_jump_counts(self):
        # Measured: a 30 KB text file 3.96 -> 6.79 bits/byte under LockFile-style
        # encryption of every other 16-byte block.
        assert encryption_strength(self._event("text", 3.96, "data", 6.79)) == 1.0

    def test_small_jump_or_kept_header_does_not(self):
        assert encryption_strength(self._event("text", 4.0, "data", 5.0)) == 0.0
        assert encryption_strength(self._event("text", 4.0, "text", 6.9)) == 0.0
        assert encryption_strength(self._event("zip", 7.9, "zip", 7.99)) == 0.0
