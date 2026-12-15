# MalSight behaviour engine: ransomware detection from run-time telemetry

This is MalSight's own ransomware engine. It follows the students' *Ransomware detection sandbox:
implementation guide* (14 Dec 2026) and runs on every live detonation in the Windows VM. The
earlier, simpler scoring and the research behind it are in
[DYNAMIC_RANSOMWARE.md](DYNAMIC_RANSOMWARE.md); both run side by side.

```
Windows kernel (ETW) --> our collector in the VM --> events --> features --> indicators
                                                      (5 s, 30 s, 120 s)        |
Sysmon (process GUID, command line, registry) --------^                  15 YAML rules
                                                                                |
                                  verdict <-- risk score 0-100 + confidence <---+
```

Every step keeps the ids of the events below it, so a verdict can be traced to what the kernel
reported. Everything that *decides* runs on the host, where the sample cannot reach it.

## 1. What each priority of the guide became

| Guide | Built | Where |
|---|---|---|
| P1 File monitoring with the responsible process | Own ETW collector in C# (no third-party library), compiled in the VM with Windows' own compiler; 24 decoys at the start and end of folders and in a hidden folder | `malsight/dynamic/guest/malsight_etw.cs`, `guest_fim.py` |
| P2 Entropy | Shannon, chi-square, 4 KB blocks, first 4 KB, file type from the first bytes; measured when a file is closed, compared with its baseline | collector + `behaviour/features.py` |
| P3 Processes | Process table by GUID (pids are reused), tree that survives the parent's exit, command lines, crypto DLL loads, registry values, DNS names | `behaviour/telemetry.py` |
| P4 Behaviour | Windows of 5, 30 and 120 s of event time, 23 indicators, encryption classes A, B and C | `behaviour/features.py` |
| P5 Rules | 15 YAML rules with all required fields, validated on load; thresholds in one file; one alert per rule with a hit count; "not evaluable" when telemetry is missing | `rules/ransomware/`, `behaviour/rules.py` |
| P6 Risk score | Six capped categories, log-scaled volume, 0-100, confidence, breakdown that adds up exactly | `behaviour/scoring.py` |
| P7 Dashboard | Behaviour tab: score, breakdown, rules with evidence, activity over time, process tree, encrypted files | `investigation.html` |
| P8 Machine learning | **Not built.** It needs many recorded real ransomware runs; a model trained on our own simulators would only learn our simulators | future work |
| A1 AI use, A5 script lineage, A6 no reliance on crypto APIs, A8 evasion modes | Built (RDX-012, RDX-013, home-made-cipher test, slow / intermittent / multi-process tests) | rules, tests |
| A2 fake AI server, A3 traffic volume, A4 theft without encryption, A7, A9, A10 | Not built: the VM has no network. RDX-014 exists and reports itself as *not evaluable* | future work |

**Where we differ from the guide, and why**

- *Own collector instead of the TraceEvent library:* same kernel events, nothing to install.
- *Sysmon supplies command lines and process GUIDs* (the guide wanted it only as a cross-check):
  a short-lived `cmd.exe` is gone before a collector can ask for its command line.
- *Events are collected after the run, not streamed:* the VM has no network adapter at all, which is
  the stronger isolation. A sample could therefore tamper with the log. If the collector is
  killed before it saw anything, the verdict is **Inconclusive**, never Benign.

## 2. The signals

**Is this file encrypted?** One rule: the file's **format is gone** (a PDF no longer starts with
`%PDF`) **and** its content looks random somewhere: everywhere, at the start, in some 4 KB blocks,
or clearly more than before (+1.5 bits/byte). "Looks random" is judged against what truly random data
of *that size* would reach, because a small file cannot reach 8 bits/byte. Compressed files keep
a valid header, so they are never mistaken for encrypted ones.

**How is it encrypted?** (Scaife et al., CryptoDrop)

| Class | What happens |
|---|---|
| A | the file is overwritten in place |
| B | the file is moved, encrypted under a temporary name, and moved back |
| C | an encrypted copy is written and the original deleted |

**Rules** (`rules/ransomware/*.yml`)

| Rule | Fires when | ATT&CK |
|---|---|---|
| RDX-001 Canary file tampered | a decoy is written, renamed or deleted | T1486 |
| RDX-002 Mass high entropy rewrite | 20+ files in 5 s, 60%+ of them encrypted | T1486 |
| RDX-003 Mass extension change | 10+ files in 30 s, 80%+ to one unknown extension | T1486 |
| RDX-004 Shadow copy deletion | `vssadmin`, `wmic`, `wbadmin` delete commands | T1490 |
| RDX-005 Copy encrypt delete | 5+ class C pairs in 30 s | T1486, T1070.004 |
| RDX-006 Ransom note drop | same new text file in 5+ folders | T1486 |
| RDX-007 Recovery disabled | `bcdedit`, `reagentc` | T1490 |
| RDX-008 Service stop burst | 3+ stop commands in 30 s | T1489 |
| RDX-009 Broad discovery then writes | 15+ folders visited, then mass changes | T1083 |
| RDX-010 Persistence by Run key | Run key plus file changes | T1547.001 |
| RDX-011 Wallpaper change after writes | wallpaper value plus 20+ changed files | T1491.001 |
| RDX-012 Language model contact | looks up or contacts an AI service or local model port | T1071.001 |
| RDX-013 Script written then executed | a script file it wrote is then run | T1059 |
| RDX-014 Mass read before upload | many files read, few changed, data sent out | T1005, T1041 |
| RDX-015 Slow encryption | 8+ files encrypted over 10 s or more, below burst speed | T1486 |

**Risk score.** Points per category, each with a cap: file impact 30, content 30, decoys 25,
recovery sabotage 20, process context 10, persistence and display 10; plus 10 when three or more
categories agree. Volume counts logarithmically. Score = 100 x (1 - e^(-points/41)).
75+ is *Ransomware*, 50-74 *Suspicious*, below 50 *Benign*, and confidence below 0.6 is always
*Inconclusive*. Without proof that content was destroyed (or a decoy touched), file volume alone is
capped at 15 points: a backup may change thousands of files.

## 3. Results

### Collector (guide criterion: 100% of create/rename/delete, 99% of writes)

| 1,000 known operations | Captured with the right process |
|---|---|
| create / write / read / rename / delete | 200/200 each, **1,000/1,000**; 0 events lost, 0.13 s CPU |

### Encrypted versus compressed (guide criterion: 95% on 200 files)

See `tests/test_behaviour.py::test_encrypted_and_compressed_copies_are_told_apart`: 

| 200 files made from the same documents | Flagged as encrypted |
|---|---|
| 100 encrypted copies | **100 / 100** |
| 100 compressed (ZIP) copies | **0 / 100** |
| For comparison, entropy above 7.2 alone | 100 / 100 encrypted, and 100 / 100 compressed (all false alarms) |

### Live detonations in the VM

Two full rounds on 15 Dec 2026, 40 s of observation each, VM reverted after every run:

| Program | What it does | Runs | Verdict | Score | Class | Rules fired | Files hit before the verdict (of 75) | Time to verdict |
|---|---|---|---|---|---|---|---|---|
| ms_ransim_class_a | class A: overwrite in place, rename | 2 | **Ransomware** | 92 | A | 001, 002, 003, 006 | 27 and 31 | 0.03 s and 0.03 s |
| ms_ransim_class_b | class B: move, encrypt, move back | 2 | **Ransomware** | 92 | B | 001, 002, 003, 006 | 41 and 35 | 0.08 s and 0.07 s |
| ms_ransim_full | class C: encrypted copy, delete original | 2 | **Ransomware** | 94 | C | 001, 002, 003, 004, 005, 006 | 31 and 19 | 0.05 s and 0.04 s |
| ms_ransim_intermittent | every other 16 bytes (LockFile) | 2 | **Ransomware** | 94 | C | 001, 002, 003, 004, 005, 006 | 39 and 22 | 0.05 s and 0.03 s |
| ms_ransim_headonly | first 4 KB only (BlackCat) | 2 | **Ransomware** | 94 | C | 001, 002, 003, 004, 005, 006 | 30 and 30 | 0.04 s and 0.04 s |
| ms_ransim_custom | home-made cipher, no crypto library | 2 | **Ransomware** | 92 | C | 001, 002, 003, 005, 006 | 34 and 58 | 0.03 s and 0.06 s |
| ms_ransim_slow | one file every 1.5 s, no notes | 2 | **Ransomware** | 90 | C | 001, 003, 005, 015 | 4 and 4 | 4.55 s and 4.58 s |
| ms_ransim_chain | worker process, service/recovery commands, Run key, wallpaper, AI lookup | 2 | **Ransomware** | 96 | C | 001, 002, 003, 004, 005, 006, 007, 008, 010, 011, 012, 013 | 6 and 35 | 0.01 s and 0.04 s |
| ms_benign_backup | backup copy, zip, edits, .csv -> .bak | 2 | **Benign** | 22 | - | none | - | - |
| ms_benign_office | Word-style saves (temp file, swap, delete) | 2 | **Benign** | 29 | - | none | - | - |
| ms_benign_archive | each file to .gz, original deleted | 2 | **Benign** | 32 | - | none | - | - |
| ms_benign_bulkcopy | 1,000 file copies at full speed | 2 | **Benign** | 0 | - | none | - | - |
| notepad | Windows Notepad | 2 | **Benign** | 0 | - | none | - | - |

**Attacks with the verdict Ransomware: 16/16. Benign programs judged Suspicious or Ransomware: 0/10.** Lowest attack score 90, highest benign score 32. 1,788,146 kernel events, 0 lost; 6,203 of 6,203 file changes attributed to a process.

One further run of the slow attack was lost when the VM froze in the middle of it. MalSight now notices that and repeats the run; this was then tested by freezing the VM on purpose, and that repeated run is the second one counted in the table.

*Reading the numbers:* the fast simulators encrypt all 75 files in about 0.2 s, so even a verdict after 0.05 s comes after several dozen files. The slow attack shows the realistic case: 4 files. Scores of 92-96 are close together because these attacks fill most categories up to their caps.

*Verdict of the whole investigation:* a benign test program can still be *suspicious* overall, because the static EMBER2024 model scores small unsigned programs high (known limitation, see CLAUDE.md). The behaviour engine's own verdict is the column above.

## 4. Limits (say them before they are asked)

- **The attacks are our own harmless simulators.** They reproduce the published patterns (classes
  A-C, LockFile, BlackCat, slow, home-made cipher, worker process), not every trick of a real family.
  The thresholds were chosen from the guide and then checked on these same programs, so the
  results show that the engine does what it is designed to do; they are not a detection rate for
  ransomware in the wild. That needs real samples, run in this VM with approval.
- **It observes, it does not block.** "Files hit before the verdict" is how many files the sample had
  touched when the evidence was sufficient, computed from the recorded events.
- **Memory-mapped writes** are not reported by the kernel per process; the before/after scan still
  sees the result.
- **No network in the VM:** data theft, command and control, and samples that wait for a server are not
  observed. Samples that detect the VM or wait longer than the observation time may do nothing.

## 5. Running it

- Build the test programs: `.venv/bin/python training/lab/build_dynamic_lab.py`
- Evaluate live: `.venv/bin/python training/lab/eval_behaviour.py --repeats 3` (about 90 s per program)
- Every run's raw telemetry is kept in `data/recordings/` and can be replayed with the same result.
- **VMware on Ubuntu: keep the Workstation window open, with the VM's tab closed.** Measured on
  15 Dec: without the window the VM froze after 20 of 20 starts; with it only now and then (twice in
  about 45 starts). An open VM tab locks the VM and blocks the revert. MalSight opens the window itself;
  if the VM still freezes, at the start or during a run, it forces the VM off and repeats.
- Windows turns Defender back on inside the VM after a while, also in the snapshot. MalSight switches
  its real-time scan off at the start of every run and shows the state in the Behaviour tab.
