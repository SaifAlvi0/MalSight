# Ransomware and file integrity monitoring in the analysis VM (Mode A)

> **15 Dec 2026:** the rule-based behaviour engine with process attribution and a 0-100 risk score is
> described in [RANSOMWARE_ENGINE.md](RANSOMWARE_ENGINE.md). The lab now holds 24 decoys; the numbers
> below are from 13 Dec with 3 decoys.

This document covers what MalSight does when a sample is detonated in the Windows 10 VM: it
monitors file integrity inside the guest and scores the changes for ransomware. Mode B (the
monitoring sensor on a machine) is in [MONITORING.md](MONITORING.md). Both modes use the same
engines (`malsight/monitor/fim.py`, `malsight/monitor/ransomware.py`).

## 1. What industry and research do (and what MalSight takes from it)

| Approach | Who | Idea | Weak point | In MalSight |
|---|---|---|---|---|
| File I/O behaviour + entropy | UNVEIL, ShieldFS, CryptoDrop (academic); most EDRs | bursts of writes/renames plus a jump in written-data entropy raise an anomaly score | compressed files (ZIP, DOCX, JPEG) are also high-entropy, so entropy alone gives false alarms; intermittent encryption keeps entropy low | weighted score; entropy counts only together with **header loss**; new intermittent rule |
| Decoy / canary files | CanCal, RTrap (academic); deception tools; Vectra | touching a file no legitimate program uses is near-certain proof | ransomware that skips hidden or decoy-like files; some false alarms from indexers | three decoys sorted first in their folders; weight 0.70 |
| Ransom-note detection | Elastic, Splunk, Wazuh rules on Sysmon event 11 | the same note file in many folders in a short window | note names change per family | same small text file in several folders (by name *or* identical content) |
| Recovery inhibition (T1490) | Elastic, SigmaHQ, Wazuh rules | `vssadmin delete shadows`, `wmic shadowcopy delete`, `bcdedit ... recoveryenabled no`, `wbadmin delete catalog` | renamed or obfuscated commands | regex on Sysmon process command lines and dropped scripts; weight 0.30 |
| Controlled folder access | Microsoft Defender | only trusted apps may change Documents, Pictures, Desktop | blocks rather than explains; PowerShell is never trusted | MalSight watches the same folders |
| File integrity monitoring | Wazuh syscheck, NIST SP 1800-26 (detect & respond) | baseline of hashes and attributes; alert on change; map sensitive locations | FIM alone says *what* changed, not *why* | baseline + rescan in the guest; Startup folders, Scheduled Tasks and the hosts file are mapped to ATT&CK |
| Sandbox detonation | CAPE, Joe Sandbox, ANY.RUN, VMRay | run the sample, watch what it does | evasive samples; minutes per sample | MalSight's own VMware + Sysmon backend, reverted after every run |
| LLM-enabled malware | ESET (PromptLock), SentinelLABS (MalTerminal) | the payload is written by an LLM at run time, so it differs every run | signatures on the payload fail | **behaviour is what stays the same**: encryption is still caught by the file engine (PromptLock: future work) |

**Metrics.** The ransomware-detection papers report detection rate and false alarms, and two
metrics that matter to a victim: *time to detect* and *data lost before detection* (in files or
megabytes). MalSight reports both, per run.

**Two research findings that shaped the design**

1. *Entropy alone is not enough.* Pont et al. (ISC 2020) measured entropy and other randomness
   tests against compressed files and found false-positive rates often above 50%. MalSight's own
   measurement agrees: an entropy-only detector raised 30 false alarms in 40 benign runs (zip,
   Office saves, photo imports, backups, installers). Requiring the **loss of the file's header**
   (a PDF stops starting with `%PDF`) removed all of them (0/40). Chi-square does not help to
   separate a ZIP or a JPEG from an encrypted file: all three scored about 230-270 on our data.
   The header does.
2. *Intermittent encryption evades entropy thresholds.* LockFile encrypts every other 16 bytes,
   and BlackCat has "head only" and "dot pattern" modes. Measured on a 30 KB text file:

   | Encryption style | Header | Entropy | First 4 KB | Old engine | New engine |
   |---|---|---|---|---|---|
   | full | lost | 7.99 | 7.95 | caught | caught |
   | every other 16 bytes (LockFile) | lost | **6.79** | 6.75 | **missed** | caught |
   | first 4 KB only (BlackCat head-only) | lost | 5.00 | 7.96 | caught | caught |
   | ZIP / JPEG (benign) | kept | 7.99 | 7.96 | not flagged | not flagged |

   **New rule:** a file that **lost its header and whose entropy rose by 1.5 bits/byte or more**
   counts as encrypted, even below 7.2. On a folder of 60 text/CSV records encrypted LockFile-style
   (in place, no notes, no decoys) the old engine scored 0.20 (no alert); the new one alerts after
   15 files. The full Mode B evaluation was re-run with the rule: 40/40 ransomware runs detected,
   still **0/40 false alarms**.

## 2. How a detonation works now

```
revert clean-baseline -> start -> wait for VMware Tools (one retry if the guest hangs)
 -> clear the Sysmon log
 -> seed the lab: 55 office files + 3 decoys into Documents, Desktop, Pictures
 -> FIM baseline scan (C# in PowerShell: SHA-256, entropy, first-4-KB entropy, chi-square, header)
 -> copy the sample in, run it, wait MALSIGHT_DYNAMIC_TIMEOUT seconds
 -> FIM rescan, export the Sysmon log, copy both out
 -> power off and revert (always, in a finally block)
 -> on the host: compare scans, pair deletions with creations into renames,
    replay changes + the sample's command lines through the ransomware engine
 -> evidence: RansomwareBehaviour (T1486), DecoyFileTouched, RansomNoteDropped,
    MassExtensionChange, persistence-location changes (T1547.001, T1053.005, T1565.001)
```

- **The lab** (`guest_fim.lab_files`) is deterministic: PDFs, DOCX/XLSX (real ZIP containers),
  TXT, CSV, PNG, JPEG and a ZIP archive, so the benign high-entropy formats are present. Decoys:
  `!000_Contracts_DO_NOT_DELETE.docx`, `!000_backup_codes.txt`, `!000_passport_scan.jpg`.
- **Watched roots**: the user's Documents, Desktop and Pictures (what ransomware destroys, and what
  Defender's controlled folder access protects); both Startup folders; `System32\Tasks`; the hosts
  file.
- **No Python in the guest.** The scan is PowerShell with a C# helper compiled by `Add-Type`
  (about a second per scan for 100 files).
- **Weight.** Each changed file is on the timeline as context only (no weight); the weight sits
  in a few summary findings, so fifty encrypted files are one finding, not fifty.
- **When the agent detonates.** As before, when the static evidence is inconclusive. New: when an
  analyst approves a detonation ("Dynamic analysis…" or `--approve`), the sample is run even if the
  static evidence was already sufficient, because the analyst asked for observed behaviour.
- **One attempt per investigation.** A failed detonation is not retried every round.

Settings: `MALSIGHT_DYNAMIC_GUEST_FIM=1` (default on), `MALSIGHT_DYNAMIC_TIMEOUT` (seconds the
sample runs).

## 3. Test programs (harmless, compiled inside the VM)

`tests/dynamic_lab/*.cs`, built with Windows' own C# compiler inside the VM by
`training/lab/build_dynamic_lab.py` (nothing is downloaded or compiled on Ubuntu; executables go
to `data/dynamic_lab/`, which is not in git):

| Program | What it does |
|---|---|
| `ms_ransim_full.exe` | refuses to run without the MalSight lab marker; encrypts only lab files (AES-256-CTR, key never stored), writes `<name>.msenc`, deletes the original, drops `README_MALSIGHT_RESTORE.txt` in each folder, **prints** `vssadmin delete shadows /all /quiet` with `cmd /c echo` (nothing is deleted) |
| `ms_ransim_intermittent.exe` | the same, every other 16-byte block (LockFile) |
| `ms_ransim_headonly.exe` | the same, first 4 KB only (BlackCat head-only) |
| `ms_benign_backup.exe` | benign control: copies the lab to a Backup folder, zips Finance, appends to notes, renames CSVs to `.csv.bak`, deletes an old archive |

## 4. Results in the VM

Measured 13 Dec 2026 on the Ubuntu laptop: Windows 10 VM under VMware Workstation 17.6.4, Sysmon 15.3,
each program run **3 times**, observed for 60 s, VM reverted after every run
(`training/lab/eval_dynamic_lab.py --repeats 3`; report `data/reports/dynamic_lab_eval_20261213-102911.md`).

| Program | Runs | Ransomware alert | Score | Median time to detect | Files lost before the alert | Changes seen (encrypted / renamed / created / modified) | Decoys hit | Mean entropy of encrypted files | Entropy-only would flag | Verdict |
|---|---|---|---|---|---|---|---|---|---|---|
| ms_ransim_full | 3 | **3/3** | 1.00 | 0.041 s | 1 | 54 / 54 / 8 / 0 | 3 | 6.54 → 7.97 | 54 | malicious |
| ms_ransim_intermittent (LockFile) | 3 | **3/3** | 1.00 | 0.044 s | 1 | 54 / 54 / 8 / 0 | 3 | 6.54 → 7.56 | 30 | malicious |
| ms_ransim_headonly (BlackCat) | 3 | **3/3** | 1.00 | 0.037 s | 1 | 54 / 54 / 8 / 0 | 3 | 6.54 → 7.42 | 36 | malicious |
| ms_benign_backup | 3 | 0/3 | 0.05 | - | - | 0 / 5 / 39 / 4 | 0 | - | **19** | suspicious* |
| notepad.exe | 3 | 0/3 | 0.00 | - | - | 0 / 0 / 0 / 0 | 0 | - | 0 | benign |

**Ransomware runs detected: 9/9. Benign runs with a ransomware alert: 0/6.** All 15 runs reverted;
no boot retries were needed; FIM ran in every run. All six signals fired for every simulator
(encryption, mass modification, extension cluster, ransom notes in 8 folders, the `vssadmin`
command line from Sysmon, decoys). An entropy-only detector would have flagged 19 files of the
benign backup (copies of JPEGs, ZIP-based Office files and the new ZIP).

\* The backup program's verdict is *suspicious* for **static** reasons only: it is unsigned and
the EMBER2024 model scores it 100% (the known limitation for small unsigned programs, see
CLAUDE.md). The dynamic engines cleared it: no ransomware signal, file changes recorded as context
with no weight. Two false-positive sources found during this evaluation were fixed rather than
hidden: the "only N imported functions, looks packed" heuristic no longer fires for .NET
assemblies (every .NET program imports only `mscoree.dll!_CorExeMain`), and file changes that
the ransomware engine cleared no longer count as evidence.

**How to read "1 file lost in 0.04 s".** The simulator encrypts 54 files in about 0.16 s; the
first decoy (sorted first in its folder) is touched within the first few files and the decoy
signal alone (0.70) crosses the threshold. Without decoys the Mode B evaluation shows the
realistic range (10-22 files at 20 files/s). Because MalSight scans before and after the run,
these are the times and losses MalSight *would* have had, replayed from the guest's own file
timestamps; in the VM nothing is stopped, the snapshot is simply reverted.

Static acceptance after these changes (throwaway container, same image setup): **123/124**,
unchanged (the one miss is the known `t_benign.exe` false positive of the EMBER2024 model).

## 5. Sigma rules (the SIEM side)

The same detections are published as **Sigma** rules in `rules/sigma/`, the portable format that
Splunk, Elastic, Microsoft Sentinel and Wazuh convert into their own queries:

| Rule | Log source | ATT&CK | Level |
|---|---|---|---|
| `malsight_t1490_inhibit_recovery.yml` - shadow copy / backup / recovery deletion | process_creation (Sysmon 1) | T1490 | high |
| `malsight_ransom_note_created.yml` - ransom-note-like file in a user folder | file_event (Sysmon 11) | T1486 | medium |
| `malsight_decoy_file_touched.yml` - a MalSight decoy modified, renamed or deleted | file_event (Sysmon 11/23/26) | T1486 | critical |

`malsight/intel/sigma.py` evaluates the subset of Sigma these rules use, and
`tests/test_sigma_rules.py` checks that the T1490 rule and MalSight's own engine agree on seven
attack command lines and four benign ones, that the decoy rule matches every seeded decoy and no
other lab file, and that the note rule matches the simulator's note but not ordinary documents.
Sigma has no counting, so the weighted score (several weak signals together) stays MalSight's
own; in a SIEM the note rule is meant to be correlated by name over a short window.

## 6. Demonstrating it (defence)

1. Start MalSight locally with the VMware backend (Docker cannot reach VMware):
   `MALSIGHT_DYNAMIC_BACKEND=vmware MALSIGHT_DYNAMIC_TIMEOUT=60 .venv/bin/python main.py serve --host 127.0.0.1 --port 8001`
2. Open `http://127.0.0.1:8001`, upload `data/dynamic_lab/ms_ransim_full.exe`.
3. On the investigation page choose **Dynamic analysis…**, type an approval note
   ("harmless MalSight simulator, lab files only"), submit. About 2-3 minutes: static tools, then
   revert, seed, baseline, run, rescan, revert.
4. **Behaviour** tab: the *Ransomware & file integrity* panel (score, time to detect, files lost,
   the six signals with their evidence) and the timeline (each encrypted file, the `vssadmin`
   command from Sysmon). The verdict is **malicious** because ransomware behaviour was observed.
5. Do the same with `ms_benign_backup.exe`: lots of file activity, **no ransomware alert** (the
   false-alarm side). Optional: `ms_ransim_intermittent.exe` to show the LockFile-style case.
6. If you want to show the VM itself: VMware → *File → Open* the `.vmx`, watch it revert and run.
   Do not click inside it during an analysis.

## 7. Limits (say them)

- **End state, not every write.** Two scans see what changed, not each intermediate write; timing
  comes from the files' modification times. Ransomware that resets timestamps is placed at the
  baseline time (still detected, but its time to detect is not meaningful). A kernel minifilter
  (as in ShieldFS or commercial EDR) would see every write; that is future work.
- **The lab is the bait.** Ransomware that skips the user profile, targets only network shares or
  waits longer than `MALSIGHT_DYNAMIC_TIMEOUT` is not seen. Sandbox-aware samples may do nothing.
- **Simulators are not real ransomware.** Ours encrypt like ransomware (AES-CTR, renames, notes,
  T1490 command line) but cannot reproduce every family's tricks; the Palo Alto Networks critique
  of simulators applies. Real samples go only into this VM, with recorded approval.
- **Static false positives remain.** The EMBER2024 model scores small unsigned programs high
  (see CLAUDE.md, ML section); the benign backup program is one of them. The dynamic engine is
  what clears it of ransomware behaviour.
- **No network in the guest.** Command-and-control and exfiltration are not observed (no INetSim
  on this setup); DNS lookups still appear in Sysmon.

## Sources

- Palo Alto Networks, *Ransomware simulators - reality or a bluff?*: https://www.paloaltonetworks.com/blog/security-operations/ransomware-simulators-reality-or-a-bluff/

- Pont, Arief, Hernandez-Castro, *Why current statistical approaches to ransomware detection fail*, ISC 2020: https://www.cs.kent.ac.uk/people/staff/ba284/Papers/ISC2020.pdf
- Han, Lin, Porter, *On the Effectiveness of Behavior-Based Ransomware Detection*, SecureComm 2020: https://www.cs.unc.edu/~porter/pubs/SECURECOMM20c.pdf
- Continella et al., *ShieldFS*, ACSAC 2016: https://re.public.polimi.it/bitstream/11311/1006825/2/continella-shieldfs-2016.pdf
- *Intermittent File Encryption in Ransomware: Measurement, Modeling, and Detection*, arXiv 2510.15133: https://arxiv.org/abs/2510.15133v2
- *CanCal: Towards Real-time and Lightweight Ransomware Detection and Response*, arXiv 2408.16515: https://arxiv.org/html/2408.16515v1
- *Minerva: A File-Based Ransomware Detector*, arXiv 2301.11050: https://arxiv.org/html/2301.11050v3
- Sophos, *LockFile ransomware's box of tricks: intermittent encryption*: https://www.sophos.com/it-it/blog/lockfile-ransomwares-box-of-tricks-intermittent-encryption-and-evasion
- SentinelLabs, *Ransomware developers turn to intermittent encryption*: https://www.sentinelone.com/es/labs/crimeware-trends-ransomware-developers-turn-to-intermittent-encryption-to-evade-detection/
- Microsoft, *Controlled folder access*: https://learn.microsoft.com/en-us/defender-endpoint/controlled-folder-access-overview
- Elastic, *Potential Ransomware Behavior - Note Files by System*: https://www.elastic.co/guide/en/security/8.19/potential-ransomware-behavior-note-files-by-system.html
- Splunk, *Common Ransomware Notes*: https://research.splunk.com/endpoint/ada0f478-84a8-4641-a3f1-d82362d6bd71/
- Wazuh, *Detecting LockBit 3.0 ransomware with Wazuh*: https://wazuh.com/blog/detecting-lockbit-3-0-ransomware-with-wazuh/
- NIST SP 1800-26, *Data Integrity: Detecting and Responding to Ransomware*: https://www.nccoe.nist.gov/publication/1800-26/
- Vectra, *Ransomware detection methods*: https://www.vectra.ai/topics/ransomware-detection
- SentinelLABS, *LLM-enabled malware in the wild* (MalTerminal): https://www.sentinelone.com/labs/labscon25-replay-llm-enabled-malware-in-the-wild/
- Crypto-ransomware detection metrics (detection time, data lost): https://arxiv.org/pdf/2202.07583

## 8. Scheduled tasks: Windows' own updates are not evidence

Windows updates its own scheduled tasks at any time. The scan sees that the file changed, but not who
did it: the Task Scheduler service writes the file even when malware asked for the change. Until
15 December 2026 every changed task was a *high* finding, also for harmless programs.

Now the scan also records what each task runs and under which account, and the content decides:

| What happened | Finding |
|---|---|
| An existing task, same command, same account | Note on the timeline, no weight |
| An existing task now runs something else, or under another account | *High*, T1053.005 |
| A new, deleted or renamed task | New and renamed: *high*. Deleted: note, as before |
| The task could not be read or compared | *High* |
| The sample ran a command that manages tasks (`schtasks`, `Register-ScheduledTask`) | *High* |

The timeline shows the reason and the command in every case. Nothing is hidden.

**Measured in the VM** (`training/lab/eval_tasks.py`, harmless programs, 3 runs each): **12 of 12 correct.**

| Program | Expected | Correct |
|---|---|---|
| ms_task_new: registers a new task, without `schtasks` | High | 3 of 3 |
| ms_task_command: changes the command of an existing task | High | 3 of 3 |
| ms_task_date: changes only the date, as Windows does | Note | 3 of 3 |
| ms_benign_bulkcopy: touches no task | No finding | 3 of 3 |

Windows changed one of its own tasks in 9 of these 12 runs; none was scored.

**Limits.** Some Windows tasks start a component by its number instead of a command. If malware
swapped the component behind that number in the registry, the task itself would look unchanged.
A changed start time alone is also only a note. Small unsigned programs can still be *suspicious*
because of the static model (known limitation).
