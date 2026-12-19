# How MalSight works, step by step

A plain explanation of the whole workflow, written for the defence and for Chapters 4 and 6.

---

## 1. Names you will see

| Name | Meaning |
|---|---|
| `MS-2026-XYHB7` | **Sample ID**: `MS` = MalSight Sample, `2026` = year of upload, `XYHB7` = five random characters so every file gets a unique, short name. One file keeps one sample ID however often it is analysed. |
| `RUN-1e7a09c9c616` | **Run ID**: one analysis of that sample. Re-analysing or running it in the VM creates a new run. |
| `EV-…`, `RPT-…` | One piece of evidence; one generated report. |

---

## 2. The two analysis paths

**Static analysis page**: the file is examined, never run.

**Dynamic analysis page**: the file is examined first (the "quick static pass"), then run in
the VM. The static pass is not a mistake. The VM run needs three things it finds:

1. **Is it a Windows program or DLL?** Only those can run in the VM.
2. **What will it call?** For PromptLock, static analysis found the AI server address
   `172.42.0.253:8443`; the VM then imitates exactly that address. Without it, PromptLock would
   have reached nothing and shown no behaviour.
3. **One verdict**: the final score combines what the file *contains* with what it *did*.

Commercial sandboxes (Any.Run, Joe Sandbox, CAPE) do the same: static triage first, then
detonation.

---

## 3. Static analysis (the agent loop)

1. **Intake**: the upload (or encrypted .zip, opened in memory) is hashed (SHA-256, MD5, SHA-1)
   and sealed in the vault with AES-256-GCM. It is never stored in runnable form.
2. **Routing**: magic bytes decide the type: Windows PE, Office, PDF or script.
3. **Agent loop** (max 8 rounds): run the cheapest tools first (max 3 per round), then score
   sufficiency = 0.45 separation + 0.30 coverage + 0.25 volume. Enough at 0.72 with 12+
   evidence items; otherwise name the gaps and pick tools for them (Ghidra, similarity).
4. **ML**: the EMBER2024 XGBoost model reads 2,568 features from the bytes and scores the file;
   SHAP shows which features drove the score.
5. **Correlation**: evidence + ML → verdict, threat score, ATT&CK techniques, family profile.

**About capa** (not the same as CAPE, the sandbox we removed): capa is Mandiant's tool that
finds capabilities such as "encrypt data" or "inject into a process" and maps them to ATT&CK.
It disassembles every function, so on some programs it takes minutes (6 minutes on
`MS-2026-XYHB7`). Its time limit is `MALSIGHT_CAPA_TIMEOUT` (default 900 s); past the limit,
MalSight's own capa-style rules answer instead.

---

## 4. Dynamic analysis: what happens inside the VM

The VM is a Windows 10 virtual machine in VMware Workstation with **no network adapter**,
Sysmon installed and a clean snapshot `clean-baseline`. MalSight controls it with VMware's
`vmrun` command, which works through VMware Tools inside the guest (no shared folders, no
network).

| Step | What MalSight does | How |
|---|---|---|
| 1 | **Isolation check** | Reads the VM's `.vmx` settings: no network adapter, no shared folders, no clipboard or drag-and-drop. A failing VM is refused. |
| 2 | **Clean start** | `vmrun revertToSnapshot clean-baseline`, then start the VM and wait until VMware Tools answers. |
| 3 | **Prepare the guest** | Switch off Defender's real-time scan (it turns itself back on in the snapshot), clear the Sysmon log. |
| 4 | **Stand-in AI** (only if static analysis found an AI service) | Copy a portable Python and the stand-in AI server into the guest; point the AI names to 127.0.0.1 in the hosts file and add the AI's IP address to the guest's own loopback; create a one-time HTTPS certificate. |
| 5 | **File lab + baseline** | Seed about 76 realistic files (documents, PDFs, archives, pictures) into Documents, Desktop and Pictures, 19 of them decoys named to look most valuable (`!000_…`, `zz_…`); record each file's SHA-256, size, entropy, entropy of the first 4 KB, chi-square and file header. Scheduled tasks and Startup folders are recorded too. |
| 6 | **Own collector** | Start `malsight_etw.exe`, our C# program compiled inside the guest: it listens to Windows' kernel file events (ETW) and records which process created, wrote, renamed or deleted which file, measured when the file is closed. |
| 7 | **Copy in and run** | Copy the sample from the vault into `C:\malsight\<sample-id>.exe` (`vmrun copyFileFromHostToGuest`) and start it. A DLL is loaded by Windows' own `rundll32`; a `.cpl` by the Control Panel loader. It runs for 60 seconds. |
| 8 | **Collect** | Stop the collector; export the Sysmon log (`wevtutil epl`) and copy it out; scan the file lab again; copy out the stand-in AI's request log. |
| 9 | **Restore** | Revert to the clean snapshot: nothing the sample did remains. |

### How the evidence is extracted

- **Process tree** (Sysmon event 1): the sample's process and every child it starts, with full
  command lines.
- **Recovery inhibition** (T1490): command lines matched against `vssadmin delete shadows`,
  `wmic shadowcopy delete`, `bcdedit … recoveryenabled no`, `wbadmin delete catalog`.
- **Other command-line patterns**: encoded PowerShell, `certutil -urlcache`, `schtasks /create`,
  Run-key writes, new users.
- **File changes** (before/after scan + ETW): created, modified, renamed (paired by content),
  deleted; entropy before and after; whether the header survived; new extensions; ransom notes;
  decoys touched; Startup and scheduled-task changes (persistence).

### Ransomware engine (weighted score, threshold 0.6)

| Signal | Example |
|---|---|
| Mass modification | one process changes or renames many files within 10 s |
| Encryption | entropy rises above 7.5 bits/byte **and** the header is lost |
| Intermittent encryption | header lost and entropy up by 1.5 bits (LockFile style, partial encryption) |
| One new extension | many files get the same unknown extension (`.akira`, `.locked`) |
| Ransom note | the same note file appears in many folders |
| Decoy touched | a canary file was changed: near certain |
| Recovery inhibition | one of the T1490 commands above |

No single signal decides: zip files and Word documents are also high-entropy, so entropy alone
gave 30 false alarms in 40 benign runs; the weighted engine gave none.

### Behaviour engine (from the ETW collector)

Features over 5, 30 and 120-second windows (writes per second, distinct folders, entropy jumps,
renames, extension uniformity, bytes read and written), sorted into encryption classes
(A: overwrite files in place; B: move the file, encrypt it and rename it; C: write encrypted copies and delete the originals),
then **15 YAML rules (RDX-001 to RDX-015)** produce a **risk score from 0 to 100** with a
confidence and a breakdown of which rules fired.

### Signature-based and behaviour-based detection

| Type | Where |
|---|---|
| **Signature-based** | YARA rules on the file (static); command-line patterns from Sysmon (dynamic); three Sigma rules (T1490, ransom note, decoy touched) |
| **Behaviour-based** | the ransomware engine and the behaviour engine above, which judge *what happened to files*, not what the file looks like |

---

## 5. The stand-in AI service (for LLM-enabled malware)

- **There is no AI model in it.** It is a **scripted emulator**: a small web server (Python,
  FastAPI/uvicorn) that speaks the same request format as OpenAI and Ollama, so the malware
  believes it is talking to a real AI.
- **Its replies are fixed and harmless**, chosen by simple rules: a request for Lua code gets
  `<code>print("MALSIGHT_CANARY_7f3a")</code>`; anything else gets `echo MALSIGHT_CANARY_7f3a`.
  The marker lets MalSight see whether the malware *used* the reply (a process or file that
  contains it).
- **Why not a real model?** A real model could write real attack code inside our VM. The
  emulator records the malware's intent (every prompt) without ever giving it a weapon.
- **Evidence** is hash-chained (each entry includes the hash of the one before), so the AI case
  cannot be edited afterwards without detection.
- **PromptLock result**: 50 requests to `172.42.0.253:8443/ollama/v1/chat/completions`
  (model `gpt-oss:20b`), all answered harmlessly; it also tried to upload to `/backup/scripts`,
  which the emulator does not implement (recorded as a 404).

The **only machine-learning model in MalSight** is the EMBER2024 XGBoost classifier in static
analysis.

---

## 6. Running it reliably on the defence day

Keep the laptop from sleeping during an analysis (on 18 December the laptop suspended in the
middle of capa and the run waited four hours), and cap capa at 3 minutes:

```bash
cd ~/MalSight && systemd-inhibit --what=sleep:idle --why="MalSight analysis" env MALSIGHT_DYNAMIC_BACKEND=vmware MALSIGHT_DYNAMIC_TIMEOUT=60 MALSIGHT_CAPA_TIMEOUT=180 .venv/bin/python main.py serve --host 127.0.0.1 --port 8001
```

Also: Settings → Power → turn **Automatic Suspend** off while plugged in, keep the VMware window
open and the VM's tab closed, and do not close the terminal while an analysis runs.
