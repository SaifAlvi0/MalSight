# MalSight: project handbook for Claude Code

This file is the complete hand-over of the project, written when development moved
from Windows 11 to Ubuntu 24.04 (December 2026). Read it fully before starting work.
Everything below was agreed with the students in earlier sessions.

---

## 1. The project

- **MalSight: Agentic Malware Analysis Architecture.** Final-year project (FYP), BS Cyber Security.
  Two students, one supervisor and one co-supervisor.
- **FYP-II defence: Monday 28 December 2026** (moved from 15 and 21 December). Rehearsal only after 27 December.
- Repository: `https://github.com/SaifAlvi0/MalSight` (branch `main`). CI runs `pytest` on every push
  (`.github/workflows/tests.yml`, Ubuntu 24.04, Python 3.12).
- What it does: a user uploads a suspicious file (PE, Office, PDF, script). An **orchestrator agent**
  chooses static-analysis tools round by round until the evidence is sufficient, an **ML classifier**
  (EMBER features, SHAP explanation) scores it, a **correlation engine** decides the verdict
  (malicious / suspicious / benign / unknown) with MITRE ATT&CK mapping and family profiles, optional
  **dynamic analysis** runs it in an isolated VMware VM, and a **report** is generated. Every agent
  step is shown live (which tool, why, the exact command, what it found).

## 2. Architecture and code map

| Path | What it is |
|---|---|
| `main.py` | CLI: `serve`, `init-db`, `analyze`, `fixtures`, `train`, `datasets`, `status`, `vm-check`, `vm-harden`, reputation, `report` |
| `malsight/config.py` | All settings, from environment variables `MALSIGHT_*` (see `.env.example`) |
| `malsight/agent/orchestrator.py` | The agent loop. Sufficiency = 0.45 separation + 0.30 coverage + 0.25 volume; threshold 0.72; at least 12 evidence items; at most 8 iterations; at most 3 tools per round, cheapest first. Every step is written to `agent_steps.state_delta` *before* the tool runs (live trace); interrupted steps are marked failed |
| `malsight/assessment/evaluator.py` | Sufficiency assessment, `shortfalls`, "Not yet enough to decide: ..." rationale |
| `malsight/router/` | Picks the pipeline (PE, Office, PDF, script) |
| `malsight/tools/` | The 13 static tools (below) and rule sets (`capa_tool.py`, `yara_rules.py`, `api_intel.py`, ...) |
| `malsight/intel/correlation.py` | Verdict, threat score, family profiles ("\|" concept groups; RAT needs `communication/c2\|T1219\|T1095`), `overruled` sentence, public-IP raw-socket marker T1095 |
| `malsight/ml/` | Classifier, datasets (EMBER loader), synthetic data, SHAP explainer |
| `malsight/dynamic/vmware.py` | VMware backend: `vmrun` revert/start/copy/run, Sysmon log export (`wevtutil epl`), `.evtx` -> events (process, network, file, registry, DNS); `vm-check` / `vm-harden` isolation checks of the `.vmx` |
| `malsight/dynamic/guest_fim.py` | **Mode A FIM + ransomware in the VM (13 Dec 2026):** seeds a lab (55 office files + 3 decoys) into the guest, PowerShell/C# scan before and after the sample (SHA-256, entropy, first-4-KB entropy, chi-square, header), diff + rename pairing, replay through the ransomware engine with Sysmon command lines; evidence `RansomwareBehaviour` (T1486, decisive), `DecoyFileTouched`, `RansomNoteDropped`. Guide: `docs/DYNAMIC_RANSOMWARE.md` |
| `malsight/behaviour/`, `rules/ransomware/`, `malsight/dynamic/guest/malsight_etw.cs` | **Behaviour engine (15 Dec 2026), from the students' implementation guide:** own ETW collector in the guest (who did what to which file, measured on close), features over 5/30/120 s, encryption classes A/B/C, 15 YAML rules RDX-001..015 + `thresholds.yaml`, risk score 0-100 with confidence and breakdown. Recordings in `data/recordings/` replay deterministically. Guide: `docs/RANSOMWARE_ENGINE.md` |
| `malsight/tools/ai_service_tool.py`, `malsight/dynamic/llm_lab.py`, `malsight/llm_engine/llmlab/` | **LLM-enabled malware (15 Dec 2026):** finds AI services and prompts for code; imitates the AI service inside the VM and links replies to actions. Guide: `docs/AI_MALWARE.md` |
| `malsight/intel/sigma.py`, `rules/sigma/` | Four Sigma rules (T1490 recovery inhibition, T1070.001 log clearing, ransom note, decoy touched) and a small matcher used by `tests/test_sigma_rules.py` |
| `malsight/dynamic/sandbox.py` | Backends: `ProjectionBackend` (default, no execution), `VMwareBackend` (the CAPE stub was removed) |
| `malsight/ai/investigator.py` | Local investigator, optional Anthropic investigator (`MALSIGHT_AI_BACKEND`) |
| `malsight/core/` | `security.py` (SC-1 vault), `exec_guard.py` (SC-2), path containment (SC-3), exceptions |
| `malsight/monitor/` | **Mode B (Dec 2026):** `fim.py` (baseline, HMAC signing, real type, entropy, ATT&CK location rules), `ransomware.py` (weighted detector, T1490 patterns, time to detect / files lost), `sensor.py` (watchdog watcher, decoys, HttpSink / LocalSink, hand-off), `service.py` (server side: register, ingest, alerts, hand-off to the agent), `simulator.py` (harmless ransomware simulator + benign workloads, lab folders only), `evaluate.py` (`monitor-eval`). Web: `malsight/web/monitor_routes.py`, `monitor.html`, `alert.html`. Guide: `docs/MONITORING.md` |
| `malsight/db/` | SQLAlchemy models and repository (PostgreSQL 16 in Docker, SQLite locally). Tables include runs, agent steps, evidence, `ExternalLookup` |
| `malsight/web/` | FastAPI app, Jinja templates, `presentation.py`, `static/malsight.css` (light and dark themes, sidebar) |
| `malsight/web/library.py`, `malsight/integrations/wazuh.py`, `malsight/core/commands.py`, `malsight/tools/authenticode.py` | **27 Dec 2026:** Detections, Reports, Rules and ML model pages + indicator exports (Monitor is out of the menu, still at `/monitor`); Wazuh alert export (`docs/WAZUH.md`, off by default, not yet connected to a real server); the one place for backup-destroying command patterns; real signature validation |
| `malsight/reporting/` | Report renderers (HTML / PDF / JSON) |
| `rules/` | YARA rules (built-in + YARA-Forge community), reputation lists |
| `tests/` | pytest suite (Windows: 375 passed, 1 skipped; Linux, 27 Dec 2026: 706 passed, 6 skipped - the 6 need real System32 files, see `MALSIGHT_WIN_SYSTEM32`), `tests/static_corpus/evaluate.py` acceptance test |
| `training/` | ML scripts: `prepare_ember2018.py`, `prepare_ember2024.py`, `download_ember2024.py`, `train_compare.py`; `training/lab/` (Docker lab image, Windows helper) |
| `docs/` | `TRAINING_ML.md`, `VM_SETUP.md`, `TESTING_STATIC.md`, `FUTURE_WORK.md`, `report-builder/` |

**The 13 static tools** (each runs natively when present, else falls back to an internal parser):
reputation (hash allow-lists), Detect It Easy, LIEF, pefile, YARA / YARA-X, FLOSS, capa, UPX static
unpacker, Ghidra headless, TLSH / ssdeep similarity, oletools (Office), PDF analyser (pypdf + keyword
scan), script analyser (decodes PowerShell / JScript / VBScript / batch / HTA / WSF layers).

**Pipelines:** PE (reputation, die, lief, pefile, yara, floss, capa, unpack, ghidra, similarity),
Office, PDF, Script.

**Web routes:** `/` overview, `/submit`, `/samples`, `/sample/{id}`, `/run/{id}` (investigation page
with tabs incl. the live trace), `/run/{id}/trace`, `/agent`, `/intel`, `/audit`,
`/system`, `/tools`, `/search`; POST `/upload`, `/run/{id}/report`, `/run/{id}/dynamic`,
`/run/{id}/reanalyze`, `/sample/{id}/label`, `/model/retrain`; JSON under
`/api/...` (`/api/health`, `/api/stats`, `/api/run/{id}/status` with `trace` and `current`, ...).

**Security controls (described in Chapter 5):**
- **SC-1** quarantine vault: AES-256-GCM, file format MSVIR (magic, method, flags, length, SHA-256,
  nonce length; the magic is the associated data), atomic write with `os.replace`, mode 0600.
- **SC-2** `exec_guard`: no shell, binary allow-list, scrubbed environment, timeouts, and on Linux a
  per-tool memory ceiling (`prlimit`, 6 GB, `MALSIGHT_TOOL_MEMORY_MB`; Ghidra exempt).
- **SC-3** path containment for every file path.
- The container runs as uid 10001 (`malsight`). There is **no login**. The app listens on 127.0.0.1,
  refuses cross-site POSTs, refuses unknown Host names (`MALSIGHT_ALLOWED_HOSTS`, against DNS rebinding) and
  believes `X-Forwarded-User` only from `MALSIGHT_TRUSTED_PROXIES`. Audit of 25 Dec 2026 and its fixes:
  `reports/MalSight independent technical audit.pdf`, `tests/test_audit_fixes.py`.

## 3. Running it

- Docker (main way): `python3 tools_fetch.py` once (downloads the native tools, checked against
  `tools.sha256`), then `docker compose up -d --build`; open `http://localhost:8000`.
  Services: `db` (postgres:16-alpine), `app` (image `malsight:1.0`, port bound to 127.0.0.1:8000),
  `app-sqlite` (alternative profile). Volumes `pgdata`, `malsight-data`.
- Quick rebuild after code changes: `docker build -q -f Dockerfile.update -t malsight:1.0 .`
  then `docker compose up -d`.
- Local dev server: `python main.py serve --host 127.0.0.1 --port 8001`. On Ubuntu: Python 3.12 venv via
  `uv venv --python 3.12 .venv`, native tools via `python3 tools_fetch.py --install-linux`
  (Detect It Easy runs from the `malsight:1.0` image: Ubuntu 26.04 has no Qt 5). Full guide: `docs/UBUNTU.md`.
- Tests: `python tests/make_fixtures.py` then `python -m pytest -q`.
- Static acceptance (in Docker): `docker exec malsight python tests/static_corpus/evaluate.py /data/inbox/static-testset.zip`.
  Last results: 124/124, 134/134, 175/175, 195/195 on the different corpora.
- Trained model files are **not in git** (`data/` is ignored). On the Ubuntu machine they are on the
  Windows drive: `/mnt/e/Malsight/data/models/` (`malsight_xgboost_v1-ember.joblib` + `_card.json`,
  also random forest and gradient boosting). Copy them into the container's `/data/models/` and restart.
- `.env` holds secrets (VM guest credentials, AES key). The user copies it from
  `/mnt/e/Malsight/.env`. Never print, commit or ask for its values.

## 4. Recent history (git)

- `7294f81` EMBER2024 download script, Ubuntu training steps, FYP-II report builder, first CLAUDE.md
- `034032c` Sharper rules from a real trojan (VirusTotal 14/68 vs MalSight comparison), VirusTotal tab
  (the VirusTotal tab, routes and module were removed on 20 Dec 2026 at the students' request;
  the thesis chapters still describe it until they are updated)
- `7de1782` Agent transparency: which tool, why, what ran, what it found (live trace)
- `656f5b0` ML training scripts and step-by-step training guide
- `18a25ed` Script pipeline, README
- `7ccf5de` Light and dark themes, sidebar, specimen map, redesigned reports

Rule work in `034032c`: capa-style rules got `required_apis`; "hollow a process" needs
NtUnmap/ZwUnmapViewOfSection; new "hijack a thread's execution" (T1055.003); new "talk to a hard-coded
address over a raw socket" (T1095, public IPv4 only); anti-VM patterns for VirtualBox / VMware guest
files (also in YARA `MalSight_AntiVM`).

## 5. Machine learning

**Rule: the students download and train the models themselves.** Give exact commands and explain
them; do not run dataset downloads or training unless the students ask for it in the session.

- EMBER 2018 (51 MalSight features, feature schema `v1`), measured: logistic 0.8516, random forest
  0.9858, XGBoost 0.9860-0.9890, LightGBM 0.9880, neural network 0.9769 ROC AUC. Deployed model:
  `malsight_xgboost_v1-ember`.
- EMBER2024 (Hugging Face `joyce8/EMBER2024`, package `thrember`, feature version 3, 2,568 features,
  weekly time split, separate challenge set). **Final runs, trained by the students on Ubuntu on
  9 Dec 2026** (venv `~/mlenv` made with `uv venv --python 3.12`; data `~/ember2024`, tables `~/tables`,
  results `~/runs/dotnet` and `~/runs/pe`, copies in `/mnt/e/Malsight/data/ml_lab/runs/dotnet_mine` and
  `pe_mine`). ROC AUC / caught at 1% FPR / challenge caught:
  - .NET (353,660 learned, 120,000 test): XGBoost 0.9978 / 96.0%, LightGBM 0.9976 / 95.4%.
  - **Win32 + Win64 + .NET** (352,464 learned, 150,356 test, 6,315 challenge): logistic 0.9832 / 77.8% /
    23.3%, forest 0.9932 / 88.0% / 34.2%, **XGBoost 0.9968 / 94.3% (actual FPR 0.88%) / 54.0%**,
    LightGBM 0.9965 / 92.9% / 41.1%, neural 0.9904 / 84.2% / 47.7% (logistic and neural learn from a
    100,000-row sample).
  - **Tuned XGBoost (13 Dec 2026, `training/tune_xgboost.py`, results `~/runs/pe_tuned`):** 4 settings compared
    on validation only (bar 0.9399): deep10_lr05 0.9410, deep12_lr05 0.9360, leaves512_lr05 0.9370,
    **deep8_lr05 0.9415** (depth 8, rate 0.05, colsample 0.5, early stopping, 2,967 trees). Test once:
    ROC AUC 0.9970 / caught 94.4% (actual FPR 0.84%) / challenge 53.4% (was 0.9968 / 94.3% / 0.88% / 54.0%).
    Challenge figures mix APK/ELF/PDF rows; **PE-only challenge: 50.4% (2,453 / 4,868)**, from
    `training/eval_challenge_scope.py` (audit 19 Dec 2026). Malicord 30/570 caught: see docs/TRAINING_ML.md.
    Small gain = near the ceiling of these features. **This tuned model is the deployed one.**
  - Chapter 6 reads these from `MALSIGHT_RUNS`; `data/report-runs/` links `ember2018`, `dotnet`, `pe` and `pe_tuned`.
- Honest-evaluation rules for the thesis: split by time, never shuffle; thresholds from validation,
  never from test; test once; never quote a `--quick` run; headline metric = malware caught at 1%
  false alarms, plus the false alarms actually seen.
- **EMBER2024 in the web app (Part 6, done 11 Dec 2026):** `malsight/ml/ember2024.py` scores every PE
  upload with `~/runs/pe_tuned/xgboost.joblib` + `results.json` copied to `/data/models/ember2024/` (tuned
  model since 13 Dec; the earlier `~/runs/pe` model is backed up in `data/model_backups/`); extractor
  vendored from thrember (`malsight/ml/vendor/thrember`, Apache-2.0, identical vectors), threshold
  0.8616 = 1% false alarms on validation (earlier model 0.8504), XGBoost TreeSHAP. `MALSIGHT_ML_ENGINE=auto|ember2024|ember2018`.
  The students chose it as the main model. Comparison on 32 files (same container setup): 13/13 real
  signed Windows binaries benign (ML <= 0.002); malware-like test programs scored 0.93-1.00 (old model
  0.02-0.98); **known limitation:** small unsigned MinGW-built benign programs score high
  (t_benign.exe 0.96, benign_tool.exe 0.94), so the negative control t_benign.exe becomes
  "suspicious" (acceptance loses that one check). Likely dataset bias (EMBER2024 benign = mostly
  mainstream signed software); report it, do not tune the threshold to hide it.

## 6. Dynamic analysis

- Current design: MalSight's own VMware backend (`vmrun` + Sysmon), approval required per sample
  (`MALSIGHT_DYNAMIC_REQUIRE_APPROVAL`), settings `MALSIGHT_VMRUN_PATH`, `MALSIGHT_VMX_PATH`,
  `MALSIGHT_VM_SNAPSHOT`, `MALSIGHT_VM_USER`, `MALSIGHT_VM_PASSWORD` (user fills in `.env`).
- **Working on Ubuntu since 13 Dec 2026** (VMware Workstation 17.6.4 for Linux, chosen by the students).
  vmmon patched for kernel 7.0 (`training/lab/vmware_linux/patch_vmmon.sh` -> `~/vmware-fix/`, install
  with sudo), vmrun wrapper `~/vmware-fix/vmrun` (libxml2.so.2). Win10 VM **copied** from
  `D:\Virtual machines\windows` to `/mnt/e/VMs/win10-sandbox/` (D: original untouched); `vm-harden --apply`
  run by the student on the copy, network adapter removed (no network at all), Sysmon 15.3
  (SwiftOnSecurity config), PowerShell script-block logging, firewall off, Defender off inside the guest,
  snapshot `clean-baseline` (taken running). `vm-check`: SAFE TO DETONATE IN; `status`: vmware ready.
  Guest login only in `.env`. Live runs need the **local** server (Docker cannot reach VMware) and the
  models in local `data/models/` (copied 13 Dec). Kali/INetSim not set up on Ubuntu (future work).
  Ubuntu steps: `docs/VM_SETUP.md` (last section). E: has about 21 GB free; the VM disk can grow to 107 GB.
- **VMware on Ubuntu, measured 15 Dec 2026:** VMs started by vmrun freeze when the VMware Workstation
  window is not open (MalSight now opens it), and an open *VM tab* locks the VM so a revert fails with
  "The file is already in use": window open, VM tab closed. A frozen start is forced off and retried.
  Defender turns itself back on in the snapshot; MalSight switches its real-time scan off at each run.
  The snapshot `clean-bassline-off` is the students' powered-off copy; MalSight uses `clean-baseline`.
- The supervisor considers CAPEv2 "just another tool". **Decision: drop CAPE for the defence** and build
  the new detection engines on our own VMware + Sysmon backend. CAPE / KVM on Ubuntu is post-defence.
- Live evaluation (13 Dec 2026, `training/lab/eval_dynamic_lab.py`, 3 repeats, harmless programs compiled
  inside the VM by `training/lab/build_dynamic_lab.py`): see `docs/DYNAMIC_RANSOMWARE.md` section 4.

## 7. FYP-II report

- Chapters 1-6 are complete as Word files (built from the approved FYP-I template):
  Ch1 Introduction (1.1-1.8), Ch2 Literature Review (2.1-2.7, 40 references), Ch3 Requirement Analysis
  (3.1-3.6, 12 tables, use-case diagram), Ch4 System Design (4.1-4.10, 11 figures: architecture,
  component, class, sequence, activity, state, ERD, DFD 0/1, deployment, domain), Ch5 Threat Modeling
  (5.1-5.10, STRIDE, threat DFD), Ch6 Implementation (6.1-6.6, pseudocode, screenshots, ML results).
  Combined report: 69 pages. Outputs live on the Windows drive `D:\FYP approved\FYP-II\`.
- Generator: `docs/report-builder/` (`build.py`, `docbuild.py`, `ch1_2.py` ... `ch6.py`, `diagrams/`
  PlantUML + Graphviz, `shots/`). Paths via `MALSIGHT_REPORT_TEMPLATE`, `MALSIGHT_REPORT_OUT`,
  `MALSIGHT_RUNS` (see its README). Needs `python-docx` and `Pillow`; diagrams render with
  `PLANTUML_LIMIT_SIZE=8192`. Keep pseudocode lines under 80 characters.
- An older, different draft from another session exists only on Windows (`docs/fyp-report/`, not in
  git, contains a browser profile, never commit it).
- **When the new scope (section 8) is built, update:** Ch1 (scope, objectives), Ch3 (requirements),
  Ch4 (architecture, new components, diagrams), Ch5 (threats of the new sensor), Ch6 (implementation and
  evaluation results).

## 8. Supervisor feedback and the new scope (the main work now)

The supervisor said the project "has no scope: it only integrates tools", and that CAPEv2 in a VM is
also only a tool. The supervisor asked us to work on **fileless malware detection**, **SIEM**, and **FIM (file
integrity monitoring)**; the students also chose **ransomware**. Proposed scope sentence (to be
confirmed with the supervisor in writing):

> MalSight is an agentic malware analysis and detection platform with its own behaviour-based
> ransomware detection, fileless malware detection and file integrity monitoring, feeding a
> SIEM-style alert and investigation console.

External tools stay as evidence sources; the three engines are our own research and code.

### Two modes
- **Mode A, sample analysis (existing, deeper):** upload -> static -> dynamic in the VM -> the new engines
  read the VM's Sysmon / FIM events -> the report states e.g. "changed 214 files in 9 s, entropy 4.1 ->
  7.98, deleted shadow copies".
- **Mode B, monitoring (new, the SIEM part):** a small MalSight sensor on a monitored machine (the Win10
  VM) streams FIM changes and Sysmon / PowerShell events to the server; an alert makes the agent pull the
  suspicious file or script and investigate it. "The SIEM detects, MalSight explains."

### Engine 1: File integrity monitoring
- Baseline per file: path, SHA-256, size, mtime, owner, Shannon entropy, real type from magic bytes.
- Real-time events with `watchdog` (ReadDirectoryChangesW / inotify) plus periodic full rescan.
- Baseline signed (HMAC) with a key from the SC-1 vault, so tampering with the baseline is detected.
- Watched: hosts file, Startup folders, Scheduled Tasks folder, System32\drivers, user Documents,
  a web root. Map changes to ATT&CK (T1547, T1565, ...).

### Engine 2: Ransomware (built on FIM)
Weighted score, no single signal decides:
- one process modifies / renames many files fast (e.g. > 20 in 10 s);
- entropy jump (about 4-6 -> > 7.5 bits/byte) **and** header loss (a PDF no longer starts with `%PDF`);
- many files get the same unknown new extension;
- the same note file appears in many folders;
- a **decoy (canary) file** is touched -> near-certain;
- recovery inhibition commands (T1490): `vssadmin delete shadows`, `wmic shadowcopy delete`,
  `bcdedit /set recoveryenabled no`, `wbadmin delete catalog`.
Research point: zip / 7-Zip / `.docx` are also high-entropy, so entropy alone gives false alarms;
measure this. Metrics: detection rate, false alarms, **time to detect**, **files lost before the alert**.

### Engine 3: Fileless malware
| Source | Catches |
|---|---|
| PowerShell Script Block Logging, Event 4104 | decoded script text -> feed into the existing script analyser |
| Sysmon 1 (command lines) | `-enc`, `IEX (DownloadString ...)`, LOLBins: `mshta http`, `regsvr32 /i:http ... scrobj.dll`, `rundll32 javascript:`, `certutil -urlcache` |
| Sysmon 19/20/21 | WMI event-subscription persistence (T1546.003) |
| Sysmon 12/13 | long base64 / script payloads in Run keys (Poweliks / Kovter style) |
| Sysmon 8 / 10 | remote thread injection, LSASS access |
| Sysmon 7 | `clr.dll` loaded into a non-.NET process (in-memory .NET) |
| VMware snapshot `.vmem` + Volatility 3 | `windows.malfind`, `pslist`, `cmdline`, `netscan`: code in private RWX memory with no file on disk, without an agent in the guest |

### SIEM layer (do not build a full SIEM)
- One normalised event format (ECS-style JSON) in the database.
- Detection rules written in **Sigma** format (portable, industry standard), ATT&CK-mapped.
- Alerts and Timeline pages in the web UI; automatic hand-off from an alert to the agent.
- Optional: forward alerts to Wazuh (syslog / JSON) or let Wazuh send files to MalSight; else future work.

### Safe testing
- No live ransomware needed: write a **harmless ransomware simulator** (encrypts copies of dummy files in
  one test folder, drops a note, runs a fake / no-op shadow-copy command) and **Atomic Red Team style**
  harmless fileless tests (encoded PowerShell that only prints, mshta / regsvr32 tests, a WMI
  subscription that starts `calc.exe`).
- Benign workload for false alarms: 7-Zip archiving, saving Word files, software installs, backups.
- Everything in the Win10 VM, snapshot revert after each run.

### Plan to the defence
| Days (Dec) | Work |
|---|---|
| 1-2 | Event store + FIM engine (baseline, watcher, signed baseline, decoys) + tests; students install Sysmon + PowerShell logging in the VM |
| 3-5 | Ransomware engine + simulator + VM runs |
| 6-8 | Fileless engine (command line, 4104, WMI, registry rules), `.vmem` + Volatility 3, harmless tests |
| 9-10 | Alerts / Timeline console, Sigma export, alert -> agent hand-off |
| 11 | Evaluation (detection, false alarms, time to detect, files lost) |
| 12 | Update Chapters 1, 3, 4, 5, 6 |
| 13-14 | Freeze, rehearse, record a backup demo video |
Cut-line if late: FIM + ransomware are the must-have core; fileless second; Volatility third; Wazuh as future work.
Status (8 Dec 2026): **FIM + ransomware engines built and tested on Ubuntu** (Mode B, inotify sensor,
signed baseline + server digest check, decoys, weighted ransomware score, Monitor / Alert pages, sensor API
with token `MALSIGHT_SENSOR_TOKEN`, hand-off of dropped files to the agent, harmless simulator, `monitor-eval`).
Evaluation (5 repeats): 35/35 ransomware runs detected, 0/40 benign runs alerted (entropy-only baseline: 30/40
false alarms), median time to detect 0.29-1.09 s (2.24 s for a slow attack); report in docs/MONITORING.md. Not built yet: fileless engine (needs Sysmon / Windows events), Sigma export, Wazuh, Windows-VM
sensor run. Scope still to be confirmed with the supervisor in writing.
Status (13 Dec 2026): **ransomware + FIM inside the analysis VM (Mode A) built and measured live**; new
intermittent-encryption rule (header lost + entropy +1.5 bits; LockFile-style encryption of text/CSV
evaded the old engine); Mode B re-evaluated with it: 40/40 detected, still 0/40 false alarms; Sigma
rules for the three detections. Fileless engine, Wazuh and PromptLock integration still not built.
Status (15 Dec 2026): **behaviour engine built from the students' guide** (priorities 1-7 and A1, A5, A6,
A8; the ML layer P8 and the network items A2-A4 are future work). Live results in
`docs/RANSOMWARE_ENGINE.md` section 3.
Status (15 Dec 2026, later): **LLM-enabled malware analysis built**: static tool `ai_service` (14th tool,
`malsight/tools/ai_service_tool.py`) and a stand-in AI service inside the VM (`malsight/dynamic/llm_lab.py`, engine
in `malsight/llm_engine/llmlab/`). No network adapter, gateway or second VM. 21/21 harmless live runs
correct; not yet run with real AI malware. Guide: `docs/AI_MALWARE.md`.
scope proposal with an architecture diagram was offered).

## 9. The Ubuntu machine

- Laptop: Intel i7-10850H (6 cores / 12 threads), 32 GB RAM, NVIDIA Quadro T1000, 1 TB NVMe (GPT).
- Dual boot: Windows 11 (kept as the defence fallback) + **Ubuntu 26.04.1 LTS on a 200 GB ext4 partition** (system Python 3.14; MalSight uses a 3.12 venv).
  Windows partitions: C: 170 GB, D: 400 GB, E: 179 GB (NTFS), two recovery partitions, a 2 GB S:.
  Do not touch them.
- Mount E: at `/mnt/e` with `ntfs3` via `/etc/fstab` (needs Windows Fast Startup off: `powercfg /h off`).
  Useful there: `/mnt/e/Malsight/data/models`, `/mnt/e/Malsight/.env`, `/mnt/e/Malsight/data/ml_lab/runs`,
  `/mnt/e/Malsight/data/datasets/ember2018`, the old chat history in `/mnt/e/Malsight/data/handoff/`.
  The Word chapters and the FYP-I template are on D: (`/mnt/d/FYP approved/...` if D: is mounted).
- Setup order: apt basics (git, curl, tmux, build-essential, python3-venv, python3-dev) -> mount E: ->
  Docker Engine (`get.docker.com`, add user to the `docker` group) -> `git clone` to `~/MalSight` ->
  copy `.env` -> `python3 tools_fetch.py && docker compose up -d --build` -> copy models -> acceptance test.
- Check `kvm-ok` (VT-x in BIOS) before any KVM / CAPE work.
- Windows-only leftovers to ignore: `.python312/` embedded Python, `ml_lab/venv` (Smart App Control
  blocked lxml / scikit-learn DLLs there), PowerShell helper `training/lab/finish_pe.ps1`.

## 10. Rules (keep them)

- The students download and train the ML models themselves; give commands, don't run them unasked.
- Never download, unpack or run live malware on the host. Samples arrive as encrypted zips (password
  `infected`) and are analysed in memory or inside Docker. Never unzip samples on the host.
- Detonation only in the isolated analysis VM, with recorded approval per sample: no shared folders,
  clipboard or drag-and-drop, no internet (or only INetSim); revert the snapshot after each run.
- Never ask for, type or print passwords, API keys or tokens. Secrets live in `.env`, filled in by the
  user, never committed. Do not read or extract stored credentials.
- Do not weaken host security settings (Secure Boot, firewall, Smart App Control on Windows).
- Don't change the user's VM configuration files yourself; `vm-harden --apply` is the user's step.
- `data/` is git-ignored (vault, models, datasets, database). Commit or push only when asked, and never
  commit `docs/fyp-report/` or anything containing a browser profile.
- Don't stop or delete containers / programs the user did not start for this task.
- Keep the user's personal details out of requests to outside services.
- Explain in plain English, step by step; the students present this at the defence, so every feature
  must be demonstrable and honestly measured.
