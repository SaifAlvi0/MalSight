# Brief: bring the FYP-II chapters up to date (20 Dec 2026)

This brief is for whoever rewrites the report chapters (a Claude Project thread or a student).
It lists what MalSight is **today**, what in each chapter is out of date, and the measured
results that may be quoted. Defence: 21 Dec 2026.

## 0. Rules for the writer

1. **Only real, measured facts.** Every number must come from section 6 of this brief or from
   the file named next to it. Do not invent results, percentages, users, or comparisons.
   If something was not measured, say so or leave it out.
2. **Do not claim what was not built.** Not built: fileless-malware engine, Volatility memory
   analysis, Wazuh forwarding, Kali/INetSim fake internet, CAPE, login/CSRF protection, the
   network items A2-A4 of the ransomware guide, the ML layer P8. These go to *Future work*.
3. **Show MalSight's own engineering first, external tools as evidence sources.** The aim is
   not to hide the tools (Chapter 4/6 must still list them) but to describe the system by
   what *it* decides: the agent loop, the sufficiency model, correlation and verdict, the
   trained models, the behaviour engines, the monitor, the AI-malware lab. See section 5.
4. **"AI" means the agent's decision loop and the trained ML models.** The narrative is
   written by MalSight's own local, rule-based investigator (`malsight/ai/investigator.py`,
   `MALSIGHT_AI_BACKEND=local`, the default and what was used in every test). An optional
   Claude backend exists in code; mention it at most once as optional and off by default, or
   leave it out. Never describe MalSight as a wrapper around a language model.
5. **VirusTotal was removed on 20 Dec 2026.** Remove FR-25, UC-09, the `external_lookups`
   table, the VirusTotal actor, the VirusTotal rows in Ch5, and the VirusTotal figure in Ch6.
   VirusTotal may stay in the *literature review* (Ch2) as related work, with its reference.
6. Plain academic English, short sentences, no marketing words. Keep pseudocode lines under
   80 characters. Tables and figures numbered per chapter.
7. Build: `docs/report-builder/build.py` (see its README). The template and the Word outputs
   live on the students' Windows drive D:, which is not available to a cloud thread: edit the
   `ch*.py` sources and the `diagrams/*.puml` files; the students build the .docx locally.

## 1. What MalSight is now (scope sentence, use it in Ch1)

> MalSight is an agentic malware analysis and detection platform with its own behaviour-based
> ransomware detection and file integrity monitoring, an analysis lab for AI-enabled malware,
> and a SIEM-style alert and investigation console.

Two modes:

- **Mode A, sample analysis.** Upload -> identification and routing -> the **agent** chooses
  static evidence sources round by round until its **sufficiency score** passes 0.72 (0.45
  separation + 0.30 coverage + 0.25 volume, at least 12 evidence items, at most 8 rounds, at
  most 3 sources per round, cheapest first) -> **ML classifier** (EMBER2024, tuned XGBoost,
  TreeSHAP explanation) -> **correlation engine** (verdict, threat score, ATT&CK mapping,
  family profile) -> optional, approved **detonation in an isolated VMware Windows 10 VM**
  with Sysmon and MalSight's **own ETW collector** -> **behaviour engine** (ransomware risk
  score 0-100) and **in-VM file integrity monitoring** -> report. Every agent step is shown
  live (what is being checked, why, what was found; the exact command under "Technical
  details").
- **Mode B, monitoring.** A MalSight **sensor** on a monitored machine keeps an **HMAC-signed
  baseline** (SHA-256, size, owner, entropy, real type from magic bytes), plants **decoy
  files**, watches folders in real time (inotify / ReadDirectoryChangesW) with a periodic full
  rescan and a 30 s heartbeat, and streams changes to the server. The server's **ransomware
  engine** scores them and raises alerts (Monitor and Alert pages, ATT&CK-mapped); dropped
  programs and scripts are **handed to the agent** for analysis. "The monitor detects, the
  agent explains."

## 2. What changed since the chapters were written

| Area | Change | Where in code / docs |
|---|---|---|
| Monitoring (Mode B) | FIM engine, signed baseline, decoys, sensor API with token, ransomware engine, alerts, hand-off to the agent, heartbeat | `malsight/monitor/`, `docs/MONITORING.md` |
| Ransomware in the VM (Mode A) | Lab of 55 office files + 3 decoys seeded in the guest, scan before/after, rename pairing, replay through the engine | `malsight/dynamic/guest_fim.py`, `docs/DYNAMIC_RANSOMWARE.md` |
| Behaviour engine | Own ETW collector in the guest, features over 5/30/120 s, encryption classes A/B/C, 15 YAML rules RDX-001..015, risk score 0-100 with confidence and breakdown, deterministic replay of recordings | `malsight/behaviour/`, `rules/ransomware/`, `malsight/dynamic/guest/malsight_etw.cs`, `docs/RANSOMWARE_ENGINE.md` |
| AI-enabled malware | 14th static evidence source `ai_service` (AI service names, model names, keys, prompts); stand-in AI service inside the VM that links replies to the actions they cause | `malsight/tools/ai_service_tool.py`, `malsight/dynamic/llm_lab.py`, `malsight/llm_engine/llmlab/`, `docs/AI_MALWARE.md` |
| SIEM side | 3 Sigma rules (T1490 recovery inhibition, ransom note, decoy touched) and a matcher | `rules/sigma/`, `malsight/intel/sigma.py` |
| ML | EMBER2024 tuned XGBoost is the deployed model (threshold 0.8616 = 1% false alarms on validation) | `malsight/ml/ember2024.py`, `docs/TRAINING_ML.md` |
| Sandbox | CAPE dropped (stub removed); no Kali/INetSim; the VM has **no network adapter**; DLL/CPL detonation; VM disk-space guard (8 GB); VM always powered off after a run | `malsight/dynamic/vmware.py` |
| Platform | Ubuntu 24/26 host, local server for VM runs, Docker for the static stack | `docs/UBUNTU.md` |
| UI | Live panel "Analysing the sample"; Narrative and Evidence in click-to-open sections; VirusTotal tab removed | `malsight/web/` |
| Tests | 565 automated tests pass (6 skipped need real System32 files) | `tests/` |

## 3. Chapter by chapter: what is out of date

**Chapter 1 (`ch1_2.py`, Introduction)**
- 1.3 Objectives: add objectives for (a) file integrity monitoring with a signed baseline and
  decoys, (b) behaviour-based ransomware detection in monitoring and in the VM, (c) analysis
  of AI-enabled malware, (d) SIEM-style alerts with Sigma rules and alert-to-agent hand-off,
  (e) evaluation on real malware.
- 1.5 Scope: the "projection, dynamic disabled by default" wording is outdated. Dynamic
  analysis now runs in the isolated VM with approval per sample. Out of scope stays: memory
  forensics, Android/macOS, live network. Add fileless detection to *future work*.
- Remove "VirusTotal comparison by hash" from the feature list (lines ~115 and ~136).
- 1.x Report organisation: update if chapters are added.

**Chapter 2 (`ch1_2.py`, Literature Review)**
- Add a short section on ransomware detection research (UNVEIL, ShieldFS, CryptoDrop: I/O +
  entropy; CanCal, RTrap: decoys) and on FIM in SIEMs, with the false-alarm problem of
  entropy-only detection. Sources are listed in `docs/DYNAMIC_RANSOMWARE.md` "Sources".
- Add a short paragraph on LLM-enabled malware (PromptLock-style samples that ask an AI
  model for their commands); sources in `docs/AI_MALWARE.md`.
- Comparison table (line ~265): add rows for FIM, ransomware behaviour engine, monitoring,
  AI-malware analysis. Keep "AV / VirusTotal" as a compared approach (that is fair).

**Chapter 3 (`ch3.py`, Requirements)**
- Remove FR-25 and UC-09 (VirusTotal) and the VirusTotal actor in the actor table and the
  use-case diagram (`diagrams/usecase.puml`).
- FR-21 narrative: "local engine" only (or "optionally an external model, off by default").
- FR-26 dynamic: remove "without approval it shall show a projection" as the main path.
- Add FRs: FIM baseline and signing; decoys; real-time watching and rescan; ransomware
  scoring and alerting (time to detect, files lost); sensor registration with token and
  heartbeat; alert-to-agent hand-off; in-VM ransomware lab; behaviour engine risk score;
  AI-service finder; AI stand-in service in the VM; Sigma rules.
- Add use cases: "Monitor a machine", "Investigate an alert", "Detonate and score ransomware
  behaviour". Update the traceability matrix (Table 3.12) and the increments table (row 6+).

**Chapter 4 (`ch4.py`, System Design)**
- Architecture and component diagrams: add the Monitor (sensor, FIM, ransomware engine,
  alert store), the behaviour engine, the guest ETW collector, the AI lab; remove VirusTotal.
- Deployment (`diagrams/deployment.puml`, text at line ~183): no Kali VM, no INetSim, no
  VMnet3; the VM has **no network adapter**; no VirusTotal cloud node. Add the sensor host.
- ERD: remove `external_lookups`; add `monitor_sensors`, `monitor_events`, `monitor_alerts`.
- DFD 0/1: remove VirusTotal; add sensor -> server event flow and alert -> agent hand-off.
- Class diagram: `ProjectionBackend` and `VMwareBackend` stay; CAPE removed;
  `AnthropicInvestigator` optional (or omit).

**Chapter 5 (`ch5.py`, Threat Modeling): rewrite**
- Remove: Kali/INetSim/VMnet3, VirusTotal keys and API, Claude API rows (or mark optional,
  off), SSRF row naming VirusTotal.
- Add new assets and threats of the new parts:
  - **Sensor and its API**: token theft or a fake sensor (Spoofing); forged events
    (Tampering); event flooding (DoS, body limit 8 MB, 5,000 events per batch).
  - **Baseline tampering**: attacker edits the baseline to hide changes -> HMAC-SHA-256 signature
    with a purpose-bound key derived from the sensor token (HMAC(token, "malsight/fim-baseline/v1"))
    plus the server-side digest check, which raises a tamper alert.
  - **Decoys**: ransomware that skips decoy-like files (measured: still detected, later).
  - **Detonation VM**: a sample filled the host drive (about 44 GB in minutes) and a failed
    stop left the VM running. Mitigations built and tested: refuse to detonate under 8 GB
    free, verify the VM process is gone after every stop and kill it if not, power off on a
    failed revert. This is a real incident from the 19-20 Dec evaluation: describe it.
  - **Log destruction**: 7 of 55 samples ran but the Sysmon log could not be collected
    (likely deleted by the sample, T1070.001). Mitigation: the verdict falls back to static
    evidence; keeping "log destroyed" as evidence is future work.
  - **AI lab**: the stand-in AI service runs only inside the VM (AI names resolve to
    127.0.0.1, per-run certificate); no outside network.
- Keep STRIDE, ATT&CK, OWASP structure and the risk matrix; recompute the matrix rows.

**Chapter 6 (`ch6.py`, Implementation): rewrite and extend**
- 6.1 Pseudocode: add the sensor loop, the ransomware score, the behaviour-engine rule
  evaluation, the guest FIM diff, the AI-reply linking.
- 6.2 Components/APIs: remove `/run/{id}/virustotal`, `/api/sample/{id}/virustotal`, the
  httpx "VirusTotal" purpose; add `/monitor`, `/alert/{id}`, `/api/monitor/register`,
  `/api/monitor/events`, `/api/monitor/handoff`, `/api/monitor/summary`.
- 6.3 Deployment: Ubuntu host, VMware Workstation 17.6.4, Win10 VM without network, Sysmon
  15.3, PowerShell script-block logging, snapshot `clean-baseline`; Docker for the static stack.
- 6.4 Tools: remove "Kali VM with INetSim planned" and "projection default" wording.
- Remove the VirusTotal screenshot (`shots/virustotal.png`) and its paragraph (line ~342-344
  and ~387). The trojan comparison paragraph can say the rules were sharpened from one real
  trojan, without the VirusTotal count.
- **Add the evaluation (section 6 below).** If the FYP-II template has a separate
  "Testing and Evaluation" chapter (often Ch7) and a "Conclusion" chapter (Ch8), put the
  evaluation and the limitations there instead and keep Ch6 as implementation. **Check the
  template's chapter list first and follow it.**

## 4. Diagrams to update (`docs/report-builder/diagrams/`)

`component.puml`, `deployment.puml`, `dfd0.puml`, `threat_dfd.puml`, `usecase.puml` all show
VirusTotal; deployment and threat DFD also show Kali/INetSim. Add the monitoring path to
architecture, component, DFD and deployment. Render with `PLANTUML_LIMIT_SIZE=8192`.

## 5. How to present the contribution (facts that answer "it only integrates tools")

- **Size of own code** (counted 20 Dec 2026 from git): 36,099 lines of Python written for
  MalSight (excluding 1,116 lines vendored from thrember, Apache-2.0), 8,114 lines of tests,
  1,007 lines of C# for the guest collector and test programs, 19 rule files (15 ransomware
  rules + thresholds + 3 Sigma). By part: agent 1,174; assessment 450; correlation and intel
  2,018; ML 2,520; behaviour engine 999; monitoring 2,514; dynamic/VM 3,026; static analysis
  parsers and rules 9,158; AI-malware lab 4,285; core security 2,132.
- **Own decisions, not tool output:** the agent chooses the next evidence source from the
  open gaps and stops on its sufficiency score; the correlation engine decides the verdict
  and can overrule the ML model ("the verdict follows the evidence"); the ransomware engine
  requires header loss *and* entropy, which removed all 30 false alarms of an entropy-only
  detector; decoys; signed baselines; the AI-reply linking method.
- **Every external tool has an internal fallback parser**, so the analysis still runs when a
  tool is missing; tools are evidence sources, weighted and cross-checked.
- **Own trained models:** trained by the students on EMBER2018 and EMBER2024 (section 6).

## 6. Results that may be quoted (with sources)

**Real malware, 19-20 Dec 2026** (report: `MalSight_Real_Malware_Test_Results` HTML/PDF/Word
on the students' Desktop; numbers below are final):
- 64 distinct samples received; 9 refused as out of scope or malformed (6 Linux ELF, 1 RAR,
  1 .ps1 that held binary data, 1 HTA read as plain text); **55 analysed**.
- **Static: 53 of 55 flagged (96.4%, 95% Wilson interval 88-99%)**: 35 malicious, 18
  suspicious. Misses: one 69 MB signed x64 program (called benign) and one 274-byte script
  (unknown).
- ML (EMBER2024 tuned XGBoost): 50 of 52 Windows programs scored above the 1%-false-alarm
  threshold.
- 69 distinct ATT&CK techniques mapped; median 9 per sample.
- Families named by MalSight's matched YARA rules for 25 of 55 (Akira 5, AsyncRAT 4,
  DragonForce 4, XWorm 3, LockBit 4.0 2, Agenda/Qilin 2, Chaos, LockBit 3.0, AstraLocker,
  MedusaLocker, Umbral Stealer). All 21 ransomware and all 12 RAT samples were flagged.
- **Dynamic (VM): 43 of 55 fully detonated** (evidence collected, snapshot reverted);
  7 ran but their event log could not be collected; 1 froze the VM (forced off, reverted);
  1 VM run failed; 3 scripts are static-only by design. 24 of 43 showed visible activity in
  60 s. No verdict changed between the static and the VM run.
- Problems met and how they were handled are listed in section 5 of that report (VM lock,
  disk filled by a sample, VM left running after a failed stop -> fixed with tests, SQLite
  lock -> rerun, log destroyed -> open).

**Controlled engine evaluations (harmless test programs written by the students; label them
as such):**
- Mode B monitoring (`docs/MONITORING.md` §4, 13 Dec, 5 repeats, 120-file lab): **40/40
  ransomware runs detected, 0/40 false alarms** on benign work (entropy-only baseline: 30/40
  false alarms). Median time to detect 0.27-1.05 s (2.24 s for a slow attack); median files
  lost 5-22 (132 for an unthrottled run).
- Mode A in-VM ransomware lab (`docs/DYNAMIC_RANSOMWARE.md` §4, 13 Dec, 3 repeats): 9/9
  ransomware runs detected, 0/6 benign runs alerted.
- Behaviour engine (`docs/RANSOMWARE_ENGINE.md` §3, 15 Dec): 16/16 attacks judged
  Ransomware (scores 90-96), 0/10 benign judged Suspicious or Ransomware (max 32);
  collector 1,000/1,000 file events, 0 lost.
- AI-enabled malware lab (`docs/AI_MALWARE.md` §3, 15 Dec): 21/21 runs correct; static
  finder 0 false alarms on 12,471 ordinary files. Not yet tested on real AI malware.

**ML (`docs/TRAINING_ML.md`; CLAUDE.md §5):** EMBER2018 XGBoost ROC AUC 0.9860-0.9890.
EMBER2024 Win32+Win64+.NET, tuned XGBoost: ROC AUC 0.9970, 94.4% caught at 1% false alarms
(actual 0.84%), challenge set 53.4% (PE-only 50.4%). Known limitation: small unsigned
MinGW-built benign programs score high.

**Static acceptance corpora (Docker):** 124/124, 134/134, 175/175, 195/195 checks.

**Automated tests:** 565 passed, 6 skipped (20 Dec 2026).

## 7. Limitations to state (in the evaluation / conclusion)

Fileless engine not built; no network in the VM, so network behaviour and AI malware that
needs a real AI service are not observed; 7 samples destroyed their own log; anti-VM samples
may stay quiet (an Umbral Stealer sample ran 1 process in the VM); scripts are not detonated;
no login/CSRF (localhost binding only); SQLite locking under parallel load (PostgreSQL in
Docker avoids it); EMBER2024 bias against small unsigned benign programs; 55 real samples is
a small set.
