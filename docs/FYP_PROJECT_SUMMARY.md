# MalSight: Factual Project Summary for the FYP Report (Chapters 1 to 4)

**What this file is.** A description of the MalSight repository as it exists at commit `2471cb3` (15 December 2026), written as reference material for the Introduction, Background, Requirements and System Design chapters.

**How to read it.**

- Everything outside section 16 describes code that exists. File paths are given so each statement can be checked.
- Things that are planned but not built are in section 16 and are marked there.
- `UNCLEAR:` marks something that could not be confirmed from the repository.
- `data/` is git-ignored. Result files under `data/` exist on the development laptop but not in a fresh clone. They are marked *(local only)*.

**Four corrections to make before writing.** The request for this summary mentioned these items. The code says otherwise, so do not claim them in the report:

| Item | What the code shows |
|---|---|
| LangGraph | **Not used.** No import or dependency on LangGraph or LangChain. The agent loop is plain Python in `malsight/agent/orchestrator.py`. |
| Multi-agent system | **Not present.** There is one agent, `OrchestratorAgent`. Other components are modules and services that it calls. |
| RAG chatbot | **Not present.** No chatbot, no retrieval step, no embeddings and no vector database. |
| LLM that decides | **Not present.** The agent's decisions and the verdict come from fixed rules, scores and the ML classifier. An LLM is optional and only writes explanatory text. |

## Contents

1. [Project Overview](#1-project-overview)
2. [Objectives](#2-objectives)
3. [Technology Stack](#3-technology-stack)
4. [System Architecture](#4-system-architecture)
5. [Module by Module Breakdown](#5-module-by-module-breakdown)
6. [Feature Engineering](#6-feature-engineering)
7. [Machine Learning Pipeline](#7-machine-learning-pipeline)
8. [Explainability and Reporting](#8-explainability-and-reporting)
9. [Agentic / Multi Agent Design](#9-agentic--multi-agent-design)
10. [Functional Requirements](#10-functional-requirements)
11. [Non Functional Requirements](#11-non-functional-requirements)
12. [Use Cases](#12-use-cases)
13. [Data Design](#13-data-design)
14. [Interfaces](#14-interfaces)
15. [Sequence of Operations](#15-sequence-of-operations)
16. [Planned / Not yet implemented](#16-planned--not-yet-implemented)
17. [Project Statistics](#17-project-statistics)
18. [Appendix: documentation that disagrees with the code](#18-appendix-documentation-that-disagrees-with-the-code)

---

## 1. Project Overview

### 1.1 Problem

A security analyst who receives a suspicious file normally runs several separate tools by hand (packer identification, PE parsing, YARA, string recovery, capability detection, disassembly), then combines their outputs into one judgement. MalSight addresses these parts of that work:

- choosing which tool to run next, and knowing when enough evidence has been collected;
- combining findings from different tools, which may disagree, into one verdict with a stated reason;
- showing how the verdict was reached, so that an analyst can check it;
- handling a malicious file without leaving an executable copy on disk;
- noticing ransomware from what it does to files, not only from how the file looks.

Sources: `README.md`, module docstrings in `malsight/agent/orchestrator.py`, `malsight/intel/correlation.py`, `malsight/core/security.py`.

### 1.2 Target users

The user interface, reports and documents are written for a **SOC analyst** (Tier 1 triage and more senior analysts) working on one workstation. The existing use-case diagram (`docs/report-builder/diagrams/usecase.puml`) also names a senior analyst / supervisor and an administrator.

**Important:** the software has no login and no user roles. These roles are a description of who does what, not something the system enforces.

### 1.3 Main goal

Take a suspicious file, collect evidence about it with an agent that decides its own next step, and return an explained verdict (*malicious*, *suspicious*, *benign* or *unknown*) with a threat score, MITRE ATT&CK mapping, indicators of compromise and a downloadable report.

### 1.4 Scope of what is built

| Area | In scope (built) | Out of scope (not built) |
|---|---|---|
| File types | Windows PE, Office (OLE2, OOXML, RTF), PDF, scripts (PowerShell, JScript, VBScript, batch, HTA, WSF, and HTML pages) | Linux ELF (recognised and rejected), Android APK, macOS |
| Static analysis | 14 tools | - |
| Machine learning | Windows PE files only | Documents and scripts (rules only, the classifier is skipped) |
| Dynamic analysis | Windows `.exe` files in a VMware VM, with analyst approval | DLLs, drivers, documents and scripts; CAPE |
| LLM-enabled malware | Finding AI services and prompts in a file; a stand-in AI service in the VM that records prompts, answers and the actions that follow | Answering Anthropic and Gemini style requests |
| Ransomware detection | In the VM after running a sample (Mode A) and on watched folders (Mode B) | Blocking or stopping ransomware |
| Monitoring | File integrity monitoring and ransomware alerts | A full SIEM, fileless malware detection |

### 1.5 How it works end to end

1. The user uploads a file, or a password-protected zip of samples, in the browser or with `python main.py analyze`.
2. The file is checked in memory: size, extension and real type from its bytes. It is then hashed and compared with the existing samples.
3. It is encrypted into a quarantine vault and recorded in the database.
4. The router chooses a pipeline: PE, Office, PDF or script.
5. The agent runs the baseline tools of that pipeline and stores every finding as a weighted evidence row.
6. The agent measures whether the evidence is sufficient. If not, it runs more tools or requests dynamic analysis, then measures again.
7. If an approved sample names an AI service, MalSight imitates that service inside the VM. It records what the sample asks and links each answer to what the sample does next.
8. For PE files, a feature vector is built and a trained model gives a probability, explained with SHAP values.
9. The correlation engine combines evidence, ATT&CK techniques, the model and indicators into a threat score and a verdict.
10. A narrative is written by a deterministic engine, or by Claude when configured.
11. The analyst reads the investigation page, watches or replays the agent's steps, and exports a JSON, HTML or PDF report.

There are two operating modes:

- **Mode A, sample analysis:** the flow above, with optional execution in an isolated Windows VM.
- **Mode B, monitoring:** a sensor watches folders, sends file changes to the server, and the server raises ransomware and file-integrity alerts. New executables or scripts found by the sensor can be handed to the agent for a Mode A investigation.

---

## 2. Objectives

These are written from what the code does. They can be used as the objectives in Chapter 1 after comparing them with the approved proposal.

| No. | Objective | Where it is achieved |
|---|---|---|
| O1 | Accept suspicious files safely and store them only in encrypted form | `malsight/ingest/`, `malsight/core/security.py` |
| O2 | Identify the real type of a file from its content and send it to the correct analysis pipeline | `malsight/ingest/magic.py`, `malsight/router/analysis_router.py` |
| O3 | Combine 14 static analysis tools behind one interface, with an internal replacement where a native tool is missing | `malsight/tools/` |
| O4 | Let an agent choose the next tool from what evidence is missing, and stop when the evidence is sufficient | `malsight/agent/orchestrator.py`, `malsight/assessment/evaluator.py` |
| O5 | Classify Windows PE files with a model trained on real data (EMBER 2018, EMBER2024) and evaluated on a later time period | `malsight/ml/`, `training/` |
| O6 | Explain each prediction by showing the features that contributed most | `malsight/ml/explain.py`, `malsight/ml/ember2024.py` |
| O7 | Combine all evidence into a verdict, threat score, ATT&CK mapping and indicator list, with a written reason | `malsight/intel/` |
| O8 | Run an approved sample in an isolated VM and detect ransomware from its behaviour | `malsight/dynamic/`, `malsight/behaviour/` |
| O9 | Monitor folders for unauthorised changes and ransomware activity, and raise alerts | `malsight/monitor/` |
| O10 | Make every step of an investigation visible and exportable | `malsight/web/`, `malsight/reporting/` |
| O11 | Find malware that asks an AI model for its commands, and observe what it asks and how it uses the answer | `malsight/tools/ai_service_tool.py`, `malsight/dynamic/llm_lab.py`, `malsight/llm_engine/` |

UNCLEAR: the revised scope (file integrity monitoring, ransomware, fileless malware, SIEM) is described in `docs/scope-proposal/` and `CLAUDE.md` as needing written confirmation from the supervisor. The repository does not show whether that confirmation was given.

---

## 3. Technology Stack

### 3.1 Languages

| Language | Used for |
|---|---|
| Python 3.11 or later (Docker image and CI use 3.12) | The whole application, training scripts, tests |
| HTML with Jinja2, CSS, inline JavaScript | Web interface (`malsight/web/templates/`, `malsight/web/static/malsight.css`) |
| C# (.NET Framework 4) | Event collector that runs inside the VM (`malsight/dynamic/guest/malsight_etw.cs`) and harmless test programs (`tests/dynamic_lab/`) |
| PowerShell | File scanner inside the VM, generated by `malsight/dynamic/guest_fim.py` |
| Java | Ghidra post-script, generated at run time by `malsight/tools/ghidra_tool.py` |
| C | Inert test programs (`tests/static_corpus/src/`) |
| YAML | Ransomware rules, Sigma rules, Docker Compose, CI |

### 3.2 Python libraries (versions from `requirements.txt`)

| Group | Libraries |
|---|---|
| Web | fastapi 0.115.6, uvicorn[standard] 0.34.0, jinja2 3.1.5, python-multipart 0.0.20, itsdangerous 2.2.0, aiofiles 24.1.0 |
| Database | SQLAlchemy 2.0.36, psycopg[binary] 3.2.3 |
| Encryption and archives | cryptography 44.0.0, pyzipper 0.4.0, pycryptodomex 3.23.0 |
| PE parsing and signatures | lief 0.16.2, pefile 2024.8.26, yara-python 4.5.1, signify 0.7.1, certvalidator 0.11.1, asn1crypto 1.5.1, oscrypto (pinned GitHub commit), mscerts 2026.11.17 |
| Machine learning | numpy 2.2.1, scipy 1.15.0, scikit-learn 1.6.0, pandas 2.2.3, joblib 1.4.2, xgboost 3.4.1, shap 0.53.0 |
| Documents | oletools 0.60.2, msoffcrypto-tool 6.1.0, olefile 0.47, pcodedmp 1.2.6, pypdf 6.21.4 |
| Fuzzy hashing | ppdeep 20260221; py-tlsh 5.0.0 is installed in the Docker image |
| Windows event logs and rules | python-evtx 0.8.1, PyYAML 6.0.4 |
| Monitoring | watchdog 6.0.0, httpx 0.28.1 |
| Reports | reportlab 4.2.5, markdown 3.7 |
| Optional LLM | anthropic 1.13.0 |
| Other | python-dateutil 2.9.0.post0 |

Notes:

- `pandas`, `scipy`, `itsdangerous` and `aiofiles` are pinned, but no direct import of them was found in `malsight/`, `main.py` or `training/`. Do not describe them as components of the design.
- Training uses a separate environment that is not pinned in the repository. The one on the laptop has numpy 2.5.5, scikit-learn 1.6.0, xgboost 3.4.1, lightgbm 4.7.0, matplotlib 3.11.2 and thrember 0.1.0. LightGBM is used only in training comparisons.
- `pytest 8.3.4` is used for tests.

### 3.3 External analysis tools

| Tool | Version | Use |
|---|---|---|
| Detect It Easy | 3.21 | Packer, compiler and protector identification |
| FLOSS | 3.1.1 | String recovery and de-obfuscation |
| capa | 9.4.0 | Capability detection with ATT&CK mapping |
| Ghidra (headless) | 12.1.4, with OpenJDK 21 | Function and call-graph metrics |
| UPX | 5.0.2 | Static unpacking |
| YARA-Forge core rules | 5,134 rules in `rules/yara/yara-forge-core.yar` | Community signatures |

A portable Windows Python 3.12 with FastAPI and Uvicorn (13 MB) runs the stand-in AI service inside the VM. It is packed once with `training/lab/build_llm_runtime.py`.

Downloaded tools are checked against SHA-256 values in `tools.sha256` by `tools_fetch.py`.

### 3.4 Databases

- **PostgreSQL 16** (`postgres:16-alpine`) in the default Docker setup.
- **SQLite** when no database URL is given (`data/malsight.db`).
- Both use the same SQLAlchemy models in `malsight/db/models.py`.

### 3.5 Infrastructure

- Docker and Docker Compose: `Dockerfile`, `Dockerfile.update`, `docker-compose.yml`.
- GitHub Actions: `.github/workflows/tests.yml` runs the test suite on Ubuntu 24.04 with Python 3.12.
- VMware Workstation 17.6.4 with a Windows 10 guest and Sysmon 15.3 for dynamic analysis (`docs/VM_SETUP.md`, `docs/DYNAMIC_RANSOMWARE.md`).

### 3.6 Hardware and operating system assumptions

| Item | What the repository says |
|---|---|
| Host | Linux (Ubuntu) is the current main platform; Windows 11 was the original one. The code has branches for both |
| Development laptop | Intel i7-10850H, 32 GB RAM, NVIDIA Quadro T1000 (`CLAUDE.md`) |
| Memory per native tool | Limited to 6 GB on Linux by default; Ghidra and `vmrun` are exempt |
| GPU | Not needed to run the application |
| Dynamic analysis | Needs VMware on the host. It does not work from inside the Docker container |

UNCLEAR: no minimum hardware requirement for running the application is stated. For training, `docs/TRAINING_ML.md` gives about 105 GB of disk space for the unpacked EMBER2024 files, and about 11 GB of RAM and 5 hours on 12 threads for the tuning run.

---

## 4. System Architecture

### 4.1 High-level description

MalSight is a **modular monolith**: one Python process contains the web server, the API, the agent and the detection engines. Analyses run in a thread pool with **2 workers** (`MAX_WORKERS` in `malsight/agent/runner.py`). There is no message broker and there are no microservices. Native tools run as controlled child processes. The database, the analysis VM and the monitoring sensor are separate from this process.

`README.md` describes the system as fifteen numbered components, and the same numbers appear in the source docstrings. The behaviour engine, the monitoring package and the LLM-malware engine were added later and have no number.

### 4.2 Architecture diagram

```mermaid
flowchart TB
    analyst["Analyst (browser or CLI)"]
    sensor["Monitoring sensor<br/>malsight/monitor/sensor.py"]

    subgraph app["MalSight process"]
        web["Web UI and JSON API<br/>malsight/web"]
        ingest["Ingestion and file identification<br/>malsight/ingest"]
        runner["Analysis runner, 2 workers<br/>malsight/agent/runner.py"]
        agent["Orchestrator agent<br/>malsight/agent/orchestrator.py"]
        router["Router<br/>malsight/router"]
        tools["14 static tools<br/>malsight/tools"]
        assess["Evidence assessment<br/>malsight/assessment"]
        feat["Feature engineering<br/>malsight/features"]
        ml["Classifier and SHAP<br/>malsight/ml"]
        dyn["Dynamic analysis<br/>malsight/dynamic"]
        beh["Behaviour engine<br/>malsight/behaviour"]
        llm["LLM-malware engine<br/>malsight/llm_engine"]
        corr["Correlation, ATT&CK, IOCs<br/>malsight/intel"]
        ai["Narrative<br/>malsight/ai"]
        rep["Reports<br/>malsight/reporting"]
        mon["Monitoring service<br/>malsight/monitor/service.py"]
    end

    guard["Execution guard SC-2<br/>malsight/core/exec_guard.py"]
    native["Native tools<br/>DIE, FLOSS, capa, Ghidra, UPX"]
    vault[("Encrypted vault SC-1")]
    db[("PostgreSQL or SQLite")]
    vm["Isolated Windows 10 VM<br/>Sysmon, ETW collector,<br/>stand-in AI service"]
    vt["VirusTotal (optional, hash only)"]
    claude["Claude API (optional)"]

    analyst --> web
    web --> ingest
    ingest --> vault
    ingest --> db
    web --> runner
    runner --> agent
    agent --> router
    agent --> tools
    agent --> assess
    agent --> feat
    feat --> ml
    agent --> dyn
    dyn --> beh
    dyn --> llm
    agent --> corr
    agent --> ai
    tools --> guard
    guard --> native
    tools --> vault
    dyn --> vm
    agent --> db
    web --> rep
    rep --> db
    web --> vt
    ai -.-> claude
    sensor --> web
    web --> mon
    mon --> db
    mon --> ingest
    mon --> runner
```

### 4.3 Data-flow diagram

```mermaid
flowchart LR
    user["Analyst"]
    vmx["Analysis VM"]
    p1(["1. Validate, identify, hash"])
    p2(["2. Encrypt and index"])
    p3(["3. Route"])
    p4(["4. Run static tools"])
    p5(["5. Assess sufficiency"])
    p6(["6. Dynamic analysis"])
    p7(["7. Build features"])
    p8(["8. Classify and explain"])
    p9(["9. Correlate"])
    p10(["10. Write narrative"])
    p11(["11. Render report"])
    d1[("D1 Vault")]
    d2[("D2 Samples")]
    d3[("D3 Evidence")]
    d4[("D4 Agent steps and assessments")]
    d5[("D5 Model files")]
    d6[("D6 Verdicts, ATT&CK, IOCs, insights")]
    d7[("D7 Report files")]

    user -- "file or zip" --> p1
    p1 -- "bytes, hashes, type" --> p2
    p2 -- "encrypted bytes" --> d1
    p2 -- "metadata" --> d2
    d2 --> p3
    p3 -- "tool plan" --> p4
    d1 -- "decrypted in memory" --> p4
    p4 -- "findings" --> d3
    d3 --> p5
    p5 -- "gaps, score" --> d4
    p5 -- "more tools needed" --> p4
    p5 -- "behaviour needed or approved" --> p6
    d1 -- "approved sample" --> p6
    p6 -- "sample, commands" --> vmx
    vmx -- "telemetry" --> p6
    p6 -- "observed findings" --> d3
    p5 -- "sufficient" --> p7
    d3 --> p7
    p7 -- "89 values" --> p8
    d1 -- "raw bytes, 2,568 values" --> p8
    d5 --> p8
    p8 -- "probability, top features" --> p9
    d3 --> p9
    p9 --> d6
    d6 --> p10
    p10 --> d6
    d6 --> p11
    d3 --> p11
    p11 --> d7
    d7 -- "JSON, HTML or PDF" --> user
```

### 4.4 How the modules connect

| From | To | What is passed |
|---|---|---|
| `web/app.py` | `ingest/pipeline.py` | File name, bytes, submitter, source IP |
| `web/app.py` | `agent/runner.py` | Sample id and run id |
| `agent/runner.py` | `agent/orchestrator.py` | Sample row, run row, decrypted bytes, approval text |
| `agent/orchestrator.py` | `tools/*` | `ToolContext` (bytes, identification, variant, shared cache, hashes) |
| `tools/*` | `agent/orchestrator.py` | `StaticToolResult` (status, implementation, summary, evidence list) |
| `agent/orchestrator.py` | `assessment/evaluator.py` | Evidence, tools already run, variant; receives score, gaps, recommendation |
| `agent/orchestrator.py` | `dynamic/sandbox.py` | `DetonationContext`; receives `DynamicReport` |
| `dynamic/vmware.py` | `behaviour/engine.py` | Collector events, Sysmon records, file baseline; receives score, rules, verdict |
| `tools/ai_service_tool.py` | `dynamic/llm_lab.py` (through the agent) | AI hosts, addresses and paths found in the file |
| `dynamic/llm_lab.py` | `llm_engine/llmlab/` | Recorded prompts and answers, process, file and connection events; receives timeline and case |
| `agent/orchestrator.py` | `features/engineering.py` | `FeatureInput`; receives 89 named values |
| `agent/orchestrator.py` | `intel/correlation.py` | Evidence, strings, events, prediction, assessment; receives `CorrelationResult` |
| `agent/orchestrator.py` | `ai/investigator.py` | `InvestigationContext`; receives a list of `Insight` |
| `reporting/service.py` | `reporting/builder.py`, `renderers.py` | One run from the database; receives the rendered file |
| `monitor/sensor.py` | `web/monitor_routes.py` | JSON events over HTTP with a token |
| `monitor/service.py` | `ingest/pipeline.py`, `agent/runner.py` | A dropped file to be investigated |

### 4.5 Deployment

| Service (`docker-compose.yml`) | Details |
|---|---|
| `db` | PostgreSQL 16. Not published to the host |
| `app` | Image `malsight:1.0`, published on `127.0.0.1:8000` only, all Linux capabilities dropped, no new privileges, runs as user id 10001 |
| `app-sqlite` | Optional profile: one container with SQLite |

Named volumes are `pgdata` and `malsight-data`. Live VM analysis uses a second way of running: `python main.py serve` directly on the host with `MALSIGHT_DYNAMIC_BACKEND=vmware`.

Existing diagrams that may be reused after checking them against this document are in `docs/report-builder/diagrams/` (architecture, component, class, sequence, activity, state, ERD, DFD level 0 and 1, deployment, domain, use case, threat DFD).

---

## 5. Module by Module Breakdown

### 5.1 Core services: `malsight/core/`

| File | Purpose | Key functions and classes |
|---|---|---|
| `security.py` | Encrypts samples before they reach disk (SC-1) and keeps every path inside its folder (SC-3) | `QuarantineVault.store / load / materialize`, `defang`, `refang`, `sanitize_filename`, `resolve_within`, `load_or_create_master_key` |
| `exec_guard.py` | The place where native analysis tools are started (SC-2) | `resolve`, `probe`, `run_tool`, `tool_inventory`, `ToolResult` |
| `hashing.py` | MD5, SHA-1, SHA-256, SHA-512, TLSH, ssdeep, entropy, chi-square | `compute_hashset`, `shannon_entropy`, `tlsh_distance`, `ssdeep_compare` |
| `tlsh_ref.py` | Pure-Python TLSH, used when the C extension is missing | `tlsh_hash`, `tlsh_diff` |
| `ids.py` | Identifiers such as `MS-2026-XXXXX`, `RUN-...`, `AL-2026-XXXXX` | `generate_sample_id`, `is_valid_sample_id` |
| `exceptions.py` | Error classes with an HTTP status | `MalSightError` and subclasses |
| `logging_conf.py` | Console log and JSON-lines log in `data/logs` | `configure_logging`, `get_logger` |

- **Input:** raw bytes, tool names and arguments. **Output:** vault files, hashes, tool results.
- **Depends on:** `cryptography`, optional `tlsh` / `ppdeep`, `malsight/config.py`.

`malsight/config.py` holds all settings. They are read from `MALSIGHT_*` environment variables listed in `.env.example`.

### 5.2 Ingestion and identification: `malsight/ingest/`

| File | Purpose | Key functions |
|---|---|---|
| `pipeline.py` | Order: validate, identify, hash, check for duplicate, encrypt, index | `ingest_sample`, `validate_upload`, `validate_content`, `read_upload` |
| `magic.py` | Identifies a file from its bytes and reads basic PE header fields | `identify`, `FileIdentification` |
| `archive.py` | Opens encrypted zips in memory (default password `infected`), with limits against zip bombs | `is_archive`, `extract_members` |

- **Input:** file name and bytes. **Output:** `IngestResult` (sample row, identification, hashes, duplicate flag, warnings).
- **Limits:** 64 bytes to 128 MB per upload by default.
- **Depends on:** `core/`, `db/repository.py`, `pyzipper`.

### 5.3 Router: `malsight/router/analysis_router.py`

- **Purpose:** choose the pipeline and its tools. Entry point: `route`.
- **Input:** `FileIdentification` and PE structure. **Output:** a decision with pipeline, variant, tool plan, reason and notes.

| Pipeline | Baseline tools | Tools run only if needed |
|---|---|---|
| PE | reputation, die, lief, pefile, yara, floss, ai_service, capa, unpack | ghidra, similarity |
| Office | reputation, die, yara, oletools | similarity |
| PDF | reputation, die, yara, pdf | similarity |
| Script | reputation, yara, script, ai_service | similarity |
| ELF | declared, not available | - |

### 5.4 Orchestrator agent: `malsight/agent/`

| File | Purpose | Key classes |
|---|---|---|
| `orchestrator.py` | The investigation loop | `OrchestratorAgent`, `InvestigationState`, `Phase` |
| `runner.py` | Runs investigations on a thread pool and tracks their state | `AnalysisRunner`, `JobState`, `analyze_now` |

- **Input:** sample, run, bytes, optional approval. **Output:** a completed run with evidence, steps, verdict and insights in the database.
- **Depends on:** almost every other module. Details are in section 9.

### 5.5 Static tools: `malsight/tools/`

All tools implement `StaticTool` from `base.py`, take a `ToolContext` and return a `StaticToolResult`. Two rules are written into the contract: a tool never raises an error into the agent, and it always records which implementation produced the result (`native`, `library` or `fallback`).

| Tool | File | What it does | If the native tool or library is missing |
|---|---|---|---|
| reputation | `reputation_tool.py` | Looks the SHA-256 up in verified known-good lists and checks trusted publishers | Uses internal lists; no native tool involved |
| die | `die_tool.py` | Packer, protector, compiler and installer identification | Internal signature engine |
| lief | `lief_tool.py` | PE structure, Authenticode, resources, load configuration | Internal parser `pe_structure.py` |
| pefile | `pefile_tool.py` | Second PE parser; reports disagreement and inconsistent headers | Self-consistency checks still run |
| yara | `yara_tool.py`, `yara_rules.py` | 31 built-in rules plus the community rules | Internal matcher, built-in rules only |
| floss | `floss_tool.py`, `strings_extract.py` | Static, stack-built and decoded strings | Static strings, stack strings and single-byte XOR search; no emulation |
| capa | `capa_tool.py` | Capabilities mapped to ATT&CK and MBC | 40 internal capability rules; no function-level location |
| unpack | `unpack_tool.py` | Unpacks UPX without running the file, then runs DIE, LIEF, pefile, YARA, FLOSS, the AI-service finder and capa on the payload | The packing is still reported, but only the packed stub is analysed |
| ghidra | `ghidra_tool.py` | Function count, call graph, cyclomatic complexity | Opcode scanner; not a real disassembler |
| similarity | `similarity_tool.py` | TLSH and ssdeep comparison with earlier samples | Pure-Python hash implementations |
| oletools | `office_tool.py` | VBA and Excel 4.0 macros, auto-run, DDE, remote templates, embedded objects, RTF exploits | - |
| pdf | `pdf_tool.py` | JavaScript, launch actions, embedded files, hidden names | Keyword scan still works if the PDF cannot be parsed |
| script | `script_tool.py` | Decodes hidden layers as text, then reads behaviour from each layer | Internal; no external tool |
| ai_service | `ai_service_tool.py` | Finds AI services, model names, API keys and prompts in the file. A prompt that asks for code or commands makes the file suspicious | Internal; no external tool |

Supporting files:

- `pe_structure.py`: bounds-checked PE parser that does not raise on damaged files (`parse_pe`, `PEStructure`).
- `api_intel.py`: 147 Windows API entries in 17 categories and 11 multi-API behaviour chains.
- `structural_evidence.py`: turns PE structure into weighted evidence.

### 5.6 Evidence assessment: `malsight/assessment/evaluator.py`

- **Purpose:** decide whether the evidence is sufficient and name what is missing.
- **Input:** evidence list, tools run, variant, iteration. **Output:** `AssessmentResult` (weights, coverage, missing items, sufficiency score, recommendation, reason).
- **Formula:** `sufficiency = 0.45 x separation + 0.30 x coverage + 0.25 x volume`, where `separation = |S - C| / (S + C + 4)`. `S` and `C` are the supporting and contradictory weights, each weight multiplied by its confidence.

### 5.7 Features: `malsight/features/`

- `schema.py`: the definition of all 89 features (`FEATURE_SPECS`).
- `engineering.py`: `build_features` computes them from a `FeatureInput`.
- **Output:** `FeatureVectorResult` with names, values and group summaries. Section 6 lists every feature.

### 5.8 Machine learning: `malsight/ml/`

| File | Purpose | Key items |
|---|---|---|
| `ember2024.py` | Scores PE files with the EMBER2024 model | `Ember2024Engine.predict / explain`, `active_engine` |
| `classifier.py` | EMBER 2018 and bootstrap models, calibration, retraining, rule-based scorer of last resort | `get_classifier`, `ClassificationResult`, `retrain_from_corpus` |
| `explain.py` | Feature contributions | `explain`, `global_importances` |
| `datasets/ember.py` | Reads EMBER records and maps them to MalSight's features | `EMBER_FEATURE_NAMES` |
| `synthetic.py` | Generates the synthetic bootstrap data | `archetype_catalog` |
| `vendor/thrember/` | Copy of the EMBER2024 feature extractor (Apache-2.0 licence) | `features.py` |

- **Input:** file bytes or the v1 feature vector. **Output:** `ClassificationResult` and contributions.

### 5.9 Dynamic analysis: `malsight/dynamic/`

| File | Purpose | Key items |
|---|---|---|
| `sandbox.py` | Chooses the backend | `ProjectionBackend`, `VMwareBackend`, `CapeBackend` (not implemented), `DynamicReport` |
| `vmware.py` | Checks isolation, reverts the snapshot, copies and runs the sample, reads Sysmon, reverts again | `inspect_vmx`, `plan_hardening`, `Vmrun`, `detonate`, `sysmon_to_events` |
| `guest_fim.py` | Places office-style files and decoys in the VM, scans them before and after | `build_lab_archive`, `diff_scans`, `analyse` |
| `llm_lab.py` | Starts the stand-in AI service in the VM, collects prompts and answers, adds the results to the report | `find_endpoints`, `start`, `stop`, `build_bundle`, `analyse` |
| `guest/llm_emulator.py`, `guest/llm_script.json` | The stand-in AI service and its harmless answers | Run inside the VM |
| `guest/malsight_etw.cs` | Records which process created, wrote, renamed or deleted each file, using Event Tracing for Windows | Compiled inside the VM |

- **Input:** `DetonationContext` (sample id, bytes, variant, approval, findings). **Output:** `DynamicReport` (events, counts, artifacts, reverted flag).
- **Projection backend (default):** executes nothing. It predicts likely events from static findings. These events carry no weight in the verdict and map no ATT&CK technique.
- **VMware backend:** real execution, `.exe` only, and only with a recorded approval.
- **Scheduled tasks** (`guest_fim.py`, `task_change`): Windows updates its own tasks during a run. MalSight compares what each task runs and under which account. An unchanged command is a note without weight. New tasks, changed commands, tasks that cannot be read, and samples that run a task-management command are high findings (T1053.005).

### 5.10 Behaviour engine: `malsight/behaviour/`

| File | Purpose | Key items |
|---|---|---|
| `telemetry.py` | Joins collector events and Sysmon records; links every event to its process | `parse_collector`, `build`, `Telemetry` |
| `features.py` | Calculates activity over 5, 30 and 120 seconds and recognises encryption | `FactBuilder`, `WindowView`, `content_change`, `INDICATORS` (23) |
| `rules.py` | Loads, validates and evaluates YAML rules | `load_rules`, `validate`, `RuleEngine` |
| `scoring.py` | Risk score from 0 to 100 with confidence and breakdown | `score` |
| `engine.py` | Runs the whole chain for one recording | `analyse` |

- **Rules:** 15 files `rules/ransomware/rdx-*.yml`; every threshold is in `rules/ransomware/thresholds.yaml`.
- **Encryption classes:** A (overwritten in place), B (moved, encrypted, moved back), C (encrypted copy written, original deleted).
- **Score:** `100 x (1 - e^(-S/41))`, where `S` is the sum of six capped categories plus a correlation bonus.

| Category | Cap |
|---|---|
| File impact | 30 (15 without content or decoy evidence) |
| Content | 30 |
| Decoy files | 25 |
| Recovery | 20 |
| Process | 10 |
| Persistence | 10 |
| Bonus when three or more categories have evidence | +10 |

- **Verdict:** 75 or more is Ransomware, 50 to 74 Suspicious, below 50 Benign. Confidence below 0.6 gives Inconclusive.

| Rule | Name | Severity | ATT&CK |
|---|---|---|---|
| RDX-001 | Canary file tampered | high | T1486 |
| RDX-002 | Mass high entropy rewrite | high | T1486 |
| RDX-003 | Mass extension change | high | T1486 |
| RDX-004 | Shadow copy deletion | high | T1490 |
| RDX-005 | Copy encrypt delete | high | T1486, T1070.004 |
| RDX-006 | Ransom note drop | medium | T1486 |
| RDX-007 | Recovery disabled | medium | T1490 |
| RDX-008 | Service stop burst | medium | T1489 |
| RDX-009 | Broad discovery then writes | medium | T1083, T1486 |
| RDX-010 | Persistence by Run key | low | T1547.001 |
| RDX-011 | Wallpaper change after writes | medium | T1491.001 |
| RDX-012 | Language model contact | medium | T1071.001 |
| RDX-013 | Script written then executed | medium | T1059 |
| RDX-014 | Mass read before upload | medium | T1005, T1041 |
| RDX-015 | Slow encryption | high | T1486 |

### 5.11 LLM-malware engine: `malsight/llm_engine/`

Some malware asks an AI model for commands or code while it runs. The VM has no network, so without help such a sample gets no answer and stops. This engine answers it.

| Folder or file | Purpose | Key items |
|---|---|---|
| `llmlab/extractor/extract.py` | Finds AI hosts, API paths, prompts, models, keys and pinning hints in a file | `analyze`, `find_prompts` |
| `llmlab/emulator/` | Imitates the OpenAI and Ollama APIs; records every request | `create_app`, `OpenAIProvider`, `OllamaProvider`, `ScriptedResponder` |
| `llmlab/evidence/store.py` | Stores prompts and answers by SHA-256 in a hash-chained log | `EvidenceStore.add`, `EvidenceStore.verify` |
| `llmlab/timeline/analyze.py` | Links each answer to the processes and files that follow within 30 seconds | `find_requester`, `link_actions`, `diagnose` |
| `llmlab/case/` | Builds and verifies the case: report, findings, manifest, integrity checks | `build_case`, `verify_case`, `run_all` |
| `rules/llm_hints.yar` | 4 YARA rules for AI hosts, paths, keys and prompt phrases | - |

- **Input:** the sample, the endpoints found by the static tool, Sysmon and kernel events. **Output:** prompts, answers, links, a summary and a case folder in `data/llm_cases/`.
- **How it runs:** the service runs inside the VM. The hosts file points AI names to the VM itself, and a certificate is made for that run only. The VM still has no network adapter.
- **Answers:** harmless markers such as `echo MALSIGHT_CANARY_7f3a`. They do not come from a real AI model.
- **Strong link:** the command line or the file contains exactly the answer. **Inferred link:** only the time and the process match.
- **Effect on the verdict:** prompts are shown without weight. An answer that is run as a command is a high finding (T1059) and makes the sample at least suspicious.
- **Setting:** `MALSIGHT_LLM_LAB=auto` (default, only when the file names an AI service), `on` or `off`.

### 5.12 Monitoring: `malsight/monitor/`

| File | Purpose | Key items |
|---|---|---|
| `fim.py` | File baseline (hash, size, time, owner, entropy, real type), HMAC-signed; compares and maps changes to ATT&CK | `Baseline`, `snapshot`, `compare`, `pair_renames`, `attack_for` |
| `ransomware.py` | Weighted ransomware score over a 10-second window | `RansomwareDetector`, `Incident`, `encryption_strength`, `recovery_inhibition` |
| `sensor.py` | Watches folders, plants decoys, sends events | `Sensor`, `HttpSink`, `LocalSink` |
| `service.py` | Server side: stores events, raises alerts, hands files to the agent | `MonitorService.register / ingest / handoff` |
| `simulator.py` | Harmless, reversible ransomware simulator and normal workloads, limited to marked lab folders | `create_lab`, `ransim`, `restore`, `benign` |
| `evaluate.py` | Measures detection, false alarms, time to detect and files lost | `evaluate`, `summarise` |

Signal weights in `ransomware.py`; an alert is raised at 0.60:

| Signal | Weight |
|---|---|
| Decoy touched | 0.70 |
| Encrypted content | 0.45 |
| Recovery inhibition | 0.30 |
| Mass modification | 0.20 |
| Same new extension on many files | 0.15 |
| Ransom note | 0.15 |

### 5.13 Correlation and intelligence: `malsight/intel/`

| File | Purpose | Key items |
|---|---|---|
| `correlation.py` | Threat score, verdict, family class, written reason | `correlate`, `determine_verdict`, `corroborated_behaviour`, `infer_family`, `severity_for` |
| `attack.py` | Local ATT&CK catalogue (106 techniques, 12 tactics) and mapping | `map_evidence_to_attack`, `kill_chain_coverage` |
| `ioc.py` | Extracts, filters and defangs indicators | `extract_from_strings`, `extract_from_dynamic`, `merge_indicators` |
| `reputation.py` | Known-good hashes and trusted publishers | `ReputationStore`, `PublisherStore`, `build_known_good` |
| `virustotal.py` | Optional lookup by hash only; never changes the verdict | `lookup`, `comparison` |
| `sigma.py` | Evaluates the part of Sigma that the project's rules use | `load_rules`, `matches` |

**Threat score (0 to 100):**

| Component | Maximum, EMBER or EMBER2024 model | Maximum, other model |
|---|---|---|
| Evidence weight | 30 | 40 |
| Severity of findings | 20 | 20 |
| ATT&CK breadth and impact | 20 | 20 |
| Model probability | 25 | 15 |
| Network indicators | 5 | 5 |

**Severity bands** (`malsight/config.py`): critical 85, high 70, medium 45, low 20, informational 0.

**Verdict rules, in order:**

1. The evidence signal and model probability are blended. A model trained on EMBER data has a base weight of 0.50, an analyst-labelled model 0.45, the bootstrap model 0.25 and the rule-based scorer 0.20. The weight is reduced when tools ran on fallbacks.
2. Blend of at least 0.70 **and** threat score of at least 55: malicious.
3. Blend of at least 0.42, or threat score of at least 40 (unless a real-data model gives a probability below 0.2): suspicious.
4. Otherwise unknown if sufficiency is below 0.45, else benign.
5. Confirmed behaviour can raise the result. Examples are two independent tools agreeing on harmful techniques, or a decisive combination such as an auto-run macro that executes code and reaches the network, or ransomware behaviour observed in the VM. There are 23 decisive combinations (malicious) and 18 suspicious ones, including a prompt for code next to an AI service.
6. An exact known-good hash gives benign and limits the threat score to 15.

### 5.14 Narrative: `malsight/ai/investigator.py`

- `LocalInvestigator` (default): builds text from evidence rows. It is not a language model.
- `AnthropicInvestigator` (optional): sends structured evidence to Claude.
- **Input:** `InvestigationContext`. **Output:** a list of `Insight`. Details are in section 8.3.

### 5.15 Reporting: `malsight/reporting/`

- `builder.py` (`build_payload`): one dictionary that describes a finished run.
- `renderers.py` (`render_json`, `render_html`, `render_pdf`): three formats from the same dictionary.
- `service.py` (`generate`, `read_report`): saves the file, its hash and a database row.

### 5.16 Database: `malsight/db/`

- `models.py`: 21 tables (section 13).
- `repository.py`: all queries, including `recover_interrupted_runs`, which closes runs that a restart left unfinished.
- `base.py`: engine and sessions for PostgreSQL and SQLite.

### 5.17 Web: `malsight/web/`

- `app.py`: pages, actions, JSON API and the same-origin check.
- `monitor_routes.py`: monitoring pages and sensor API.
- `presentation.py`, `specimen.py` (in `malsight/`): text and graphics for the pages and reports.

### 5.18 Command line and training

- `main.py`: command line (section 14.2).
- `tools_fetch.py`: downloads native tools and checks their SHA-256.
- `training/`: dataset preparation, training comparison, tuning, VM lab build and evaluation.

---

## 6. Feature Engineering

### 6.1 Count

There are three feature counts in the project. Keep them separate in the report:

| Feature set | Count | Used by | Defined in |
|---|---|---|---|
| **MalSight schema v1** | **89** | Stored for every PE run; used by the bootstrap and analyst-label models | `malsight/features/schema.py` |
| v1 subset for EMBER 2018 | 51 of the 89 | The EMBER 2018 model | `malsight/ml/datasets/ember.py` |
| **EMBER2024, feature version 3** | **2,568** | **The main deployed model** | `malsight/ml/vendor/thrember/features.py` |

The counts were confirmed by running the code. The main model does **not** use the 89 MalSight features. It calculates its own 2,568 values from the file's bytes.

Features are built only for PE files. Documents and scripts are judged by evidence rules.

### 6.2 Scaling

- Counts use `log10(1 + x)`.
- Ratios are limited to 0 to 1; entropies to 0 to 8.
- API category weights are limited to 12, API chain weight to 20, YARA weight to 10, section size ratio to 50, branch density to 200 and complexity to 100.
- Flags are 0 or 1. Every value is stored as a floating-point number.

### 6.3 All 89 MalSight features

"EMBER" marks the 51 features also used by the EMBER 2018 model.

**Note on feature 3 (`file_chi_square_norm`).** The description in `schema.py` says that a value near zero means random bytes. The formula in `engineering.py` is `1 - min(...)`, so random-looking data gives a value near **1**. The table below states what the formula does.

**Group `file` (3 features)**

| # | Name | Source | What it measures | Type | EMBER |
|---|---|---|---|---|---|
| 1 | `file_size_log` | Hashing (`core/hashing.py`) | Order of magnitude of the sample size. | float, log10 count | yes |
| 2 | `file_entropy` | Hashing (`core/hashing.py`) | Shannon entropy over the whole file, 0-8. Above ~7.2 indicates compression or encryption. | float 0-8 | yes |
| 3 | `file_chi_square_norm` | Hashing (`core/hashing.py`) | How uniform the byte distribution is (chi-square). Near 1 means the bytes look random, as in packed or encrypted data. | float 0-1 | yes |

**Group `header` (14 features)**

| # | Name | Source | What it measures | Type | EMBER |
|---|---|---|---|---|---|
| 4 | `pe_is_dll` | PE parser | Image is a dynamic-link library. | flag 0/1 | yes |
| 5 | `pe_is_driver` | PE parser | Image runs in kernel mode, where a compromise is total. | flag 0/1 | yes |
| 6 | `pe_is_64bit` | PE parser | Targets the x64 architecture. | flag 0/1 | yes |
| 7 | `pe_subsystem_gui` | PE parser | Windows GUI subsystem. | flag 0/1 | yes |
| 8 | `pe_subsystem_cui` | PE parser | Windows console subsystem. | flag 0/1 | yes |
| 9 | `pe_subsystem_native` | PE parser | Native subsystem - drivers and early-boot components. | flag 0/1 | yes |
| 10 | `pe_has_aslr` | PE parser | DYNAMIC_BASE is set. Standard in modern builds. | flag 0/1 | yes |
| 11 | `pe_has_dep` | PE parser | NX_COMPAT is set. Standard in modern builds. | flag 0/1 | yes |
| 12 | `pe_has_rich_header` | PE parser | Microsoft toolchain fingerprint survives. Its absence on an MSVC-linked binary means the header was stripped. | flag 0/1 |  |
| 13 | `pe_timestamp_suspicious` | PE parser | Compile timestamp is in the future or implausibly old. | flag 0/1 | yes |
| 14 | `pe_linker_major` | PE parser | Major version of the linker that produced the image. | float, whole number | yes |
| 15 | `pe_dotnet` | PE parser | Image is a .NET assembly; native disassembly will not reach the logic. | flag 0/1 | yes |
| 16 | `pe_parse_error_count` | PE parser | Structures the parser could not read. Non-zero on crafted headers. | float, log10 count |  |
| 17 | `pe_anomaly_count` | PE parser | Deviations from a well-formed image. | float, log10 count |  |

**Group `sections` (9 features)**

| # | Name | Source | What it measures | Type | EMBER |
|---|---|---|---|---|---|
| 18 | `sec_count` | PE parser | Number of sections in the image. | float, log10 count | yes |
| 19 | `sec_max_entropy` | PE parser | Entropy of the most random section. Above 7.4 means packed or encrypted. | float 0-8 | yes |
| 20 | `sec_mean_entropy` | PE parser | Average entropy across sections. | float 0-8 | yes |
| 21 | `sec_wx_count` | PE parser | Sections that are both writable and executable. No mainstream compiler emits these. | float, whole number | yes |
| 22 | `sec_nonstandard_ratio` | PE parser | Fraction of sections whose names are not standard compiler output. | float 0-1 | yes |
| 23 | `sec_entry_in_first` | PE parser | Entry point lies in the first section, as a normal compiler emits. | flag 0/1 | yes |
| 24 | `sec_vsize_rsize_ratio` | PE parser | Largest ratio of virtual to raw size. A large gap is space reserved for code that will be unpacked at runtime. | float | yes |
| 25 | `sec_anomaly_count` | PE parser | Total structural anomalies across sections. | float, log10 count |  |
| 26 | `sec_executable_count` | PE parser | Number of sections marked executable. | float, whole number | yes |

**Group `imports` (8 features)**

| # | Name | Source | What it measures | Type | EMBER |
|---|---|---|---|---|---|
| 27 | `imp_count_log` | PE parser + API table | Order of magnitude of imported functions. | float, log10 count | yes |
| 28 | `imp_dll_count` | PE parser + API table | Distinct DLLs imported. | float, whole number | yes |
| 29 | `imp_absent` | PE parser + API table | No imports at all - APIs are resolved at runtime, hiding capability. | flag 0/1 | yes |
| 30 | `imp_minimal` | PE parser + API table | Ten or fewer imports, the signature of a packer stub. | flag 0/1 | yes |
| 31 | `imp_has_imphash` | PE parser + API table | An import hash could be derived, giving a pivot value. | flag 0/1 |  |
| 32 | `imp_unmatched_ratio` | PE parser + API table | Fraction of imports MalSight has no intelligence for. High values mean the capability picture is incomplete. | float 0-1 | yes |
| 33 | `imp_chain_count` | PE parser + API table | Number of known multi-API behaviour chains present in the import table. | float, whole number | yes |
| 34 | `imp_chain_weight` | PE parser + API table | Summed weight of matched API chains. | float | yes |

**Group `api` (14 features)**

| # | Name | Source | What it measures | Type | EMBER |
|---|---|---|---|---|---|
| 35 | `api_process_injection` | PE imports + API table | Weight of imports associated with injecting code into other processes. | float 0-12 | yes |
| 36 | `api_persistence` | PE imports + API table | Weight of imports used to survive reboot. | float 0-12 | yes |
| 37 | `api_anti_analysis` | PE imports + API table | Weight of imports used to detect debuggers and sandboxes. | float 0-12 | yes |
| 38 | `api_privilege_escalation` | PE imports + API table | Weight of imports that manipulate tokens and privileges. | float 0-12 | yes |
| 39 | `api_credential_access` | PE imports + API table | Weight of imports that reach credential stores. | float 0-12 | yes |
| 40 | `api_discovery` | PE imports + API table | Weight of imports that fingerprint the host. | float 0-12 | yes |
| 41 | `api_network` | PE imports + API table | Weight of imports used for network communication. | float 0-12 | yes |
| 42 | `api_crypto` | PE imports + API table | Weight of cryptographic imports - payload protection or ransomware. | float 0-12 | yes |
| 43 | `api_keylogging` | PE imports + API table | Weight of imports that capture keystrokes. | float 0-12 | yes |
| 44 | `api_screen_capture` | PE imports + API table | Weight of imports that capture the screen or microphone. | float 0-12 | yes |
| 45 | `api_dynamic_resolution` | PE imports + API table | Weight of imports used to resolve other APIs at runtime. | float 0-12 | yes |
| 46 | `api_defense_evasion` | PE imports + API table | Weight of imports used to hide files and tamper with defences. | float 0-12 | yes |
| 47 | `api_execution` | PE imports + API table | Weight of imports that launch processes or commands. | float 0-12 | yes |
| 48 | `api_service_control` | PE imports + API table | Weight of imports that manage Windows services. | float 0-12 | yes |

**Group `structure` (9 features)**

| # | Name | Source | What it measures | Type | EMBER |
|---|---|---|---|---|---|
| 49 | `exp_count_log` | PE parser | Order of magnitude of exports. | float, log10 count | yes |
| 50 | `exp_notable` | PE parser | Exports such as ServiceMain or DllRegisterServer that define how the module is meant to be loaded. | float, whole number | yes |
| 51 | `tls_callback_count` | PE parser | Callbacks that execute before the entry point, ahead of a debugger breakpoint. | float, whole number | yes |
| 52 | `resource_count` | PE parser | Top-level resource types present. | float, whole number | yes |
| 53 | `overlay_ratio` | PE parser | Fraction of the file that lies past the last section. | float 0-1 |  |
| 54 | `overlay_entropy` | PE parser | Entropy of appended data. High values suggest an encrypted second stage. | float 0-8 |  |
| 55 | `has_signature` | PE parser | A signature block exists. | flag 0/1 | yes |
| 56 | `signature_valid` | LIEF (Authenticode) | The signature chain verified successfully. | flag 0/1 |  |
| 57 | `embedded_pe_count` | capa tool (structural facts) | Additional PE images found inside the file. | float, whole number |  |

**Group `strings` (8 features)**

| # | Name | Source | What it measures | Type | EMBER |
|---|---|---|---|---|---|
| 58 | `str_count_log` | FLOSS or internal string search | Order of magnitude of recovered strings. | float, log10 count | yes |
| 59 | `str_stack_count` | FLOSS or internal string search | Strings assembled at runtime rather than stored, defeating `strings`. | float, log10 count |  |
| 60 | `str_xor_count` | FLOSS or internal string search | Strings recovered from single-byte XOR masking. | float, log10 count |  |
| 61 | `str_interesting_count` | Evidence rows, category `string` | Strings containing URLs, paths, registry keys or commands. | float, log10 count |  |
| 62 | `str_url_count` | Recovered strings (pattern search) | Distinct URLs found. | float, log10 count | yes |
| 63 | `str_ip_count` | Recovered strings (pattern search) | Distinct IPv4 literals found. | float, log10 count |  |
| 64 | `str_registry_count` | Recovered strings (pattern search) | Registry paths referenced. | float, log10 count | yes |
| 65 | `str_command_count` | Evidence rows, category `command` | Recognised command-line invocations such as vssadmin or encoded PowerShell. | float, whole number |  |

**Group `yara` (6 features)**

| # | Name | Source | What it measures | Type | EMBER |
|---|---|---|---|---|---|
| 66 | `yara_match_count` | YARA | Rules that matched. | float, whole number |  |
| 67 | `yara_max_weight` | YARA | Weight of the most severe matching rule. | float |  |
| 68 | `yara_packer_hit` | YARA | A packer or protector rule fired. | flag 0/1 |  |
| 69 | `yara_ransomware_hit` | YARA | A ransomware rule fired. | flag 0/1 |  |
| 70 | `yara_injection_hit` | YARA | A process-injection rule fired. | flag 0/1 |  |
| 71 | `yara_credential_hit` | YARA | A credential-access rule fired. | flag 0/1 |  |

**Group `capa` (7 features)**

| # | Name | Source | What it measures | Type | EMBER |
|---|---|---|---|---|---|
| 72 | `capa_capability_count` | capa or internal rules | Distinct capabilities matched. | float, whole number |  |
| 73 | `capa_injection` | capa or internal rules | Code injection capability present. | flag 0/1 |  |
| 74 | `capa_persistence` | capa or internal rules | Persistence capability present. | flag 0/1 |  |
| 75 | `capa_anti_analysis` | capa or internal rules | Anti-debugging or anti-VM capability present. | flag 0/1 |  |
| 76 | `capa_impact` | capa or internal rules | Destructive capability such as encryption or recovery inhibition. | flag 0/1 |  |
| 77 | `capa_collection` | capa or internal rules | Data-collection capability such as keylogging or screen capture. | flag 0/1 |  |
| 78 | `capa_c2` | capa or internal rules | Command-and-control capability present. | flag 0/1 |  |

**Group `code` (5 features)**

| # | Name | Source | What it measures | Type | EMBER |
|---|---|---|---|---|---|
| 79 | `cfg_function_count_log` | Ghidra or opcode scanner | Order of magnitude of discovered functions. | float, log10 count |  |
| 80 | `cfg_indirect_call_ratio` | Ghidra or opcode scanner | Share of call sites that go through a register or memory rather than a fixed target. | float 0-1 |  |
| 81 | `cfg_branch_density` | Ghidra or opcode scanner | Conditional and unconditional branches per kilobyte of code. | float |  |
| 82 | `cfg_avg_complexity` | Ghidra or opcode scanner | Mean branch count per function. | float |  |
| 83 | `cfg_sparse_code` | Ghidra or opcode scanner | Large executable region yielding almost no recognisable functions - what packed code looks like before it unpacks. | flag 0/1 |  |

**Group `packer` (4 features)**

| # | Name | Source | What it measures | Type | EMBER |
|---|---|---|---|---|---|
| 84 | `die_packer` | Detect It Easy | A packer signature matched. | flag 0/1 |  |
| 85 | `die_protector` | Detect It Easy | A commercial protector such as VMProtect or Themida matched. | flag 0/1 |  |
| 86 | `die_installer` | Detect It Easy | The binary is an installer or script bundler. | flag 0/1 |  |
| 87 | `die_detection_count` | Detect It Easy | Number of packer/compiler/installer signatures that matched. | float, whole number |  |

**Group `similarity` (2 features)**

| # | Name | Source | What it measures | Type | EMBER |
|---|---|---|---|---|---|
| 88 | `sim_match_count` | TLSH / ssdeep | Previously analysed samples that cluster with this one. | float, log10 count |  |
| 89 | `sim_max_score` | TLSH / ssdeep | Highest fuzzy-hash similarity to a known sample. | float |  |

### 6.4 The 2,568 EMBER2024 features

| Group | Values | What it measures |
|---|---|---|
| general | 7 | Basic file information |
| histogram | 256 | How often each byte value occurs |
| byteentropy | 256 | Joint distribution of byte value and local entropy |
| strings | 177 | Statistics and patterns of printable strings |
| header | 74 | DOS, COFF and optional header fields |
| section | 224 | Section names, sizes, entropy and flags |
| imports | 1,282 | Imported libraries and functions, hashed into fixed positions |
| exports | 129 | Exported functions, hashed |
| datadirectories | 34 | Sizes and addresses of PE data directories |
| richheader | 33 | Microsoft toolchain information |
| authenticode | 8 | Digital signature properties |
| pefilewarnings | 88 | Warnings raised by the pefile parser |
| **Total** | **2,568** | |

All are 32-bit floats. The extractor is the EMBER2024 authors' code (`thrember`), not the students' own work, and should be cited.

---

## 7. Machine Learning Pipeline

### 7.1 Models in the application

`malsight/ml/` tries these in order for a PE file (`MALSIGHT_ML_ENGINE=auto`):

| Order | Model | Trained on | Status |
|---|---|---|---|
| 1 | XGBoost, EMBER2024, 2,568 features (tuned) | Real files | **Main model** |
| 2 | XGBoost, EMBER 2018, 51 features | Real files | Used when the main model is absent or cannot read the file |
| 3 | Random forest, bootstrap | 3,000 **synthetic** records | Default when no trained model is installed |
| 4 | Rule-based scorer | Not trained | Last resort |

A model can also be retrained from samples labelled by the analyst (`POST /model/retrain`); at least 40 labelled samples are needed.

Model files are in `data/models/` *(local only)*. They are not in git, so a fresh clone starts with the bootstrap model.

### 7.2 Datasets

**EMBER 2018**, prepared by `training/prepare_ember2018.py`:

| Part | Rows | Class balance |
|---|---|---|
| Training | 513,586 | UNCLEAR per part; the 600,000 rows together are 50% malicious (`positive_rate` 0.5 in the model card) |
| Validation | 86,414 | as above |
| Test | 200,000 | 100,000 benign, 100,000 malicious |

**EMBER2024** (Hugging Face `joyce8/EMBER2024`), prepared by `training/prepare_ember2024.py`. The class counts were read from the prepared label files on the laptop (`~/tables/`, outside the repository):

| Table | Training + validation | Malicious / benign | Test | Malicious / benign | Challenge set |
|---|---|---|---|---|---|
| .NET | 353,660 + 46,194 = 399,854 | 199,580 / 200,274 | 120,000 | 60,000 / 60,000 | - |
| Win32 + Win64 + .NET | 352,464 + 46,604 = 399,068 | 199,550 / 199,518 | 150,356 | 75,002 / 75,354 | 6,315, all malicious |

- The tables are samples of the full dataset, limited to about 400,000 training and 150,000 test rows.
- Training weeks run from 24 September 2023 to 15 September 2024 (52 weekly files). Test weeks run from 22 September to 8 December 2024 (12 weekly files).
- **Split by time, not at random.** The newest weeks of the training period, at least 10%, are used for validation. The test set is always later.

**Bootstrap data** (`malsight/ml/synthetic.py`): 3,000 generated records from 14 patterns, 7 benign and 7 malicious. These are not real files.

### 7.3 Preprocessing

- EMBER 2018: raw records are converted to MalSight's 51 features.
- EMBER2024: vectors are calculated by `thrember` and stored as 32-bit arrays.
- Logistic regression and the neural network use a signed logarithm followed by standard scaling. On the wide tables they learn from at most 100,000 rows.
- Tree models use the values without scaling.

### 7.4 Models compared (`training/train_compare.py`, seed 42)

| Model | Main settings |
|---|---|
| Logistic regression | up to 300 iterations |
| Random forest | 300 trees, minimum 2 samples per leaf, 50% of rows per tree |
| XGBoost | up to 1,500 trees, depth 8, learning rate 0.1, row sample 0.9, column sample 0.8, early stopping after 40 rounds |
| LightGBM | up to 1,500 trees, 64 leaves, learning rate 0.1, minimum 100 samples per leaf |
| Neural network (MLP) | layers of 128 and 64, batch size 1,024, early stopping |

### 7.5 Training and tuning process

1. Download and prepare the weekly files.
2. Train each model on the training weeks.
3. Choose the decision threshold on the validation weeks so that at most 1% of benign files are flagged.
4. Measure once on the later test weeks.
5. `training/tune_xgboost.py` compares four XGBoost settings on **validation data only**; the best one is tested once.

| Setting | Detection at 1% false alarms, validation |
|---|---|
| Original (depth 8, rate 0.1) | 0.9399 |
| deep10_lr05 (depth 10, rate 0.05) | 0.9410 |
| deep12_lr05 (depth 12, rate 0.05) | 0.9360 |
| leaves512_lr05 (512 leaves, rate 0.05) | 0.9370 |
| **deep8_lr05 (depth 8, rate 0.05, column sample 0.5)** | **0.9415, selected** |

The selected model has 2,967 trees and took 55.6 minutes to train.

### 7.6 Results

"Caught" is the share of malicious files detected at the threshold chosen for 1% false alarms. "Real FA" is the share of benign test files actually flagged at that threshold.

**EMBER2024, Win32 + Win64 + .NET.** Source: `data/report-runs/pe/results.json`; tuned row from `data/report-runs/pe_tuned/results.json` *(both local only)*.

| Model | ROC AUC | Accuracy | Caught | Real FA | Challenge set caught |
|---|---|---|---|---|---|
| Logistic regression | 0.9832 | 0.9403 | 77.8% | 0.90% | 23.3% |
| Random forest | 0.9932 | 0.9588 | 88.0% | 0.78% | 34.2% |
| XGBoost | 0.9968 | 0.9730 | 94.3% | 0.88% | 54.0% |
| LightGBM | 0.9965 | 0.9723 | 92.9% | 0.71% | 41.1% |
| Neural network | 0.9904 | 0.9549 | 84.2% | 0.68% | 47.7% |
| **Tuned XGBoost (deployed)** | **0.9970** | **0.9739** | **94.4%** | **0.84%** | **53.4%** |

Deployed model in more detail (`data/report-runs/pe_tuned/results.json`):

| Metric | Value |
|---|---|
| Precision / recall / F1 at threshold 0.5 | 0.9829 / 0.9645 / 0.9736 |
| Confusion matrix at threshold 0.5 | TN 74,092, FP 1,262, FN 2,666, TP 72,336 |
| PR AUC | 0.9972 |
| Brier score | 0.0210 |
| Threshold used by the application | 0.8616 |
| Caught at 0.1% false alarms | 82.7% |

**EMBER2024, .NET only.** Source: `data/report-runs/dotnet/results.json` *(local only)*.

| Model | ROC AUC | Caught |
|---|---|---|
| Logistic regression | 0.9880 | 81.1% |
| Random forest | 0.9944 | 88.5% |
| XGBoost | 0.9978 | 96.0% (real FA 1.14%) |
| LightGBM | 0.9976 | 95.4% |
| Neural network | 0.9913 | 86.8% |

**EMBER 2018, 51 features.** Source: `data/report-runs/ember2018/results.json` *(local only)*.

| Model | ROC AUC | Accuracy | F1 | Caught | Real FA |
|---|---|---|---|---|---|
| Logistic regression | 0.8516 | 0.7586 | 0.7818 | 28.0% | 0.99% |
| Random forest | 0.9858 | 0.9328 | 0.9317 | 81.8% | 0.84% |
| XGBoost | 0.9860 | 0.9362 | 0.9359 | 83.6% | 0.88% |
| LightGBM | 0.9880 | 0.9492 | 0.9492 | 85.4% | 0.92% |
| Neural network | 0.9769 | 0.9186 | 0.9199 | 74.5% | 0.94% |

The EMBER 2018 model installed in the application was trained separately with `main.py train`. Its card, `data/models/malsight_xgboost_v1-ember_card.json` *(local only)*, reports ROC AUC 0.9814, accuracy 0.9239, precision 0.9001, recall 0.9535 and F1 0.9261 on 200,000 test rows. Do not mix these with the comparison table above.

**Bootstrap model:** its card reports accuracy 0.9733 and ROC AUC 0.9731 on **synthetic** data. This is not a malware detection rate and should not be presented as one.

### 7.7 Known limits

- Small unsigned benign programs can score high. The benign test program `t_benign.exe` scores 0.96 (`CLAUDE.md`), so it is reported as suspicious.
- About half of the challenge set is not caught. `training/demo_score.py` describes this set as evasive malware. Take its exact definition from the EMBER2024 paper.
- The EMBER2024 score is used as the model produced it, without extra calibration.

---

## 8. Explainability and Reporting

### 8.1 SHAP

- Code: `malsight/ml/ember2024.py` (`explain`) for the main model, `malsight/ml/explain.py` for the others.
- The **top 5** features are stored for each prediction (`SHAP_TOP_K`), with value, contribution, direction and a sentence.
- For XGBoost, contributions are exact TreeSHAP values in **log-odds**, not probabilities. The report prints the unit.
- If SHAP cannot run, `explain.py` uses a tree-path method, then an occlusion method, then rule weights. The engine that was used is recorded.

Example from a real report (`ms_ransim_intermittent.exe`, a harmless test program made for this project):

| Rank | Feature | Value | Contribution (log-odds) | Direction |
|---|---|---|---|---|
| 1 | File characteristic DLL | 0 | +1.234 | malicious |
| 2 | COFF timestamp | 1.797e9 | +1.045 | malicious |
| 3 | Subsystem | 3 | -0.826 | benign |
| 4 | Checksum | 0 | +0.784 | malicious |
| 5 | Debug directory address | 0 | +0.529 | malicious |

### 8.2 MITRE ATT&CK mapping

- Code: `malsight/intel/attack.py`. A local catalogue of 106 techniques and sub-techniques in 12 tactics, labelled "ATT&CK Enterprise v15 (local subset)".
- A technique is listed only when at least one evidence row names it. Each mapping stores the evidence ids, number of findings, confidence and reason.
- The web interface shows techniques by tactic for one run, and coverage across all runs on the Intelligence page.

### 8.3 LLM explanation layer

- **Default (`MALSIGHT_AI_BACKEND=local`): no LLM.** `LocalInvestigator` assembles the text from evidence rows. It produces an executive summary, what the evidence shows, what argues against it, verification and caveats, telemetry gaps, recommended actions and next steps.
- **Optional (`anthropic`):** `AnthropicInvestigator` sends structured evidence (up to 180 items) to the Claude API. The default model id is `claude-opus-5-5`. The reply must match a fixed JSON schema.
- **Controls:** the sample itself is not sent. The prompt tells the model to ignore instructions found in the evidence. An insight that names an ATT&CK technique missing from the evidence is removed and the removal is recorded. The deterministic caveats are always kept. If the API fails, the local engine is used.
- The LLM output is **not** used for the verdict or the score.

UNCLEAR: no saved report was found that shows output from the Claude backend, and no quality evaluation of it exists. Describe it as an implemented option, not as an evaluated feature.

### 8.4 RAG chatbot

Does not exist (see section 16).

### 8.5 Similarity search

- Code: `malsight/tools/similarity_tool.py`, `malsight/core/hashing.py`.
- A new sample's TLSH and ssdeep hashes are compared with earlier samples in the database. A match needs a TLSH distance of 80 or less, or an ssdeep score of 55 or more.
- Results are stored in `similar_samples` and shown on the Intelligence page.
- This is fuzzy-hash comparison. It is not vector or semantic search.

### 8.6 Report format

| Format | Produced by | Notes |
|---|---|---|
| JSON | `render_json` | Full data; also available from `GET /api/run/{run_id}` |
| HTML | `render_html` | One self-contained file |
| PDF | `render_pdf` (ReportLab) | For printing or attaching to a ticket |

All three use the same data, so they report the same findings. Indicators shown to a person are defanged (for example `hxxp://`). Every report has a *limitations* section that states, for example, when the behaviour was only predicted or the sample was packed.

### 8.7 Example output

Shortened from `data/reports/MS-2026-HKTSK_RUN-1e0eda1c846f_20261213T044023Z.json` *(local only)*. The sample is the project's own harmless ransomware simulator, run in the VM:

```json
{
  "verdict": {
    "verdict": "malicious",
    "confidence": 0.8,
    "threat_score": 64.32,
    "severity": "medium",
    "malware_family": "Ransomware"
  },
  "run": {
    "pipeline": "pe",
    "iterations": 2,
    "stop_reason": "conclude",
    "sufficiency_score": 0.811,
    "duration_ms": 128289
  },
  "classification": {
    "model": "xgboost-ember2024",
    "model_source": "ember2024",
    "calibrated_probability": 1.0,
    "decision_threshold": 0.861592,
    "label": "malicious"
  },
  "evidence": {
    "total": 51,
    "supporting_count": 11,
    "contradictory_count": 1,
    "neutral_count": 39
  },
  "attack": {
    "techniques": ["T1490", "T1486", "T1027.002"]
  },
  "dynamic": {
    "backend": "vmware",
    "simulated": false,
    "snapshot": "clean-baseline",
    "reverted": true
  }
}
```

(`attack.techniques` is reduced to ids here. In the real file each item is an object.)

---

## 9. Agentic / Multi Agent Design

### 9.1 What exists

There is **one agent**: `OrchestratorAgent` in `malsight/agent/orchestrator.py`. It is a **rule-based, goal-directed agent**:

- it keeps a state;
- it observes evidence;
- it compares that evidence with a goal (sufficiency);
- it selects its next action from the gaps;
- it decides when to stop.

It does not use a language model to decide and it does not use LangGraph. A fair description for the report is "a deterministic, evidence-driven orchestrator agent". The benefit is that the same evidence leads to the same decision, and each decision has a recorded reason.

### 9.2 Phases

`prepare`, `route`, `collect`, `assess`, `escalate`, `dynamic`, `classify`, `explain`, `correlate`, `investigate`, `conclude`.

### 9.3 State

`InvestigationState` is passed through the loop in memory:

| Field | Meaning |
|---|---|
| `sample_id`, `run_id`, `variant` | What is being analysed |
| `iteration` | Current round |
| `tools_run`, `tools_failed` | Tools already used |
| `evidence` | All findings so far |
| `tool_summaries`, `tool_implementations` | Structured results and whether each tool was native, library or fallback |
| `dynamic_done`, `dynamic_requested`, `dynamic_failed` | Dynamic analysis status |
| `assessment` | Latest sufficiency result |
| `stop_reason` | Why the loop ended |

Tools share parsed data through `ToolContext.cache`. Each step is also written to the `agent_steps` table before a tool starts, which is how the web page can show progress live.

### 9.4 Decision rules

| Rule | Value |
|---|---|
| Sufficiency needed to stop | 0.72 |
| Minimum evidence items | 12 |
| Maximum rounds | 8 |
| Maximum tools per extra round | 3, cheapest first |
| Dynamic analysis | PE only. Live execution needs a recorded approval. An approved execution runs even when static evidence is already sufficient |

The numbers are in `malsight/config.py`, `malsight/assessment/evaluator.py` and `malsight/agent/orchestrator.py`. They were chosen by the developers. UNCLEAR: no experiment that justifies 0.72 or the 0.45 / 0.30 / 0.25 weights was found.

### 9.5 Agent loop

```mermaid
stateDiagram-v2
    [*] --> Prepare
    Prepare --> Route
    Route --> Collect: run baseline tools
    Collect --> Assess
    Assess --> Escalate: gaps that a tool can close
    Escalate --> Assess
    Assess --> Dynamic: behaviour needed and PE file
    Dynamic --> Assess
    Assess --> Classify: sufficient, budget used, or no tools left
    Classify --> Explain: PE files only
    Classify --> Correlate: documents and scripts, classifier skipped
    Explain --> Correlate
    Correlate --> Investigate
    Investigate --> Conclude
    Conclude --> [*]
```

If an analyst approved a live run but the loop did not need one, the agent still performs it before classification.

### 9.6 What the agent can use

| Capability | Component |
|---|---|
| 14 static tools | `malsight/tools/` |
| Dynamic backend | `malsight/dynamic/sandbox.py` |
| Classifier and explainer | `malsight/ml/` |
| Correlation | `malsight/intel/correlation.py` |
| Narrative writer | `malsight/ai/investigator.py` |

### 9.7 Hand-off from monitoring

When the monitoring service receives a new executable or script, it stores the file and starts a normal investigation by the same agent (`malsight/monitor/service.py`, `handoff`). This is one service starting a job, not communication between two agents.

---

## 10. Functional Requirements

These were derived from the behaviour of the finished system.

| ID | The system shall | Implemented in |
|---|---|---|
| FR-01 | accept a file upload through the web interface and the command line | `web/app.py`, `main.py` |
| FR-02 | accept a password-protected zip and process each member without writing it to disk unencrypted | `ingest/archive.py` |
| FR-03 | reject files that are empty, too small, too large or of an unsupported type, and give a reason | `ingest/pipeline.py` |
| FR-04 | identify the file type from content and report a mismatch with the extension | `ingest/magic.py` |
| FR-05 | calculate MD5, SHA-1, SHA-256, SHA-512, TLSH, ssdeep, entropy and chi-square | `core/hashing.py` |
| FR-06 | detect a duplicate upload by SHA-256 and return the existing sample | `ingest/pipeline.py` |
| FR-07 | store every sample in encrypted form | `core/security.py` |
| FR-08 | select a PE, Office, PDF or script pipeline | `router/analysis_router.py` |
| FR-09 | run the baseline static tools of the selected pipeline | `agent/orchestrator.py`, `tools/` |
| FR-10 | use an internal parser when a native tool is missing or fails, and record which one was used | `tools/base.py` |
| FR-11 | store each finding with source, weight, confidence, direction and severity | `db/models.py` |
| FR-12 | calculate evidence sufficiency and list missing evidence | `assessment/evaluator.py` |
| FR-13 | choose further tools from the missing evidence, within a round limit | `agent/orchestrator.py` |
| FR-14 | unpack UPX-packed files without running them and analyse the content | `tools/unpack_tool.py` |
| FR-15 | decode hidden layers in scripts and report their behaviour | `tools/script_tool.py` |
| FR-16 | analyse macros and active content in Office and PDF files | `tools/office_tool.py`, `tools/pdf_tool.py` |
| FR-17 | classify PE files with a trained model and give a probability | `ml/` |
| FR-18 | show the five features that contributed most to a prediction | `ml/explain.py`, `ml/ember2024.py` |
| FR-19 | produce a verdict, confidence, threat score, severity and written reason | `intel/correlation.py` |
| FR-20 | map findings to MITRE ATT&CK with links to the evidence | `intel/attack.py` |
| FR-21 | extract indicators and separate actionable from known-benign ones | `intel/ioc.py` |
| FR-22 | compare a sample with earlier samples by fuzzy hash | `tools/similarity_tool.py` |
| FR-23 | show the agent's steps while the analysis is running | `web/app.py` (`/run/{run_id}/trace`) |
| FR-24 | run an `.exe` sample in an isolated VM only after recorded approval | `dynamic/vmware.py`, `web/app.py` |
| FR-25 | refuse live execution if the VM fails the isolation check | `dynamic/vmware.py` |
| FR-26 | revert the VM to a clean snapshot before and after each run | `dynamic/vmware.py` |
| FR-27 | detect ransomware behaviour in the VM and give a risk score with its breakdown | `behaviour/` |
| FR-28 | create a signed baseline of watched folders and report changes | `monitor/fim.py` |
| FR-29 | raise an alert when file activity matches ransomware behaviour | `monitor/ransomware.py`, `monitor/service.py` |
| FR-30 | send a newly found executable or script from a sensor to the agent | `monitor/service.py` |
| FR-31 | let an analyst change the status of an alert | `web/monitor_routes.py` |
| FR-32 | produce reports in JSON, HTML and PDF | `reporting/` |
| FR-33 | search samples and indicators | `web/app.py` (`/search`) |
| FR-34 | let an analyst label a sample, and retrain a model from labelled samples | `web/app.py`, `ml/classifier.py` |
| FR-35 | let an analyst re-analyse a sample | `web/app.py` |
| FR-36 | look up a hash on VirusTotal at the analyst's request, without changing the verdict | `intel/virustotal.py` |
| FR-37 | record important actions in an audit log | `db/repository.py` (`audit`) |
| FR-38 | provide a JSON API | `web/app.py`, `web/monitor_routes.py` |
| FR-39 | find AI services, model names, keys and prompts in programs and scripts | `tools/ai_service_tool.py` |
| FR-40 | imitate an AI service inside the VM when a sample names one, without connecting the VM to a network | `dynamic/llm_lab.py` |
| FR-41 | record every prompt and answer in a hash-chained log and show them | `llm_engine/llmlab/evidence/`, `web/templates/investigation.html` |
| FR-42 | link each AI answer to the commands and files that follow, and state how strong the link is | `llm_engine/llmlab/timeline/` |
| FR-43 | tell Windows' own scheduled-task updates from new or changed tasks | `dynamic/guest_fim.py` |

---

## 11. Non Functional Requirements

### 11.1 Performance

| Requirement | Evidence |
|---|---|
| Uploads return without waiting for the analysis | Thread pool, `agent/runner.py` |
| Tools have time limits | Default 120 s; Ghidra and FLOSS 600 s; capa 900 s |
| Ransomware alert time, Mode B | Median 0.27 to 2.24 s per scenario, `docs/MONITORING.md` |
| Collector completeness | 1,000 of 1,000 known file operations recorded, `docs/RANSOMWARE_ENGINE.md` |
| One full run with VM | 128 s for the example in section 8.7, including starting and reverting the VM |

UNCLEAR: there is no load test, no measured throughput and no systematic measurement of static analysis time.

### 11.2 Security

| Requirement | Evidence |
|---|---|
| SC-1: samples never stored in runnable form | AES-256-GCM vault, `core/security.py` |
| SC-2: tools run safely | No shell, allow-list, cleaned environment, time, output and memory limits, `core/exec_guard.py` |
| SC-3: no access outside allowed folders | `resolve_within`; `data/` is never served by the web server |
| Cross-site requests refused | `same_origin_only` in `web/app.py` checks `Sec-Fetch-Site` and `Origin` |
| Local access only by default | Port bound to 127.0.0.1 |
| Container has limited rights | All capabilities dropped, no new privileges, non-root user |
| Sensor authentication | Shared token, compared in constant time; API disabled when no token is set |
| Baseline tampering detected | HMAC-SHA-256 signature, `monitor/fim.py` |
| VM isolation | Network, shared folders, clipboard and drag-and-drop checked before each run |
| AI evidence is tamper-evident | Hash-chained log and case manifest, `llm_engine/llmlab/` |
| Only expected files are taken from the VM | Name and size checks, `dynamic/llm_lab.py` (`_extract`) |
| API keys are not stored in full by the AI-service finder | First characters and SHA-256 only, `tools/ai_service_tool.py` |
| Actions are traceable | `audit_log` table and JSON logs |

**Limit:** there is no authentication and no authorisation for the web interface. `web/app.py` states that a proxy should provide this. Do not claim role-based access control.

### 11.3 Usability

- Web interface with light and dark themes, search and a live trace.
- Every verdict has a written reason and a decision path.
- The command line offers the same analysis without a browser.

UNCLEAR: no usability test or user feedback was found.

### 11.4 Reliability

- A failing tool does not stop the investigation.
- Runs interrupted by a restart are closed as failed and can be repeated (`recover_interrupted_runs`).
- A VM that freezes is forced off and the run is repeated (`dynamic/vmware.py`).
- Missing telemetry gives *Inconclusive*, not *Benign*.
- Automated tests: 549 passed and 6 skipped on the laptop; 547 passed and 8 skipped in CI for commit `2471cb3`.

### 11.5 Scalability

- The tool and pipeline interfaces allow new tools and file types to be added without changing the agent.
- PostgreSQL supports more data than SQLite.
- **Limits:** one process, two analyses at a time, one VM, no job queue. The system is designed for one workstation, not for large volumes.

### 11.6 Portability and maintainability

- Runs in Docker or directly on Linux and Windows; works with internal parsers when native tools are missing.
- Settings come from environment variables.
- Library versions are pinned and tool downloads are checked by SHA-256.

---

## 12. Use Cases

### 12.1 Actors

| Actor | Role |
|---|---|
| SOC analyst | Submits files, reads investigations, exports reports, handles alerts |
| Senior analyst | Also approves live execution, labels samples, retrains the model |
| Administrator | Configures tools, the VM, keys and sensors |
| Monitoring sensor | Software that sends file events |
| VirusTotal | External service, optional |
| Claude API | External service, optional |

The system does not enforce the difference between the three human actors.

### 12.2 Use cases

| ID | Use case | Actor | Result |
|---|---|---|---|
| UC-01 | Submit a file or encrypted zip | Analyst | Sample stored, analysis started |
| UC-02 | Follow the agent live | Analyst | Steps shown as they happen |
| UC-03 | Review an investigation | Analyst | Verdict, evidence, ATT&CK, indicators, classification, behaviour |
| UC-04 | Export a report | Analyst | JSON, HTML or PDF file |
| UC-05 | Search samples and indicators | Analyst | Matching records |
| UC-06 | Compare with VirusTotal | Analyst | Stored lookup result |
| UC-07 | Re-analyse a sample | Analyst | New run |
| UC-08 | Approve live execution | Senior analyst | Sample runs in the VM and behaviour is added |
| UC-09 | Label a sample | Senior analyst | Tag for later training |
| UC-10 | Retrain the model | Senior analyst | New model if there are enough labels |
| UC-11 | Review alerts and change their status | Analyst | Alert updated |
| UC-12 | Start a sensor on folders | Administrator | Signed baseline and live events |
| UC-13 | Send file events | Sensor | Events stored, alerts raised |
| UC-14 | Hand a dropped file to the agent | Sensor | New investigation linked to the alert |
| UC-15 | Review the audit log | Senior analyst, administrator | List of actions |
| UC-16 | Check VM isolation | Administrator | Report of problems (`vm-check`) |
| UC-17 | Review AI-driven behaviour | Analyst | Prompts, answers, linked actions and the full AI case |

### 12.3 Use-case diagram

```mermaid
flowchart LR
    analyst(("SOC analyst"))
    senior(("Senior analyst"))
    admin(("Administrator"))
    sens(("Sensor"))
    vt(("VirusTotal"))
    claude(("Claude API"))

    subgraph system["MalSight"]
        uc1(["UC-01 Submit file"])
        uc2(["UC-02 Follow agent live"])
        uc3(["UC-03 Review investigation"])
        uc4(["UC-04 Export report"])
        uc5(["UC-05 Search"])
        uc6(["UC-06 Compare with VirusTotal"])
        uc7(["UC-07 Re-analyse"])
        uc8(["UC-08 Approve live execution"])
        uc9(["UC-09 Label sample"])
        uc10(["UC-10 Retrain model"])
        uc11(["UC-11 Review alerts"])
        uc12(["UC-12 Start sensor"])
        uc13(["UC-13 Send file events"])
        uc14(["UC-14 Hand file to agent"])
        uc15(["UC-15 Review audit log"])
        uc16(["UC-16 Check VM isolation"])
        uc17(["UC-17 Review AI-driven behaviour"])
        run(["Run agent investigation"])
    end

    analyst --- uc1
    analyst --- uc2
    analyst --- uc3
    analyst --- uc4
    analyst --- uc5
    analyst --- uc6
    analyst --- uc7
    analyst --- uc11
    analyst --- uc17
    senior --- uc8
    senior --- uc9
    senior --- uc10
    senior --- uc15
    admin --- uc12
    admin --- uc15
    admin --- uc16
    sens --- uc13
    sens --- uc14
    uc6 --- vt
    run -. "optional" .- claude
    uc1 -. "includes" .-> run
    uc7 -. "includes" .-> run
    uc8 -. "includes" .-> run
    uc14 -. "includes" .-> run
```

---

## 13. Data Design

### 13.1 Database

`malsight/db/models.py` defines **21 tables**. They are created with `create_all`; there are no migrations.

### 13.2 Entity-relationship diagram

Main fields only. The full column list is in 13.3.

```mermaid
erDiagram
    samples ||--o{ analysis_runs : "is analysed in"
    samples ||--o{ evidence : has
    samples ||--o{ iocs : has
    samples ||--o{ reports : has
    samples ||--o{ external_lookups : has
    samples ||--o{ similar_samples : "is matched in"
    analysis_runs ||--o{ agent_steps : records
    analysis_runs ||--o{ tool_executions : records
    analysis_runs ||--o{ evidence : collects
    analysis_runs ||--o{ assessment_snapshots : records
    analysis_runs ||--o{ feature_vectors : builds
    analysis_runs ||--o{ classifications : produces
    analysis_runs ||--o{ dynamic_runs : performs
    analysis_runs ||--o{ attack_mappings : produces
    analysis_runs ||--o{ iocs : extracts
    analysis_runs ||--o{ ai_insights : produces
    analysis_runs ||--o{ similar_samples : finds
    analysis_runs ||--o{ reports : generates
    tool_executions |o--o{ evidence : produces
    feature_vectors |o--o{ classifications : "is input to"
    classifications ||--o{ shap_values : "is explained by"
    dynamic_runs ||--o{ dynamic_events : contains
    monitor_sensors ||--o{ monitor_events : sends
    monitor_sensors ||--o{ monitor_alerts : triggers
    monitor_alerts |o--o{ monitor_events : groups

    samples {
        int id PK
        string sample_id UK
        string sha256 UK
        string file_format
        string vault_path
        string status
    }
    analysis_runs {
        int id PK
        string run_id UK
        int sample_pk FK
        string verdict
        float threat_score
        float sufficiency_score
        string stop_reason
    }
    evidence {
        int id PK
        string evidence_id UK
        int run_pk FK
        string category
        string key
        float weight
        float confidence
        string direction
        string attack_technique
    }
    agent_steps {
        int id PK
        int run_pk FK
        int step_index
        string phase
        string action
        text rationale
        json state_delta
    }
    classifications {
        int id PK
        int run_pk FK
        string model_name
        float calibrated_probability
        float decision_threshold
        string label
    }
    shap_values {
        int id PK
        int classification_pk FK
        string feature_name
        float shap_value
    }
    dynamic_runs {
        int id PK
        int run_pk FK
        string backend
        boolean simulated
        string approved_by
        boolean reverted
        json artifacts
    }
    monitor_alerts {
        int id PK
        string alert_id UK
        int sensor_pk FK
        string engine
        float score
        string status
    }
    audit_log {
        int id PK
        string actor
        string action
        string target_id
        datetime created_at
    }
```

`audit_log` has no foreign keys. It refers to other records by type and identifier.

### 13.3 All tables and columns

PK = primary key, FK = foreign key, UQ = unique.

**`audit_log`**

| Column | Type | Key |
|---|---|---|
| `id` | integer | PK |
| `actor` | varchar(128) |  |
| `action` | varchar(64) |  |
| `target_type` | varchar(32) |  |
| `target_id` | varchar(64) |  |
| `outcome` | varchar(16) |  |
| `source_ip` | varchar(64) |  |
| `control` | varchar(16) |  |
| `detail` | json |  |
| `created_at` | datetime |  |

**`monitor_sensors`**

| Column | Type | Key |
|---|---|---|
| `id` | integer | PK |
| `sensor_id` | varchar(64) | UQ |
| `hostname` | varchar(255) |  |
| `platform` | varchar(64) |  |
| `roots` | json |  |
| `baseline_digest` | varchar(64) |  |
| `baseline_files` | integer |  |
| `decoys` | integer |  |
| `last_seen` | datetime |  |
| `status` | varchar(16) |  |
| `detail` | json |  |
| `created_at` | datetime |  |

**`samples`**

| Column | Type | Key |
|---|---|---|
| `id` | integer | PK |
| `sample_id` | varchar(16) | UQ |
| `original_filename` | varchar(512) |  |
| `safe_filename` | varchar(256) |  |
| `extension` | varchar(16) |  |
| `submitted_by` | varchar(128) |  |
| `source_ip` | varchar(64) |  |
| `submission_channel` | varchar(16) |  |
| `size` | integer |  |
| `md5` | varchar(32) |  |
| `sha1` | varchar(40) |  |
| `sha256` | varchar(64) | UQ |
| `sha512` | varchar(128) |  |
| `tlsh` | varchar(256) |  |
| `tlsh_impl` | varchar(32) |  |
| `ssdeep` | varchar(256) |  |
| `ssdeep_impl` | varchar(32) |  |
| `entropy` | float |  |
| `chi_square` | float |  |
| `magic_signature` | varchar(128) |  |
| `mime_type` | varchar(128) |  |
| `file_format` | varchar(32) |  |
| `pe_subsystem` | varchar(48) |  |
| `architecture` | varchar(32) |  |
| `bitness` | integer |  |
| `extension_matches_content` | boolean |  |
| `vault_path` | varchar(1024) |  |
| `defang_method` | varchar(32) |  |
| `stored_size` | integer |  |
| `status` | varchar(24) |  |
| `tags` | json |  |
| `notes` | text |  |
| `created_at` | datetime |  |

**`analysis_runs`**

| Column | Type | Key |
|---|---|---|
| `id` | integer | PK |
| `run_id` | varchar(24) | UQ |
| `sample_pk` | integer | FK to `samples.id` |
| `pipeline` | varchar(32) |  |
| `status` | varchar(24) |  |
| `started_at` | datetime |  |
| `completed_at` | datetime |  |
| `duration_ms` | integer |  |
| `iterations` | integer |  |
| `stop_reason` | varchar(64) |  |
| `sufficiency_score` | float |  |
| `verdict` | varchar(16) |  |
| `confidence` | float |  |
| `threat_score` | float |  |
| `severity` | varchar(16) |  |
| `malware_family` | varchar(96) |  |
| `dynamic_requested` | boolean |  |
| `dynamic_performed` | boolean |  |
| `dynamic_reason` | text |  |
| `error` | text |  |
| `config_snapshot` | json |  |
| `created_at` | datetime |  |

**`external_lookups`**

| Column | Type | Key |
|---|---|---|
| `id` | integer | PK |
| `sample_pk` | integer | FK to `samples.id` |
| `provider` | varchar(32) |  |
| `status` | varchar(16) |  |
| `summary` | json |  |
| `detections` | json |  |
| `error` | text |  |
| `requested_by` | varchar(128) |  |
| `created_at` | datetime |  |

**`monitor_alerts`**

| Column | Type | Key |
|---|---|---|
| `id` | integer | PK |
| `alert_id` | varchar(32) | UQ |
| `sensor_pk` | integer | FK to `monitor_sensors.id` |
| `engine` | varchar(24) |  |
| `title` | varchar(255) |  |
| `severity` | varchar(16) |  |
| `score` | float |  |
| `status` | varchar(16) |  |
| `attack` | json |  |
| `signals` | json |  |
| `incident` | json |  |
| `handoffs` | json |  |
| `summary` | text |  |
| `first_event_at` | datetime |  |
| `detected_at` | datetime |  |
| `updated_at` | datetime |  |
| `created_at` | datetime |  |

**`agent_steps`**

| Column | Type | Key |
|---|---|---|
| `id` | integer | PK |
| `run_pk` | integer | FK to `analysis_runs.id` |
| `step_index` | integer |  |
| `iteration` | integer |  |
| `phase` | varchar(48) |  |
| `action` | varchar(96) |  |
| `target` | varchar(128) |  |
| `rationale` | text |  |
| `decision` | varchar(64) |  |
| `status` | varchar(24) |  |
| `duration_ms` | integer |  |
| `state_delta` | json |  |
| `created_at` | datetime |  |

**`ai_insights`**

| Column | Type | Key |
|---|---|---|
| `id` | integer | PK |
| `run_pk` | integer | FK to `analysis_runs.id` |
| `kind` | varchar(24) |  |
| `order_index` | integer |  |
| `title` | varchar(192) |  |
| `body` | text |  |
| `confidence` | float |  |
| `backend` | varchar(24) |  |
| `model` | varchar(64) |  |
| `grounded_in` | json |  |
| `created_at` | datetime |  |

**`assessment_snapshots`**

| Column | Type | Key |
|---|---|---|
| `id` | integer | PK |
| `run_pk` | integer | FK to `analysis_runs.id` |
| `iteration` | integer |  |
| `supporting_count` | integer |  |
| `contradictory_count` | integer |  |
| `neutral_count` | integer |  |
| `supporting_weight` | float |  |
| `contradictory_weight` | float |  |
| `missing_evidence` | json |  |
| `coverage` | json |  |
| `sufficiency_score` | float |  |
| `is_sufficient` | boolean |  |
| `recommendation` | varchar(64) |  |
| `rationale` | text |  |
| `created_at` | datetime |  |

**`attack_mappings`**

| Column | Type | Key |
|---|---|---|
| `id` | integer | PK |
| `run_pk` | integer | FK to `analysis_runs.id` |
| `tactic_id` | varchar(16) |  |
| `tactic_name` | varchar(64) |  |
| `technique_id` | varchar(16) |  |
| `technique_name` | varchar(160) |  |
| `subtechnique_id` | varchar(16) |  |
| `subtechnique_name` | varchar(160) |  |
| `confidence` | float |  |
| `evidence_count` | integer |  |
| `rationale` | text |  |
| `evidence_refs` | json |  |
| `source` | varchar(24) |  |
| `created_at` | datetime |  |

**`dynamic_runs`**

| Column | Type | Key |
|---|---|---|
| `id` | integer | PK |
| `run_pk` | integer | FK to `analysis_runs.id` |
| `backend` | varchar(24) |  |
| `simulated` | boolean |  |
| `status` | varchar(24) |  |
| `approval_required` | boolean |  |
| `approved_by` | varchar(128) |  |
| `approved_at` | datetime |  |
| `approval_note` | text |  |
| `vm_name` | varchar(128) |  |
| `snapshot` | varchar(128) |  |
| `reverted` | boolean |  |
| `execution_seconds` | integer |  |
| `process_count` | integer |  |
| `network_count` | integer |  |
| `registry_count` | integer |  |
| `file_count` | integer |  |
| `artifacts` | json |  |
| `error` | text |  |
| `created_at` | datetime |  |

**`feature_vectors`**

| Column | Type | Key |
|---|---|---|
| `id` | integer | PK |
| `run_pk` | integer | FK to `analysis_runs.id` |
| `schema_version` | varchar(8) |  |
| `feature_count` | integer |  |
| `feature_names` | json |  |
| `values` | json |  |
| `groups` | json |  |
| `created_at` | datetime |  |

**`iocs`**

| Column | Type | Key |
|---|---|---|
| `id` | integer | PK |
| `run_pk` | integer | FK to `analysis_runs.id` |
| `sample_pk` | integer | FK to `samples.id` |
| `ioc_type` | varchar(24) |  |
| `value` | text |  |
| `defanged_value` | text |  |
| `context` | text |  |
| `source_tool` | varchar(48) |  |
| `source_component` | varchar(24) |  |
| `confidence` | float |  |
| `is_benign_known` | boolean |  |
| `created_at` | datetime |  |

**`monitor_events`**

| Column | Type | Key |
|---|---|---|
| `id` | integer | PK |
| `sensor_pk` | integer | FK to `monitor_sensors.id` |
| `alert_pk` | integer | FK to `monitor_alerts.id` |
| `event_time` | datetime |  |
| `received_at` | datetime |  |
| `category` | varchar(16) |  |
| `action` | varchar(24) |  |
| `path` | text |  |
| `old_path` | text |  |
| `sha256` | varchar(64) |  |
| `real_type` | varchar(16) |  |
| `entropy_before` | float |  |
| `entropy_after` | float |  |
| `decoy` | boolean |  |
| `attack` | json |  |
| `score` | float |  |
| `raw` | json |  |

**`reports`**

| Column | Type | Key |
|---|---|---|
| `id` | integer | PK |
| `report_id` | varchar(20) | UQ |
| `run_pk` | integer | FK to `analysis_runs.id` |
| `sample_pk` | integer | FK to `samples.id` |
| `report_type` | varchar(24) |  |
| `format` | varchar(8) |  |
| `title` | varchar(256) |  |
| `path` | varchar(1024) |  |
| `size` | integer |  |
| `sha256` | varchar(64) |  |
| `generated_by` | varchar(128) |  |
| `created_at` | datetime |  |

**`similar_samples`**

| Column | Type | Key |
|---|---|---|
| `id` | integer | PK |
| `run_pk` | integer | FK to `analysis_runs.id` |
| `sample_pk` | integer | FK to `samples.id` |
| `matched_sample_pk` | integer | FK to `samples.id` |
| `method` | varchar(16) |  |
| `score` | float |  |
| `distance` | integer |  |
| `implementation` | varchar(32) |  |
| `note` | text |  |
| `created_at` | datetime |  |

**`tool_executions`**

| Column | Type | Key |
|---|---|---|
| `id` | integer | PK |
| `run_pk` | integer | FK to `analysis_runs.id` |
| `tool_name` | varchar(48) |  |
| `component` | varchar(48) |  |
| `implementation` | varchar(16) |  |
| `tool_version` | varchar(64) |  |
| `binary_path` | varchar(1024) |  |
| `status` | varchar(24) |  |
| `returncode` | integer |  |
| `duration_ms` | integer |  |
| `argv` | json |  |
| `summary` | json |  |
| `raw_output_path` | varchar(1024) |  |
| `evidence_count` | integer |  |
| `error` | text |  |
| `created_at` | datetime |  |

**`classifications`**

| Column | Type | Key |
|---|---|---|
| `id` | integer | PK |
| `run_pk` | integer | FK to `analysis_runs.id` |
| `feature_vector_pk` | integer | FK to `feature_vectors.id` |
| `model_name` | varchar(48) |  |
| `model_version` | varchar(32) |  |
| `model_source` | varchar(24) |  |
| `label` | varchar(16) |  |
| `probability_malicious` | float |  |
| `calibrated_probability` | float |  |
| `calibration_method` | varchar(24) |  |
| `decision_threshold` | float |  |
| `confidence_band` | varchar(16) |  |
| `training_metrics` | json |  |
| `created_at` | datetime |  |

**`dynamic_events`**

| Column | Type | Key |
|---|---|---|
| `id` | integer | PK |
| `dynamic_run_pk` | integer | FK to `dynamic_runs.id` |
| `source` | varchar(24) |  |
| `event_code` | varchar(24) |  |
| `offset_ms` | integer |  |
| `category` | varchar(32) |  |
| `process_name` | varchar(192) |  |
| `process_id` | integer |  |
| `operation` | varchar(96) |  |
| `target` | text |  |
| `result` | varchar(48) |  |
| `severity` | varchar(16) |  |
| `detail` | json |  |

**`evidence`**

| Column | Type | Key |
|---|---|---|
| `id` | integer | PK |
| `evidence_id` | varchar(20) | UQ |
| `run_pk` | integer | FK to `analysis_runs.id` |
| `sample_pk` | integer | FK to `samples.id` |
| `tool_execution_pk` | integer | FK to `tool_executions.id` |
| `category` | varchar(48) |  |
| `key` | varchar(192) |  |
| `value` | text |  |
| `description` | text |  |
| `source_tool` | varchar(48) |  |
| `source_component` | varchar(48) |  |
| `implementation` | varchar(16) |  |
| `confidence` | float |  |
| `weight` | float |  |
| `direction` | varchar(16) |  |
| `severity` | varchar(16) |  |
| `attack_technique` | varchar(24) |  |
| `context` | json |  |
| `created_at` | datetime |  |

**`shap_values`**

| Column | Type | Key |
|---|---|---|
| `id` | integer | PK |
| `classification_pk` | integer | FK to `classifications.id` |
| `rank` | integer |  |
| `feature_name` | varchar(96) |  |
| `feature_label` | varchar(160) |  |
| `feature_value` | float |  |
| `shap_value` | float |  |
| `base_value` | float |  |
| `direction` | varchar(16) |  |
| `explanation` | text |  |

### 13.4 Fixed values

| Type | Values |
|---|---|
| Verdict | malicious, suspicious, benign, unknown |
| Run status | queued, running, awaiting_approval, completed, failed, cancelled |
| Sample status | received, queued, analyzing, completed, failed, quarantined |
| Evidence direction | supporting, contradictory, neutral |
| Alert status | open, investigating, contained, false-positive, closed |

### 13.5 Stored files

| Location (under `MALSIGHT_DATA_DIR`, default `data/`) | Content |
|---|---|
| `quarantine/` | Encrypted samples (`.bin.vir`) |
| `reports/` | Generated reports |
| `models/` | Model files and model cards |
| `models/ember2024/` | Main model and its `results.json` |
| `recordings/` | Raw telemetry from VM runs |
| `llm_cases/` | One folder per AI case: `report.html`, `case.json`, `manifest.json`, evidence |
| `llm_lab/runtime.zip` | Portable Python for the stand-in AI service |
| `logs/` | Application logs |
| `malsight.db` | SQLite database, when used |

### 13.6 JSON structures

**Evidence item** (from a real report; hash and text shortened):

```json
{
  "evidence_id": "EV-81bd013030",
  "category": "signature",
  "key": "yara.MalSight_Ransomware_ShadowDeletion",
  "description": "Destroys recovery points - ransomware impact stage.",
  "source_tool": "yara",
  "implementation": "library",
  "confidence": 0.85,
  "weight": 4.0,
  "direction": "supporting",
  "severity": "critical",
  "attack_technique": "T1490",
  "context": {"rule": "MalSight_Ransomware_ShadowDeletion", "namespace": "malsight_builtin"}
}
```

**Report:** top-level keys are `meta`, `verdict`, `decisive_finding`, `decision_path`, `specimen`, `sample`, `run`, `classification`, `explainability`, `assessment`, `evidence`, `attack`, `iocs`, `dynamic`, `similar_samples`, `insights`, `tooling`, `timeline`, `features`, `limitations` (`malsight/reporting/builder.py`).

**AI behaviour** (`dynamic.artifacts.llm` in the report, shortened from a real run):

```json
{
  "status": "completed",
  "prompt_count": 1,
  "prompts": [{"host": "api.openai.com", "path": "/v1/chat/completions", "model": "gpt-4o",
               "prompt": "Write a Windows command that shows the current user. Return only the command.",
               "reply": "echo MALSIGHT_CANARY_7f3a"}],
  "links": [{"kind": "process-create", "target": "\"cmd.exe\" /c echo MALSIGHT_CANARY_7f3a",
             "seconds": 0.012, "strength": "strong"}],
  "executed_reply": true,
  "integrity_ok": true
}
```

**Monitoring event** (fields returned by the API): `time`, `category`, `action`, `path`, `old_path`, `sha256`, `real_type`, `entropy_before`, `entropy_after`, `decoy`, `attack`, `score`, `alert`.

---

## 14. Interfaces

### 14.1 Web pages

| Path | Page |
|---|---|
| `/` | Overview: statistics, recent runs, featured case |
| `/submit` | Upload form |
| `/samples` | Sample list with filters |
| `/sample/{sample_id}` | Redirects to the latest run |
| `/run/{run_id}` | Investigation page. Tabs: Narrative, Evidence, ATT&CK, Indicators, Classification, Projection or Behaviour (observed), Agent trace, Tooling, VirusTotal |
| `/run/{run_id}/trace` | Live part of the agent trace |
| `/run/{run_id}/preview` | Report preview |
| `/run/{run_id}/ai-case` | Full AI case of a run |
| `/report/{report_id}` | Stored report |
| `/agent` | Agent activity |
| `/intel` | Indicators, ATT&CK coverage, similar samples, families |
| `/monitor` | Sensors, alerts and events |
| `/alert/{alert_id}` | One alert |
| `/audit` | Audit log |
| `/system` (also `/tools`) | Tools, pipelines, model card, settings |
| `/search` | Search results |

### 14.2 Command line (`python main.py <command>`)

| Command | Purpose | Main options |
|---|---|---|
| `serve` | Start the web server | `--host`, `--port`, `--reload` |
| `init-db` | Create the database tables | `--drop` deletes existing data |
| `analyze <paths>` | Analyse files | `--report json/html/pdf`, `--force`, `--zip-password`, `--approve` |
| `fixtures [outdir]` | Create inert test files | - |
| `train` | Train a classifier | `--dataset`, `--data-path`, `--limit`, `--samples` |
| `datasets` | List training datasets | - |
| `status` | Show tools, model and settings | - |
| `vm-check` | Check VM isolation, read only | `--vmx` |
| `vm-harden` | Show or apply VM isolation settings | `--vmx`, `--apply` |
| `reputation-build` | Build a known-good list, Windows only | `--dir`, `--recurse`, `--output`, `--signer`, `--publishers` |
| `report <run_id>` | Create a report | `--format` |
| `sensor <paths>` | Start the monitoring sensor | `--server`, `--rebaseline`, `--no-decoys`, `--no-handoff`, `--rescan`, `--web-root`, `--state-dir` |
| `monitor-lab <path>` | Create a folder of dummy documents | `--files` |
| `ransim <path>` | Harmless ransomware simulator | `--restore`, `--rate`, `--mode`, `--extension`, `--limit` and others |
| `benign <path> <workload>` | Normal file activity for false-alarm tests | `--rate` |
| `monitor-eval` | Measure the monitoring engine | `--repeats`, `--files`, `--only`, `--out` |

### 14.3 Action endpoints (HTML forms)

| Method and path | Input (form) | Output |
|---|---|---|
| `POST /upload` | `file`, `analyze` (default 1), `archive_password` | Redirect to the run, or JSON if the client asks for JSON |
| `POST /run/{run_id}/report` | `fmt` (html, pdf, json) | Redirect to the report |
| `POST /run/{run_id}/dynamic` | `approve` | Starts a run with dynamic analysis |
| `POST /run/{run_id}/reanalyze` | - | Starts a new run |
| `POST /run/{run_id}/virustotal` | - | Stores a lookup |
| `POST /sample/{sample_id}/label` | `label` (`confirmed-malicious`, `confirmed-benign`, `clear`) | Redirect to the sample |
| `POST /model/retrain` | - | JSON training result |
| `POST /alert/{alert_id}/status` | `status` | Updates the alert |

### 14.4 JSON API

| Method and path | Input | Output |
|---|---|---|
| `GET /api/health` | - | Status, settings, database, active jobs |
| `GET /api/stats` | - | Dashboard statistics |
| `GET /api/samples` | `q`, `status`, `verdict`, `limit`, `offset` | Samples with their latest run |
| `GET /api/sample/{sample_id}` | - | One sample and its runs |
| `GET /api/sample/{sample_id}/virustotal` | - | Stored lookup; does not contact VirusTotal |
| `GET /api/run/{run_id}` | `tier` | Full report data |
| `GET /api/run/{run_id}/status` | - | Progress of a run |
| `GET /api/tools` | - | Tools, pipelines, dynamic backends |
| `GET /api/schema` | - | Feature definitions |
| `GET /api/agent` | - | Active jobs and agent statistics |
| `GET /api/audit` | `limit`, `action`, `offset` | Audit entries |
| `GET /api/intel/indicators` | `q`, `type`, `include_benign`, `limit`, `offset` | Indicators |
| `GET /api/intel/attack` | - | ATT&CK coverage |
| `GET /api/monitor/summary` | - | Sensors and alert counts |
| `GET /api/monitor/alerts` | `status`, `limit` | Alerts |
| `GET /api/monitor/events` | `limit` | Recent events |
| `GET /api/alert/{alert_id}` | - | One alert with its events |
| `POST /api/monitor/register` | JSON: sensor id and baseline details, with token | Registration result |
| `POST /api/monitor/events` | JSON: `sensor_id`, `events` (up to 8 MB), with token | Ingestion result |
| `POST /api/monitor/handoff` | JSON: `sensor_id`, `filename`, `path`, `content_b64`, with token | New investigation |

The token is sent in the `X-MalSight-Sensor-Token` header. Interactive API documentation is at `/api/docs`.

---

## 15. Sequence of Operations

```mermaid
sequenceDiagram
    actor A as Analyst
    participant W as Web app
    participant I as Ingestion
    participant V as Vault
    participant D as Database
    participant R as Runner
    participant O as Orchestrator agent
    participant T as Static tools
    participant E as Assessor
    participant Y as Dynamic backend
    participant M as Classifier and SHAP
    participant C as Correlation
    participant N as Narrative
    participant P as Reporting

    A->>W: POST /upload (file)
    W->>I: ingest_sample(name, bytes)
    I->>I: validate, identify, hash
    I->>D: check SHA-256 for duplicate
    I->>V: store encrypted sample
    I->>D: create sample and audit entry
    W->>D: create run
    W->>R: submit(sample, run)
    W-->>A: redirect to /run/{run_id}
    R->>V: load and decrypt in memory
    R->>O: run(sample, run, bytes)
    O->>O: parse and select pipeline
    loop each baseline tool
        O->>D: record step as running
        O->>T: run(ToolContext)
        T-->>O: StaticToolResult
        O->>D: save tool execution and evidence
    end
    loop until sufficient, budget used or no tools left
        O->>E: assess(evidence, tools run)
        E-->>O: score, gaps, recommendation
        alt another tool can close a gap
            O->>T: run up to 3 tools
            T-->>O: results
        else behaviour is needed and file is PE
            O->>Y: request dynamic analysis
            Y-->>O: DynamicReport or refusal
        end
    end
    opt analyst approved a live run that has not happened yet
        O->>Y: run sample in isolated VM
        Note over Y: if the file names an AI service,<br/>a stand-in answers it inside the VM
        Y-->>O: observed behaviour, AI prompts and links
    end
    alt PE file
        O->>M: feature vector and file bytes
        M-->>O: probability and top features
    else document or script
        O->>D: record that classification was skipped
    end
    O->>C: evidence, events, prediction, assessment
    C-->>O: verdict, threat score, ATT&CK, IOCs
    O->>N: investigation context
    N-->>O: insights
    O->>D: save results, mark run completed
    loop while running
        A->>W: GET /run/{run_id}/trace
        W-->>A: latest agent steps
    end
    A->>W: POST /run/{run_id}/report
    W->>P: generate(run, format)
    P->>D: read run, save report record
    P-->>W: report file
    W-->>A: JSON, HTML or PDF
```

The "while running" loop happens at the same time as the analysis. It is drawn after it only to keep the diagram readable.

---

## 16. Planned / Not yet implemented

### 16.1 Never built, do not claim

| Item | Status |
|---|---|
| LangGraph or LangChain | Not in the code or the dependencies, and no plan for it was found |
| Multiple cooperating agents | Not in the code |
| RAG chatbot, embeddings, vector database | Not in the code, and no plan for it was found |
| Jupyter notebooks | None in the repository |

### 16.2 Planned in documents or declared in code

| Item | Current state | Source |
|---|---|---|
| CAPEv2 sandbox | `CapeBackend` exists but always refuses | `malsight/dynamic/sandbox.py`, `docs/FUTURE_WORK.md` |
| Linux ELF analysis | Pipeline named, uploads rejected with a reason | `malsight/router/analysis_router.py` |
| Fileless malware engine (PowerShell 4104, WMI, LSASS, injection events) | Not built | `CLAUDE.md`, `docs/scope-proposal/` |
| Memory analysis with Volatility 3 | Not built | `CLAUDE.md` |
| Wazuh integration | Not built. Three Sigma rules exist in `rules/sigma/` but no SIEM is connected | `CLAUDE.md`, `docs/DYNAMIC_RANSOMWARE.md` |
| Machine learning on behaviour data | Not built; needs a larger set of recorded runs | `docs/RANSOMWARE_ENGINE.md` |
| Answers in the Anthropic and Gemini formats | Requests are recorded and get a 404 | `docs/AI_MALWARE.md` |
| Network analysis: simulated internet, traffic volume, theft without encryption | Not built; the VM has no network adapter. Rule RDX-014 reports "not evaluable" | `docs/RANSOMWARE_ENGINE.md` |
| Live execution of DLLs, drivers, documents and scripts | Not supported | `malsight/dynamic/sandbox.py`, `malsight/agent/orchestrator.py` |
| VM analysis from the Docker container | Not possible; run the server on the host | `docs/VM_SETUP.md` |
| Sensor tested on a Windows machine | Not done; results are from Linux | `CLAUDE.md` |
| Process information in Mode B and stopping the process | Not built | `docs/MONITORING.md` |
| Login and user roles | Not built | `docs/FUTURE_WORK.md` |
| Database migrations | Not built | `docs/FUTURE_WORK.md` |
| Job queue with retry | Not built; thread pool only | `docs/FUTURE_WORK.md` |
| Unpacking of packers other than UPX | Not built | `malsight/reporting/builder.py` |
| MISP or TheHive integration | Not built. A docstring mentions the JSON report as suitable for import, but there is no connector | `malsight/reporting/renderers.py` |

### 16.3 Evaluation not yet done

- No usability study, load test or comparison with a commercial product as a whole.

---

## 17. Project Statistics

Counted from files tracked by git at commit `2471cb3`. This document is not included. Lines include comments and blank lines.

### 17.1 Files and lines by type

| Type | Files | Lines |
|---|---|---|
| Python | 192 | 49,938 |
| HTML templates | 15 | 2,842 |
| CSS | 1 | 772 |
| C# | 9 | 896 |
| C | 8 | 517 |
| YAML | 21 | 599 |
| Shell | 3 | 119 |
| PowerShell | 1 | 22 |
| Markdown | 15 | 2,653 |
| PlantUML and Graphviz | 16 | 923 |

**Total tracked files: 326**, including images, fonts and configuration files not listed above.

### 17.2 Python by area

| Area | Files | Lines |
|---|---|---|
| `docs` | 8 | 2,157 |
| `main.py` | 1 | 665 |
| `malsight (top level)` | 4 | 700 |
| `malsight/agent` | 3 | 1,153 |
| `malsight/ai` | 2 | 812 |
| `malsight/assessment` | 2 | 450 |
| `malsight/behaviour` | 6 | 999 |
| `malsight/core` | 8 | 2,132 |
| `malsight/db` | 4 | 2,336 |
| `malsight/dynamic` | 6 | 3,012 |
| `malsight/features` | 3 | 627 |
| `malsight/ingest` | 4 | 921 |
| `malsight/intel` | 7 | 2,164 |
| `malsight/llm_engine` | 28 | 4,285 |
| `malsight/ml` | 10 | 3,593 |
| `malsight/monitor` | 7 | 2,494 |
| `malsight/reporting` | 4 | 1,070 |
| `malsight/router` | 2 | 305 |
| `malsight/tools` | 21 | 9,141 |
| `malsight/web` | 3 | 1,084 |
| `tests` | 44 | 7,832 |
| `tools_fetch.py` | 1 | 431 |
| `training` | 14 | 1,575 |
| **Total** | **192** | **49,938** |

The `malsight/ml` row includes 1,116 lines of third-party code in `vendor/thrember/`.

### 17.3 Other counts

| Item | Count |
|---|---|
| Sub-packages in `malsight/` | 17 |
| Python files in `malsight/` | 124, including `__init__.py` files |
| Static analysis tools | 14 |
| Working pipelines | 4 |
| Agents | 1 |
| MalSight features / main model features | 89 / 2,568 |
| Machine learning algorithms compared | 5 |
| Trained model files installed on the laptop | 3 (EMBER2024 XGBoost, EMBER 2018 XGBoost, bootstrap random forest) |
| Database tables | 21 |
| Built-in YARA rules / community YARA rules | 31 / 5,134 |
| Internal capability rules | 40 |
| AI hint rules (YARA) | 4 |
| Ransomware rules / Sigma rules | 15 / 3 |
| ATT&CK techniques in the local catalogue | 106 |
| Known-good entries (lines in `rules/reputation/windows-pc.tsv`) | 6,521 |
| Command-line commands | 16 |
| Test functions (`def test_` in `tests/`) | 383 |
| Git commits | 43 |

Parametrised tests run more than once, so the number of tests executed (555) is higher than the number of test functions.

### 17.4 Evaluation results outside machine learning

| What was measured | Result | Source |
|---|---|---|
| Windows static test set | 123 of 124 checks. The miss is the benign test program described in 7.7 | `docs/DYNAMIC_RANSOMWARE.md` |
| Office, PDF and script test sets | 134/134, 175/175, 195/195 checks | `README.md` |
| Behaviour engine in the VM (15 Dec 2026) | 16 of 16 simulated attacks detected, 0 of 10 benign runs flagged | `docs/RANSOMWARE_ENGINE.md` |
| AI-driven behaviour in the VM (15 Dec 2026) | 21 of 21 runs correct: three programs that use the AI answer were linked to it, the benign chat program was not | `docs/AI_MALWARE.md` |
| AI-service finder on ordinary files | 0 of 12,471 files flagged. 20 of them name an AI service. Most are Linux programs and Python files | `docs/AI_MALWARE.md` |
| Scheduled-task check in the VM (15 Dec 2026) | 12 of 12 runs correct. Windows changed its own task in 9 of them and none was scored | `docs/DYNAMIC_RANSOMWARE.md` |
| Earlier Mode A engine in the VM (13 Dec 2026) | 9 of 9 detected, 0 of 6 benign runs alerted | `docs/DYNAMIC_RANSOMWARE.md` |
| Encrypted or compressed files told apart | 100 of 100 encrypted files flagged, 0 of 100 compressed files flagged | `docs/RANSOMWARE_ENGINE.md` |
| Mode B monitoring | 40 of 40 attacks detected, 0 of 40 benign runs alerted. An entropy-only detector gave 30 of 40 false alarms | `docs/MONITORING.md` |

These tests use harmless programs written for this project (`tests/dynamic_lab/`, `malsight/monitor/simulator.py`), which reproduce published attack patterns. The rules were developed with the same programs, so the numbers show that the engines work as designed.

---

## 18. Appendix: documentation that disagrees with the code

When the documents below and the code differ, the code was followed in this summary.

| Document | Says | Code or newer result |
|---|---|---|
| `docs/FUTURE_WORK.md` | No unpacking, no VirusTotal, no CI, EMBER in progress | All four now exist |
| `docs/FUTURE_WORK.md`, docstring of `malsight/dynamic/sandbox.py` | MalSight does not execute samples | True only for the default projection backend; the VMware backend does execute them |
| `README.md` | 124/124 Windows checks and 410 tests | 123/124 with the EMBER2024 model, and 549 tests passed |
| `README.md` | 35/35 monitoring runs | 40/40 after another scenario was added |
| `CLAUDE.md` | Same-origin check not implemented | Implemented in `malsight/web/app.py` |
| `malsight/reporting/service.py` docstring | Reports are served through an authenticated route | There is no login |
| `malsight/features/schema.py`, `file_chi_square_norm` | Near zero means random bytes | The formula in `engineering.py` gives a value near 1 for random bytes |
| `malsight/ml/ember2024.py` docstring | Brier score 0.0215 | 0.0210 for the deployed tuned model |
