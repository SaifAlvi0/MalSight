# MalSight

[![tests](https://github.com/SaifAlvi0/MalSight/actions/workflows/tests.yml/badge.svg)](https://github.com/SaifAlvi0/MalSight/actions/workflows/tests.yml)

**Agentic malware analysis, final year project.** Give MalSight a suspicious
Windows program, Office document, PDF or script. Its agent runs real analysis
tools, decides what to look at next, and gives a verdict that names the tool
behind every finding. Nothing is executed.

**Behaviour monitoring (Mode B).** A MalSight sensor watches folders on a
machine in real time. MalSight's own engines then do three jobs:

- **file integrity monitoring**, with an HMAC-signed baseline, decoy files and
  ATT&CK-mapped persistence locations;
- **ransomware detection**, with a weighted score of header loss and entropy,
  mass changes, extension clusters, ransom notes, shadow-copy deletion and
  decoys;
- raising alerts in a SIEM-style console, and handing every dropped program
  to the agent.

The monitor detects, the agent explains. See [docs/MONITORING.md](docs/MONITORING.md).

![An investigation: the verdict, the decisive finding under the highlighter, and a map of the file's own bytes](docs/images/case.png)

| | |
|---|---|
| ![Overview](docs/images/overview.png) | ![Overview in the dark theme](docs/images/overview-dark.png) |
| ![ATT&CK coverage](docs/images/attack.png) | **The specimen map** (top) draws the file's own bytes: orange is packed, encrypted or compressed, blue is readable text. **The decision path** shows every step the agent took, and the **highlighter** marks the finding that decided the case. Reports export to PDF, HTML and JSON. |

## What it analyses

| Pipeline | Files | How |
|---|---|---|
| Windows programs | .exe .dll .sys .scr .cpl | Reputation, Detect It Easy, LIEF, pefile, YARA (own rules + 5,134 community rules), FLOSS, capa, static UPX unpacking; Ghidra and similarity when the agent asks; an EMBER-trained model with SHAP explanations |
| Office documents | .doc .docx .docm .xls .xlsx .xlsm .ppt .pptx .rtf ... | oletools: VBA and Excel 4.0 macros, auto-run, DDE, remote templates, embedded programs, RTF exploits, default-password decryption |
| PDF | .pdf | Object walk and keyword scan: JavaScript, reader exploits, heap sprays, launch actions, attachments, hidden objects |
| Scripts | .ps1 .js .vbs .bat .cmd .hta .wsf | Decodes base64, character codes, escapes, backticks, carets and split strings layer by layer, then reads behaviour from every layer |

## How it is tested

Every test set is inert and is rebuilt from source in this repository; no
malware is stored here. Expected results are written from what each file
contains, not from MalSight's output.

| Suite | Result |
|---|---|
| Windows programs (inert C corpus, native tools, in Docker) | 124 / 124 checks |
| Office documents | 134 / 134 checks |
| PDF documents | 175 / 175 checks |
| Scripts | 195 / 195 checks |
| Unit and integration tests | 410 passed, 6 skipped on Linux (the 6 need real Windows System32 files) |
| Ransomware engine (harmless simulator, real sensor) | 35/35 attack runs detected, 0/40 benign runs alerted (an entropy-only detector: 30/40 false alarms); median time to detect 0.3-1.1 s. See [docs/MONITORING.md](docs/MONITORING.md) |
| False alarms on real files | 1 of 57 Windows programs, 0 of 30 documents and 0 of 933 scripts (reputation list off; triage rules alone for documents and scripts) |

How to repeat them, and what to check by hand: [docs/TESTING_STATIC.md](docs/TESTING_STATIC.md).

## Quick start

With Docker (all native tools included):

```bash
docker compose up --build        # http://localhost:8000
```

Or with Python 3.11+ only; tools that are not installed fall back to internal
parsers, and every finding says which one produced it:

```bash
pip install -r requirements.txt
python tests/make_fixtures.py    # inert test samples
python main.py                   # http://127.0.0.1:8000
python main.py analyze samples/*.exe --report html
python -m pytest -q
```

**Safety.** Samples are sealed with AES-256-GCM on arrival and never stored in
a runnable form. Real malware belongs in its password-protected zip; see
[Analysing real malware safely](#analysing-real-malware-safely).

---

## How it works

MalSight seals a file, identifies it by its contents, routes it to the
matching pipeline, decides whether it has enough evidence, escalates if not,
classifies it (programs), maps it to ATT&CK, extracts indicators, writes a
narrative and produces a report. Documents and scripts are judged on their
evidence (`malsight/intel/correlation.py`); the model only scores programs.

```
                        ┌──────────────────────────────────────┐
  upload ──► seal ──►   │  ORCHESTRATOR AGENT                  │
   (SC-1)   (vault)     │                                      │
                        │   route ──► collect ──► assess ──┐   │
                        │               ▲                  │   │
                        │               │   insufficient   │   │
                        │               └──────────────────┘   │
                        │                         │ sufficient │
                        └─────────────────────────┼────────────┘
                                                  ▼
              classify ──► explain ──► correlate ──► narrate ──► report
```

The loop is the point. A packed binary with an unreachable payload pulls in
more tools and escalates to behavioural analysis; a clean signed library stops
after the baseline. Both paths are recorded step by step.

---

## The fifteen components

| # | Component | Where it lives |
|---|-----------|----------------|
| 1 | Sample input | `malsight/ingest/pipeline.py`, `malsight/web/app.py` |
| 2 | Pre-processing | `malsight/ingest/magic.py`, `malsight/core/hashing.py` |
| 3 | Analysis router | `malsight/router/analysis_router.py` |
| 4 | **Orchestrator agent** | `malsight/agent/orchestrator.py` |
| 5 | Static analysis tool layer | `malsight/tools/` |
| 6 | Evidence store | `malsight/db/models.py`, `repository.py` |
| 7 | Feature engineering | `malsight/features/` |
| 8 | ML classification | `malsight/ml/classifier.py` |
| 9 | Explainability | `malsight/ml/explain.py` |
| 10 | Evidence assessment | `malsight/assessment/evaluator.py` |
| 11 | Behavioural projection (no sandbox) | `malsight/dynamic/sandbox.py` |
| 12 | Correlation & intelligence | `malsight/intel/` |
| 13 | AI investigation layer | `malsight/ai/investigator.py` |
| 14 | SOC reporting engine | `malsight/reporting/` |
| 15 | Web dashboard | `malsight/web/` |

---

## Native tools are optional, and MalSight tells you which ran

Every tool in Component 5 has two implementations: the real one, and an
internal parser that reaches the same *kind* of conclusion from the sample
bytes. The fallbacks are not stubs — they parse real structure:

| Tool | Native | Fallback does |
|------|--------|---------------|
| Detect It Easy | `diec -j` | Signature DB over byte markers, section names, entry-point prologues, Rich header |
| LIEF | `lief` | Bounds-checked PE parser that never raises on hostile input |
| pefile | `pefile` | Header self-consistency validation + real PE checksum recomputation |
| YARA | `yara-python` | Evaluates the same rule declarations the `.yar` file is generated from |
| FLOSS | `floss --json` | Stack-string reconstruction, inverted single-byte XOR search |
| capa | `capa -j` | Capability rules over imports, strings and structure, mapped to ATT&CK + MBC |
| Ghidra | `analyzeHeadless` | Opcode-level control-flow scan: functions, call graph, indirect-call ratio |
| UPX unpacker | `upx -d` | Reports the packing and that the payload could not be examined |
| TLSH/ssdeep | `py-tlsh`, libfuzzy or `ppdeep` | Pure-Python TLSH identical to py-tlsh + format-compatible spamsum |

**Packed samples are unpacked statically.** When a file carries UPX markers,
the `unpack` tool decompresses it with UPX 5.0.2 (decompression only - nothing
runs; on Windows it runs inside the sealed tool container) and runs DIE, LIEF,
pefile, YARA, FLOSS and capa on the payload in parallel. Those findings join
the same run, labelled *[Unpacked payload]* and keyed `payload.*`, so one
verdict covers both layers. A real UPX-packed Go stealer went from
*suspicious, 47.6* (stub only) to *malicious, 81.8, Information stealer, 16
ATT&CK techniques* this way. A file with UPX markers that UPX refuses to
unpack has usually had its headers altered to stop exactly this, and that is
recorded as a finding.

**YARA runs MalSight's own rules plus 5,134 community rules.** The
[YARA-Forge](https://github.com/YARAHQ/yara-forge) *core* package (Malpedia,
Signature Base, ESET, Mandiant and others, curated for few false positives) is
installed by `tools_fetch.py` into `rules/yara/`. A community match is weighted
by its rule's own score (75 -> medium, 80+ -> high), names the malware family
when the rule is family-specific (Malpedia rules), and maps no ATT&CK
technique, so it can add weight but never satisfy the corroboration rule on its
own. Scanned against the 58-file clean set below it matched nothing.

**Two independent tools beat a structural model.** The EMBER model judges how
a file is *built*; it cannot see what the code *does*. When two independent
tools confirm the same malicious-intent behaviour (keylogging, injection,
persistence, ransom-style encryption, credential theft, VM evasion and similar
ATT&CK techniques - not generic ones such as obfuscation or dynamic loading),
the model may not veto the verdict below *suspicious*; two such behaviours
including one with direct harm make it *malicious*. LIEF and pefile read the
same headers, so they count as one source.

Every finding carries its `implementation` into the database, the UI and the
report. You are never left guessing whether a claim came from Ghidra or from a
byte-pattern estimate. `python main.py status` shows the whole picture.

### Installing the native tools

The **Docker image installs all of them**: capa 9.4.0, FLOSS 3.1.1, Detect It
Easy 3.21, Ghidra 12.1.4 (with OpenJDK 21), UPX 5.0.2, py-tlsh and ppdeep. Each
archive is an official release pinned by version and SHA-256 (`tools.sha256`),
fetched on the host by a resumable downloader and re-verified inside the build:

```bash
python tools_fetch.py              # Linux builds -> .toolcache/, YARA-Forge rules -> rules/yara/
docker compose build               # fails if any checksum does not match
```

After a code change, `docker build -f Dockerfile.update -t malsight:1.0 .`
updates the image without downloading anything again.

The build smoke-tests every tool, so a broken install fails the build instead
of quietly degrading analyses to the fallbacks. Without the Ghidra archive the
image still builds and Ghidra uses its fallback.

For a local Windows run (outside Docker), every tool also runs natively:

```bash
docker compose build                      # the image also serves capa and FLOSS (below)
python tools_fetch.py --install-windows   # DIE, Ghidra + Microsoft JDK 21 -> .tools/win, paths -> .env
```

| Tool | How it runs on Windows |
|---|---|
| DIE | Windows build, directly |
| Ghidra | Windows install, with Microsoft's signed JDK 21 kept in `.tools/win/jdk` (no system Java) |
| capa, FLOSS, UPX | From the MalSight image (`MALSIGHT_TOOL_CONTAINER_IMAGE`), in a throwaway container: no network, read-only root, no capabilities, the sample mounted read-only (UPX also gets one empty, private output directory) |
| TLSH | `malsight/core/tlsh_ref.py`, a port of the reference code whose digests match py-tlsh byte for byte |
| YARA, LIEF, pefile, ssdeep (ppdeep) | Python libraries |

capa and FLOSS run from the container because their Windows builds are
unsigned PyInstaller bundles, which Windows Smart App Control blocks; do not
turn Smart App Control off to work around it. Docker must be running for them.
When it is not, those two fall back to MalSight's internal parsers, and the
System page says why. Ghidra's settings and cache go to `data/toolprofile`,
not the user profile.

---

## Analysing real malware safely

Real samples arrive as **encrypted zips** (MalwareBazaar, VirusShare and most
course material use the password `infected`). Upload the zip as-is, or pass it
on the command line:

```bash
docker compose exec app python main.py analyze /data/inbox/sample.zip --report pdf
```

MalSight opens the archive **in memory** and seals each member straight into
the vault, so the executable never exists as a plain file on disk. Archives are
checked for zip bombs (member count, per-file and total size caps) and path
traversal before anything is decompressed.

Rules worth following:

* **Analyse real samples in the Docker deployment**, not on a Windows host. In
  the Linux container a PE cannot be launched by a stray double-click, and
  host antivirus cannot delete the sample halfway through an analysis.
* **Never unzip** a live sample on your workstation.
* MalSight is **static analysis only** - nothing is ever executed. Detonation
  needs an isolated VM, see `docs/FUTURE_WORK.md`.
* Get your supervisor's / institution's approval before handling live malware.

---

## Security controls

**SC-1 — Defang staging.** Samples are never written to disk in executable
form. Bytes are sealed into a `MSVIR\x01` container (AES-256-GCM, XOR-0x55
fallback) with the plaintext SHA-256 embedded, written atomically as
`MS-YYYY-XXXXX.bin.vir` with 0600 permissions. The `MZ` magic does not survive.
The only code path that puts live bytes on disk is `vault.materialize()` — a
private temp directory, non-executable suffix, overwritten and unlinked in a
`finally`.

**SC-2 — Hardened tool execution.** `shell=False` always; binaries must be on
an allowlist and resolve to a real file; every argv element is character-class
validated; the child gets a scrubbed environment (the defang key and API keys
never reach it); hard wall-clock timeouts; bounded output capture. A test
asserts the control across the whole package.

**SC-3 — Storage.** All sample material lives under `data/`, which is never
mounted by the web server. `resolve_within()` blocks `..`, absolute and
symlinked escapes; `assert_not_web_readable()` fails closed if anything targets
the static root. Reports are served by database id, never by client path.

> MalSight ships **without authentication**. It is designed for an analyst
> workstation or an already-authenticated SOC network. A half-built login
> screen would imply protection it does not provide. Put it behind your SSO
> proxy; it reads `X-Forwarded-User` for attribution.

---

## Things this project is honest about

A malware analysis tool that overstates itself is worse than one that does
less. What MalSight deliberately does not claim:

**The classifier is only as real as its training data, and says which it is.**
Out of the box MalSight bootstraps from a synthetic corpus of documented
archetypes; that model's accuracy describes the generator, not the threat
landscape, and every classification it makes is tagged `bootstrap`. Once a
model has been trained on EMBER (see **Training on EMBER**), MalSight uses it
automatically: 600,000 real samples, measured on 200,000 later ones (ROC AUC
0.981). Even that model sees only 51 features and a 2018 corpus, so it is one
signal in the verdict - weighted at 50% - never the verdict itself.

The trainer refuses to let a suspiciously perfect score pass quietly: any run
reporting accuracy ≥ 0.995 or Brier ≤ 0.005 is flagged as trivially separable
(leakage, duplicates across the split, or a synthetic corpus) rather than
reported as a detection rate.

**By default MalSight does not execute samples.** Component 11's default
*projection* backend forecasts the telemetry the static findings imply and
renders it in Sysmon/Procmon/FakeNet shapes. The forecast is grounded — a
registry write appears only if the static layer found both registry APIs and a
concrete key path — but it describes what the code is **equipped to do**, never
what it did. Real detonation exists only through the `vmware` backend, against
a VM you have isolated yourself (see below); `cape` remains an integration
point that refuses to run.

Projected events therefore carry **zero evidential weight** and map no ATT&CK
technique. That is arithmetic, not caution: a projection restates a static
finding that was already scored, so counting it scores the same fact twice.
During development that bug alone pushed `notepad.exe` from "benign" to
"suspicious".

The honest consequence: without a configured VM, against a packed or
obfuscated sample - where static analysis sees an unpacking stub and little
else - MalSight has no second opinion to offer, and every report says which
backend produced its timeline.

**Packing means negative findings prove nothing - unless it was unpacked.**
UPX is unpacked statically (above). Any other packer or crypter still leaves
static analysis looking at the stub: capabilities that were *not* found cannot
be ruled out, and the report says so every time. When UPX unpacking succeeded,
the report says which findings describe the payload instead.

**Live detonation runs only in a VM that proves it is isolated.** The `vmware`
backend drives VMware Workstation with `vmrun` and records the guest's Sysmon
log, keeping only the sample's own process tree; those events are *observed*
and carry evidential weight. Before every run it reads the VM's `.vmx` and
refuses if any adapter is NAT or bridged, shared folders or clipboard/drag-and-
drop are enabled, or the host has an adapter on the analysis network; it
requires a recorded approval per sample and reverts to the clean snapshot
before and after every run, including failed ones. `main.py vm-check` shows the
verdict for a VM; `main.py vm-harden --apply` makes the `.vmx` edits (with a
backup). Guest preparation: [`docs/VM_SETUP.md`](docs/VM_SETUP.md). The
backend needs MalSight running on the Windows host - Docker cannot reach the
hypervisor.

### Measured on clean software, with every native tool running

Docker image, all native tools, EMBER XGBoost model. The clean set is 22
Windows binaries chosen as the hard cases - LOLBins attackers abuse (certutil,
bitsadmin, mshta, schtasks, wscript, reg, vssadmin, bcdedit, rundll32) and
network/crypto/system DLLs - plus 13 signed and unsigned third-party programs
(Discord, Chrome, Epic Games, Rockstar, Firefox, Git, VLC, VMware, Npcap,
Dell, .NET, grep).

| Configuration | Clean files called malicious | Called suspicious | Malicious fixtures caught |
|---|---|---|---|
| Before calibration (first native run, 34 files finished) | 2 / 34 | 14 / 34 | 4 / 4 |
| Analysis only (reputation off) | **0 / 35** | 10 / 35 | 4 / 4 |
| Deployed (reputation + publisher trust on)\* | **0 / 35** | **0 / 35** | 4 / 4 |

\*The 10 files still suspicious were re-run with reputation on; reputation only
lowers scores, so the 25 already benign stay benign.

Read these honestly. Reputation lists were built on the same machine the clean
files came from, so the third row shows the mechanism working, not a
generalisable false-positive rate. The second row is the analysis on its own:
about a quarter of complex legitimate software still looks suspicious on
capabilities alone, because it genuinely has keylogger-, injector- and
downloader-shaped capabilities. The fixtures are inert synthetic samples, and
**no real malware has been run through this configuration yet** - that
measurement, on a set of real samples, is the outstanding piece.

### A worked example of why the tuning matters

Early in development the pipeline scored a stock Windows `notepad.exe` at
**78.6/100, "malicious"** — three YARA hits, twenty "domains", sixteen ATT&CK
techniques. Every one was a false positive with a specific cause:

- `WINSPOOL.DRV` and `Microsoft.Notepad` matched a domain regex → the TLD check
  became an allow-list, and CamelCase labels are rejected.
- `6.0.0.0` matched an IPv4 regex → version-shaped quads are filtered.
- A YARA rule fired on `ShellExecute` + `CreateProcess` → removed; those are in
  every GUI app.
- Anti-debug rules fired on `IsDebuggerPresent` → it is MSVC CRT boilerplate.
- 98 "stack strings" came from the `push imm32` opcode matching the letter `h`
  inside ordinary `.rdata` literals → the scan is restricted to executable
  sections, requires chained pushes, and discards anything that already exists
  as a plain literal.
- Import *categories* were scored as supporting evidence → programs were being
  scored for being programs. Categories are now context; only API *chains* and
  individually high-signal APIs carry weight.

Same binary now: **18.9/100, "benign"**. The fixtures land at 72–80.
`tests/test_pipeline.py` pins both ends so the regression cannot come back.

---

## Training on EMBER

[EMBER](https://github.com/elastic/ember) publishes ~1.1M labelled PE samples
as **pre-extracted features** — no binaries, so no malware handling, no
isolated machine, no legal exposure.

```bash
python tools_fetch.py ember2018                       # 1.7 GB, resumable
tar -xjf data/datasets/ember_dataset_2018_2.tar.bz2 -C data/datasets
MALSIGHT_ML_MODEL=xgboost python main.py train --dataset ember --data-path data/datasets/ember2018
```

With the default `MALSIGHT_ML_TRAINED_SCHEMA=auto`, a trained EMBER model is
used automatically (XGBoost first) and the synthetic bootstrap model is only
the fallback.

**Measured results** - trained on EMBER 2018's 600,000 labelled training
samples, evaluated on its **200,000-sample test set, which comes from a later
period** (a temporal holdout, not a random split - a random split would leak
future samples into training):

| Model | ROC AUC | Accuracy | Precision | Recall | Brier | Size |
|-------|---------|----------|-----------|--------|-------|------|
| XGBoost (default) | **0.981** | 0.924 | 0.900 | 0.954 | 0.056 | 4.9 MB |
| Random forest | 0.978 | 0.920 | 0.899 | 0.947 | 0.061 | 636 MB |

For context, EMBER's own LightGBM baseline, using all 2,381 EMBER features,
reaches ROC AUC around 0.999. MalSight uses only the 51 features it can also
compute itself at analysis time, which is the honest ceiling for a model that
must score samples MalSight extracts, not samples EMBER extracted. On genuine
Windows binaries the EMBER model scores clean files lower than the synthetic
model did (kernel32.dll 3.6, notepad.exe 13.6, calc.exe 10.8 with reputation
switched off).

### The feature-subset problem, and why it isn't zero-filled

Of the 89 features in the v1 schema, EMBER can supply **51** — structural,
header, import, export and string-derived. It cannot supply the other **38**,
because YARA matches, capa capabilities, Ghidra control-flow metrics, DIE
packer detections and corpus similarity all come from *running tools over the
binary*, and EMBER has no binaries.

Zero-filling them would be the easy mistake. A model trained that way sees
those columns as permanently zero, learns nothing from them, and is then handed
non-zero values at inference — out-of-distribution input on features it never
learned. Quietly wrong, and hard to notice.

So an EMBER-trained model is trained on an **explicit named subset**, records
which subset in its bundle, and the classifier projects the live 89-feature
vector onto exactly those columns at predict time. `tests/test_datasets.py`
pins the mapping, because a misalignment produces confident nonsense rather
than an error.

The cost is real and belongs in any write-up: an EMBER-trained model cannot see
YARA or capa evidence. Those signals still reach the verdict — they carry
weight in the Component 10 assessment and the Component 12 correlation — just
not through the classifier.

### Trying it without the download

```bash
python tests/make_ember_fixture.py data/ember_fixture --count 4000
python main.py train --dataset ember --data-path data/ember_fixture
```

That generates a small file in EMBER's exact JSON Lines schema so the adapter,
the mapping and the training path can be exercised in seconds. It is a **format
fixture, not a substitute for the dataset** — a model trained on it has learned
the generator, exactly as the bootstrap corpus does.

---

## Test fixtures

`python tests/make_fixtures.py` writes five synthetic PE files to `samples/`.
They are **inert**: structurally valid PEs whose entry point is a single `ret`,
with no payload and no logic. The malicious appearance is entirely in metadata
and marker strings — which is exactly what a static analyser reads.

| Fixture | Verdict | Score |
|---------|---------|-------|
| `benign_tool.exe` | benign | 6 |
| `packed_dropper.exe` | suspicious | 60 |
| `injector_sim.exe` | malicious | 72 |
| `ransomware_sim.exe` | malicious | 74 |
| `stealer_sim.exe` | malicious | 79 |
| *(real)* `notepad.exe` | benign | 19 |

---

## Configuration

Copy `.env.example` to `.env`. Everything is optional; defaults run standalone.

| Variable | Default | Notes |
|----------|---------|-------|
| `MALSIGHT_DATABASE_URL` | SQLite | `postgresql+psycopg://…` for Postgres |
| `MALSIGHT_DEFANG_METHOD` | `aes` | or `xor` |
| `MALSIGHT_DEFANG_AES_KEY` | auto | **Back this up** — losing it makes the vault unreadable |
| `MALSIGHT_ALLOW_EXTERNAL_TOOLS` | `1` | `0` = pure-fallback, no subprocesses at all |
| `MALSIGHT_DYNAMIC_BACKEND` | `projection` | never executes; `vmware` detonates in an isolated VM (see docs/VM_SETUP.md) |
| `MALSIGHT_ML_TRAINED_SCHEMA` | `auto` | prefers the EMBER-trained model when present; `v1` forces the bootstrap model |
| `MALSIGHT_AGENT_SUFFICIENCY` | `0.72` | When the agent stops collecting |
| `MALSIGHT_AI_BACKEND` | `local` | `anthropic` for Claude-written narrative |
| `MALSIGHT_AI_MODEL` | `claude-opus-5-5` | with `MALSIGHT_AI_EFFORT` (`high`) and `ANTHROPIC_API_KEY` |
| `MALSIGHT_REPUTATION_ENABLED` | `1` | `0` to evaluate the analysis without allowlists |
| `MALSIGHT_VT_API_KEY` | empty | your VirusTotal key; adds a **VirusTotal** tab that looks up only the SHA-256, on request, and compares the engines' votes with MalSight's evidence (never changes the verdict; every lookup is audited) |
| `MALSIGHT_CAPA_TIMEOUT` / `MALSIGHT_FLOSS_TIMEOUT` | `900` / `600` | seconds; large DLLs take minutes |
| `MALSIGHT_HTTP_PORT` | `8000` | host port for `docker compose` (e.g. `8010` when 8000 is taken) |

### Reputation (known-good allowlists)

Static capabilities cannot tell `certutil.exe` from a downloader - certutil
*does* download, encrypt and manipulate tokens, which is why attackers abuse
it. Products resolve that with reputation, not by ignoring capabilities.
MalSight checks every sample's SHA-256 against lists in `rules/reputation/`:

```bash
python main.py reputation-build          # verifies System32 signatures with Windows' own verifier
```

On this project's development host that produced 4,184 valid
Microsoft-signed entries in about 100 seconds. A match makes the verdict benign
(score capped at 15) while every capability stays in the report. Matching is
exact, so a patched or re-packed copy of a trusted file gets no benefit. You
can add NSRL-derived or vendor hash lists in the same TSV format.

**Re-run it after Windows updates.** Matching by hash means every update makes
part of the list stale: between 26 October and 20 November, 2,334 System32
files changed (including `notepad.exe`), and the updated notepad was no longer
recognised. Rebuilds merge with the existing list, so earlier verified
versions stay listed (6,518 entries now).

### AI narrative (Claude)

`MALSIGHT_AI_BACKEND=anthropic` with `ANTHROPIC_API_KEY` set makes Claude write
the analyst narrative, using the official `anthropic` SDK with structured
outputs (the reply must match the insight schema) and every claim required to
cite evidence keys; unknown keys are dropped. Malware analysis can trip the
model's cyber safety classifiers, so requests opt into the server-side refusal
fallback. Any failure falls back to the deterministic local narrative, and the
deterministic caveats are always kept alongside Claude's text.

Custom YARA rules: drop `.yar` files into `rules/yara/`. They are compiled
alongside the built-ins and the YARA-Forge rules when `yara-python` is
installed, and the compiled set is cached until a file changes. (The fallback matcher
understands MalSight's own declarations, not arbitrary YARA syntax, and says so
rather than skipping them silently.)

---

## Web interface

| Page | Path | Shows |
|---|---|---|
| Overview | `/` | Headline figures, recent investigations, severity mix, top ATT&CK techniques |
| Submit | `/submit` | Upload (single file or encrypted .zip) and what the pipeline will do |
| Investigations | `/samples`, `/run/{run_id}` | Every sample; the full case file for one run |
| Agent | `/agent` | Live work, each run's decision path, tool choices (baseline vs escalation), stop reasons |
| Intelligence | `/intel` | Indicators across samples, ATT&CK coverage matrix, similar samples, families |
| Monitor | `/monitor`, `/alert/{alert_id}` | Sensors, ransomware / FIM / baseline-tamper alerts with score breakdown, time to detect and files lost, the live event timeline, hand-offs to the agent |
| Audit | `/audit` | Uploads, re-analyses, labels, exports, dynamic-analysis approvals, sensor registrations and alerts |
| System | `/system` | Tools, native binaries, pipelines, sandbox backends, model card, configuration |

The search box in the top bar (press `/`) takes a sample id, an MD5/SHA-1/SHA-256,
a filename or an indicator. Defanged input such as `hxxp://evil[.]com` is accepted.

## API

Everything the UI does is available as JSON.

```
GET  /api/health              GET  /api/stats
GET  /api/samples             GET  /api/sample/{sample_id}
GET  /api/run/{run_id}        GET  /api/run/{run_id}/status
GET  /api/tools               GET  /api/schema
GET  /api/agent               GET  /api/audit
GET  /api/intel/indicators    GET  /api/intel/attack
POST /upload                  (Accept: application/json)
POST /model/retrain

GET  /api/monitor/summary     GET  /api/monitor/alerts
GET  /api/monitor/events      GET  /api/alert/{alert_id}
POST /api/monitor/register    POST /api/monitor/events      (sensor token)
POST /api/monitor/handoff     (sensor token)
```

Interactive docs at `/api/docs`.

---

## Project layout

```
malsight/
  config.py          settings, one source of truth
  core/              security (SC-1/SC-3), exec guard (SC-2), hashing, ids, logging
  ingest/            magic-byte identification, validation, sealing
  router/            pipeline selection
  agent/             orchestrator loop + thread-pool runner
  tools/             the static tools (incl. reputation, UPX unpacker, oletools, PDF, scripts), PE parser, API intel, YARA rules
  features/          v1 schema + vectoriser
  ml/                synthetic corpus, classifier, explainer
  assessment/        sufficiency and gap analysis
  dynamic/           projection (no execution) / VMware / CAPE backends
  intel/             ATT&CK catalogue, IOC extraction, correlation
  ai/                narrative synthesis
  reporting/         payload builder + JSON/HTML/PDF renderers
  web/               FastAPI app + Jinja templates
  specimen.py        the map of a sample's own bytes
  presentation.py    decision path and narrative shaping for web and reports
tests/               unit tests, fixture generators, clean-corpus sweep,
  static_corpus/     inert C test programs + the static acceptance test (docs/TESTING_STATIC.md)
  doc_corpus/ pdf_corpus/ script_corpus/   document and script test sets + their acceptance tests
```

---

## Requirements

Python 3.11+. Everything in `requirements.txt` is pure-Python or ships
prebuilt wheels. `py-tlsh` needs a C++ compiler, so it is installed only in the
Docker image; elsewhere MalSight's own TLSH port produces identical digests.
capa, FLOSS, Detect It Easy, UPX and Ghidra are native programs - see
*Installing the native tools* above.

## Third-party work

IBM Plex is used under the SIL Open Font License (`malsight/web/static/fonts`).
Test documents come from [oletools](https://github.com/decalage2/oletools) and
[pdf.js](https://github.com/mozilla/pdf.js), and community rules from
[YARA-Forge](https://github.com/YARAHQ/yara-forge); they are fetched when needed,
not stored here. The interface was reviewed with
[unslop](https://x.com/heydamir) by Damir Sokolovsky (CC BY 4.0).

---

MalSight is analysis assistance. It does not replace analyst judgement, and
every report says so.
