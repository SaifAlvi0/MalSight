# MalSight: notes for Claude Code

MalSight is a final-year project (BS Cyber Security): an agentic malware-analysis
platform. FastAPI web app, an orchestrator agent that picks static tools round by
round until the evidence is sufficient, ML classification (EMBER features, SHAP),
optional dynamic analysis in an isolated VMware VM (Sysmon events), and reports.
FYP-II defence: 15 December 2026.

## Layout
- `malsight/agent/orchestrator.py`: the agent loop (sufficiency score, tool choice, live trace)
- `malsight/tools/`: the 13 static tools (capa, FLOSS, DIE, LIEF, pefile, YARA, Ghidra, UPX, oletools, PDF, script, reputation, similarity)
- `malsight/intel/`: correlation, verdict, ATT&CK, VirusTotal comparison (hash only, never changes the verdict)
- `malsight/dynamic/`: `vmware.py` (vmrun + Sysmon), `sandbox.py` (backends)
- `malsight/web/`: FastAPI app and templates
- `training/`: EMBER 2018 / EMBER2024 download, prepare and train scripts; `docs/TRAINING_ML.md` is the guide
- `docs/report-builder/`: builds the FYP-II Word chapters

## Commands
- Run (Docker): `python3 tools_fetch.py` once, then `docker compose up -d --build`; open http://localhost:8000
- Tests: `python -m pytest -q` (after `python tests/make_fixtures.py`)
- Static acceptance: `docker exec malsight python tests/static_corpus/evaluate.py /data/inbox/static-testset.zip`

## Rules (agreed with the students; keep them)
- The students download and train the ML models themselves. Give them commands; do not run dataset downloads or training unless asked.
- Never download, unpack or run live malware on the host. Samples arrive as encrypted zips (password `infected`) and are analysed in memory or in Docker.
- Detonation only in the isolated analysis VM, with recorded approval per sample: no shared folders, clipboard or drag-and-drop; revert the snapshot after each run.
- Never ask for, type or print passwords, API keys or tokens. Secrets live in `.env`, which the user fills in and which is never committed.
- `data/` is git-ignored (vault, models, datasets, database). Commit or push only when asked.
- Do not weaken host security settings.

## Current state (December 2026)
- Static pipeline, agent trace, VirusTotal tab, reports: done and tested (pytest green; acceptance 124/124).
- EMBER 2018 models trained; the deployed model is `malsight_xgboost_v1-ember` (51 features).
- EMBER2024: the students are re-downloading and training on Ubuntu (Win32 + Win64 + .NET + challenge) following `docs/TRAINING_ML.md`.
- Planned next, pending the supervisor's approval of the scope: our own detection engines for
  file integrity monitoring (signed baseline, watcher, decoy files), behaviour-based ransomware
  detection (rate, entropy jump plus header loss, extension changes, ransom notes, T1490 commands)
  and fileless malware (PowerShell 4104, LOLBin command lines, WMI 19-21, registry payloads,
  `.vmem` + Volatility 3), feeding a SIEM-style alerts and timeline console with Sigma rules.
  Test with harmless simulators in the VM, not live ransomware.
