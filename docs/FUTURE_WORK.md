# Future work

> **Current list (27 December 2026).** The sections further down were written in October and are kept as
> design notes; unpacking (UPX), EMBER training, CI and real detonation have been built since.
>
> 1. User login and roles; one key per sensor.
> 2. Run every parser in a disposable container without a network.
> 3. A test set of several hundred clean programs, as a gate before each change to the verdict rules.
> 4. Use the official EMBER2024 model or train on the full dataset; an "uncertain" result between two thresholds.
> 5. Repeat the 43-sample VM test (the verdict now uses what the VM saw).
> 6. Simulated internet, user activity, longer runs, a live view and memory analysis (Volatility 3) in the VM.
> 7. Connect the Wazuh export to a running server.
> 8. Detect very slow encryption on a live folder; name the process that changed a file.
> 9. Database migrations and a persistent job queue.

Honest limitations of the current build, and the design for closing them.

---

## 1. Behavioural analysis

> **Update:** the `vmware` backend now performs real, observed detonation in an
> isolated VMware Workstation VM (`malsight/dynamic/vmware.py`,
> `docs/VM_SETUP.md`). What follows describes the default `projection`
> backend, which still never executes anything, and the CAPEv2 design, which
> remains future work (CAPE adds automated unpacking and config extraction
> that a plain Sysmon-observed VM does not).

### What exists by default

Component 11 ships a **projection** backend. It forecasts the telemetry that
the static findings imply and renders it in Sysmon / Procmon / FakeNet-NG /
Wireshark shapes. The forecast is grounded — a registry write appears only if
the static layer found both registry APIs *and* a concrete key path — but it
is a forecast.

**Nothing is executed. Ever.**

Projected events therefore carry **zero evidential weight** and map no ATT&CK
technique. They exist to give an analyst a readable timeline and to feed IOC
extraction. This is not conservatism; it is arithmetic. A projected event is
derived from a static finding that was already scored, so counting it again
scores the same fact twice. During development that bug alone moved a stock
Windows `notepad.exe` from *benign* to *suspicious*.

### What this costs

Against a packed, obfuscated, or loader-style sample, static analysis sees an
unpacking stub and little else. Those are exactly the samples where behaviour
is the only reliable signal. MalSight is a **static-first triage platform with
agentic orchestration** — a legitimate product category, and not a sandbox.

Any claim that MalSight performs dynamic analysis would be false.

### The design for closing it — CAPEv2

**CAPEv2, not Cuckoo.** Upstream Cuckoo has been unmaintained for years. CAPE
is actively developed, ships generic unpacking and family config extraction,
and exposes a compatible REST surface.

Infrastructure prerequisites, all mandatory:

- a dedicated analysis host, not a workstation
- a Windows guest with a clean snapshot to revert to
- a **non-routable** analysis network (INetSim or FakeNet-NG for simulated
  internet); no path to the production LAN
- institutional approval — many universities prohibit detonation outright,
  so settle this before writing code

API sequence (stubbed in `malsight/dynamic/sandbox.py::CapeBackend`):

```
POST {url}/tasks/create/file/      multipart, Authorization: Token <key>
GET  {url}/tasks/status/{id}/      poll until "reported"
GET  {url}/tasks/get/report/{id}/
       behavior.processes[].calls[]   API trace
       network.{dns,http,hosts,tcp}   network telemetry
       CAPE.payloads[]                unpacked payloads
       signatures[]                   CAPE's own detections
```

Integration work, in order:

1. Normalise `behavior` and `network` into `DynamicEvent` rows with
   `simulated=False`. Observed events *do* carry weight — restore the severity
   weighting in `orchestrator._behavioural_evidence`, which already branches on
   `simulated`.
2. **Re-submit `CAPE.payloads[]` through MalSight's own static pipeline.** This
   is the highest-value part and is easy to miss: the unpacked payload is the
   thing static analysis wanted all along. Link it to the parent sample via a
   new `parent_sample_pk` column.
3. Treat CAPE's `signatures[]` as a third-party opinion — record it as evidence
   with `source_tool="cape"`, never as ground truth.
4. Keep the human-approval gate. The plumbing is already in place
   (`DynamicRun.approved_by`, `ApprovalRequiredError`).

### If detonation is not possible

Say so plainly and move on. The architecture diagram's Component 11 should be
labelled **"Behavioural Projection"**, with real detonation shown as a
documented interface. An examiner who asks "did it actually execute anything?"
gets a clear answer either way, and an honest limitation costs far less than an
overclaim that collapses under one question.

---

## 2. Model training data

The bootstrap classifier learns from a synthetic archetype corpus. Its reported
accuracy describes how well it learned the generator, **not** real-world
detection performance.

EMBER integration is in progress — see `malsight/ml/datasets/ember.py`. Of the
89 features in the v1 schema, EMBER can supply the structural, import, export
and string-derived subset; the tool-derived features (YARA, capa, Ghidra, DIE,
similarity) have no EMBER equivalent, so a model trained on EMBER is trained on
an explicit **feature subset** and records which one.

Remaining work: download EMBER-2018/2024, train, and produce a real evaluation —
confusion matrix, ROC, and a false-positive rate measured against a clean
software baseline rather than against the generator.

---

## 3. Smaller gaps, in rough value order

| Gap | Note |
|---|---|
| **No unpacking** | Detection stops at "it's packed". Even `upx -d` would be a visible win; CAPE does generic unpacking. |
| **"Ghidra" fallback is an opcode scanner** | Real control-flow metrics need actual disassembly. No function-level capability attribution. |
| **No threat-intel enrichment** | No VirusTotal or MISP hash lookup. Industry baseline; VT's free tier is ~50 lines of work. |
| **In-process thread pool** | A process death mid-run leaves the run stuck in `running`. No retry, no idempotency. A real queue (Celery/RQ) would fix it. |
| **No schema migrations** | `create_all` only; a model change means dropping the database. Alembic. |
| **No authentication** | Deliberate — it is designed to sit behind an SSO proxy and reads `X-Forwarded-User`. Caps it at an analyst-workstation tool. |
| **Native tool paths under-exercised** | DIE, FLOSS, capa and Ghidra have only ever run on fallbacks in this environment. Install them and run the corpus before trusting those branches. |
| **No CI** | 92 tests that nothing runs automatically. |
