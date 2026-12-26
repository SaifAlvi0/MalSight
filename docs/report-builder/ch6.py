"""Chapter 6: Implementation. The machine-learning section is filled from the
result files that training/train_compare.py writes."""
import json
from pathlib import Path

D = str(__import__("pathlib").Path(__file__).resolve().parent / "diagrams")
IMG = __import__("os").environ.get("MALSIGHT_IMAGES", str(__import__("pathlib").Path(__file__).resolve().parents[1] / "images"))
SHOTS = str(__import__("pathlib").Path(__file__).resolve().parent / "shots")
RUNS = Path(__import__("os").environ.get("MALSIGHT_RUNS", r"E:\Malsight\data\ml_lab\runs"))
NAMES = {"logistic": "Logistic regression", "forest": "Random forest", "xgboost": "XGBoost",
         "lightgbm": "LightGBM", "neural": "Neural network (MLP)"}

AGENT_LOOP = """
procedure INVESTIGATE(sample, run)
    data     <- vault.unseal(sample)               # in memory only
    ident    <- identify(data)                     # magic bytes
    decision <- route(ident)                       # pipeline, tool plan
    if not decision.accepted:
        record(reject, decision.reason); return FAILED
    record(select_pipeline, plan, tools_left_out_with_reasons)
    COLLECT(decision.tool_plan, reason = "baseline tool of the pipeline")
    loop
        A <- ASSESS(evidence)                      # sufficiency, gaps
        if A.sufficient: stop_reason <- conclude; break
        if iteration + 1 >= MAX_ITERATIONS (8): stop_reason <- budget; break
        if A.needs_behaviour and pipeline = PE and dynamic approved:
            DETONATE(); continue                  # Section 6.1, GUEST_FIM
        (tools, considered) <- CHOOSE(A.gaps)      # cheapest first, max 3
        record(choose_tools, considered)           # gap, tool, decision, why
        if tools is empty: stop_reason <- no_further_tools; break
        iteration <- iteration + 1
        COLLECT(tools, reason = "chosen to close: <gap>")
    if pipeline = PE:
        p    <- model.predict(vectorise(evidence))
        shap <- explain(p)
    verdict   <- CORRELATE(evidence, p, rules)     # score, ATT&CK, IOCs
    narrative <- INVESTIGATOR(evidence, verdict)   # grounded in evidence
    store(verdict, narrative); return COMPLETED

procedure COLLECT(tools, reason)
    for each tool in tools not yet run:
        step   <- record(run_tool, status = running, why = reason)  # live
        result <- tool.run(context)                # never raises
        store(result.evidence, command, version, implementation)
        step.complete(findings = strongest five, duration)
"""

ASSESS = """
function ASSESS(evidence)
    separation <- |supporting_weight - contradictory_weight| / total_weight
    coverage   <- categories present / categories expected for the variant
    volume     <- min(1, items / MIN_ITEMS (12))
    sufficiency <- 0.45*separation + 0.30*coverage + 0.25*volume
    gaps <- missing categories, packed-without-unpacked-view,
            network-capability-without-destination, unverified signature,
            escalation tools not yet run (Ghidra, similarity)
    sufficient <- sufficiency >= 0.72 and no blocking gap and items >= 12
    shortfalls <- the conditions above that failed, in words
    return (sufficient, sufficiency, gaps, shortfalls)
"""

CORRELATE = """
function CORRELATE(evidence, model_probability, rules)
    signal  <- weighted evidence balance (supporting vs contradictory)
    blended <- (1 - w)*signal + w*model_probability
               # w = trust in the model: higher for a model validated
               #     on a later time period than its training data
    score   <- 0-100 threat score (blended signal, corroboration, IOCs)
    if blended >= 0.70 and score >= 55:       verdict <- malicious
    elif blended >= 0.42 or
         (score >= 40 and model does not veto): verdict <- suspicious
    elif sufficiency < 0.45:                  verdict <- unknown
    else:                                     verdict <- benign
    # corroboration rules may raise the verdict, never lower it,
    # and the rationale says what the score alone would have been:
    decisive combination present (DDE running cmd,
        reader-exploit JavaScript, ...)              -> malicious
    >= 2 intent techniques confirmed by independent
        tools, including a high-impact one          -> malicious
    one confirmed technique or self-evident finding
        on a benign or unknown verdict              -> suspicious
    contents never inspected (unknown password)     -> unknown
    category, family <- CLASSIFY(evidence, verdict, rules)
    return verdict, score, attack_mappings, indicators, category, family
"""

CLASSIFY = """
function CLASSIFY(evidence, verdict, rules)
    if verdict is benign: return no category, no family
    for each indicator in rules.indicators:      # 34, + 3 contradictions
        sources <- evidence items that show this indicator
        if sources: matched[indicator] <- best source factor
            # VM 1.0, YARA 0.9, capa 0.8, intel 0.7, strings 0.6
    for each rule in rules.categories:           # MS-CLS-001..020
        if every require group has a matched indicator:
            net <- sum(weight * factor) - contradictions
            band <- high if net >= 6 and layers >= 2
                    moderate if net >= 3, else low
    category <- highest band, then highest net score
    family <- family-specific signatures only (never capabilities)
        high if >= 2 rule authors agree and no rival ties
        Unknown if two families tie, or category disagrees
    if no rule fired and verdict is malicious: "unknown malware"
    return category, family, bands, matched rules, reasoning
"""

SEAL = """
function SEAL(sample_bytes, sample_id)
    nonce   <- random_bytes(12)
    payload <- AES-256-GCM.encrypt(key = DEFANG_AES_KEY, nonce,
                   plaintext = sample_bytes,
                   associated_data = "MSVIR\\x01")
    header  <- pack(magic "MSVIR\\x01", method AES, flags,
                    len(sample_bytes), sha256(sample_bytes), len(nonce))
    write header || nonce || payload to a temporary file
    os.replace(temp, vault / sample_id + ".bin.vir")   # atomic, 0600
    # the MZ magic never reaches the disk; tampering fails the GCM tag
    # or the embedded SHA-256 check when the sample is unsealed
"""


MONITOR_SCORE = """
function OBSERVE(event)                    # Mode B, one per file change
    window <- events of this sensor in the last 10 s
    s <- 0
    if a decoy file was touched:                       s <- s + 0.70
    if a file of a known type lost its header and
       (looks random or entropy rose >= 1.5 bits):     s <- s + 0.45
    if a command line matches vssadmin / wmic /
       bcdedit / wbadmin recovery deletion (T1490):    s <- s + 0.30
    if more than 20 files changed in the window:       s <- s + 0.20
    if many files got the same new extension:          s <- s + 0.15
    if the same note file appeared in many folders:    s <- s + 0.15
    if s >= 0.60 and no open incident:
        raise alert(score = s, techniques, first_event_time,
                    time_to_detect = now - first_event_time)
"""

BEHAVIOUR_SCORE = """
function ANALYSE(collector_events, sysmon_records, lab_scans)
    T <- join events to processes (ETW collector + Sysmon)
    F <- features over 5 s, 30 s and 120 s windows
    for each changed file: class <- A (in place) | B (move,
         encrypt, move back) | C (copy encrypted, delete original)
    fired <- [rule for rule in RDX-001..RDX-015 if rule.matches(F)]
    for each category c in {impact, content, decoy, recovery,
                            process, persistence}:
        S_c <- min(cap_c, sum of weights of fired rules in c)
    S <- sum of S_c (+10 if three or more categories > 0)
    score <- 100 * (1 - exp(-S / 41))
    if confidence < 0.6:   verdict <- Inconclusive
    elif score >= 75:      verdict <- Ransomware
    elif score >= 50:      verdict <- Suspicious
    else:                  verdict <- Benign
    return score, verdict, class, fired, breakdown
"""

LLM_LINK = """
function LINK(exchanges, process_events, file_events)
    for each (prompt, answer) recorded by the stand-in service:
        store sha256(prompt), sha256(answer) in the hash chain
        R <- the process that sent the request
        for each event e of R or its children within 30 s:
            if e.command_line or e.file_content contains answer:
                link(answer, e, strength = strong)
            else:
                link(answer, e, strength = inferred)
        if a strong link is a process start:
            add finding "AI answer executed" (high, T1059)
"""

SENSOR_LOOP = """
procedure SENSOR(roots, token, server)
    B <- baseline(roots)          # sha256, size, owner, entropy, real type
    plant decoys in each root; B.sign(HMAC-SHA-256, derive_key(token))
    register(server, token, B.digest, roots)  # server keeps the digest
    start watcher(roots)          # inotify / ReadDirectoryChangesW
    loop
        events <- changes from the watcher in the last batch
        every RESCAN_INTERVAL: events <- events + diff(B, scan(roots))
        pair deletions and creations into renames
        for each e in events: add sha256, entropy, real type, decoy flag
        if events: POST /api/monitor/events (token, batch <= 5,000)
        else every 30 s: POST empty batch      # heartbeat
        for each new program or script: POST /api/monitor/handoff
"""

GUEST_FIM = """
procedure DETONATE(sample)                  # Mode A, approved runs only
    require free_disk(vm_drive) >= 8 GB and vm_check() = safe
    revert(snapshot = clean-baseline); start VM
    seed lab: 55 office files + 3 decoys in Documents, Desktop, Pictures
    before <- scan(lab, startup, tasks, hosts)  # hash, entropy, header
    path <- guest Temp folder + submitted name   # else C:\\malsight
    start ETW collector; run sample at path for the observation time
    after  <- scan(lab, startup, tasks, hosts)
    changes <- pair_renames(diff(before, after))
    export Sysmon log; if missing: note "log not collected"
    replay changes + Sysmon command lines through RansomwareDetector
    behaviour <- ANALYSE(collector events, Sysmon records, scans)
    stop VM; if vmware-vmx still running: kill it; revert
    if run was executed (not projected):    # relay to the Monitor
        register sensor win10-sandbox (new baseline each run)
        ingest time-ordered changes with a fresh detector
    return evidence(changes, behaviour, time_to_detect, files_lost)
"""

ML_EMBER2024 = [
    ["Logistic regression", "0.9832", "0.9403", "77.8%", "0.90%", "23.3%"],
    ["Random forest", "0.9932", "0.9588", "88.0%", "0.78%", "34.2%"],
    ["XGBoost", "0.9968", "0.9730", "94.3%", "0.88%", "54.0%"],
    ["LightGBM", "0.9965", "0.9723", "92.9%", "0.71%", "41.1%"],
    ["Neural network (MLP)", "0.9904", "0.9549", "84.2%", "0.68%", "47.7%"],
    ["Tuned XGBoost (deployed)", "0.9970", "0.9739", "94.4%", "0.84%", "53.4%"],
]
ML_DOTNET = [["Logistic regression", "0.9880", "81.1%"], ["Random forest", "0.9944", "88.5%"],
             ["XGBoost", "0.9978", "96.0%"], ["LightGBM", "0.9976", "95.4%"],
             ["Neural network (MLP)", "0.9913", "86.8%"]]
ML_EMBER2018 = [
    ["Logistic regression", "0.8516", "0.7586", "0.7818", "28.0%", "0.99%"],
    ["Random forest", "0.9858", "0.9328", "0.9317", "81.8%", "0.84%"],
    ["XGBoost", "0.9860", "0.9362", "0.9359", "83.6%", "0.88%"],
    ["LightGBM", "0.9880", "0.9492", "0.9492", "85.4%", "0.92%"],
    ["Neural network (MLP)", "0.9769", "0.9186", "0.9199", "74.5%", "0.94%"],
]


def ch6_blocks():
    b = [
        ("cover", 6, "Implementation"),
        ("h1", "Chapter 6: Implementation"),
        ("p", "This chapter describes how MalSight was implemented: its control flow, the libraries and services "
              "it uses, the deployment environment, the tools and techniques applied, the secure coding practices "
              "followed, version control, and the final system as the analyst sees it."),
        ("p", "MalSight is mostly the project's own code. Counted from Git at commit fcbf26d (20 December 2026), "
              "it has 37,211 lines of Python written for the project, not counting 1,116 lines vendored from the "
              "EMBER2024 extractor (thrember, Apache 2.0). There are also 8,783 lines of tests, 896 lines of C# (390 for the "
              "guest event collector and 506 for eight test programs, counted with wc -l), and 22 rule files (15 ransomware rules, one "
              "thresholds file, three Sigma rules and three classification files). Table 6.1 shows how the Python code is divided. External "
              "tools such as capa, FLOSS, Ghidra and YARA are evidence sources: each has an internal fallback "
              "parser, so an analysis still runs when a tool is missing, and their results are weighted and "
              "cross-checked by MalSight's own assessment and correlation."),
        ("table", "Lines of Python written for MalSight, by part", ["Part", "Lines", "What it decides"], [
            ["Static analysis parsers and rules", "9,169", "Fallback parsers, rule sets, evidence from each "
             "source"],
            ["AI-malware lab", "4,285", "Stand-in AI service, hash-chained log, answer-to-action links"],
            ["Dynamic analysis and VM control", "3,114", "Detonation, isolation and safety checks, in-VM FIM"],
            ["ML", "2,520", "Features, trained models, SHAP"],
            ["Monitoring", "2,575", "FIM, signed baseline, decoys, ransomware score, alerts, hand-off"],
            ["Core security", "2,132", "Vault (SC-1), execution guard (SC-2), path containment (SC-3)"],
            ["Correlation and intelligence", "2,798", "Verdict, threat score, ATT&CK, category and family, Sigma matcher"],
            ["Agent", "1,203", "Which evidence source to run next, and when to stop"],
            ["Behaviour engine", "999", "Features over time windows, 15 rules, risk score"],
            ["Assessment", "450", "Sufficiency score and named gaps"],
        ], [2.2, 0.8, 3.5]),
        ("p", "The remaining lines are the web console, database, intake, reporting and command line. The "
              "decisions in the right-hand column are MalSight's own: the agent chooses the next evidence source "
              "from the open gaps and stops on its sufficiency score, the correlation engine can overrule the ML "
              "model when the evidence points the other way, and the ransomware engine requires header loss "
              "together with an entropy rise."),

        ("h2", "6.1 Important Flow Control"),
        ("p", "The centre of MalSight is the orchestrator agent's loop. It runs the pipeline's baseline tools, "
              "then repeatedly assesses the evidence and runs only the tools that can close a named gap. Each "
              "decision is written to the database before the tool runs, which is what makes the live trace "
              "possible. The pseudocode below also covers the evidence assessment, the verdict, the vault, and "
              "the detection engines: the sensor loop, the ransomware score, the detonation with its file scans "
              "before and after, the behaviour engine and the linking of AI answers to actions."),
        ("code", "Pseudocode of the orchestrator agent (malsight/agent/orchestrator.py)", AGENT_LOOP),
        ("code", "Pseudocode of the evidence assessment (malsight/assessment/evaluator.py)", ASSESS),
        ("code", "Pseudocode of correlation into a verdict (malsight/intel/correlation.py)", CORRELATE),
        ("code", "Pseudocode of the monitoring sensor (malsight/monitor/sensor.py)", SENSOR_LOOP),
        ("code", "Pseudocode of the ransomware score in monitoring mode (malsight/monitor/ransomware.py)",
         MONITOR_SCORE),
        ("code", "Pseudocode of a detonation with the in-VM FIM scan (malsight/dynamic/vmware.py, "
                 "guest_fim.py)", GUEST_FIM),
        ("code", "Pseudocode of the behaviour engine (malsight/behaviour/engine.py)", BEHAVIOUR_SCORE),
        ("code", "Pseudocode of linking AI answers to actions (malsight/llm_engine/llmlab/timeline)", LLM_LINK),
        ("code", "Pseudocode of sample storage in the vault (security control SC-1)", SEAL),

        ("h2", "6.2 Components, Libraries, Web Services and Stubs"),
        ("p", "MalSight is written in Python 3.12. This section lists the libraries and native tools it uses, "
              "grouped as in the template: core libraries, system and analysis libraries, visualisation and "
              "explanation, and external services. Versions are the ones pinned in the repository."),
        ("h3", "6.2.1 Core Libraries"),
        ("table", "Core libraries", ["Library", "Version", "Purpose in MalSight"], [
            ["Python", "3.12", "Implementation language"],
            ["FastAPI / Uvicorn / Jinja2", "0.115.6 / 0.34.0 / 3.1.5", "Web application, JSON API, templates"],
            ["SQLAlchemy / psycopg", "2.0.36 / 3.2.3", "Database access for PostgreSQL 16 and SQLite"],
            ["cryptography / pyzipper", "44.0.0 / 0.4.0", "AES-256-GCM vault; encrypted sample archives in memory"],
            ["scikit-learn / XGBoost", "1.6.0 / 3.4.1", "Classification with the trained models"],
            ["thrember (vendored)", "0.1.0", "EMBER2024 feature vectors at analysis time"],
            ["PyYAML", "6.0.4", "Ransomware rules, thresholds and Sigma rules"],
        ], [2.2, 1.6, 2.7]),
        ("p", "The web application offers the pages and the JSON API in Table 6.3. The sensor API is the only "
              "part meant to be called by another machine."),
        ("table", "Web pages and JSON API", ["Method and path", "Purpose"], [
            ["GET /, /submit, /dynamic, /samples, /reports, /detections, /rules, /model, /intel, /search, /audit, "
             "/system", "Console pages"],
            ["GET /intel/export/{csv, json, stix, navigator}", "Indicators as CSV, JSON or STIX 2.1; ATT&CK "
             "Navigator layer"],
            ["POST /upload", "Submit a file or encrypted zip"],
            ["GET /run/{run_id}, /run/{run_id}/trace, /run/{run_id}/ai-case", "Investigation page, live trace, AI "
             "case"],
            ["POST /run/{run_id}/reanalyze, /report, /dynamic", "Re-analyse, export, approve a live run"],
            ["POST /sample/{sample_id}/label, /model/retrain", "Analyst labels and retraining"],
            ["GET /monitor, /alert/{alert_id}; POST /alert/{alert_id}/status", "Monitoring console and alert "
             "handling"],
            ["POST /api/monitor/register, /api/monitor/events, /api/monitor/handoff", "Sensor API (token in "
             "X-MalSight-Sensor-Token)"],
            ["GET /api/health, /api/stats, /api/tools, /api/schema", "Status and metadata"],
            ["GET /api/samples, /api/sample/{id}, /api/run/{id}, /api/run/{id}/status", "Results as JSON"],
            ["GET /api/monitor/summary, /api/monitor/alerts, /api/monitor/events, /api/alert/{id}", "Monitoring "
             "data as JSON"],
        ], [3.4, 3.1]),
        ("h3", "6.2.2 System and Network Libraries"),
        ("table", "System, analysis and network libraries and native tools", ["Library / tool", "Version",
                                                                             "Purpose in MalSight"], [
            ["LIEF / pefile", "0.16.2 / 2024.8.26", "PE parsing"],
            ["yara-python", "4.5.1", "31 built-in rules, 4 AI-hint rules and 5,134 YARA-Forge rules"],
            ["capa / FLOSS / Detect It Easy", "9.4.0 / 3.1.1 / 3.21", "Capabilities, string recovery, packer "
             "identification"],
            ["Ghidra (with JDK 21) / UPX", "12.1.4 / 5.0.2", "Headless disassembly; static unpacking"],
            ["oletools / msoffcrypto-tool / pypdf", "0.60.2 / 6.1.0 / 6.21.4", "Office macros and PDF objects"],
            ["python-evtx", "0.8.1", "Sysmon logs exported from the VM"],
            ["watchdog / httpx", "6.0.0 / 0.28.1", "Sensor file watching and its HTTP client"],
            ["C# (.NET Framework 4)", "-", "ETW file collector and test programs inside the VM"],
            ["VMware Workstation / Sysmon", "17.6.4 / 15.3", "Analysis VM and its event log"],
        ], [2.2, 1.6, 2.7]),
        ("h3", "6.2.3 Visualization and Explainability"),
        ("table", "Visualisation and explanation libraries", ["Library", "Version", "Purpose in MalSight"], [
            ["SHAP", "0.53.0", "TreeSHAP values: the five features that moved each prediction most"],
            ["ReportLab / Markdown", "4.2.5 / 3.7", "PDF and HTML reports"],
            ["Jinja2 templates and CSS", "3.1.5", "Investigation page, specimen map, ATT&CK grid, live trace, "
             "light and dark themes"],
            ["PlantUML / Graphviz / draw.io", "1.2026.10 / 2.43 / -", "Design diagrams in this report, each "
             "also saved as an editable draw.io file"],
        ], [2.2, 1.6, 2.7]),
        ("p", "Every verdict on the investigation page names the evidence behind it, the tool and the "
              "implementation that produced it (native tool, library or internal fallback), and the SHAP "
              "features of the model score. The behaviour engine shows its score as a breakdown that adds up "
              "exactly to the total, with the rules and events behind each part."),
        ("h3", "6.2.4 External Services and Managed Infrastructure"),
        ("p", "An analysis needs no external web service and runs offline: no sample, hash or evidence leaves the "
              "workstation. The narrative of each investigation is written by MalSight's own rule-based "
              "investigator from the stored evidence, and this local engine was used in every test reported "
              "here. AI-enabled samples are answered by a stand-in AI service inside the VM, not by a real one. "
              "Three outside services were used during development only: the Hugging Face Hub, which provided "
              "the EMBER2024 dataset for training, GitHub, which hosts the repository, and GitHub Actions, which "
              "runs the test suite on every push. Native tools are downloaded once by tools_fetch.py and checked "
              "against SHA-256 values before use."),

        ("h2", "6.3 Deployment Environment"),
        ("table", "Development and deployment environment", ["Item", "Specification"], [
            ["Workstation", "Ubuntu 26.04 LTS and Windows 11 (dual boot), Intel Core i7-10850H (6 cores, 12 "
             "threads), 32 GB RAM, NVIDIA Quadro T1000 (not needed by the application)"],
            ["Containers", "Docker Engine: malsight:1.0 (application and native tools, user 10001, no "
             "capabilities) and postgres:16-alpine"],
            ["Network exposure", "127.0.0.1:8000 (Docker); 127.0.0.1:8001 for the host run that controls the VM"],
            ["Storage", "Named volume malsight-data for the vault, reports and models; model files are not in Git"],
            ["Dynamic analysis", "VMware Workstation 17.6.4 on Ubuntu; Windows 10 VM with no network adapter, "
             "Sysmon 15.3 (SwiftOnSecurity configuration), PowerShell script-block logging, MalSight's ETW "
             "collector, snapshot clean-baseline; isolation checked with vm-check; approval needed for each "
             "sample; .exe, .dll and .cpl files are run from the guest user's Temp folder under their "
             "submitted names, scripts are analysed statically only; detonation "
             "refused below 8 GB free disk; the VM is powered off after every run and its process checked"],
            ["Host run for VM analysis", "Docker cannot reach VMware, so for live runs the server is started on "
             "the host (python main.py serve, port 8001) with the trained models in the local data folder"],
            ["Monitoring", "Sensor started with main.py sensor on watched folders, sending events to the server "
             "with a token"],
            ["Training", "Separate Python 3.12 environment with thrember, LightGBM 4.7.0, XGBoost 3.4.1 and "
             "scikit-learn 1.6.0"],
            ["Start-up", "python3 tools_fetch.py, then docker compose up -d, then http://localhost:8000"],
        ], [1.5, 5.0]),

        ("h3", "6.3.1 Starting the Sample in the VM"),
        ("p", "A review of the 43 real samples run in the VM showed that about half of them exited within nine "
              "seconds, and that for two of them the static analysis had found more than the VM saw: Umbral "
              "Stealer (d2dc0b57) contains Defender tampering, checks for VMware, VirtualBox, QEMU and Xen, hidden "
              "PowerShell and code that sends data to a server, but in the VM it kept running with no network, "
              "registry or persistence activity; db28d5d2 contains Run-key persistence but exited 0.02 s after it "
              "started. MalSight used to start every sample as C:\\malsight\\<sample id>.exe, an unusual folder "
              "and an obviously renamed file. It now asks the guest for the user's Temp folder and starts the "
              "sample there under its submitted name, as a user would open it from a download; any failure falls "
              "back to the old location, and a setting turns the change off."),
        ("p", "Both samples were run again after the change, once each. db28d5d2 still exited at once (0.05 s), "
              "so its start location was not the reason. Umbral Stealer wrote 7 registry values under "
              "HKLM\\SOFTWARE\\Microsoft\\Tracing\\RASAPI32, which Windows records when a program loads its "
              "network library, where it had written none before. Neither verdict changed. With one run per "
              "sample this does not prove that the new location caused the difference. The likely reasons the "
              "VM sees little are that it has no network and that it can be recognised as VMware; a simulated "
              "internet and a less recognisable VM are future work. Until then the verdict rests on the static "
              "evidence, which flagged both samples."),
        ("h3", "6.3.2 Classification Engine: Malware Category and Family"),
        ("p", "Before this engine, the family label was guessed from eight capability profiles, and it was "
              "often wrong: Akira ransomware was labelled a process injector, and Umbral Stealer and StormKitty "
              "remote access trojans, with no confidence and no list of the rules behind the label. The "
              "classification engine (malsight/intel/classifier.py, rules in rules/classification/) now decides "
              "three things in order and with separate evidence: the verdict, which correlation decides and the "
              "engine never changes; the category; and the family, for which only family-specific evidence "
              "counts. The pseudocode below shows the procedure. A failure inside the engine is logged and the run completes "
              "unclassified, so a label can never fail an investigation."),
        ("code", "Pseudocode of the classification engine (malsight/intel/classifier.py)", CLASSIFY),
        ("table", "Confidence bands of the classification engine", ["Band", "Condition", "Meaning"], [
            ["High", "Net score >= 6.0 and >= 2 evidence layers", "Two independent kinds of evidence, e.g. a "
             "family signature (3.6) and a capa capability (2.4); one tool alone cannot reach it"],
            ["Moderate", "Net score >= 3.0", "One strong, specific indicator: a family signature (4 x 0.9) or "
             "observed ransomware behaviour (5.0)"],
            ["Low", "Required groups met, net score > 0", "One generic indicator, e.g. keylogging seen only in "
             "strings (2.5 x 0.6)"],
            ["Insufficient", "Required groups not met", "No category is claimed"],
        ], [1.0, 2.3, 3.2]),
        ("p", "These thresholds are design choices derived from the cases in the table and checked on the tests "
              "and the stored runs; they were not fitted to a labelled dataset, because none large enough is "
              "available to the project. The same work corrected two rules found while reviewing the Akira "
              "sample: a community YARA rule written for a ransomware family now adds T1486 (data encrypted for "
              "impact) by attribution, and shadow-copy deletion through PowerShell and WMI (Win32_ShadowCopy with "
              "Remove-WmiObject) now maps to T1490. Akira is now labelled \"Akira (Ransomware)\". Stored runs "
              "are classified again from their saved evidence with python main.py reclassify, which runs no tool "
              "and opens no sample."),
        ("table", "Classification of the stored runs (20 Dec 2026, training/eval_classification.py)",
         ["Measure", "Result"], [
            ["Samples", "59: 55 real malware (53 judged a threat) and 4 benign controls"],
            ["Specific category", "39 of 53 threats: ransomware 22, RAT 7, trojan 4, loader 3, information "
             "stealer 2, backdoor 1"],
            ["No specific category", "14 of 53: 1 \"unknown malware\", 13 suspicious files left unclassified"],
            ["Family named", "26 of 53 threats (5 high, 21 moderate confidence); 27 without a family"],
            ["Benign controls", "0 of 4 given a category or a family, including the two benign test programs "
             "that the ML model rates suspicious"],
            ["Independent labels", "2 samples (Akira, Umbral Stealer): category 2 of 2 and family 2 of 2 "
             "correct. Two samples are not a measure of accuracy"],
            ["Agreement with family signatures", "26 of 26. This is circular, because the signature is the "
             "input; it shows that the policy works as designed, not that it is accurate"],
        ], [1.8, 4.7]),
        ("p", "The engine has clear limits. Family names depend on the coverage of community YARA rules, so a "
              "repacked or new family gets a category and an Unknown family. Static capabilities are "
              "possibilities, not observed actions, and the report labels the layer of each indicator. Without "
              "a network in the VM, botnet, worm and banking categories can only be reached from strings and "
              "capabilities. The same review found that a program the sample starts through WMI, the Task "
              "Scheduler or a service was not linked back to it, because Windows is then its parent. It is now "
              "linked on specific evidence only: it runs a file the sample wrote, a command of the sample named "
              "it, or WMI started a command that destroys backups. Replaying the 131 recorded VM runs added no "
              "link: the rule raises no false links, but no recorded sample used these routes either."),
        ("h2", "6.4 Tools and Techniques"),
        ("table", "Development tools", ["Tool", "Use"], [
            ["Visual Studio Code, Claude Code", "Editing, refactoring and code review"],
            ["Git, GitHub, GitHub Actions", "Version control and continuous integration (tests on every push)"],
            ["pytest", "712 tests in 46 files. Development machine (27 Dec 2026): 706 passed, 6 skipped, because they need "
             "real Windows System32 files"],
            ["Docker, Docker Compose", "Reproducible deployment with all native tools"],
            ["PlantUML, Graphviz, draw.io", "UML, architecture and data-flow diagrams from text sources; "
             "render_diagrams.py and svg2drawio.py turn each source into the report figure and an editable "
             "draw.io file"],
            ["MinGW and the .NET compiler in the VM", "Inert C test programs and harmless C# test programs"],
            ["VMware Workstation, Sysmon", "Isolated analysis VM"],
        ], [2.2, 4.3]),
        ("p", "The implementation uses a plug-in design for tools (one StaticTool interface, a registry and a plan "
              "per pipeline), graceful fallback (each tool has an internal parser and records which "
              "implementation ran), evidence with an explicit direction (supporting, contradictory or neutral), "
              "confirmation by independent tools before severity is raised, rules and thresholds kept in YAML "
              "files, and test corpora built from source so that every expected result is known in advance."),
    ]
    b += [
        ("h2", "6.5 Best Practices"),
        ("p", "Every input is treated as hostile. Files are identified by their content, archive members are "
              "reduced to base names, sizes and member counts are capped, and each parser has a time limit. Native "
              "tools run without a shell, from an allow-list and with checked arguments (OWASP A03). All database "
              "access goes through SQLAlchemy, and templates escape their output; indicators are also defanged "
              "before they are shown."),
        ("p", "The container runs as user 10001 without Linux capabilities, and its port is bound to 127.0.0.1. "
              "Keys and the sensor token come from environment variables. Child processes get a cleaned "
              "environment, the logs redact secrets, and .env is excluded from Git. Python packages are pinned, "
              "and native tools are checked against SHA-256 values before use."),
        ("p", "A failing tool does not stop an investigation. The tool never raises an error into the agent; "
              "the failure is recorded instead. Missing telemetry gives unknown or Inconclusive, never benign. The "
              "FIM baseline is HMAC-signed, the sensor token is compared in constant time, and AI prompts and "
              "answers are kept in a hash-chained log. Each security control, rule set and engine has its own "
              "tests, and tests with hostile input check that pathological files cannot stall the analysis."),

        ("h2", "6.6 Version Control"),
        ("p", "The project is managed with Git and hosted on GitHub (github.com/SaifAlvi0/MalSight), with 59 "
              "commits on the main branch at commit fcbf26d (20 December 2026). The repository holds the application, tests, test-corpus build "
              "scripts, training scripts, rules, documentation and this report's generator. Samples, datasets, "
              "models, the database and secrets are excluded by .gitignore."),
        ("bullets", [
            "Each increment was committed with a message that explains what changed and why.",
            "GitHub Actions runs the full test suite on Ubuntu 24.04 with Python 3.12 on every push.",
            "The Docker image is built from the repository and from tool downloads pinned by SHA-256, so a build "
            "can be repeated.",
        ]),
        ("h2", "6.7 Final System"),
        ("p", "This section shows the main screens of the finished system. The console runs in the browser at "
              "http://localhost:8000 and has a light and a dark theme."),
        ("h3", "6.7.1 Overview Dashboard"),
        ("p", "The overview page lists recent investigations with their verdicts and the counts of samples, "
              "verdicts and techniques seen."),
        ("figure", str(Path(IMG) / "overview.png"), "Overview dashboard", 6.3),
        ("h3", "6.7.2 Investigation Page"),
        ("p", "The investigation page gives the verdict, the threat score, the finding that decided the verdict "
              "and a specimen map of the file. Tabs hold the evidence, ATT&CK techniques, indicators, the model "
              "score with its SHAP features, dynamic analysis, the AI case and the live trace. While a run is in "
              "progress, a panel headed Analysing the sample lists each step in plain words: what is being "
              "checked, why, and what was found. The exact commands are folded under Technical details. When "
              "the run finishes, the narrative opens with the executive summary, and the other sections and "
              "evidence lists open on a click, with an Open all / Close all button."),
        ("figure", str(Path(IMG) / "case.png"), "Investigation page: verdict, deciding finding and specimen map",
         6.3),
        ("h3", "6.7.3 Agent Trace and Decision Path"),
        ("p", "The trace tab shows each step of the agent as it happens: the tool chosen, why it was chosen, the "
              "exact command and what it found. The decision path summarises the stages and the time spent in "
              "each."),
    ]
    for name, caption in (("decision_path.png", "Decision path of the agent for a real trojan: stages, tools "
                                                 "and time spent"),
                          ("trace.png", "Agent trace: the tool chosen, why, the exact command and its findings")):
        if (Path(SHOTS) / name).is_file():
            b.append(("figure", str(Path(SHOTS) / name), caption, 6.0))
    b += [
        ("h3", "6.7.4 ATT&CK Coverage"),
        ("p", "The Intelligence page collects what all analyses add up to. Its ATT&CK view places every "
              "technique supported by weighted evidence in kill-chain order, with the number of samples that "
              "showed it."),
        ("figure", str(Path(IMG) / "attack.png"), "ATT&CK coverage across all analysed samples", 6.3),
        ("h3", "6.7.5 Detections and Monitoring Pages"),
        ("p", "The Detections page lists every VM run in which one of MalSight's engines raised something, with "
              "the findings, rules, ATT&CK techniques, time to detect and files lost, and links to the "
              "investigation. The Rules page shows the rules behind them and how often each one fired. With "
              "MALSIGHT_WAZUH_EXPORT set, verdicts and detections are also written as JSON lines, with a rule file "
              "that ranks them, for a Wazuh agent to read. This export is tested against the rule file but has not "
              "yet been connected to a running Wazuh server."),
        ("p", "The Monitor page (/monitor) serves the folder sensors. It shows the sensors, the open alerts and a timeline of file events. Figure 6.16 "
              "and Figure 6.17 were taken on 20 December 2026 during a run of the project's harmless ransomware "
              "simulator against a 120-file lab folder watched by the sensor. The alert came 0.36 s after the "
              "first suspicious change, with one file encrypted before it. The alert page explains which signals "
              "fired and with what weight, maps the incident to ATT&CK, and links the two files that the sensor "
              "handed to the agent, each with its own investigation. Each live sensor sends a heartbeat every 30 "
              "seconds and is shown as online or offline. The analysis VM is listed as the sensor win10-sandbox "
              "with the status vm relay, because its changes arrive after each run. Times on both pages are shown "
              "in local time."),
    ]
    for name, caption in (("monitor.png", "Monitor page during a simulated ransomware run"),
                          ("alert.png", "Alert page: signals, ATT&CK techniques and files handed to the agent")):
        if (Path(SHOTS) / name).is_file():
            b.append(("figure", str(Path(SHOTS) / name), caption, 6.3))
    b += [
    ]
    return b
