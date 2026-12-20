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
    return verdict, score, attack_mappings, indicators, family_class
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
    start ETW collector; run sample for the observation time
    after  <- scan(lab, startup, tasks, hosts)
    changes <- pair_renames(diff(before, after))
    export Sysmon log; if missing: note "log not collected"
    replay changes + Sysmon command lines through RansomwareDetector
    behaviour <- ANALYSE(collector events, Sysmon records, scans)
    stop VM; if vmware-vmx still running: kill it; revert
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


def ml_blocks():
    b = [
        ("h3", "6.4.2 Machine-Learning Training and Results"),
        ("p", "Two datasets were used. EMBER 2018 [1] provides labelled PE files as feature records; MalSight "
              "computes from them the 51 features of its own schema. EMBER2024 [2] provides 3.2 million files "
              "collected between September 2023 and December 2024, with 52 weekly files for training, 12 later "
              "weekly files for testing and a challenge set of malware that antivirus engines first missed. Its "
              "feature version 3 has 2,568 features, and MalSight computes the same vector at analysis time with "
              "a copy of the dataset's own extractor (thrember, Apache 2.0)."),
        ("p", "The training scripts are in the training/ folder. The final runs were made on Ubuntu 26.04 (Intel "
              "Core i7-10850H, 12 threads, 32 GB RAM) in a separate Python 3.12 environment with scikit-learn "
              "1.6.0, XGBoost 3.4.1 and LightGBM 4.7.0, the same versions as the application. The method follows "
              "[13] and [14]:"),
        ("numbers", [
            "Prepare. download_ember2024.py fetches the feature files and prepare_ember2024.py converts them to "
            "vectors, keeping an even share of each week. The tables hold about 400,000 training rows and up to "
            "150,000 test rows.",
            "Split by time. The newest training weeks (at least 10% of rows) are the validation set, models learn "
            "only from older weeks, and the later 12 weeks are the test set, used once.",
            "Train five models: logistic regression and a neural network (with a signed logarithm and scaling, "
            "learning from 100,000 rows on the wide tables), Random Forest, XGBoost and LightGBM (with early "
            "stopping on the validation weeks).",
            "Fix the threshold on validation data so that at most 1% of benign validation files are flagged, then "
            "score the test weeks.",
            "Report ROC AUC, accuracy, the malware caught at that threshold and the false-alarm rate actually seen "
            "on the test weeks, and the share of the challenge set caught.",
        ]),
        ("table", "EMBER2024, Win32 + Win64 + .NET (352,464 rows learned, 150,356 test rows)", [
            "Model", "ROC AUC", "Accuracy", "Caught at 1% FPR", "Actual FPR", "Challenge set caught"],
         ML_EMBER2024, [1.8, 0.8, 0.8, 1.0, 0.9, 1.2]),
        ("table", "EMBER2024, .NET only (353,660 rows learned, 120,000 test rows)", [
            "Model", "ROC AUC", "Caught at 1% FPR"], ML_DOTNET, [2.6, 1.6, 2.0]),
        ("table", "EMBER 2018 baseline with MalSight's 51 features (200,000 test rows)", [
            "Model", "ROC AUC", "Accuracy", "F1", "Caught at 1% FPR", "Actual FPR"],
         ML_EMBER2018, [1.8, 0.8, 0.8, 0.8, 1.2, 1.0]),
        ("p", "Gradient-boosted trees are best on every dataset, as in the literature [1], [10], [11], and the "
              "linear model is clearly weakest. On the combined Windows table XGBoost catches 94.3% of the later "
              "malware while 0.88% of benign test files are flagged, so the threshold chosen on validation data "
              "held on the later weeks. The richer EMBER2024 features raise the share caught at 1% false alarms "
              "from 83.6% (EMBER 2018, 51 features) to 94.3%."),
        ("p", "Tuning. training/tune_xgboost.py compared four further XGBoost settings on the validation weeks "
              "only. The comparison model caught 0.9399 at 1% false alarms on validation; depth 10 with learning "
              "rate 0.05 reached 0.9410, depth 12 0.9360, 512 leaves 0.9370, and depth 8 with rate 0.05 and half "
              "the columns per tree 0.9415. That setting (2,967 trees, 55.6 minutes of training) was tested once: "
              "ROC AUC 0.9970, 94.4% caught with 0.84% actual false alarms, and 53.4% of the challenge set. The "
              "gain is small, which suggests the model is close to what these features allow. This tuned model, "
              "with the threshold 0.8616 chosen on validation, scores every PE file uploaded to MalSight. At "
              "threshold 0.5 its precision is 0.9829, recall 0.9645 and F1 0.9736, and its Brier score is 0.0210."),
        ("p", "Limitations. Only about half of the challenge set is caught (53.4% against 94.4% of ordinary test "
              "malware): malware picked because antivirus engines missed it is also hard for a static model. This "
              "is why MalSight never decides on the model score alone. The model also scores small unsigned "
              "benign programs high; the benign test program t_benign.exe scores 0.96. This is reported and the "
              "threshold is not moved to hide it."),
    ]
    return b


def engine_blocks():
    return [
        ("h3", "6.4.3 Evaluation of the Detection Engines"),
        ("p", "The engines were tested only with harmless programs written for this project: a ransomware "
              "simulator that encrypts copies of dummy files in a marked lab folder, compiled test programs that "
              "copy published encryption patterns, and programs that ask a stand-in AI service for a harmless "
              "command. False alarms were measured on normal workloads. Behavioural tests in the VM were observed "
              "for 30 to 60 seconds and the VM was reverted after every run. Time to detect runs from the first "
              "suspicious file write to the alert; files lost are the files already encrypted when the alert "
              "fired."),
        ("p", "Mode B, monitoring (13 December 2026, 5 repeats of each scenario, 120-file lab). The scenarios were "
              "whole-file, first-4-KB and LockFile-style (every other 16 bytes) encryption, fast and slow attacks, "
              "attacks that avoid the decoys, attacks without renaming or notes, and an attack with a shadow-copy "
              "script and a dropped program. The benign workloads were a ZIP archive, gzip in place, saving "
              "Office files, a photo import, bulk renaming, bulk deletion, a backup copy and a software install."),
        ("table", "Monitoring mode: MalSight compared with an entropy-only detector", ["Measure", "MalSight",
                                                                                         "Entropy only"], [
            ["Ransomware runs detected", "40 / 40", "40 / 40"],
            ["False alarms on benign work", "0 / 40", "30 / 40"],
        ], [3.0, 1.6, 1.6]),
        ("table", "Monitoring mode: time to detect and files lost", ["Scenario", "Median time to detect",
                                                                    "Median files lost"], [
            ["Whole file, 20 files/s (decoy hit)", "0.30 s", "7"],
            ["First 4 KB, 20 files/s", "0.30 s", "7"],
            ["Every other 16 bytes, no decoys, in place, no notes", "1.05 s", "22"],
            ["Avoids decoys, 20 files/s", "0.59 s", "13"],
            ["Avoids decoys, no rename, no notes", "1.04 s", "22"],
            ["Avoids decoys, shadow-copy script and dropper", "0.45 s", "10"],
            ["Avoids decoys, slow (2 files/s)", "2.24 s", "5"],
            ["Unthrottled (132 files in about 0.1 s)", "0.27 s", "132"],
        ], [3.4, 1.5, 1.5]),
        ("p", "Both detectors catch every attack; the difference is the false alarms. Entropy alone flags "
              "archiving, Office saves, photo imports, backups and installs, and requiring loss of the file header "
              "removes all of them. Decoys roughly halve the loss (7 files instead of 13). A small folder "
              "encrypted at full speed is lost before any detector can react, which shows that detection limits "
              "the damage of realistic attacks but does not replace backups or containment."),
        ("p", "Behaviour engine in the VM (15 December 2026, two rounds of 40 s each). Eight attack programs and "
              "five benign programs were run twice each."),
        ("table", "Behaviour engine: live runs in the Windows 10 VM", ["Program", "What it does", "Verdict",
                                                                       "Score", "Files hit before verdict"], [
            ["ms_ransim_class_a", "Overwrite in place, rename", "Ransomware", "92", "27, 31"],
            ["ms_ransim_class_b", "Move, encrypt, move back", "Ransomware", "92", "41, 35"],
            ["ms_ransim_full", "Encrypted copy, delete original", "Ransomware", "94", "31, 19"],
            ["ms_ransim_intermittent", "Every other 16 bytes (LockFile style)", "Ransomware", "94", "39, 22"],
            ["ms_ransim_headonly", "First 4 KB only", "Ransomware", "94", "30, 30"],
            ["ms_ransim_custom", "Home-made cipher, no crypto library", "Ransomware", "92", "34, 58"],
            ["ms_ransim_slow", "One file every 1.5 s, no notes", "Ransomware", "90", "4, 4"],
            ["ms_ransim_chain", "Worker process, recovery commands, Run key, wallpaper", "Ransomware", "96",
             "6, 35"],
            ["ms_benign_backup", "Backup copy, zip, edits", "Benign", "22", "-"],
            ["ms_benign_office", "Word-style saves", "Benign", "29", "-"],
            ["ms_benign_archive", "Each file to .gz, original deleted", "Benign", "32", "-"],
            ["ms_benign_bulkcopy", "1,000 file copies at full speed", "Benign", "0", "-"],
            ["notepad", "Windows Notepad", "Benign", "0", "-"],
        ], [1.6, 2.3, 0.9, 0.6, 1.1]),
        ("p", "All 16 attack runs were judged Ransomware and none of the 10 benign runs was judged Suspicious or "
              "Ransomware. The lowest attack score was 90 and the highest benign score 32. The collector recorded "
              "1,788,146 kernel events with none lost, and attributed all 6,203 file changes to a process. In a "
              "separate test it captured 1,000 of 1,000 known file operations with the right process. The fast "
              "simulators encrypt all 75 lab files in about 0.2 s, so even a verdict after 0.05 s comes after "
              "several dozen files; the slow attack shows the realistic case of 4 files."),
        ("table", "Further measurements", ["What was measured", "Result"], [
            ["100 encrypted and 100 compressed (ZIP) copies of the same documents", "100 / 100 encrypted flagged, "
             "0 / 100 compressed flagged (entropy above 7.2 alone flags all 200)"],
            ["Earlier in-VM FIM engine (13 Dec 2026, 3 repeats, 60 s)", "9 / 9 attack runs detected, 0 / 6 benign "
             "runs alerted, median time to detect about 0.04 s"],
            ["LLM-enabled test programs in the VM (OpenAI style, fixed address like PromptLock, local Ollama, "
             "benign chat)", "21 / 21 runs correct; answers linked to the command or file 0.006-0.022 s later; "
             "benign chat not linked"],
            ["AI-service finder on ordinary files", "0 of 12,471 files flagged, although 20 of them name an AI "
             "service"],
            ["Scheduled-task check in the VM", "12 / 12 runs correct; Windows changed its own task in 9 runs and "
             "none was scored"],
        ], [3.0, 3.5]),
        ("p", "These results show that the engines work as designed. The test programs were written for this "
              "project and the thresholds were checked on the same programs, so the numbers are not a detection "
              "rate for real ransomware or real AI-driven malware in the wild."),
    ]


def real_malware_blocks():
    return [
        ("h3", "6.4.4 Evaluation on Real Malware"),
        ("p", "On 19 and 20 December 2026 the complete platform was run on real malware for the first time. 64 "
              "distinct samples were received as password-protected archives and opened only in memory inside "
              "Docker. Nine were refused as out of scope or malformed: six Linux ELF programs, one RAR archive, "
              "one .ps1 file that held binary data and one HTA file read as plain text. The other 55 were "
              "analysed statically, and every Windows program among them was then detonated in the isolated VM "
              "with a recorded approval, for 60 seconds per run, with a snapshot revert after each run. The full "
              "results are in the project's test report MalSight_Real_Malware_Test_Results."),
        ("table", "Static results on 55 real malware samples", ["Measure", "Result"], [
            ["Samples flagged (malicious or suspicious)", "53 of 55 (96.4%; 95% Wilson interval 88-99%)"],
            ["Malicious / suspicious", "35 / 18"],
            ["Missed", "One 69 MB signed x64 program (called benign) and one 274-byte script (unknown)"],
            ["ML model (EMBER2024, tuned XGBoost)", "50 of 52 Windows programs scored above the threshold chosen "
             "for 1% false alarms"],
            ["ATT&CK techniques", "69 distinct techniques mapped; median 9 per sample"],
            ["Families named by matched YARA rules", "25 of 55 (Akira 5, AsyncRAT 4, DragonForce 4, LockBit 4.0 4, "
             "XWorm 3, Agenda/Qilin 2, Chaos, LockBit 3.0, AstraLocker, MedusaLocker, Umbral Stealer)"],
            ["Ransomware and RAT samples", "All 21 ransomware and all 12 RAT samples flagged"],
        ], [2.4, 4.1]),
        ("table", "Dynamic results in the isolated VM", ["Outcome", "Samples"], [
            ["Fully detonated (evidence collected, snapshot reverted)", "43"],
            ["Ran, but the event log could not be collected", "7"],
            ["Froze the VM (forced off and reverted)", "1"],
            ["VM run failed", "1"],
            ["Scripts, static analysis only by design", "3"],
            ["Total", "55"],
        ], [4.5, 2.0]),
        ("p", "Of the 43 fully detonated samples, 24 showed visible activity within the 60 seconds. No verdict "
              "changed between the static analysis and the VM run. In this set the VM runs added behaviour "
              "evidence to the reports but did not change a decision."),
        ("p", "Problems met during the evaluation, and how they were handled:"),
        ("bullets", [
            "VM lock. An open VMware tab locked the VM so that a revert failed. The window is now kept open with "
            "the VM tab closed, and a frozen start is forced off and repeated.",
            "Disk filled by a sample. One sample wrote inside the VM until the VM's change disk had taken about "
            "44 GB of the host drive. Detonation is now refused when less than 8 GB is free (Chapter 5).",
            "VM left running after a failed stop. MalSight now checks for the VM process after every stop and "
            "ends it if it is still there. Both fixes have automated tests.",
            "Database lock. SQLite reported a lock under parallel load; the affected runs were repeated. "
            "PostgreSQL in Docker does not have this problem.",
            "Log destroyed. Seven samples ran but their Sysmon log could not be collected, most likely because "
            "the sample cleared it. Their verdicts rest on the static evidence. This is still open.",
        ]),
        ("p", "55 samples is a small set. The results show that the "
              "platform works end to end on real malware and that the isolation held; they are not a detection "
              "rate for malware in general."),

        ("h3", "6.4.5 Limitations and Future Work"),
        ("p", "The evaluation showed these limitations, which are stated as measured:"),
        ("bullets", [
            "No network in the VM. Network behaviour, command-and-control traffic and AI-enabled malware that "
            "needs a real AI service are not observed. The AI-malware lab was tested only with the project's own "
            "programs (21 of 21 correct), not with real AI-enabled malware.",
            "Destroyed logs. Seven samples left no event log; keeping a destroyed log as evidence in its own "
            "right would recover part of that information.",
            "Anti-VM samples. Samples that detect the VM may stay quiet; an Umbral Stealer sample started only "
            "one process in the VM.",
            "Scripts are not detonated, only analysed statically.",
            "No login. The console relies on listening on 127.0.0.1 and refusing cross-site requests.",
            "Model bias. The EMBER2024 model scores small unsigned MinGW-built benign programs high.",
            "Small sample set. 55 real samples are enough to show that the platform works, not to give a "
            "general detection rate.",
        ]),
        ("p", "Future work follows from these limits: a simulated internet inside an isolated network for the "
              "VM, treating a destroyed event log as evidence, longer and user-like runs against anti-VM checks, "
              "user accounts and roles, a per-sensor token with TLS, forwarding alerts to an enterprise SIEM such "
              "as Wazuh, and a larger, more recent set of real samples for evaluation."),
    ]


def ch6_blocks():
    b = [
        ("cover", 6, "Implementation"),
        ("h1", "Chapter 6: Implementation"),
        ("p", "This chapter describes how MalSight was implemented: its control flow, the libraries and services "
              "it uses, the deployment environment, the tools and techniques applied (including machine-learning "
              "training, the evaluation of the detection engines and the evaluation on real malware), the secure "
              "coding practices followed, and version control."),
        ("p", "MalSight is mostly the project's own code. Counted from Git on 20 December 2026, it has 36,099 "
              "lines of Python written for the project, not counting 1,116 lines vendored from the EMBER2024 "
              "extractor (thrember, Apache 2.0). There are also 8,114 lines of tests, 1,007 lines of C# for the "
              "guest event collector and the test programs, and 19 rule files (15 ransomware rules, one "
              "thresholds file and three Sigma rules). Table 6.1 shows how the Python code is divided. External "
              "tools such as capa, FLOSS, Ghidra and YARA are evidence sources: each has an internal fallback "
              "parser, so an analysis still runs when a tool is missing, and their results are weighted and "
              "cross-checked by MalSight's own assessment and correlation."),
        ("table", "Lines of Python written for MalSight, by part", ["Part", "Lines", "What it decides"], [
            ["Static analysis parsers and rules", "9,158", "Fallback parsers, rule sets, evidence from each "
             "source"],
            ["AI-malware lab", "4,285", "Stand-in AI service, hash-chained log, answer-to-action links"],
            ["Dynamic analysis and VM control", "3,026", "Detonation, isolation and safety checks, in-VM FIM"],
            ["ML", "2,520", "Features, trained models, SHAP"],
            ["Monitoring", "2,514", "FIM, signed baseline, decoys, ransomware score, alerts, hand-off"],
            ["Core security", "2,132", "Vault (SC-1), execution guard (SC-2), path containment (SC-3)"],
            ["Correlation and intelligence", "2,018", "Verdict, threat score, ATT&CK, family, Sigma matcher"],
            ["Agent", "1,174", "Which evidence source to run next, and when to stop"],
            ["Behaviour engine", "999", "Features over time windows, 15 rules, risk score"],
            ["Assessment", "450", "Sufficiency score and named gaps"],
        ], [2.2, 0.8, 3.5]),
        ("p", "The remaining lines are the web console, database, intake, reporting and command line. The "
              "decisions in the right-hand column are MalSight's own: the agent chooses the next evidence source "
              "from the open gaps and stops on its sufficiency score, the correlation engine can overrule the ML "
              "model when the evidence points the other way, and the ransomware engine requires header loss "
              "together with an entropy rise."),

        ("h2", "6.1 Important Flow Control / Pseudocode"),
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

        ("h2", "6.2 Components, Libraries, Web Services, and APIs"),
        ("table", "Main libraries and native tools", ["Library / tool", "Version", "Purpose in MalSight"], [
            ["Python", "3.12", "Implementation language"],
            ["FastAPI / Uvicorn / Jinja2", "0.115.6 / 0.34.0 / 3.1.5", "Web application, JSON API, templates"],
            ["SQLAlchemy / psycopg", "2.0.36 / 3.2.3", "Database access for PostgreSQL 16 and SQLite"],
            ["cryptography / pyzipper", "44.0.0 / 0.4.0", "AES-256-GCM vault; encrypted sample archives in memory"],
            ["LIEF / pefile", "0.16.2 / 2024.8.26", "PE parsing"],
            ["yara-python", "4.5.1", "31 built-in rules, 4 AI-hint rules and 5,134 YARA-Forge rules"],
            ["capa / FLOSS / Detect It Easy", "9.4.0 / 3.1.1 / 3.21", "Capabilities, string recovery, packer "
             "identification"],
            ["Ghidra (with JDK 21) / UPX", "12.1.4 / 5.0.2", "Headless disassembly; static unpacking"],
            ["oletools / msoffcrypto-tool / pypdf", "0.60.2 / 6.1.0 / 6.21.4", "Office macros and PDF objects"],
            ["scikit-learn / XGBoost / SHAP", "1.6.0 / 3.4.1 / 0.53.0", "Classification and TreeSHAP "
             "explanations"],
            ["thrember (vendored)", "0.1.0", "EMBER2024 feature vectors at analysis time"],
            ["python-evtx / PyYAML", "0.8.1 / 6.0.4", "Sysmon logs from the VM; ransomware and Sigma rules"],
            ["watchdog / httpx", "6.0.0 / 0.28.1", "Sensor file watching and its HTTP client"],
            ["ReportLab / Markdown", "4.2.5 / 3.7", "PDF and HTML reports"],
            ["C# (.NET Framework 4)", "-", "ETW file collector and test programs inside the VM"],
            ["VMware Workstation / Sysmon", "17.6.4 / 15.3", "Analysis VM and its event log"],
        ], [2.2, 1.6, 2.7]),
        ("table", "Web pages and JSON API", ["Method and path", "Purpose"], [
            ["GET /, /submit, /samples, /agent, /intel, /search, /audit, /system", "Console pages"],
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
        ("p", "External web services. An analysis needs no external service and runs offline: no sample, hash or "
              "evidence leaves the workstation. The narrative of each investigation is written by MalSight's own "
              "rule-based investigator from the stored evidence; this local engine is the default and was used in "
              "every test reported here. The Hugging Face Hub provided the EMBER2024 dataset for training."),
        ("figure", str(Path(IMG) / "case.png"), "Investigation page: verdict, deciding finding and specimen map",
         6.3),
        ("figure", str(Path(IMG) / "overview.png"), "Overview dashboard", 6.3),
    ]
    for name, caption in (("decision_path.png", "Decision path of the agent for a real trojan: stages, tools "
                                                 "and time spent"),
                          ("trace.png", "Agent trace: the tool chosen, why, the exact command and its findings")):
        if (Path(SHOTS) / name).is_file():
            b.append(("figure", str(Path(SHOTS) / name), caption, 6.3))
    b += [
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
             "sample; .exe, .dll and .cpl files are run, scripts are analysed statically only; detonation "
             "refused below 8 GB free disk; the VM is powered off after every run and its process checked"],
            ["Host run for VM analysis", "Docker cannot reach VMware, so for live runs the server is started on "
             "the host (python main.py serve, port 8001) with the trained models in the local data folder"],
            ["Monitoring", "Sensor started with main.py sensor on watched folders, sending events to the server "
             "with a token"],
            ["Training", "Separate Python 3.12 environment with thrember, LightGBM 4.7.0, XGBoost 3.4.1 and "
             "scikit-learn 1.6.0"],
            ["Start-up", "python3 tools_fetch.py, then docker compose up -d, then http://localhost:8000"],
        ], [1.5, 5.0]),

        ("h2", "6.4 Tools and Techniques"),
        ("table", "Development tools", ["Tool", "Use"], [
            ["Visual Studio Code, Claude Code", "Editing, refactoring and code review"],
            ["Git, GitHub, GitHub Actions", "Version control and continuous integration (tests on every push)"],
            ["pytest", "565 tests passed and 6 skipped (20 Dec 2026); the skipped tests need real System32 "
             "files"],
            ["Docker, Docker Compose", "Reproducible deployment with all native tools"],
            ["PlantUML, Graphviz", "UML, architecture and data-flow diagrams"],
            ["MinGW and the .NET compiler in the VM", "Inert C test programs and harmless C# test programs"],
            ["VMware Workstation, Sysmon", "Isolated analysis VM"],
        ], [2.2, 4.3]),
        ("p", "The implementation uses a plug-in design for tools (one StaticTool interface, a registry and a plan "
              "per pipeline), graceful fallback (each tool has an internal parser and records which "
              "implementation ran), evidence with an explicit direction (supporting, contradictory or neutral), "
              "confirmation by independent tools before severity is raised, rules and thresholds kept in YAML "
              "files, and test corpora built from source so that every expected result is known in advance."),
        ("h3", "6.4.1 Static Acceptance Tests"),
        ("table", "Acceptance results on inert test corpora (Docker, all native tools)", ["Corpus", "Contents",
                                                                                         "Checks passed"], [
            ["Windows programs", "Compiled C programs (keylogger, injector, persistence, ransomware, network, "
             "evasion, strings, UPX-packed, benign) and damaged files", "123 / 124"],
            ["Office documents", "oletools test files and crafted documents", "134 / 134"],
            ["PDF documents", "pdf.js test files and crafted PDFs", "175 / 175"],
            ["Scripts", "Crafted PowerShell, JScript, VBScript, batch, HTA and WSF", "195 / 195"],
        ], [1.4, 3.6, 1.5]),
        ("p", "The one miss among the Windows programs is the benign test program t_benign.exe, which the "
              "EMBER2024 model scores 0.96, so the investigation calls it suspicious (Section 6.4.2)."),
    ]
    b += ml_blocks()
    b += engine_blocks()
    b += real_malware_blocks()
    b += [
        ("p", "Case study on a real sample. Before the full evaluation, the rules were sharpened on one real "
              "trojan compiled on 18 November 2026. MalSight called it malicious (75/100, high) and classified it "
              "as a remote-access trojan, with evidence an analyst can check: process replacement found by capa "
              "(T1055.012), keystroke polling, screen capture, clipboard access, anti-VM checks, 37 obfuscated "
              "strings recovered by FLOSS and a raw TCP client with a hard-coded address. The case also exposed "
              "two rules that fired too broadly; they were corrected and checked again on the clean corpus."),

        ("h2", "6.5 Best Practices / Secure Coding Standards"),
        ("bullets", [
            "Input is never trusted. Files are identified by content, archive members are reduced to base names, "
            "sizes and member counts are capped, and every parser runs under a time limit.",
            "No shell and no commands built from strings. Native tools run without a shell, from an allow-list, "
            "with checked arguments (OWASP A03).",
            "Least privilege. The container runs as user 10001 with no Linux capabilities, and ports are bound to "
            "127.0.0.1.",
            "Secrets stay out of the code. Keys and the sensor token come from environment variables, child "
            "processes get a cleaned environment, logs redact secrets, and .env is excluded from Git.",
            "Parameterised data access. All database access goes through SQLAlchemy.",
            "Output encoding. Templates escape output and indicators are defanged before display.",
            "Fail safe. Tools never raise errors into the agent, failures are recorded, and missing telemetry "
            "gives unknown or Inconclusive, never benign.",
            "Integrity of evidence. The FIM baseline is HMAC-signed, the sensor token is compared in constant "
            "time, and AI prompts and answers are kept in a hash-chained log.",
            "Pinned dependencies. Python packages are pinned and native tools are checked against SHA-256 values.",
            "Tests for every control. Security controls, the detection rules and the engines have their own "
            "tests, and hostile-input tests bound the running time on pathological files.",
        ]),

        ("h2", "6.6 Version Control"),
        ("p", "The project is managed with Git and hosted on GitHub (github.com/SaifAlvi0/MalSight), with 50 "
              "commits on the main branch at the time of writing. The repository holds the application, tests, test-corpus build "
              "scripts, training scripts, rules, documentation and this report's generator. Samples, datasets, "
              "models, the database and secrets are excluded by .gitignore."),
        ("bullets", [
            "Each increment was committed with a message that explains what changed and why.",
            "GitHub Actions runs the full test suite on Ubuntu 24.04 with Python 3.12 on every push.",
            "The Docker image is built from the repository and from tool downloads pinned by SHA-256, so a build "
            "can be repeated.",
        ]),
        ("p", "This chapter described the implementation of MalSight: the agent loop, the sensor and the "
              "detection engines, the libraries and tools used, the deployment environment, the machine-learning "
              "training, the evaluation of the engines with harmless programs and of the whole platform on 55 real "
              "malware samples, the limitations, the secure coding practices and version control. Statically, "
              "MalSight flagged 53 of the 55 real samples, and 43 of them were fully detonated in the isolated VM "
              "without any harm to the host."),
    ]
    return b
