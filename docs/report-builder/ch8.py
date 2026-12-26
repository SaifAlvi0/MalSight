"""Chapter 8: Testing & Evaluation. The use case test cases are the
automated tests in tests/ that cover each use case; they ran in GitHub
Actions on 20 Dec 2026 (631 passed, 6 skipped on the development machine;
629 passed, 8 skipped in GitHub Actions run 50636395356). All measured results come
from docs/FYP_PROJECT_SUMMARY.md and the evaluation reports in docs/."""
from ch6 import ML_DOTNET, ML_EMBER2018, ML_EMBER2024

CREATED_BY = "MalSight project team"
TESTER = "pytest, GitHub Actions (Ubuntu 24.04, Python 3.12)"
DATE = "20-Dec-2026"

# id, description, automated test(s), prerequisites [(prerequisite, test data)],
# scenario, steps [(step, expected)]
CASES = [
    ("001", "Submit an encrypted sample archive (UC-01)",
     "test_archive.py: test_aes_archive_opens_with_default_password, test_member_is_sealed_and_never_written_plain",
     [("Database initialised", "Empty SQLite database"),
      ("Archive encrypted with AES", "Password = infected"),
      ("Archive holds one Windows program", "Member = archived_tool.exe (harmless test PE)")],
     "Verify that a password-protected archive is opened in memory and its member is stored only in "
     "encrypted form.",
     [("Open the archive with the default password", "Member is extracted in memory with its name and bytes"),
      ("Ingest the member", "A sample and an analysis run are created"),
      ("Read the vault file", "File is in MSVIR form; the PE bytes never appear on disk")]),
    ("002", "Reject an archive with the wrong password (UC-01)",
     "test_archive.py: test_wrong_password_is_a_clear_error; test_web_pages.py: "
     "test_archive_upload_keeps_good_members_when_one_is_rejected",
     [("Archive encrypted with another password", "Password = something-else"),
      ("Analyst types the default password", "Password = infected")],
     "Verify that a wrong password is reported clearly and nothing is stored for that file.",
     [("Open the archive", "ArchivePasswordError is raised with a clear message"),
      ("Upload an archive with one bad member", "Good members are kept, the bad one is rejected by name")]),
    ("003", "Refuse a live run without approval or isolation (UC-08)",
     "test_vmware_backend.py: test_backend_requires_approval, test_unisolated_vm_is_refused_before_anything_runs",
     [("VMware backend configured", "Test .vmx file"),
      ("Approval required", "MALSIGHT_DYNAMIC_REQUIRE_APPROVAL = true"),
      ("VM settings not isolated", ".vmx with NAT network adapters and a shared folder")],
     "Verify that no sample runs in the VM without a recorded approval and an isolated VM.",
     [("Request detonation without an approval", "ApprovalRequiredError; vmrun is never called"),
      ("Request detonation on a VM that is not isolated", "Error \"not isolated\"; vmrun is never called")]),
    ("004", "Refuse a sensor without the token (UC-12)",
     "test_monitor.py: test_sensor_api_requires_the_token",
     [("Server running with a sensor token", "Token set in the settings"),
      ("Sensor registration request", "sensor_id = x")],
     "Verify that only a sensor with the right token can register.",
     [("Register without a token", "HTTP 401"),
      ("Register with a wrong token", "HTTP 401"),
      ("Register when the server has no token set", "HTTP 503: the sensor API is off")]),
    ("005", "Raise a ransomware alert from file events (UC-13)",
     "test_monitor.py: test_events_raise_a_ransomware_alert_with_evidence, "
     "test_sensor_detects_simulated_ransomware_live",
     [("Sensor registered", "sensor_id = lab-01"),
      ("25 PDF files encrypted and renamed", "New extension = .locked"),
      ("Recovery inhibition command", "vssadmin delete shadows /all /quiet"),
      ("Live sensor on a 40-file lab", "Harmless simulator, 50 files/s, decoys avoided")],
     "Verify that encryption plus shadow-copy deletion raises one ransomware alert with ATT&CK techniques.",
     [("Send the 26 events in one batch", "HTTP 200 and exactly one alert"),
      ("Read the alert", "Engine = ransomware, score >= 0.60, techniques include T1486 and T1490"),
      ("Run the simulator against the live sensor", "Alert raised with fewer than 20 files lost")]),
    ("006", "Hand a dropped program to the agent (UC-14)",
     "test_monitor.py: test_handoff_seals_the_file_and_queues_the_agent",
     [("Sensor registered", "sensor_id = lab-01"),
      ("Program found in a watched folder", "svc_update.exe (harmless ransomware simulator)")],
     "Verify that a hand-off stores the file in the vault, starts an investigation and links it to an alert.",
     [("Send the file to /api/monitor/handoff", "HTTP 200 with sample, run and alert IDs"),
      ("Check the agent queue", "The run was submitted to the agent"),
      ("Open the alert", "Alert links the run; technique T1105")]),
    ("007", "Detect a tampered baseline (UC-12)",
     "test_monitor.py: test_sensor_refuses_a_tampered_baseline, test_a_replaced_baseline_raises_a_tamper_alert",
     [("Signed baseline of a watched folder", "One file of 100 bytes"),
      ("Baseline edited on disk", "\"size\": 100 changed to 101")],
     "Verify that an edited or replaced baseline is noticed by the sensor and by the server.",
     [("Restart the sensor with the edited baseline", "BaselineTampered is raised"),
      ("Register again with a different digest", "Tamper alert with technique T1562.001"),
      ("Register with an approved new baseline", "No alert")]),
    ("008", "Refuse a cross-site request (security)",
     "test_web_pages.py: test_cross_site_post_is_refused, test_same_origin_and_non_browser_posts_are_allowed",
     [("Console running", "Test client"),
      ("POST to a state-changing route", "/model/retrain")],
     "Verify that another website cannot drive MalSight through the analyst's browser.",
     [("POST with Origin http://evil.example or null", "HTTP 403 \"Cross-site request refused\""),
      ("POST with Sec-Fetch-Site cross-site or same-site", "HTTP 403"),
      ("POST from the same origin or a non-browser client", "Request accepted")]),
    ("009", "Link an AI answer to the action that used it (UC-17)",
     "test_ai_service.py: test_a_reply_that_is_run_is_linked_and_weighed, test_a_command_without_the_reply_is_only_timing",
     [("Recorded run of a test program", "Program S.exe asks an OpenAI-style service"),
      ("Stand-in service answer", "cmd.exe /c echo MALSIGHT_CANARY_7f3a")],
     "Verify that a command that contains the AI answer is linked strongly, and one that does not is only "
     "linked by timing.",
     [("Build the AI case from the run", "One prompt, log integrity OK, process S.exe"),
      ("Check the links", "One strong link; evidence key dynamic.llmreplyexecuted"),
      ("Repeat with cmd.exe /c whoami", "Link marked inferred; reply not executed")]),
    ("010", "Replay an analysis-VM run into the Monitor (UC-06, UC-11)",
     "test_vm_relay.py: test_a_vm_run_raises_the_ransomware_alert_on_the_monitor, "
     "test_a_new_baseline_for_every_run_is_not_tampering, test_a_quiet_run_raises_nothing, "
     "test_the_orchestrator_skips_projections_and_survives_a_failure",
     [("Recorded VM run with encrypted lab files", "Before and after scans of the file lab; "
       "vssadmin delete shadows in the command lines"),
      ("Run relayed long after it happened", "Event times moved three days into the past"),
      ("Quiet run", "Lab files unchanged")],
     "Verify that a VM run reaches the Monitor as sensor win10-sandbox and is judged by its own event times.",
     [("Relay the run", "All events stored; one ransomware alert \"Ransomware behaviour on analysis VM "
       "(MS-2026-TEST1)\"; sensor status vm relay"),
      ("Read the alert", "Time to detect under 10 s and at most 5 files lost, although the run was relayed "
       "days later"),
      ("Relay a second run with a new baseline digest", "No baseline tamper alert"),
      ("Relay the quiet run", "No alert"),
      ("Relay a projected run, then a relay that fails", "Projection not relayed; failure rolled back and "
       "logged, investigation continues")]),
]


def case_blocks(n, case):
    cid, desc, tests, prereq, scenario, steps = case
    return [
        ("h3", "Test Case - {0}".format(n)),
        ("lines", ["**Test Case ID:** " + cid, "**Test Case Description:** " + desc,
                   "**Created By:** " + CREATED_BY, "**Tester's Name:** " + TESTER,
                   "**Date Tested:** " + DATE, "**Automated test:** " + tests,
                   "**Test Case (Pass/Fail/Not Executed):** Pass"]),
        ("table", "Test case {0}: prerequisites and test data".format(cid), ["S #", "Prerequisites", "Test Data"],
         [[str(i), p, d] for i, (p, d) in enumerate(prereq, 1)], [0.5, 3.0, 3.0]),
        ("p", "**Test Scenario:** " + scenario),
        ("table", "Test case {0}: steps".format(cid), ["S #", "Step Details", "Expected Results",
                                                        "Actual Results", "Pass / Fail / Not Executed / "
                                                                          "Suspended"],
         [[str(i), s, e, "As Expected", "Pass"] for i, (s, e) in enumerate(steps, 1)],
         [0.45, 1.95, 2.2, 0.9, 1.0]),
    ]


ACCEPTANCE = [
    ["Windows programs", "Compiled C programs (keylogger, injector, persistence, ransomware, network, "
     "evasion, strings, UPX-packed, benign) and damaged files", "123 / 124"],
    ["Office documents", "oletools test files and crafted documents", "134 / 134"],
    ["PDF documents", "pdf.js test files and crafted PDFs", "175 / 175"],
    ["Scripts", "Crafted PowerShell, JScript, VBScript, batch, HTA and WSF", "195 / 195"],
]

UNIT = [
    ["test_behaviour.py", "Behaviour engine: entropy, encryption classes, rules, score", "50"],
    ["test_security.py", "Vault, execution guard, path safety, file names, sample IDs", "49"],
    ["test_pipeline.py", "Static pipelines and detection outcomes", "45"],
    ["test_monitor.py", "FIM, ransomware detector, sensor, server API, alerts", "38"],
    ["test_scripts.py", "Script decoding and hostile script input", "35"],
    ["test_web_pages.py", "Pages, search, uploads, cross-site checks, dynamic approval", "34"],
    ["test_datasets.py", "Dataset loading, time split, feature alignment", "30"],
    ["test_classifier.py", "Classification engine: indicators, bands, family policy, benign controls", "30"],
    ["test_pdf_documents.py", "PDF analyser", "27"],
    ["test_guest_fim.py", "FIM and ransomware inside the VM, scheduled tasks", "22"],
    ["test_vmware_backend.py", "Isolation check, Sysmon parsing, detonation sequence", "17"],
    ["test_ai_service.py", "AI-service finder and stand-in AI service", "17"],
    ["test_capability_rules.py", "Capability rules, family names and ATT&CK from community rules", "22"],
    ["test_sigma_rules.py", "The three Sigma rules", "15"],
    ["test_vm_launch.py", "Starting the sample from the guest Temp folder under its own name", "13"],
    ["test_vm_relay.py", "Relay of analysis-VM runs to the Monitor (sensor win10-sandbox)", "7"],
    ["24 further files", "Office, native parsers, similarity, reports, rules, archives, ML, trace and more",
     "186"],
    ["Total", "40 test files", "637"],
]
def ml_blocks():
    b = [
        ("h3", "8.7.1 Machine-Learning Model"),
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
            "download_ember2024.py fetches the feature files and prepare_ember2024.py converts them to "
            "vectors, keeping an even share of each week. The tables hold about 400,000 training rows and up to "
            "150,000 test rows.",
            "The data is split by time. The newest training weeks (at least 10% of rows) are the validation set, models learn "
            "only from older weeks, and the later 12 weeks are the test set, used once.",
            "Five models are trained: logistic regression and a neural network (with a signed logarithm and scaling, "
            "learning from 100,000 rows on the wide tables), Random Forest, XGBoost and LightGBM (with early "
            "stopping on the validation weeks).",
            "The threshold is fixed on validation data so that at most 1% of benign validation files are "
            "flagged, and the test weeks are scored with it.",
            "The results reported are ROC AUC, accuracy, the malware caught at that threshold and the false-alarm rate actually seen "
            "on the test weeks, and the share of the challenge set caught.",
        ]),
        ("table", "EMBER2024, Win32 + Win64 + .NET (352,464 rows learned, 150,356 test rows)", [
            "Model", "ROC AUC", "Accuracy (at 0.5)", "Caught at 1% FPR", "Actual FPR", "Challenge set caught"],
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
        ("p", "training/tune_xgboost.py then compared four further XGBoost settings on the validation weeks "
              "only. The comparison model caught 0.9399 at 1% false alarms on validation; depth 10 with learning "
              "rate 0.05 reached 0.9410, depth 12 0.9360, 512 leaves 0.9370, and depth 8 with rate 0.05 and half "
              "the columns per tree 0.9415. That setting (2,967 trees, 55.6 minutes of training) was tested once: "
              "ROC AUC 0.9970, 94.4% caught with 0.84% actual false alarms, and 53.4% of the challenge set. The "
              "gain is small, which suggests the model is close to what these features allow. This tuned model, "
              "with the threshold 0.8616 chosen on validation, scores every PE file uploaded to MalSight. At "
              "threshold 0.5 its accuracy is 0.9739, precision 0.9829, recall 0.9645 and F1 0.9736; at the deployed "
              "threshold 0.8616 they are 0.9679, 0.9911, 0.9442 and 0.9671. Its Brier score is 0.0210. The published "
              "tables hold every file twice, always within one split, so 150,356 test rows are 75,172 different "
              "files; no file is in both training and test. On those files the official EMBER2024 LightGBM model, "
              "which learned from the whole training set, does better: ROC AUC 0.9982 against 0.9970."),
        ("p", "The model has two weaknesses. Only about half of the challenge set is caught (53.4% against 94.4% of ordinary test "
              "malware): malware picked because antivirus engines missed it is also hard for a static model. For that "
              "reason the verdict is never based on the model score alone. The model also scores small unsigned "
              "benign programs high; the benign test program t_benign.exe scores 0.96. This is reported and the "
              "threshold is not moved to hide it."),
    ]
    return b


def engine_blocks():
    return [
        ("h3", "8.7.2 Detection Engines"),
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
        ("p", "Both detectors catch every attack. The entropy-only detector, however, also flags "
              "archiving, Office saves, photo imports, backups and installs, and requiring loss of the file header "
              "removes all of them. Decoys roughly halve the loss (7 files instead of 13). A small folder "
              "encrypted at full speed is lost before any detector can react. Detection limits the damage of a "
              "realistic attack, and backups or containment are still needed."),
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
        ("h3", "8.6.2 End-to-End Evaluation on Real Malware"),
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
        ("table", "Problems met during the real-malware evaluation", ["Problem", "What happened and how it was "
                                                                                          "handled"], [
            ["VM lock", "An open VMware tab locked the VM, so a revert failed. The VMware window is now kept open "
             "with the VM tab closed, and a frozen start is forced off and repeated."],
            ["Disk filled by a sample", "One sample wrote inside the VM until the VM's change disk had taken about "
             "44 GB of the host drive. Detonation is now refused with less than 8 GB free (Chapter 5)."],
            ["VM left running", "vmrun reported an error on stop and the VM kept running. MalSight now checks for "
             "the VM process after every stop and ends it. Both fixes have automated tests."],
            ["Database lock", "SQLite reported a lock under parallel load and the affected runs were repeated. "
             "PostgreSQL in Docker does not have this problem."],
            ["Log destroyed", "Seven samples ran but left no Sysmon log to collect, most likely because they "
             "cleared it. Their verdicts rest on the static evidence. This is still open."],
        ], [1.5, 5.0]),
        ("p", "The relay of VM runs to the Monitor was tested live on 20 December 2026 with the real "
              "ransomware sample 06f6df0f (run RUN-c21cda9f5936). The run appeared on the Monitor as the sensor "
              "win10-sandbox and raised a critical alert, Ransomware behaviour on analysis VM (MS-2026-BGCS0). "
              "Judged by the guest's own event times, the alert came 5.1 s after the first suspicious change, "
              "with 4 files lost before it and 507 files encrypted in total. Two further alerts reported "
              "persistence (T1547) for files the sample dropped in the Startup folder. Routine updates that "
              "Windows makes to its own scheduled tasks are recognised and raise no alert."),
        ("p", "55 samples is a small set. The results show that the "
              "platform works end to end on real malware and that the isolation held; they are not a detection "
              "rate for malware in general."),

    ]




def ch8_blocks():
    b = [
        ("cover", 8, "Testing & Evaluation"),
        ("h1", "Chapter 8: Testing & Evaluation"),
        ("p", "This chapter tests and evaluates MalSight at three levels. Use case test cases, equivalence "
              "partitioning, boundary values and data flow testing check that each function behaves as "
              "specified. Unit and integration testing check the code and the complete pipelines. Performance and "
              "stress testing measure the trained models, the detection engines and the whole platform on real "
              "malware. All tests are automated in the tests/ folder and run in GitHub Actions on every push; "
              "on 20 December 2026 the development machine gave 631 passed and 6 skipped, and GitHub Actions run 50636395356 on commit fcbf26d gave 629 passed and 8 skipped."),

        ("h2", "8.1 Use Case Testing (Test Cases)"),
        ("p", "Each test case below checks one use case from Chapter 3 or one security control from Chapter 5. "
              "Every step is carried out by the automated test named in the test case, so the actual results are "
              "the results of the test run of 20 December 2026. Only harmless test files are used: compiled test "
              "programs, the project's ransomware simulator and generated documents."),
    ]
    for n, case in enumerate(CASES, 1):
        b += case_blocks(n, case)

    b += [
        ("h2", "8.2 Equivalence Partitioning"),
        ("p", "The inputs of MalSight were divided into classes that the system must treat the same way, and at "
              "least one value from each class is used in the tests. Table 8.21 lists the main inputs."),
        ("table", "Equivalence classes of the main inputs", ["Input", "Valid classes", "Invalid classes",
                                                            "Tested in"], [
            ["Uploaded file size", "64 bytes to 128 MB", "Under 64 bytes; over 128 MB", "Intake tests"],
            ["File type", "PE, Office, PDF, script, encrypted zip", "Unsupported or damaged type",
             "test_pipeline.py, test_archive.py"],
            ["Archive password", "The given password (default infected)", "Any other password",
             "test_archive.py"],
            ["Sample ID", "MS-YYYY- and five letters or digits", "Wrong prefix, year or length; injection text",
             "test_security.py (9 invalid forms)"],
            ["Path inside the data folder", "Plain relative paths", "Traversal (..), absolute paths, links out",
             "test_security.py (6 traversal forms)"],
            ["Native tool arguments", "Real file paths", "Shell metacharacters, new lines, null bytes",
             "test_security.py (8 injection forms)"],
            ["Sensor token", "The configured token", "Missing or wrong token", "test_monitor.py"],
            ["Origin of a POST request", "Same origin; non-browser client", "Another site, null origin, another "
             "port", "test_web_pages.py (5 forms)"],
            ["File change in a watched folder", "Ordinary edits, saves, archives, copies", "Encryption with "
             "header loss, decoy touched, recovery commands", "test_monitor.py, test_behaviour.py"],
        ], [1.4, 1.75, 1.85, 1.5]),

        ("h2", "8.3 Boundary value analysis"),
        ("p", "Most decisions in MalSight compare a value with a fixed limit. Table 8.22 lists the limits and how "
              "the system behaves on each side of them, as set in the code and settings."),
        ("table", "Boundary values and the behaviour at each limit", ["Limit", "Value", "Below the limit",
                                                                      "At or above the limit"], [
            ["Minimum upload size", "64 bytes", "File rejected", "Accepted"],
            ["Maximum upload size", "128 MB", "Accepted", "Over 128 MB rejected"],
            ["Evidence sufficiency score", "0.72", "Agent runs more tools", "Sufficient (with at least 12 items "
             "and no blocking gap)"],
            ["Evidence items", "12", "Not yet sufficient", "Counts towards sufficiency"],
            ["Agent rounds", "8", "Agent may continue", "Agent concludes and records the remaining gaps"],
            ["Ransomware score (monitoring)", "0.60", "No alert", "Alert raised"],
            ["Mass modification signal", "20 files in 10 s", "Signal does not fire", "Signal fires above 20"],
            ["ML threshold (1% false alarms on validation)", "0.8616", "Below threshold", "Flagged by the model"],
            ["Free disk space for detonation", "8 GB", "Detonation refused", "Detonation allowed"],
            ["Sensor request body", "8 MB", "Accepted", "Refused"],
        ], [1.9, 1.15, 1.6, 1.85]),
        ("p", "The model threshold decides most of the false alarms. It was fixed on the "
              "validation weeks and not moved afterwards, so the false-alarm rate on the later test weeks (0.84%) "
              "is an honest estimate (Section 8.7.1)."),

        ("h2", "8.4 Data flow testing"),
        ("p", "Data flow testing follows a piece of data from the point where it enters the system to every "
              "place where it is used. MalSight has two main flows, and each one is covered from end to end by "
              "automated tests."),
        ("table", "Data flows and the tests that follow them", ["Data flow", "Path through the system",
                                                               "Covered by"], [
            ["Sample analysis", "Upload or archive, intake checks, vault (encrypted), router, tools, evidence, "
             "assessment, model and SHAP, correlation, verdict, report", "test_archive.py (archive to vault), "
             "test_pipeline.py (pipelines to verdict), static acceptance corpora"],
            ["Live run", "Approval, isolation and disk checks, snapshot revert, sample copied in, Sysmon and ETW "
             "events, lab scan, behaviour score, evidence, revert and power-off", "test_vmware_backend.py, "
             "test_guest_fim.py, test_behaviour.py, live runs in the VM"],
            ["Monitoring", "File change, baseline compare, sensor batch with token, server engines, alert with "
             "ATT&CK, alert page", "test_monitor.py (events to alert, live sensor with the simulator)"],
            ["Hand-off", "Dropped program, hand-off endpoint, vault, agent run, link on the alert",
             "test_handoff_seals_the_file_and_queues_the_agent"],
            ["AI case", "Prompt to the stand-in service, hash-chained log, link to later commands and files, "
             "evidence, AI tab", "test_ai_service.py"],
        ], [1.2, 3.1, 2.2]),

        ("h2", "8.5 Unit testing"),
        ("p", "MalSight has 637 automated tests in 40 files, written with pytest. They test each security "
              "control, parser, rule set and engine on its own, with crafted inputs whose correct result is "
              "known in advance. On the development machine on 20 December 2026, 631 passed and 6 were skipped; the "
              "skipped tests need real Windows System32 files, which the Linux machines do not have. "
              "GitHub Actions run 50636395356 on commit fcbf26d skipped the same 6 plus "
              "two more: one needs the VM test programs built inside the VM and one needs the optional tlsh "
              "library, so it gave 629 passed and 8 skipped. Table 8.24 "
              "shows where the tests are."),
        ("table", "Automated tests by file", ["Test file", "What it tests", "Tests"], UNIT, [1.8, 3.9, 0.8]),

        ("h2", "8.6 Integration testing"),
        ("p", "Integration tests run the complete system with all native tools in Docker, from upload to "
              "report, and then on real malware with the analysis VM."),
        ("h3", "8.6.1 Static Acceptance Tests"),
        ("p", "Four corpora of inert test files were built from source, so the expected result for every file is "
              "known. tests/static_corpus/evaluate.py uploads each corpus to the running container and checks "
              "every result."),
        ("table", "Acceptance results on inert test corpora (Docker, all native tools)", ["Corpus", "Contents",
                                                                                         "Checks passed"],
         ACCEPTANCE, [1.4, 3.6, 1.5]),
        ("p", "The one miss among the Windows programs is the benign test program t_benign.exe, which the "
              "EMBER2024 model scores 0.96, so the investigation calls it suspicious (Section 8.7.1)."),
        ("p", "Before the full evaluation, the rules were sharpened on one real trojan compiled on 18 November "
              "2026. MalSight called it malicious (75/100, high) and classified it as a remote-access trojan, "
              "with evidence an analyst can check: process replacement found by capa (T1055.012), keystroke "
              "polling, screen capture, clipboard access, anti-VM checks, 37 obfuscated strings recovered by "
              "FLOSS and a raw TCP client with a hard-coded address. The case also exposed two rules that fired "
              "too broadly; they were corrected and checked again on the clean corpus."),
    ]
    b += real_malware_blocks()
    b += [("h2", "8.7 Performance testing"),
          ("p", "Performance here means detection quality and speed: how much malware the model catches at a fixed "
                "false-alarm rate, and how quickly and with how many files lost the engines detect ransomware.")]
    b += ml_blocks()
    b += engine_blocks()
    b += [
        ("h2", "8.8 Stress testing"),
        ("p", "Stress tests check that MalSight keeps working under heavy load, hostile input and failures. "
              "Table 8.36 lists the cases that were tested and what happened."),
        ("table", "Stress tests and their results", ["Condition", "Result"], [
            ["Unthrottled ransomware simulator: 132 files encrypted in about 0.1 s", "Alert after 0.27 s; all 132 "
             "files were already encrypted, which shows the limit of detection without containment"],
            ["1,000 file copies at full speed in the VM (benign)", "Score 0, no alert"],
            ["Kernel events during the behaviour-engine runs", "1,788,146 events recorded with none lost; all "
             "6,203 file changes attributed to a process"],
            ["1,000 known file operations in a separate collector test", "1,000 of 1,000 captured with the right "
             "process"],
            ["Hostile script input: one token repeated many times (11 forms, such as %41, Chr(65)& and "
             "VirtualAlloc)", "The script analyser finishes without stalling"],
            ["Zip bomb and archives with too many members", "Refused before decompression"],
            ["Tool that runs past its time limit", "Whole process tree ended; failure recorded, analysis "
             "continues"],
            ["Collector killed during an attack", "Events seen before the kill are kept; result is never "
             "reported as clean"],
            ["Guest that freezes during a run", "VM forced off, reverted and the run repeated; a VM that keeps "
             "freezing gives an error, not a result"],
            ["Real sample that filled the VM disk (about 44 GB)", "Led to the 8 GB free-disk guard (Section 5.7.1)"],
            ["AI-service finder on 12,471 ordinary files", "0 flagged, although 20 of them name an AI service"],
        ], [2.6, 3.9]),
        ("p", "The tests show that heavy file activity, hostile files and failing parts do not stop an analysis "
              "or turn a missing result into a clean one. The unthrottled attack also shows what testing cannot "
              "fix: a small folder encrypted at full speed is lost before any detector can react, so backups "
              "and containment are still needed."),
    ]
    return b
