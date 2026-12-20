"""Chapter 3: Requirement Analysis (FYP-II scope: analysis, detection engines,
monitoring and LLM-enabled malware). Requirements follow docs/FYP_PROJECT_SUMMARY.md."""
D = str(__import__("pathlib").Path(__file__).resolve().parent / "diagrams")

# id, short name, description, priority, implemented in
FR = [
    ("FR-01", "File submission", "Accept a file upload through the web interface and the command line.", "High"),
    ("FR-02", "Encrypted archives", "Accept a password-protected zip (default password infected) and process each "
     "member in memory, without writing it to disk unencrypted.", "High"),
    ("FR-03", "Input validation", "Reject files that are empty, too small, too large (over 128 MB) or of an "
     "unsupported type, and state the reason.", "High"),
    ("FR-04", "Type identification", "Identify the file type from its content and report a mismatch with the "
     "extension.", "High"),
    ("FR-05", "Hashing", "Calculate MD5, SHA-1, SHA-256, SHA-512, TLSH, ssdeep, entropy and chi-square.", "High"),
    ("FR-06", "Duplicates", "Detect a repeated upload by SHA-256 and return the existing sample.", "Medium"),
    ("FR-07", "Encrypted storage", "Store every sample only in encrypted form (AES-256-GCM).", "High"),
    ("FR-08", "Pipeline selection", "Select the PE, Office, PDF or script pipeline for each file.", "High"),
    ("FR-09", "Baseline tools", "Run the baseline static tools of the selected pipeline.", "High"),
    ("FR-10", "Fallback parsers", "Use an internal parser when a native tool is missing or fails, and record which "
     "one was used.", "High"),
    ("FR-11", "Evidence records", "Store each finding with its source, weight, confidence, direction and "
     "severity.", "High"),
    ("FR-12", "Sufficiency", "Calculate whether the evidence is sufficient and list what is missing.", "High"),
    ("FR-13", "Agent escalation", "Choose further tools from the missing evidence, at most three per round and "
     "at most eight rounds.", "High"),
    ("FR-14", "Static unpacking", "Unpack UPX-packed files without running them and analyse the content.",
     "Medium"),
    ("FR-15", "Script decoding", "Decode hidden layers in scripts and report the behaviour of each layer.",
     "High"),
    ("FR-16", "Documents", "Analyse macros and active content in Office and PDF files.", "High"),
    ("FR-17", "Classification", "Classify PE files with a trained model and give a probability.", "High"),
    ("FR-18", "Explanation", "Show the five features that contributed most to each prediction.", "High"),
    ("FR-19", "Verdict", "Produce a verdict, confidence, threat score (0-100), severity and a written reason "
     "composed by MalSight's own local investigator from the stored evidence.", "High"),
    ("FR-20", "ATT&CK mapping", "Map findings to MITRE ATT&CK techniques, linked to the evidence.", "High"),
    ("FR-21", "Indicators", "Extract indicators of compromise and separate actionable ones from known-benign "
     "ones.", "High"),
    ("FR-22", "Similarity", "Compare a sample with earlier samples by fuzzy hash.", "Medium"),
    ("FR-23", "Live trace", "Show the agent's steps while the analysis is running.", "High"),
    ("FR-24", "Approved execution", "Run a Windows program (.exe, .dll or .cpl) in an isolated VM only after an "
     "approval is recorded for that sample, starting it from the guest user's Temp folder under its "
     "submitted file name, as a user would open it from an archive.", "High"),
    ("FR-25", "Isolation check", "Refuse live execution if the VM fails the isolation check.", "High"),
    ("FR-26", "Snapshot revert", "Revert the VM to a clean snapshot before each run, power it off after each "
     "run and confirm that the VM process has stopped.", "High"),
    ("FR-27", "VM disk guard", "Refuse to start a run when less than 8 GB is free on the drive that holds the "
     "VM.", "High"),
    ("FR-28", "In-VM ransomware lab", "Place 55 office files and 3 decoy files in the guest, scan them before "
     "and after the sample runs, pair renamed files with their originals and report what changed.", "High"),
    ("FR-29", "Behaviour risk score", "Score ransomware behaviour in the VM from 0 to 100 with a confidence, a "
     "breakdown and the rules that fired.", "High"),
    ("FR-30", "FIM baseline", "Create an HMAC-signed baseline of watched folders (SHA-256, size, owner, entropy, "
     "real type) and report changes, mapped to ATT&CK.", "High"),
    ("FR-31", "Decoy files", "Place decoy files in watched folders and treat any change to them as a strong "
     "sign of ransomware.", "High"),
    ("FR-32", "Real-time watching", "Watch folders in real time and rescan them in full at intervals.", "High"),
    ("FR-33", "Sensor registration", "Register a sensor only with the shared token, check its baseline digest, "
     "and show it offline when its 30-second heartbeat stops.", "High"),
    ("FR-34", "Ransomware alerts", "Raise an alert when file activity on a watched folder matches ransomware "
     "behaviour, and report the time to detect and the files changed before the alert.", "High"),
    ("FR-35", "Alert hand-off", "Send a new executable or script found by a sensor to the agent for "
     "investigation.", "High"),
    ("FR-36", "Alert handling", "Let an analyst change the status of an alert.", "Medium"),
    ("FR-37", "Sigma rules", "Express the recovery-inhibition, ransom-note and decoy detections as Sigma rules.",
     "Medium"),
    ("FR-38", "Reports", "Produce reports in JSON, HTML and PDF.", "High"),
    ("FR-39", "Search", "Search samples and indicators.", "Medium"),
    ("FR-40", "Labels and retraining", "Let an analyst label a sample, and retrain a model from labelled "
     "samples.", "Medium"),
    ("FR-41", "Re-analysis", "Let an analyst re-analyse a sample as a new run.", "Medium"),
    ("FR-42", "Audit log", "Record important actions in an audit log.", "High"),
    ("FR-43", "JSON API", "Provide a JSON API for results, monitoring and sensors.", "Medium"),
    ("FR-44", "AI-service finder", "Find AI services, model names, keys and prompts in programs and scripts.",
     "High"),
    ("FR-45", "Stand-in AI service", "Imitate an AI service inside the VM when a sample names one, without "
     "connecting the VM to a network.", "High"),
    ("FR-46", "AI evidence log", "Record every prompt and answer in a hash-chained log and show them.", "High"),
    ("FR-47", "Answer to action link", "Link each AI answer to the commands and files that follow, and state how "
     "strong the link is.", "High"),
    ("FR-48", "Scheduled tasks", "Tell Windows' own scheduled-task updates apart from new or changed tasks.",
     "Medium"),
    ("FR-49", "VM relay", "Replay the file changes and command lines of every analysis-VM run into the monitoring "
     "console as the sensor win10-sandbox, judging each run by its own event times.", "Medium"),
    ("FR-50", "Category and family", "After the verdict, decide the malware category and the family "
     "separately, each with a confidence band (high, moderate, low, insufficient), the matched rules and the "
     "supporting and contradicting evidence. Name a family only from family-specific signatures, never from "
     "capabilities, and never change the verdict.", "High"),
]

NFR = [
    ("NFR-01", "Security", "A sample is never stored or written in runnable form. Native tools run without a "
     "shell, from an allow-list, with a cleaned environment, a time limit and, on Linux, a 6 GB memory limit."),
    ("NFR-02", "Isolation", "Live execution happens only in a VM that passes the isolation check (no network "
     "adapter, no shared folders, clipboard or drag-and-drop), after a recorded approval, followed by a "
     "snapshot revert."),
    ("NFR-03", "Privacy", "The analysis runs offline: no sample, hash or evidence leaves the machine. Keys "
     "never reach child processes or logs. The AI-service finder stores only the first characters and the SHA-256 of a key."),
    ("NFR-04", "Integrity of evidence", "The FIM baseline is HMAC-signed, AI prompts and answers are kept in a "
     "hash-chained log, and the audit log records who did what."),
    ("NFR-05", "Explainability", "Every verdict names the evidence, the tool and the implementation (native, "
     "library or fallback) behind it; every behaviour score lists the rules and events behind it."),
    ("NFR-06", "Detection quality", "The PE model is tested once on a later time period and reports the malware "
     "caught at 1% false alarms. The behaviour engines report detection rate, false alarms, time to detect and "
     "files lost."),
    ("NFR-07", "Performance", "An upload returns before the analysis ends. Tools have time limits (120 s by "
     "default, 600 s for Ghidra and FLOSS, 900 s for capa). A ransomware alert in monitoring mode should come "
     "within a few seconds."),
    ("NFR-08", "Reliability", "A failing tool never stops an investigation. Runs cut off by a restart are "
     "closed as failed, a frozen VM is forced off and the run repeated, and missing telemetry gives "
     "Inconclusive, never Benign."),
    ("NFR-09", "Robustness", "Damaged, truncated, very large or deliberately hostile files must not crash or "
     "stall the analysis."),
    ("NFR-10", "Usability", "An analyst can read the verdict, the deciding finding and the next steps without "
     "reading tool documentation. Light and dark themes are available."),
    ("NFR-11", "Portability", "One docker compose command starts the system. It also runs directly on Linux and "
     "Windows, and works with internal parsers when native tools are missing."),
    ("NFR-12", "Maintainability", "Tools are plug-ins behind one interface, ransomware rules and thresholds are "
     "YAML files, settings come from environment variables, and automated tests run on every push."),
    ("NFR-13", "Scalability", "Two analyses run at a time on a thread pool; PostgreSQL can hold more data than "
     "SQLite. The system is designed for one workstation."),
]

UC = [
    ("UC-01", "Submit file or encrypted zip", "SOC analyst", "The analyst can open the web console.",
     ["The analyst opens Submit and chooses a file, or an encrypted zip and its password.",
      "The system checks size and name, opens archives in memory and identifies each member by its content.",
      "The system hashes and encrypts each accepted file and creates an analysis run.",
      "The system starts the run (UC-18) and opens the investigation page."],
     "Wrong password, zip bomb, empty or unsupported file: the system rejects that file by name and gives the "
     "reason; nothing is stored for it.",
     "Each accepted sample is encrypted in the vault and has a run."),
    ("UC-18", "Run agent investigation", "Orchestrator agent (system)", "An encrypted sample and a run exist.",
     ["The agent identifies the file, chooses the pipeline and records the tool plan.",
      "The agent runs each baseline tool and records why it runs, the command, the version and the findings.",
      "The agent measures sufficiency; if the evidence is not sufficient it runs tools that close the named "
      "gaps, or asks for dynamic analysis.",
      "For PE files the agent builds the features, scores the file with the model and stores the SHAP values.",
      "The agent correlates all evidence into a verdict, maps ATT&CK, extracts indicators, writes the "
      "narrative and stores the result."],
     "A tool fails or times out: the failure is recorded and the internal parser is used. Eight rounds "
     "reached: the agent concludes and records the remaining gaps.",
     "The run is completed with a verdict, or failed with the reason."),
    ("UC-08", "Approve live execution in the VM", "Senior analyst", "The VMware backend is configured; the "
     "sample is a Windows program (.exe, .dll or .cpl).",
     ["The senior analyst requests dynamic analysis and types an approval note.",
      "The system checks VM isolation and free disk space (at least 8 GB) and records the approval.",
      "The system reverts the VM, copies the sample into the guest user's Temp folder under its submitted "
      "name, starts MalSight's event collector and the stand-in AI "
      "service if the file names one, and runs the sample for the observation time.",
      "The system exports Sysmon and collector events and scans the lab files again.",
      "The behaviour engine scores the run (UC-06); the system powers the VM off, confirms that its process "
      "has stopped, and adds the observed evidence to the investigation.",
      "The system replays the run's file changes into the monitoring console as the sensor win10-sandbox, "
      "where the ransomware engine can raise an alert (UC-11)."],
     "Isolation check fails, too little disk space or no approval: execution is refused and the run keeps its "
     "static verdict. The VM freezes: it is forced off and reverted.",
     "Observed behaviour is part of the run, and the VM is back at its clean snapshot."),
    ("UC-12", "Monitor a machine", "Administrator; monitoring sensor", "The server runs with a sensor token set.",
     ["The administrator starts the sensor on the folders to watch.",
      "The sensor builds the baseline (hash, size, owner, entropy, real type), signs it and places decoy files.",
      "The sensor registers with the server and sends the baseline digest.",
      "The sensor watches the folders, rescans them at intervals and sends a heartbeat every 30 seconds."],
     "Wrong token: the server refuses the sensor. Baseline signature invalid on restart: the sensor reports "
     "tampering. Heartbeat stops: the server shows the sensor offline until it is heard again.",
     "The folders are watched and the sensor appears on the Monitor page."),
    ("UC-13", "Send file events and raise alert", "Monitoring sensor", "A registered sensor is running.",
     ["The sensor sends file changes in batches with its token.",
      "The server stores the events and passes them to the FIM and ransomware engines.",
      "The ransomware engine adds up the signal weights in a 10-second window.",
      "When the score reaches 0.60, or a watched file changes, the server raises an alert with its ATT&CK "
      "techniques, time to detect and files involved."],
     "Batch larger than 8 MB or missing token: the request is refused.",
     "The events are stored and any alert is shown on the Monitor page."),
    ("UC-14", "Hand dropped file to the agent", "Monitoring sensor", "A new executable or script appears in a "
     "watched folder.",
     ["The sensor sends the file content to the hand-off endpoint.",
      "The server stores it through the normal intake (UC-01 steps 2 and 3).",
      "The server starts an agent investigation (UC-18) and links it to the alert."],
     "Hand-off disabled on the sensor: only the event is recorded.",
     "The alert page links to a full investigation of the file."),
    ("UC-11", "Investigate an alert", "SOC analyst", "Alerts exist.",
     ["The analyst opens the Monitor page and selects an alert.",
      "The alert page shows the signals, their weights, the ATT&CK techniques, the files, the timeline, the "
      "time to detect and the files changed before the alert.",
      "If the sensor handed over a file, the analyst opens the linked agent investigation (UC-14, UC-18).",
      "The analyst sets the status (for example acknowledged or resolved)."],
     "Alert not found: the page says so.",
     "The alert has a new status, recorded in the audit log."),
    ("UC-17", "Review AI-driven behaviour", "SOC analyst", "A run of a sample that names an AI service has "
     "finished in the VM.",
     ["The analyst opens the AI tab of the investigation.",
      "The page shows each prompt, the answer given by the stand-in service and the actions that followed.",
      "Each link is marked strong (the command or file contains the answer) or inferred (time and process "
      "only).",
      "The analyst opens the full AI case, whose log and manifest can be verified."],
     "The sample asked nothing: the page states that no prompt was received.",
     "The analyst knows what the sample asked for and what it did with the answer."),
    ("UC-06", "Detonate and score ransomware behaviour", "Senior analyst; analysis VM", "Live execution was "
     "approved (UC-08) and the VM passed the isolation check.",
     ["The system places 55 office files and 3 decoy files in the guest and records their hash, entropy and "
      "header.",
      "While the sample runs, MalSight's ETW collector records which process opens, writes, renames and deletes "
      "which file, and Sysmon records processes, registry changes and command lines.",
      "After the observation time the system scans the lab files again, pairs renamed files with their "
      "originals and lists the files that were changed, encrypted or deleted.",
      "The behaviour engine computes features over 5, 30 and 120 seconds, evaluates its 15 rules and gives a "
      "risk score from 0 to 100 with a confidence and a breakdown.",
      "Findings such as ransomware behaviour (T1486), a touched decoy or a dropped ransom note are added as "
      "evidence, and the correlation engine decides the verdict again."],
     "The sample deletes the event log: the run keeps its static verdict and the missing log is reported. "
     "The sample shows no activity: the result says so and the score stays low.",
     "The investigation shows the risk score, the rules that fired and the changed files."),
]


FR_GROUPS = [(1, "Sample Intake and Storage"), (8, "Static Analysis and Agent Orchestration"),
             (17, "Classification, Verdict and Live Trace"), (24, "Dynamic Analysis in the VM"),
             (30, "File Integrity Monitoring and Alerts"), (38, "Reporting and Management"),
             (44, "LLM-Enabled Malware, Scheduled Tasks and VM Relay")]
NFR_GROUPS = [(1, "Security and Privacy"), (5, "Explainability and Detection Quality"),
              (7, "Performance and Reliability"), (10, "Usability, Portability and Maintainability"),
              (13, "Scalability")]

TRIGGER = {
    "UC-01": "The analyst has a suspicious file or an encrypted sample archive to examine.",
    "UC-18": "A sample is accepted, a re-analysis is requested, or a sensor hands over a file.",
    "UC-08": "The static evidence is not sufficient, or the analyst wants to see what the program does.",
    "UC-12": "The administrator wants the folders of a machine watched.",
    "UC-13": "A file in a watched folder is created, changed, renamed or deleted.",
    "UC-14": "A new executable or script appears in a watched folder.",
    "UC-11": "A new alert appears on the Monitor page.",
    "UC-17": "The investigation reports that the sample names an AI service.",
    "UC-06": "An approved live run starts (UC-08).",
}

# FR number -> (implementation element, use cases)
FR_TRACE = {
    1: ("Upload form and analyze command", "UC-01"), 2: ("In-memory archive extraction", "UC-01"),
    3: ("Intake checks on size, name and type", "UC-01"), 4: ("Magic-byte identification in the router",
                                                              "UC-01, UC-18"),
    5: ("Hashing and similarity hashes", "UC-01, UC-18"), 6: ("SHA-256 duplicate lookup", "UC-01"),
    7: ("Quarantine vault (SC-1)", "UC-01, UC-14"), 8: ("Pipeline router", "UC-18"),
    9: ("Tool plan of each pipeline", "UC-18"), 10: ("Internal fallback parsers", "UC-18"),
    11: ("Evidence records in the database", "UC-03, UC-18"), 12: ("Sufficiency assessment", "UC-02, UC-18"),
    13: ("Escalation rounds of the orchestrator", "UC-02, UC-18"), 14: ("UPX static unpacker", "UC-18"),
    15: ("Script analyser", "UC-18"), 16: ("oletools and PDF analyser", "UC-18"),
    17: ("EMBER2024 XGBoost classifier", "UC-03, UC-18"), 18: ("SHAP explainer", "UC-03"),
    19: ("Correlation engine and local investigator", "UC-03, UC-18"), 20: ("ATT&CK mapping", "UC-03"),
    21: ("Indicator extraction and defanging", "UC-03, UC-05"), 22: ("TLSH and ssdeep comparison", "UC-03"),
    23: ("Agent steps stored before each tool runs", "UC-02"), 24: ("VMware backend, approval record and Temp-folder launch",
                                                                  "UC-08"),
    25: ("Isolation check (vm-check)", "UC-08, UC-16"), 26: ("Snapshot revert and power-off check", "UC-08"),
    27: ("Free-disk check before detonation", "UC-08"), 28: ("Lab files and scans in the guest", "UC-06"),
    29: ("Behaviour engine and its 15 rules", "UC-06"), 30: ("Signed FIM baseline", "UC-12, UC-13"),
    31: ("Decoy planting", "UC-12"), 32: ("File watcher and periodic rescan", "UC-12, UC-13"),
    33: ("Sensor registration and heartbeat API", "UC-12"), 34: ("Ransomware detector and alert creation",
                                                                  "UC-11, UC-13"),
    35: ("Hand-off endpoint", "UC-14"), 36: ("Alert status form", "UC-11"),
    37: ("Sigma rules and matcher", "UC-11"), 38: ("HTML, PDF and JSON report renderers", "UC-04"),
    39: ("Search page", "UC-05"), 40: ("Label form and retraining route", "UC-09, UC-10"),
    41: ("Re-analysis route", "UC-07"), 42: ("Audit log table and page", "UC-15"),
    43: ("JSON API under /api", "UC-03, UC-11"), 44: ("AI-service finder tool", "UC-17, UC-18"),
    45: ("Stand-in AI service in the VM", "UC-08, UC-17"), 46: ("Hash-chained AI log", "UC-17"),
    47: ("Answer-to-action timeline", "UC-17"), 48: ("Scheduled-task check in the guest scan", "UC-06"),
    49: ("VM-to-Monitor relay (sensor win10-sandbox)", "UC-06, UC-11"),
    50: ("Classification engine (category, family, confidence)", "UC-03"),
}

NFR_TRACE = {
    1: ("Vault, execution guard and path tests", "UC-01, UC-18"),
    2: ("vm-check and VMware backend tests", "UC-08, UC-16"),
    3: ("Offline runs; key redaction test", "UC-01, UC-17"),
    4: ("Baseline tamper tests, hash-chain check, audit page", "UC-12, UC-15, UC-17"),
    5: ("Review of the investigation and behaviour pages", "UC-03, UC-06"),
    6: ("Time-split ML test, monitor-eval, VM runs", "UC-06, UC-13, UC-18"),
    7: ("Tool time limits; measured time to detect", "UC-01, UC-13"),
    8: ("Fault tests: failed tool, frozen VM, dead collector", "UC-06, UC-18"),
    9: ("Hostile-input tests", "UC-01, UC-18"),
    10: ("Walkthrough of the investigation page", "UC-03"),
    11: ("docker compose start; fallback parser tests", "UC-18"),
    12: ("Rule and threshold tests; CI on every push", "UC-06, UC-13"),
    13: ("Two analyses run in parallel", "UC-18"),
}


def _grouped(items, groups, text):
    rows, starts = [], dict(groups)
    for i, item in enumerate(items, 1):
        if i in starts:
            rows.append(starts[i])
        rows.append([item[0].replace("-", " "), text(item)])
    return rows


def _shall(desc):
    return "The system shall " + desc[0].lower() + desc[1:]



def ch3_blocks():
    b = [
        ("cover", 3, "Requirement Analysis"),
        ("h1", "Chapter 3: Requirement Analysis"),
        ("p", "This chapter lists the stakeholders of MalSight, specifies its functional and non-functional "
              "requirements, explains the software development life cycle model used, and describes the main use "
              "cases with a traceability matrix and a use case diagram. The requirements cover both modes of "
              "the system: sample analysis (Mode A) and monitoring (Mode B)."),
        ("h2", "3.1 Stakeholders List (Actors)"),
        ("table", "Stakeholders and actors", ["Stakeholder / actor", "Type", "Interest and responsibilities"], [
            ["SOC analyst", "Primary actor", "Submits files, follows and reads investigations, exports reports, "
             "reviews alerts and AI-driven behaviour."],
            ["Senior analyst", "Primary actor", "Also approves live execution in the VM, labels samples, "
             "retrains the model and reviews the audit log."],
            ["Administrator", "Primary actor", "Installs and configures MalSight, native tools, the VM, keys and "
             "sensors; checks VM isolation."],
            ["Monitoring sensor", "System actor", "Watches folders, sends file events and hands new programs or "
             "scripts to the server."],
            ["Orchestrator agent", "System actor", "Plans and runs each investigation and records every "
             "decision."],
            ["Analysis VM", "Secondary actor", "Isolated Windows 10 machine that runs approved samples and "
             "returns Sysmon and collector events."],
            ["SOC manager", "Stakeholder", "Wants faster triage, fewer false alarms and decisions that can be "
             "audited."],
            ["Supervisor and evaluators", "Stakeholder", "Approve the handling of malware and judge the method "
             "and results."],
        ], [1.6, 1.2, 3.7]),
        ("p", "The system has no login, so the three human roles describe who does what; MalSight does not "
              "enforce them. This is stated again in Chapter 5."),

        ("h2", "3.2 System Requirements"),
        ("h3", "3.2.1 Functional Requirements"),
        ("p", "The functional requirements state what the system shall do. They are grouped by the part of "
              "MalSight they belong to: intake, static analysis and the agent, classification and the verdict, "
              "dynamic analysis, file integrity monitoring and alerts, reporting and management, and LLM-enabled "
              "malware."),
        ("table", "Functional Requirements", None, _grouped(FR, FR_GROUPS, lambda r: _shall(r[2])), [0.8, 5.7]),
        ("h3", "3.2.2 Non-Functional Requirements"),
        ("p", "The non-functional requirements define the quality attributes of the system: how secure, "
              "explainable, fast, reliable, usable and maintainable it must be."),
        ("table", "Non-Functional Requirements", None, _grouped(NFR, NFR_GROUPS, lambda r: r[2]), [0.8, 5.7]),

        ("h2", "3.3 Software Development Life Cycle Model"),
        ("p", "MalSight was built with an incremental and iterative model. The system was divided into "
              "increments, each of which delivered working and tested functions. Every increment went through "
              "requirements, design, implementation, automated tests and a manual check before the next one "
              "started, and what was learned from testing on real files went into the next iteration."),
        ("p", "The waterfall model was not suitable because the requirements changed during the project. Tests "
              "on real software showed false alarms that changed the correlation rules, the document and script "
              "pipelines were added after the PE pipeline worked, and the supervisor's feedback in FYP-II added "
              "the detection engines. A throw-away prototype was not suitable either, because the platform "
              "handles live malware and its security controls had to be in place from the first increment."),
        ("table", "Development increments", ["Increment", "Deliverable", "Verification"], [
            ["1", "Secure intake, encrypted vault, PE static pipeline with native tools", "Inert C test corpus"],
            ["2", "Orchestrator agent, evidence assessment, escalation", "Agent unit tests, decision path review"],
            ["3", "Feature schema, ML classifier, SHAP", "EMBER 2018 time-split evaluation"],
            ["4", "Correlation, ATT&CK, indicators, narrative, reports, dashboard", "False-alarm sweep on clean "
             "software"],
            ["5", "Office, PDF and script pipelines", "134, 175 and 195 acceptance checks"],
            ["6", "Live agent trace, rules refined on a real trojan", "Trace tests, real sample analysis"],
            ["7", "EMBER2024 training, comparison and tuning", "Later test weeks and challenge set"],
            ["8", "Approval-gated VMware dynamic analysis", "Isolation check, harmless programs first"],
            ["9", "Event store and FIM engine with signed baseline and decoys", "FIM unit tests"],
            ["10", "Ransomware engine, harmless simulator and benign workloads (Mode B)", "40 attack and 40 benign "
             "runs"],
            ["11", "FIM and ransomware detection inside the analysis VM (Mode A)", "9 attack and 6 benign runs in "
             "the VM"],
            ["12", "Behaviour engine: own ETW collector, 15 YAML rules, risk score", "16 attack and 10 benign runs "
             "in the VM"],
            ["13", "Sigma rules and alert console", "Sigma rule tests"],
            ["14", "LLM-enabled malware: AI-service finder and stand-in AI service", "21 runs in the VM, 12,471 "
             "ordinary files"],
            ["15", "Evaluation on real malware; VM disk guard and power-off check", "55 real samples, static and "
             "in the VM"],
            ["16", "Relay of every VM run into the monitoring console", "Relay tests; real ransomware run in the "
             "VM"],
            ["17", "Sample started from the guest Temp folder under its own name",
             "New unit tests; two real samples run again in the VM"],
            ["18", "Classification engine: malware category and family, each with a confidence",
             "30 unit tests; evaluation on the stored runs of 55 real samples and 4 benign controls"],
        ], [0.9, 3.6, 2.0]),

        ("h2", "3.4 Use Case Description"),
        ("p", "The main use cases are described in full below. The other use cases (follow the agent live, review "
              "an investigation, export a report, search, re-analyse, label, retrain, review the audit log and "
              "check VM isolation) follow the same pattern and are shown in the use case diagram and the "
              "traceability matrix."),
    ]
    for n, (uid, name, actors, pre, steps, alt, post) in enumerate(UC, 1):
        rows = [("Primary Actor", actors), ("Trigger", TRIGGER[uid]), ("Preconditions", pre),
                ("Success Flow", steps), ("Postconditions", post)]
        b.append(("form", "Use Case {0} - {1}".format(n, name), "{0}: {1}".format(uid, name), rows,
                  [1.5, 5.0]))

    b += [
        ("h3", "3.4.1 Requirement Traceability Matrix"),
        ("p", "The Requirement Traceability Matrix links each requirement to the part of MalSight that "
              "implements or verifies it and to the use cases in which it is used."),
        ("table", "Functional Requirement Traceability Matrix", ["Requirement ID", "Implementation Element(s)",
                                                                 "Use Case ID"],
         [[r[0], FR_TRACE[i][0], FR_TRACE[i][1]] for i, r in enumerate(FR, 1)], [1.3, 3.5, 1.7]),
        ("table", "Non-Functional Requirement Traceability Matrix", ["Requirement ID", "Verification Method",
                                                                     "Use Case ID"],
         [[r[0], NFR_TRACE[i][0], NFR_TRACE[i][1]] for i, r in enumerate(NFR, 1)], [1.3, 3.5, 1.7]),

        ("h2", "3.5 Use Case Diagram"),
        ("p", "Figure 3.1 shows the use case diagram. The senior analyst is a specialised SOC analyst who can "
              "also approve live execution, label samples, retrain the model and review the audit log. The "
              "monitoring sensor is a system actor that sends file events and hands dropped files to the "
              "server. The analysis VM is a secondary actor in the detonation use case. Submitting, re-analysing, "
              "approving a live run and the sensor hand-off all include the agent investigation (UC-18), and an "
              "approved live run includes the detonation and behaviour scoring (UC-06). The system has no "
              "external actors: no part of an analysis is sent to an outside service."),
        ("figure", D + "/usecase.png", "Use case diagram of MalSight", 6.5),

        ("h2", "3.6 Chapter Summary"),
        ("p", "This chapter identified eight stakeholders and actors, specified {0} functional and {1} "
              "non-functional requirements, explained the incremental and iterative life cycle with its 17 "
              "increments, described the main use cases of both modes, and traced every requirement to "
              "the part of the system that implements or verifies it. Chapter 4 presents the design that meets these "
              "requirements.".format(len(FR), len(NFR))),
    ]
    return b
