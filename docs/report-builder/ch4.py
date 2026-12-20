"""Chapter 4: System Design."""
D = str(__import__("pathlib").Path(__file__).resolve().parent / "diagrams")

DATA_DICTIONARY = [
    ("samples", [
        ("id", "INTEGER", "PK", "Surrogate key"),
        ("sample_id", "VARCHAR(16)", "UNIQUE, NOT NULL", "Public identifier, e.g. MS-2026-T5G3A"),
        ("original_filename / safe_filename", "VARCHAR(512/256)", "NOT NULL", "Name as uploaded and the sanitised display name"),
        ("md5, sha1, sha256, sha512", "CHAR", "sha256 UNIQUE", "Cryptographic hashes; SHA-256 deduplicates uploads"),
        ("tlsh, ssdeep", "VARCHAR(256)", "INDEX", "Fuzzy hashes for similarity search"),
        ("entropy, chi_square", "FLOAT", "", "Whole-file byte statistics"),
        ("file_format, architecture, bitness", "VARCHAR / INT", "", "Result of content identification"),
        ("vault_path, defang_method, stored_size", "VARCHAR / INT", "NOT NULL", "Location and method of the sealed copy"),
        ("status, tags", "VARCHAR / JSON", "", "Lifecycle status; analyst labels such as confirmed-malicious"),
    ]),
    ("analysis_runs", [
        ("id", "INTEGER", "PK", "Surrogate key"),
        ("run_id", "VARCHAR(24)", "UNIQUE", "Public identifier of one investigation"),
        ("sample_pk", "INTEGER", "FK -> samples.id", "Sample analysed"),
        ("pipeline, status", "VARCHAR", "", "pe/office/pdf/script; queued, running, completed, failed"),
        ("started_at, completed_at, duration_ms", "TIMESTAMP / INT", "", "Timing"),
        ("iterations, stop_reason, sufficiency_score", "INT / VARCHAR / FLOAT", "", "Agent loop outcome"),
        ("verdict, confidence, threat_score, severity", "VARCHAR / FLOAT", "", "Final judgement (0-100 score)"),
        ("malware_family", "VARCHAR(96)", "NULL", "Short label from the classification engine, e.g. Akira (Ransomware)"),
        ("dynamic_requested, dynamic_performed, dynamic_reason", "BOOL / TEXT", "", "Dynamic analysis decision"),
        ("error, config_snapshot", "TEXT / JSON", "", "Failure detail; settings in force for the run"),
    ]),
    ("agent_steps", [
        ("run_pk", "INTEGER", "FK -> analysis_runs.id", "Owning run"),
        ("step_index, iteration", "INTEGER", "", "Order and agent round"),
        ("phase, action, target", "VARCHAR", "", "e.g. escalate / run_tool / ghidra"),
        ("rationale, decision, status", "TEXT / VARCHAR", "", "Why the step happened and its outcome (running, completed, failed)"),
        ("state_delta", "JSON", "", "Plan, tools considered and rejected, command, version, findings, sufficiency"),
    ]),
    ("tool_executions", [
        ("run_pk", "INTEGER", "FK -> analysis_runs.id", "Owning run"),
        ("tool_name, component", "VARCHAR", "", "Tool identifier"),
        ("implementation", "VARCHAR(16)", "", "native, library or fallback"),
        ("tool_version, binary_path, argv", "VARCHAR / JSON", "", "Exactly what ran"),
        ("status, returncode, duration_ms, error", "VARCHAR / INT / TEXT", "", "Execution outcome"),
        ("summary, evidence_count", "JSON / INT", "", "Tool summary and number of findings"),
    ]),
    ("evidence", [
        ("evidence_id", "VARCHAR(20)", "UNIQUE", "Public identifier, e.g. EV-5e6e237835"),
        ("run_pk, sample_pk, tool_execution_pk", "INTEGER", "FK", "Provenance of the finding"),
        ("category, key, value, description", "VARCHAR / TEXT", "", "What was found"),
        ("source_tool, implementation", "VARCHAR", "", "Which tool and backend produced it"),
        ("direction", "VARCHAR(16)", "", "supporting, contradictory or neutral"),
        ("weight, confidence, severity", "FLOAT / VARCHAR", "", "How much it counts"),
        ("attack_technique, context", "VARCHAR / JSON", "", "ATT&CK id and tool-specific detail"),
    ]),
    ("malware_classifications", [
        ("run_pk", "INTEGER", "FK -> analysis_runs.id, UNIQUE", "One classification per run"),
        ("engine_version, status", "VARCHAR", "NOT NULL", "Rule-set version; classified or not classified"),
        ("category_id, category, category_confidence, category_score", "VARCHAR / FLOAT", "INDEX", "Category and its band"),
        ("family_id, family, family_confidence", "VARCHAR", "INDEX", "Family (Unknown when not supported) and its band"),
        ("payload", "JSON", "", "Matched rules, supporting and contradicting evidence, family candidates, reasoning"),
    ]),
    ("classifications / shap_values", [
        ("model_name, model_version, model_source", "VARCHAR", "", "e.g. xgboost / ember"),
        ("label, probability_malicious, calibrated_probability", "VARCHAR / FLOAT", "", "Model output"),
        ("decision_threshold, confidence_band", "FLOAT / VARCHAR", "", "How the probability was read"),
        ("shap_values: rank, feature_name, feature_value, shap_value, direction", "INT / VARCHAR / FLOAT", "FK -> classifications.id", "Per-feature attribution"),
    ]),
    ("iocs / attack_mappings", [
        ("ioc_type, value, defanged_value", "VARCHAR", "", "Indicator and its safe display form"),
        ("confidence, is_benign_known", "FLOAT / BOOL", "", "Reliability and known-benign flag"),
        ("tactic_id, technique_id, subtechnique_id", "VARCHAR", "", "ATT&CK mapping"),
        ("evidence_refs, rationale", "JSON / TEXT", "", "Evidence behind the mapping"),
    ]),
    ("dynamic_runs / dynamic_events", [
        ("backend, simulated, status", "VARCHAR / BOOL", "", "vmware; projection when no VM is configured"),
        ("approval_required, approved_by, approved_at, approval_note", "BOOL / VARCHAR / TIMESTAMP / TEXT", "", "Recorded approval"),
        ("vm_name, snapshot, reverted", "VARCHAR / BOOL", "", "VM used and revert confirmation"),
        ("events: category, operation, process_name, target, offset_ms", "VARCHAR / INT", "FK -> dynamic_runs.id", "Observed Sysmon and collector events"),
    ]),
    ("monitor_sensors / monitor_events / monitor_alerts", [
        ("sensor_id, hostname, platform, roots", "VARCHAR / JSON", "sensor_id UNIQUE", "Registered sensor and the folders it watches"),
        ("baseline_digest, baseline_files, decoys", "VARCHAR / INT", "", "Digest of the HMAC-signed baseline; number of files and decoys"),
        ("events: event_time, category, action, path, old_path", "TIMESTAMP / VARCHAR", "FK -> monitor_sensors.id", "One file change sent by a sensor"),
        ("events: sha256, real_type, entropy_before, entropy_after, decoy", "VARCHAR / FLOAT / BOOL", "", "Content facts used by the FIM and ransomware engines"),
        ("alerts: alert_id, engine, title, severity, score, status", "VARCHAR / FLOAT", "alert_id UNIQUE", "Alert, e.g. AL-2026-XXXXX, raised by the fim or ransomware engine"),
        ("alerts: attack, handoffs, first_event_at, detected_at", "JSON / TIMESTAMP", "", "ATT&CK techniques, linked investigations, time to detect"),
    ]),
    ("audit_log", [
        ("actor, action", "VARCHAR", "INDEX(action)", "Who did what, e.g. dynamic.request or monitor.handoff"),
        ("target_type, target_id", "VARCHAR", "", "Object acted on"),
        ("outcome, source_ip, control", "VARCHAR", "", "Result, origin and security control involved"),
        ("detail, created_at", "JSON / TIMESTAMP", "", "Context and time"),
    ]),
]




def ch4_blocks():
    b = [
        ("cover", 4, "System Design"),
        ("h1", "Chapter 4: System Design"),
        ("p", "This chapter presents the design of MalSight, from the architecture down to the database, using the "
              "UML views required by the template. Every diagram describes the system as it is built. Each diagram is "
              "drawn from a PlantUML or Graphviz text source kept in the repository, and an editable draw.io "
              "file is generated from the same source, so the figure and the editable file always match. "
              "The diagrams are drawn upright to fit a portrait page. The design of "
              "the three detection engines, which are the project's own work in FYP-II, is explained in Section "
              "4.1.1."),

        ("h2", "4.1 Architecture Diagram"),
        ("p", "MalSight is a modular monolith: one Python process holds the web server, the JSON API, the agent and "
              "the detection engines, and analyses run on a thread pool with two workers. The database, the "
              "analysis VM and the monitoring sensor are separate. Figure 4.1 shows the layers. The presentation "
              "layer (web console, JSON API and command line) passes files to the intake layer, which identifies, "
              "hashes and encrypts them and chooses a pipeline. In the agentic analysis layer the orchestrator "
              "agent runs the pipeline's baseline tools, asks the evidence assessor whether the evidence is "
              "sufficient, and runs further tools or an approved VM run only to close named gaps. The detection "
              "engines turn VM telemetry and sensor events into behaviour evidence and alerts. The intelligence "
              "layer turns all evidence into a model score, SHAP values, a verdict with ATT&CK mappings and "
              "indicators, and a narrative written by MalSight's own rule-based investigator. No part of an "
              "analysis is sent to an outside service. The output and storage layer holds the database and renders reports."),
        ("figure", D + "/architecture.png", "Layered architecture of MalSight", 5.8),
        ("table", "Architectural components", ["Component", "Responsibility", "Module"], [
            ["Sample input and pre-processing", "Upload, encrypted zip, validation, real type, hashes, vault",
             "ingest/, core/security.py"],
            ["Analysis router", "Pipeline and tool plan for each file type", "router/analysis_router.py"],
            ["Orchestrator agent", "Collect, assess, escalate; records every decision", "agent/orchestrator.py"],
            ["Static tool layer", "14 tools behind one interface, each with a fallback", "tools/"],
            ["Evidence assessment", "Sufficiency score and named gaps", "assessment/evaluator.py"],
            ["Features and ML", "EMBER2024 vectors, XGBoost model, SHAP", "features/, ml/"],
            ["Dynamic analysis", "VMware control, isolation check, approval, revert", "dynamic/sandbox.py, "
             "dynamic/vmware.py"],
            ["In-VM FIM", "Lab files and decoys, scans before and after the run", "dynamic/guest_fim.py"],
            ["Behaviour engine", "Telemetry, features over time windows, 15 rules, risk score", "behaviour/"],
            ["LLM-malware engine", "Stand-in AI service, hash-chained log, answer-to-action links",
             "dynamic/llm_lab.py, llm_engine/"],
            ["Monitoring", "Sensor, signed baseline, ransomware score, alerts, hand-off, VM relay", "monitor/"],
            ["Correlation", "Verdict, threat score, ATT&CK, indicators, Sigma matcher", "intel/"],
            ["Narrative", "Plain-English summary written by MalSight's own rule-based investigator from the stored evidence", "ai/investigator.py"],
            ["Reporting", "PDF, HTML and JSON from one data structure", "reporting/"],
            ["Web console", "Pages, live trace, Monitor and alert pages, API", "web/"],
            ["Database", "20 tables, PostgreSQL or SQLite", "db/"],
        ], [1.7, 2.9, 1.9]),

        ("h3", "4.1.1 Design of the Detection Engines"),
        ("p", "For file integrity monitoring, the sensor stores, for each watched file, the path, SHA-256, size, "
              "modification time, owner, Shannon entropy and real type read from the first bytes. The baseline is "
              "signed with HMAC-SHA-256 using a key derived from the sensor's secret token, and the server keeps the digest it "
              "received at registration, so an edited baseline is detected on either side. Changes arrive in real "
              "time from inotify (ReadDirectoryChangesW on Windows) and from a periodic rescan. A rename is paired "
              "with its source, and changes in sensitive locations are mapped to ATT&CK, for example the Startup "
              "folder to T1547 and the hosts file or a web root to T1565."),
        ("p", "In monitoring mode the ransomware detector looks at a 10-second window per sensor and adds the "
              "weights of the signals present. No single signal except a touched decoy can reach the alert "
              "threshold of 0.60 alone. A change counts as encryption only when a file of a known type has also "
              "lost its header: either its content (or its first 4 KB) now looks random, or its entropy rose by "
              "at least 1.5 bits per byte, which catches intermittent encryption. Compressed files keep their headers, so they do not raise "
              "alarms."),
        ("table", "Signal weights of the monitoring ransomware detector", ["Signal", "Weight"], [
            ["Decoy file touched", "0.70"], ["Encrypted content (entropy rise and header lost)", "0.45"],
            ["Recovery inhibition command (T1490)", "0.30"], ["Mass modification (more than 20 files in 10 s)", "0.20"],
            ["Same new extension on many files", "0.15"], ["Same ransom note in many folders", "0.15"],
        ], [4.5, 1.0]),
        ("p", "The analysis VM has no network adapter, so no sensor inside it can stream events while a sample "
              "runs. After each run, a relay hands the VM's file changes to the monitoring service as the sensor "
              "win10-sandbox. The changes come from the before and after scans of the file lab, sorted by their "
              "modification times in the guest, together with the sample's command lines from Sysmon. They take "
              "the same path as a live sensor's batch: they are stored as events, scored by the ransomware "
              "detector and can raise FIM and ransomware alerts. Each run gets a new detector that judges by the "
              "events' own times, so time to detect and files lost describe the run itself. Every run starts "
              "from the clean snapshot with a new baseline, so a new baseline digest at each registration is "
              "expected and is not reported as tampering. Runs that were only projected, without execution, are "
              "not relayed, and a failed relay is logged without stopping the investigation."),
        ("p", "Behaviour engine in the analysis VM. A small C# collector written for this project uses Event "
              "Tracing for Windows to record which process created, wrote, renamed or deleted each file. Its "
              "events are joined with Sysmon records and the lab-file scans, and every event is linked to its "
              "process. Features are computed over windows of 5, 30 and 120 seconds, and each change is placed in "
              "one of three encryption classes: A (overwritten in place), B (moved, encrypted and moved back) or "
              "C (encrypted copy written and original deleted). Fifteen YAML rules (RDX-001 to RDX-015) fire on "
              "these features, and all thresholds are kept in one file. The risk score is 100 x (1 - e^(-S/41)), "
              "where S is the sum of six capped categories plus a bonus of 10 when three or more categories have "
              "evidence. A score of 75 or more is Ransomware, 50 to 74 Suspicious and below 50 Benign; a confidence "
              "below 0.6 gives Inconclusive."),
        ("table", "Score categories of the behaviour engine", ["Category", "Cap", "Example rules"], [
            ["File impact", "30 (15 without content or decoy evidence)", "RDX-002 mass high-entropy rewrite, "
             "RDX-003 mass extension change"],
            ["Content", "30", "RDX-005 copy, encrypt, delete; RDX-015 slow encryption"],
            ["Decoy files", "25", "RDX-001 canary file tampered"],
            ["Recovery", "20", "RDX-004 shadow copy deletion, RDX-007 recovery disabled"],
            ["Process", "10", "RDX-008 service stop burst, RDX-013 script written then executed"],
            ["Persistence", "10", "RDX-010 Run key, RDX-011 wallpaper change"],
        ], [1.3, 2.0, 3.2]),
        ("p", "For LLM-enabled malware, the AI-service finder looks for AI hostnames, API paths, model names, keys and "
              "prompts in the file; a prompt that asks for code or commands makes the file suspicious. When an "
              "approved sample names an AI service, the VM's hosts file points that name to the VM itself, a "
              "certificate is made for that run only, and a stand-in service that speaks the OpenAI and Ollama "
              "formats answers with harmless marker commands. Every prompt and answer is stored by SHA-256 in a "
              "hash-chained log. Each answer is then linked to the processes and files that follow within 30 "
              "seconds: the link is strong when the command line or file contains the answer exactly, and "
              "inferred when only the time and process match. An answer that is run as a command is a high "
              "finding (T1059). The VM still has no network adapter."),
        ("p", "**Classification engine.** Once correlation has decided the verdict, a separate engine decides "
              "what kind of malware the file is and which family it belongs to. It never changes the verdict. "
              "Its rules are data files: a taxonomy of 21 categories and 54 families with their aliases, 34 "
              "indicators with 3 contradictions, and 20 category rules (MS-CLS-001 to MS-CLS-020). An indicator "
              "is one underlying behaviour, such as deleting shadow copies, and counts once, at the most reliable "
              "source that reported it: observed in the VM 1.0, YARA 0.9, capa 0.8, threat intelligence 0.7, file "
              "structure and strings 0.6, projected behaviour 0. A rule's score is the sum of weight times source "
              "factor, minus contradictions such as a valid signature. The confidence is high only with a score "
              "of at least 6 and two kinds of evidence, so one tool alone can never reach it. A family is named "
              "only from a signature written for that family; two rules by different authors give high "
              "confidence, and capabilities never name a family. The result is stored per run and shown in the "
              "trace, the run page and the reports."),

        ("h2", "4.2 Domain Model"),
        ("p", "Figure 4.2 shows the main concepts. An analyst submits samples, and each sample can be analysed in "
              "several runs, so re-analysis keeps the history. A run records agent steps and tool executions, and "
              "each execution produces evidence. A run may have one classification explained by SHAP values, and "
              "it produces ATT&CK mappings, indicators, reports and at most one dynamic run. A dynamic run may be "
              "scored by the behaviour engine and may record AI exchanges. On the monitoring side a sensor sends "
              "file events and raises alerts; an alert groups events and can hand a sample to the agent."),
        ("figure", D + "/domain.png", "Domain model", 6.0),

        ("h2", "4.3 Entity Relationship Diagram (ERD)"),
        ("p", "The database has 20 tables (Figure 4.3). To keep the figure readable it shows only the keys of "
              "each table; all columns are listed in the data dictionary below. analysis_runs is the centre of the analysis side: every "
              "finding, step, classification and report refers to the run that produced it, so each result can be "
              "traced. The three monitor tables hold sensors, file events and alerts. JSON columns keep "
              "tool-specific detail so that a new tool needs no schema change. The same models run on PostgreSQL "
              "16 in Docker and on SQLite for single-user use; tables are created at start-up and there are no "
              "migrations."),
        ("figure", D + "/erd.png", "Entity relationship diagram (keys only)", 6.5),
        ("p", "The data dictionary of the main tables follows. Every table also has an integer primary key id and "
              "a created_at time."),
    ]
    for table_name, rows in DATA_DICTIONARY:
        b.append(("table", "Data dictionary: {0}".format(table_name), ["Field(s)", "Type", "Constraint",
                                                                       "Description"],
                  [list(r) for r in rows], [2.1, 1.3, 1.2, 1.9]))
    b += [
        ("h2", "4.4 Class Diagrams"),
        ("p", "Figure 4.4 shows the main classes. AnalysisRunner runs investigations on a thread pool and creates "
              "an OrchestratorAgent for each run. The agent keeps an InvestigationState and works through "
              "abstractions: every analysis tool extends StaticTool and returns a StaticToolResult from a "
              "ToolContext, so a new tool needs no change to the agent. The agent records each "
              "AssessmentResult, passes features to the MalSightClassifier, whose prediction the Explainer "
              "explains with SHAP, and ends with a CorrelationResult, which the LocalInvestigator turns into the "
              "narrative and the ReportService into reports."),
        ("figure", D + "/class.png", "Class diagram: investigation and static analysis", 6.5),
        ("p", "Figure 4.5 shows the classes of dynamic analysis and monitoring. DynamicBackend has two "
              "implementations: ProjectionBackend, which only predicts behaviour from the static evidence, and "
              "VMwareBackend, which controls the analysis VM through Vmrun (revert, start, stop, force off, copy "
              "and run). VMwareBackend passes telemetry to the BehaviourEngine, starts the LlmLab and its "
              "hash-chained EvidenceStore when the sample names an AI service, and relays the run's file changes "
              "to the MonitorService. MonitorService owns one RansomwareDetector per sensor, checks the "
              "sensor's signed Baseline and hands dropped files to the AnalysisRunner."),
        ("figure", D + "/class_dynamic.png", "Class diagram: dynamic analysis and monitoring", 6.5),

        ("h2", "4.5 Sequence Diagram"),
        ("p", "Figure 4.6 shows the sequence for submitting a sample. The web request returns as soon as the sample "
              "is encrypted and the run created; the analysis runs on a worker thread. Before each tool starts, the "
              "agent saves a step marked running, with the reason for the choice, so the analyst's page can show "
              "the investigation live. The page shows the step in plain words first (what the agent is checking "
              "and why) and keeps the exact command under Technical details. Assessment and escalation repeat until the evidence is sufficient, no tool "
              "can close the remaining gaps, or eight rounds have been used. If a senior analyst approved a live "
              "run, the agent performs it before classification and adds the behaviour and AI evidence. After "
              "correlation has decided the verdict, the classification engine adds the category and family."),
        ("figure", D + "/sequence.png", "Sequence diagram: submitting and investigating a sample", 6.5),

        ("h2", "4.6 Activity Diagram"),
        ("p", "Figure 4.7 and Figure 4.8 show the investigation as an activity diagram in two parts. Figure 4.7 covers "
              "intake up to the baseline tools; Figure 4.8 shows the agent loop and its decision points: whether the evidence is sufficient, whether tools remain that could close the named gaps, and "
              "whether an approved dynamic run is available."),
        ("figure", D + "/activity.png", "Activity diagram, part 1: intake and baseline tools", 2.2),
        ("figure", D + "/activity_agent.png", "Activity diagram, part 2: agent loop and verdict", 4.6),

        ("h2", "4.7 State Transition Diagram"),
        ("p", "Figure 4.9 shows the states of an analysis run. A run is queued when its sample is encrypted, goes "
              "through collecting, assessing, escalating, weighing and concluding, and ends completed or failed. A "
              "run left queued or running by a server restart is closed as failed at start-up with an explanation "
              "and can be re-analysed."),
        ("figure", D + "/state.png", "State transition diagram of an analysis run", 6.5),

        ("h2", "4.8 Component Diagram"),
        ("p", "Figure 4.10 shows the software components (Python packages) and their dependencies. Native tools are "
              "reached only through the execution guard (security control SC-2), and the vault (SC-1) and path "
              "checks (SC-3) are in malsight.core. The packages added in FYP-II are malsight.behaviour, "
              "malsight.llm_engine, malsight.monitor, the guest_fim and llm_lab modules of malsight.dynamic, and "
              "the classifier module of malsight.intel with its rule files. The orchestrator calls the relay "
              "module of malsight.monitor after each VM run."),
        ("figure", D + "/component.png", "Component diagram", 6.5),

        ("h2", "4.9 Deployment Diagram"),
        ("p", "Figure 4.11 shows the deployment. In the normal set-up MalSight runs in two Docker containers "
              "(application and PostgreSQL 16) on the analyst's workstation, published only on 127.0.0.1:8000. The "
              "application container runs as user 10001 with all Linux capabilities dropped. Live VM analysis "
              "needs VMware on the host, so for it the server is started directly on the host (port 8001) and "
              "controls the Windows 10 VM with vmrun (VMware Workstation 17.6.4 on Ubuntu). The sample is started "
              "from the guest user's Temp folder under its submitted file name, as a user would open it from an "
              "archive; if that folder cannot be found, it runs from C:\\malsight instead. The VM has no network "
              "adapter and there is no second VM or simulated internet. Sysmon 15.3 with PowerShell script-block "
              "logging, the ETW collector and the stand-in AI service run inside it. Before a run the server "
              "checks that at least 8 GB is free on the VM's drive; after a run it powers the VM off, confirms "
              "that the VM process has stopped and reverts to the snapshot clean-baseline. The monitoring sensor "
              "runs on a separate monitored machine and sends events, heartbeats and dropped files to the server "
              "over HTTP with a shared token. The analysis VM appears in the same console as the sensor "
              "win10-sandbox, but its changes are relayed by the server after each run, not sent from the guest. "
              "No external cloud service is part of the deployment."),
        ("figure", D + "/deployment.png", "Deployment diagram", 6.5),

        ("h2", "4.10 Data Flow Diagram"),
        ("p", "Figure 4.12 is the context diagram (level 0). Analysts send files, labels, queries and alert status "
              "changes and receive verdicts, evidence, alerts and reports. A senior analyst supplies approvals for "
              "live execution. The sensor sends file events and dropped files, the analysis VM exchanges an "
              "approved sample for telemetry. There is no external service in the diagram. Figure 4.13 breaks the "
              "system into eight processes and five data stores. In the level-1 diagram the file changes of each "
              "VM run also flow from process 4.0 to process 7.0, the relay described in Section 4.1.1."),
        ("figure", D + "/dfd0.png", "Data flow diagram, level 0 (context)", 5.5),
        ("figure", D + "/dfd1.png", "Data flow diagram, level 1", 5.8),
        ("p", "Two properties can be seen in the level-1 diagram. Sample bytes leave the vault (D1) only into "
              "memory for analysis, or to the isolated VM after approval; they are never written back as a "
              "runnable file on the host. And the processes that change state also write to the audit log (D4), "
              "which supports the accountability goals in Chapter 5."),
    ]
    return b
