"""Chapter 3: Requirement Analysis."""
D = str(__import__("pathlib").Path(__file__).resolve().parent / "diagrams")

FR = [
    ("FR-01", "Sample submission", "The system shall accept a single file or an AES/ZipCrypto-encrypted ZIP archive (default password *infected*) through the web interface, the REST API and the command line.", "High"),
    ("FR-02", "Safe archive handling", "The system shall open archives in memory, reject zip bombs, cap the member count and sizes, and reduce member paths to a base name.", "High"),
    ("FR-03", "Content identification", "The system shall identify every file by its magic bytes and content, not by its extension, and flag extension mismatches.", "High"),
    ("FR-04", "Hashing", "The system shall compute MD5, SHA-1, SHA-256, SHA-512, TLSH and ssdeep for every sample.", "High"),
    ("FR-05", "Quarantine sealing", "The system shall seal every sample with AES-256-GCM before storage so that no runnable copy exists on disk.", "High"),
    ("FR-06", "Pipeline routing", "The system shall route each file to the PE, Office, PDF or script pipeline and reject unsupported formats with a reason.", "High"),
    ("FR-07", "Baseline static analysis", "The system shall run the baseline tools of the chosen pipeline (e.g. reputation, DIE, LIEF, pefile, YARA, FLOSS, capa and UPX unpacking for PE files).", "High"),
    ("FR-08", "Evidence assessment", "The system shall score evidence sufficiency from separation, category coverage and volume, and name the gaps that remain.", "High"),
    ("FR-09", "Agentic escalation", "The system shall choose further tools (e.g. Ghidra, similarity) only to close named gaps, cheapest first, at most three per round, within an iteration budget.", "High"),
    ("FR-10", "Decision transparency", "The system shall record and display for every step which tool was chosen, why, the exact command or library, its version and its strongest findings, live during the run.", "High"),
    ("FR-11", "Document analysis", "The system shall detect VBA and Excel 4.0 macros, auto-run triggers, DDE, remote templates, embedded objects and RTF exploits in Office files.", "High"),
    ("FR-12", "PDF analysis", "The system shall detect JavaScript, reader-exploit APIs, heap sprays, launch and auto-run actions, attachments and obfuscated names in PDF files.", "High"),
    ("FR-13", "Script analysis", "The system shall decode nested encodings (base64, character codes, escapes, carets, split strings) and detect downloader, execution and defence-evasion behaviour in scripts.", "High"),
    ("FR-14", "Feature extraction", "The system shall build a versioned feature vector for every Windows program.", "High"),
    ("FR-15", "ML classification", "The system shall score Windows programs with a calibrated classifier trained on a real corpus (EMBER) and report the model, its source and confidence band.", "High"),
    ("FR-16", "Explainability", "The system shall compute SHAP attributions and show the features that raised or lowered the score.", "High"),
    ("FR-17", "Verdict and threat score", "The system shall combine evidence, corroboration rules and the model score into a verdict (benign, suspicious, malicious, unknown), a 0-100 threat score and a severity.", "High"),
    ("FR-18", "ATT&CK and IOCs", "The system shall map evidence to MITRE ATT&CK techniques and extract defanged indicators of compromise.", "High"),
    ("FR-19", "Family inference", "The system shall infer a behavioural family class (e.g. ransomware, RAT, injector) and state that it is a class, not an attribution.", "Medium"),
    ("FR-20", "Similarity", "The system shall find previously analysed samples with similar fuzzy hashes.", "Medium"),
    ("FR-21", "Narrative", "The system shall write an analyst narrative grounded only in stored evidence, using a local engine or, optionally, the Claude API.", "Medium"),
    ("FR-22", "Reporting", "The system shall export reports in PDF, HTML and JSON.", "High"),
    ("FR-23", "Search and intelligence views", "The system shall provide search across samples and indicators, an ATT&CK coverage view and an indicator view.", "Medium"),
    ("FR-24", "Analyst labels and retraining", "The system shall let analysts label samples and retrain the classifier from labelled samples.", "Medium"),
    ("FR-25", "VirusTotal comparison", "On request, the system shall look up only the SHA-256 on VirusTotal with the analyst's key and display the engines' results beside its own verdict, without changing it.", "Medium"),
    ("FR-26", "Dynamic analysis (extension)", "On recorded approval, the system shall detonate a Windows program in an isolated VM, collect Sysmon events and revert the VM; without approval it shall show a labelled behavioural projection.", "Medium"),
    ("FR-27", "Audit log", "The system shall record uploads, re-analyses, labels, exports, lookups and approvals with actor, time and outcome.", "High"),
    ("FR-28", "REST API", "The system shall expose all main functions as JSON endpoints.", "Medium"),
]

NFR = [
    ("NFR-01", "Security", "Samples are never stored or written in runnable form; native tools run with an allowlist, no shell, scrubbed environment and timeouts."),
    ("NFR-02", "Isolation", "Live execution happens only inside a VM that passes an isolation pre-flight check, after recorded approval, followed by a snapshot revert."),
    ("NFR-03", "Privacy", "Only a hash leaves the machine, and only on request; API keys never reach child processes or logs."),
    ("NFR-04", "Explainability", "Every verdict names the evidence, the tool and the implementation (native, library or fallback) behind it."),
    ("NFR-05", "Accuracy", "Zero false alarms on the crafted clean documents and scripts; time-split ROC AUC of at least 0.95 for the PE model."),
    ("NFR-06", "Performance", "Documents and scripts are analysed in seconds; a typical PE file in under three minutes including Ghidra; the web page stays responsive while analyses run."),
    ("NFR-07", "Reliability", "A failing tool never aborts an investigation; it is recorded and the fallback parser takes over. Runs interrupted by a restart are closed honestly."),
    ("NFR-08", "Robustness", "Hostile input (truncated, corrupted, huge or deliberately pathological files) must never crash or stall the analysis."),
    ("NFR-09", "Usability", "A Tier-1 analyst can read the verdict, decisive finding and next steps without consulting tool documentation; light and dark themes; responsive layout."),
    ("NFR-10", "Portability", "One `docker compose up` brings up the complete system; the application also runs natively on Windows with Python 3.11+."),
    ("NFR-11", "Maintainability", "Tools are plug-ins behind one interface; configuration lives in one settings module; automated tests cover every component."),
    ("NFR-12", "Scalability", "Analyses run on a bounded thread pool; the database can be PostgreSQL for multi-user use."),
    ("NFR-13", "Auditability", "Security-relevant actions are written to an append-only audit table."),
    ("NFR-14", "Honesty of results", "Models are evaluated on a later period than their training data; uncertainty is reported as 'unknown', never as 'benign'."),
]

UC = [
    ("UC-01", "Submit sample", "SOC Analyst", "The analyst can open the dashboard.",
     ["The analyst opens Submit and chooses a file or an encrypted ZIP and its password.",
      "The system validates size and name, opens archives in memory and identifies each member.",
      "The system hashes and seals each accepted file and creates an analysis run.",
      "The system queues the run (UC-02) and redirects to the investigation list with a notice of accepted and rejected files."],
     "Wrong password, zip bomb, empty or unsupported file: the system rejects it by name with the reason; nothing is stored.",
     "Each accepted sample is sealed and has a queued run."),
    ("UC-02", "Run agentic investigation", "System (Orchestrator agent); Analysis tools", "A sealed sample and a queued run exist.",
     ["The agent identifies and routes the sample and records the tool plan and the tools left out.",
      "The agent runs each baseline tool, recording why it runs, the command, version and findings.",
      "The agent assesses sufficiency; if not sufficient it chooses tools that close named gaps and runs them.",
      "For Windows programs the agent builds features, classifies and computes SHAP values.",
      "The agent correlates all evidence into a verdict, maps ATT&CK, extracts IOCs, writes the narrative and stores the result."],
     "A tool fails or times out: the failure is recorded and the fallback parser is used. Budget reached: the agent concludes and records the gaps.",
     "The run is completed with a verdict, or failed with the reason."),
    ("UC-04", "Watch agent trace", "SOC Analyst", "A run exists.",
     ["The analyst opens the investigation while it runs.",
      "The page shows a live console with the step in progress, the reason it was chosen and elapsed time.",
      "When the run ends the page reloads with the full result; the Agent trace tab keeps every step."],
     "The server restarts during the run: the run is closed as interrupted and can be re-analysed.",
     "The analyst can explain every tool choice."),
    ("UC-05", "Export report", "SOC Analyst", "A completed run exists.",
     ["The analyst chooses PDF, HTML or JSON and presses Export report.",
      "The system renders the report and stores it by identifier.",
      "The system records the export in the audit log and returns the file."],
     "Renderer unavailable: only the available formats are offered.",
     "A report file is stored and downloaded."),
    ("UC-09", "Compare with VirusTotal", "SOC Analyst; VirusTotal", "A VirusTotal API key is configured; a run exists.",
     ["The analyst opens the VirusTotal tab and requests a lookup.",
      "The system sends only the SHA-256 to VirusTotal.",
      "The system stores the result separately from the evidence and shows engines flagged, names, first-seen date and an agreement sentence.",
      "The system records the lookup in the audit log."],
     "No key, file unknown to VirusTotal, rate limit or network error: a plain message is shown; the verdict is unchanged.",
     "A comparison is visible; MalSight's verdict is unchanged."),
    ("UC-10/11", "Request and approve dynamic analysis", "SOC Analyst; Senior Analyst / Supervisor", "The VMware backend is configured and the VM passes the isolation check.",
     ["The analyst requests dynamic analysis with an approval note (ticket reference).",
      "The system re-checks VM isolation and the clean snapshot, and records the approval.",
      "The system reverts the VM, copies the sample in, runs it for the configured time and exports Sysmon events.",
      "The system powers off and reverts the VM, stores the observed events and re-assesses the evidence."],
     "Isolation check fails or no approval: execution is refused and a projection is shown instead. Revert fails: an alert is logged and shown.",
     "Behaviour evidence is attached to the run; the VM is back at its clean snapshot."),
    ("UC-07/12", "Label sample and retrain", "SOC Analyst; Senior Analyst", "Completed runs exist.",
     ["The analyst marks samples as confirmed malicious or confirmed benign.",
      "The senior analyst starts retraining from the System page.",
      "The system refuses if fewer than the minimum labelled samples exist; otherwise it trains, calibrates and stores the model with a model card."],
     "Too few labels: a message states how many more are needed.",
     "A new model and its metrics are available."),
]


def ch3_blocks():
    b = [
        ("cover", 3, "Requirement Analysis"),
        ("h1", "Chapter 3: Requirement Analysis"),
        ("p", "This chapter identifies the stakeholders of MalSight, specifies its functional and non-functional "
              "requirements, justifies the software development life cycle model, and describes the use cases with "
              "a traceability matrix and a use case diagram."),
        ("h2", "3.1 Stakeholders List (Actors)"),
        ("table", "Stakeholders and actors", ["Stakeholder / actor", "Type", "Interest and responsibilities"], [
            ["SOC Analyst (Tier-1)", "Primary actor", "Submits samples, reads verdicts and evidence, exports reports, labels samples, compares with VirusTotal."],
            ["Senior Analyst / Incident Responder", "Primary actor", "Reviews escalated cases, approves detonation in the isolated VM, retrains the model, reviews the audit log."],
            ["System Administrator", "Primary actor", "Deploys and configures MalSight, native tools, the VM backend and API keys."],
            ["SOC Manager", "Stakeholder", "Needs faster triage, fewer false positives and auditable decisions."],
            ["Project Supervisor / Evaluators", "Stakeholder", "Approve live-malware handling; assess correctness and methodology."],
            ["Orchestrator agent", "System actor", "Plans and runs the analysis, records every decision."],
            ["Analysis tools (capa, FLOSS, Ghidra, YARA, DIE, oletools)", "Secondary actor", "Produce evidence when invoked."],
            ["VirusTotal", "External system", "Returns engine detections for a hash, on request."],
            ["Claude API (optional)", "External system", "Writes a richer narrative from evidence only, when enabled."],
            ["Dataset providers (EMBER, EMBER2024)", "External stakeholder", "Provide labelled feature data for training."],
        ], [1.9, 1.2, 3.4]),

        ("h2", "3.2 System Requirements"),
        ("h3", "3.2.1 Functional Requirements"),
        ("p", "Table 3.2 lists the functional requirements. Priority *High* marks requirements needed for the core "
              "investigation; *Medium* marks requirements that extend it."),
        ("table", "Functional requirements", ["ID", "Requirement", "Description", "Priority"],
         [list(r) for r in FR], [0.6, 1.3, 3.9, 0.7]),
        ("h3", "3.2.2 Non-Functional Requirements"),
        ("table", "Non-functional requirements", ["ID", "Quality attribute", "Requirement"],
         [list(r) for r in NFR], [0.7, 1.3, 4.5]),

        ("h2", "3.3 Software Development Life Cycle Model"),
        ("p", "MalSight was developed with an **incremental and iterative model**. The full system was divided into "
              "increments that each delivered working, tested functionality; every increment passed through "
              "requirements, design, implementation, automated testing and manual verification before the next "
              "began, and feedback from testing on real files fed into the next iteration."),
        ("p", "This model was chosen over the waterfall model because the requirements of a research system evolve: "
              "testing on real software revealed false alarms that changed the correlation rules, and the decision "
              "to add document and script pipelines was made after the PE pipeline worked. It was chosen over a "
              "pure prototyping model because each increment had to be secure and production-quality: the platform "
              "handles live malware, so security controls could not be added later."),
        ("table", "Development increments", ["Increment", "Deliverable", "Verification"], [
            ["1", "Secure intake, sealing vault, PE static pipeline with native tools", "Inert C test corpus, 124 checks"],
            ["2", "Orchestrator agent, evidence assessment, escalation", "Agent unit tests, decision path review"],
            ["3", "Feature schema, ML classifier, SHAP", "EMBER 2018 time-split evaluation"],
            ["4", "Correlation, ATT&CK, IOCs, narrative, reports, dashboard", "Clean-software false-alarm sweep"],
            ["5", "Office, PDF and script pipelines", "134, 175 and 195 acceptance checks"],
            ["6", "Agent transparency (live trace), VirusTotal comparison, rule refinement from a real trojan", "Trace tests; real sample comparison"],
            ["7", "EMBER2024 training and model comparison", "Later-period test set and challenge set"],
            ["8", "Approval-gated VMware dynamic analysis", "Isolation pre-flight; harmless-file detonation first"],
        ], [0.9, 3.5, 2.1]),

        ("h2", "3.4 Use Case Descriptions"),
        ("p", "The fully dressed descriptions of the principal use cases follow. The remaining use cases (view "
              "investigation, search, re-analyse, review audit log, configure, use the REST API) follow the same "
              "pattern and appear in the use case diagram and the traceability matrix."),
    ]
    for uid, name, actors, pre, steps, alt, post in UC:
        rows = [["Use case ID", uid], ["Name", name], ["Actors", actors], ["Pre-condition", pre],
                ["Main flow", " ".join("{0}. {1}".format(i + 1, s) for i, s in enumerate(steps))],
                ["Alternative / exception flow", alt], ["Post-condition", post]]
        b.append(("table", "Use case {0}: {1}".format(uid, name), ["Field", "Description"], rows, [1.6, 4.9]))

    b += [
        ("h3", "3.4.1 Requirement Traceability Matrix"),
        ("p", "Table 3.12 traces each objective of Chapter 1 to the functional requirements, the use cases that "
              "realise them and the tests that verify them."),
        ("table", "Requirement traceability matrix", ["Objective", "Functional requirements", "Use cases", "Verified by"], [
            ["O1 Automated safe pipeline", "FR-01 to FR-06", "UC-01, UC-02", "test_security, test_archive, acceptance tests"],
            ["O2 Multi-source extraction", "FR-07, FR-11 to FR-13", "UC-02", "Static, Office, PDF and script acceptance (628 checks)"],
            ["O3 Agentic orchestration", "FR-08 to FR-10", "UC-02, UC-04", "test_agent_trace, decision path"],
            ["O4 Feature vector and ML", "FR-14, FR-15, FR-24", "UC-02, UC-07/12", "test_datasets, EMBER time-split evaluation"],
            ["O5 Explainable AI", "FR-10, FR-16, FR-21", "UC-03, UC-04", "SHAP tests, trace tests"],
            ["O6 Reduce false positives", "FR-17, FR-19, FR-20, FR-25", "UC-02, UC-09", "Clean-software sweep, test_corroboration, test_fp_regressions"],
            ["O7 SOC reporting", "FR-18, FR-22, FR-23, FR-27, FR-28", "UC-03, UC-05, UC-06", "Report renderer tests, web page tests"],
            ["O8 Controlled dynamic analysis", "FR-26, FR-27", "UC-10/11", "test_vmware_backend, isolation pre-flight"],
        ], [1.6, 1.6, 1.2, 2.1]),

        ("h2", "3.5 Use Case Design"),
        ("p", "Figure 3.1 shows the use case diagram. The Senior Analyst specialises the SOC Analyst and adds the "
              "approval, retraining and audit use cases. Submitting and re-analysing a sample include the agentic "
              "investigation; requesting dynamic analysis includes the approval step, which the system enforces."),
        ("figure", D + r"\usecase.png", "Use case diagram of MalSight", 6.0),

        ("h2", "3.6 Chapter Summary"),
        ("p", "This chapter identified ten stakeholders and actors, specified 28 functional and 14 non-functional "
              "requirements, justified the incremental and iterative life cycle with its eight increments, described "
              "the principal use cases and traced every objective to requirements, use cases and tests. The next "
              "chapter presents the design that satisfies these requirements."),
    ]
    return b
