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
        ("malware_family", "VARCHAR(96)", "NULL", "Behavioural family class"),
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
        ("backend, simulated, status", "VARCHAR / BOOL", "", "projection or vmware"),
        ("approval_required, approved_by, approved_at, approval_note", "BOOL / VARCHAR / TIMESTAMP / TEXT", "", "Recorded approval"),
        ("vm_name, snapshot, reverted", "VARCHAR / BOOL", "", "VM used and revert confirmation"),
        ("events: category, operation, process_name, target, offset_ms", "VARCHAR / INT", "FK -> dynamic_runs.id", "Observed Sysmon events"),
    ]),
    ("external_lookups", [
        ("sample_pk", "INTEGER", "FK -> samples.id", "Sample looked up"),
        ("provider, status", "VARCHAR", "", "virustotal; found, not_found or error"),
        ("summary, detections", "JSON", "", "Engines flagged, labels, per-engine names"),
        ("requested_by, created_at", "VARCHAR / TIMESTAMP", "", "Who asked and when"),
    ]),
    ("audit_log", [
        ("actor, action", "VARCHAR", "INDEX(action)", "Who did what, e.g. intel.virustotal.lookup"),
        ("target_type, target_id", "VARCHAR", "", "Object acted on"),
        ("outcome, source_ip, control", "VARCHAR", "", "Result, origin and security control involved"),
        ("detail, created_at", "JSON / TIMESTAMP", "", "Context and time"),
    ]),
]


def ch4_blocks():
    b = [
        ("cover", 4, "System Design"),
        ("h1", "Chapter 4: System Design"),
        ("p", "This chapter presents the design of MalSight from the architecture down to the database, using the "
              "UML views required for the project. All diagrams describe the implemented system."),

        ("h2", "4.1 Architecture Diagram"),
        ("p", "MalSight uses a layered architecture of fifteen components (Figure 4.1). The **presentation layer** "
              "(web dashboard, REST API, command line) passes files to the **intake layer**, which identifies, hashes "
              "and seals them and routes each to a pipeline. The **agentic analysis layer** is the core: the "
              "orchestrator agent runs the pipeline's baseline tools, asks the evidence assessor whether the record "
              "is sufficient, and chooses further tools or dynamic analysis only to close named gaps. The "
              "**intelligence layer** turns evidence into features, a model score, SHAP attributions, a correlated "
              "verdict, ATT&CK mappings, indicators and a narrative. The **output and storage layer** holds the "
              "sealed vault and the evidence store and renders reports."),
        ("figure", D + r"\architecture.png", "Layered architecture of MalSight (numbers are component numbers)", 6.5),
        ("table", "Architectural components", ["#", "Component", "Responsibility", "Module"], [
            ["1", "Sample input", "Upload, encrypted ZIP intake, validation", "ingest/pipeline.py, web/app.py"],
            ["2", "Pre-processing", "Magic-byte identification, hashing, sealing", "ingest/magic.py, core/hashing.py"],
            ["3", "Analysis router", "Pipeline and tool plan per file type and variant", "router/analysis_router.py"],
            ["4", "Orchestrator agent", "Collect, assess, choose, escalate; records every decision", "agent/orchestrator.py"],
            ["5", "Static tool layer", "13 tools behind one interface", "tools/"],
            ["6", "Evidence store", "18 tables, PostgreSQL or SQLite", "db/models.py, db/repository.py"],
            ["7", "Feature engineering", "Versioned 89-feature schema", "features/"],
            ["8", "ML classification", "Calibrated XGBoost / Random Forest", "ml/classifier.py"],
            ["9", "Explainability", "SHAP tree explainer", "ml/explain.py"],
            ["10", "Evidence assessment", "Sufficiency score and named gaps", "assessment/evaluator.py"],
            ["11", "Dynamic analysis", "Projection or isolated VMware detonation", "dynamic/sandbox.py"],
            ["12", "Correlation and intelligence", "Verdict, ATT&CK, IOCs, family, VirusTotal", "intel/"],
            ["13", "Investigation narrative", "Evidence-grounded insights (local or Claude)", "ai/investigator.py"],
            ["14", "SOC reporting", "PDF, HTML, JSON", "reporting/"],
            ["15", "Web dashboard", "Pages, live trace, search, audit", "web/"],
        ], [0.35, 1.6, 2.7, 1.85]),

        ("h2", "4.2 Domain Model"),
        ("p", "Figure 4.2 shows the conceptual domain. An analyst submits samples; each sample can be analysed in "
              "several runs (re-analysis creates a new run so history is preserved). A run records agent steps and "
              "tool executions; each execution produces evidence. A run may have one classification, explained by "
              "SHAP values, and produces ATT&CK mappings, indicators, at most one dynamic run and any number of "
              "reports. External lookups belong to the sample rather than the run, because they describe the file, "
              "not an investigation of it."),
        ("figure", D + r"\domain.png", "Domain model", 5.8),

        ("h2", "4.3 Entity Relationship Diagram with Data Dictionary"),
        ("p", "The evidence store has 18 tables (Figure 4.3). `analysis_runs` is the hub: every finding, step, "
              "classification and report references the run that produced it, which gives every result complete "
              "provenance. JSON columns hold tool-specific detail so that new tools do not require schema changes. "
              "The same model runs on PostgreSQL 16 in Docker and on SQLite for single-user use."),
        ("figure", D + r"\erd.png", "Entity relationship diagram of the evidence store", 6.3),
        ("p", "The data dictionary of the principal tables follows. Every table also has an integer primary key "
              "`id` and a `created_at` timestamp."),
    ]
    for table_name, rows in DATA_DICTIONARY:
        b.append(("table", "Data dictionary: {0}".format(table_name), ["Field(s)", "Type", "Constraint", "Description"],
                  [list(r) for r in rows], [2.1, 1.3, 1.2, 1.9]))
    b += [
        ("h2", "4.4 Class Diagram"),
        ("p", "Figure 4.4 shows the principal classes. `AnalysisRunner` executes investigations on a bounded thread "
              "pool and creates an `OrchestratorAgent` per run. The agent keeps an `InvestigationState` and works "
              "through abstractions: every analysis tool extends `StaticTool` and returns a `StaticToolResult` from "
              "a `ToolContext`, so adding a tool requires no change to the agent (open/closed principle). Dynamic "
              "backends (`ProjectionBackend`, `VMwareBackend`) and narrative engines (`LocalInvestigator`, "
              "`AnthropicInvestigator`) are likewise interchangeable through a common base class."),
        ("landscape_figure", D + r"\class.png", "Class diagram of the analysis core", 9.0),

        ("h2", "4.5 Sequence / Collaboration Diagram"),
        ("p", "Figure 4.5 shows the sequence for submitting a sample. The web request returns as soon as the sample "
              "is sealed and the run queued; the analysis runs on a worker thread. Before each tool starts, the agent "
              "commits a step marked *running* with the reason for the choice, so the analyst's page can show the "
              "investigation live. The loop of assessment and escalation repeats until the evidence is sufficient, "
              "no tool can close the remaining gaps, or the iteration budget is spent."),
        ("figure", D + r"\sequence.png", "Sequence diagram: submitting and investigating a sample", 6.5),

        ("h2", "4.6 Activity Diagram"),
        ("p", "Figure 4.6 shows the investigation workflow as an activity diagram, including the decision points of "
              "the agent loop: whether the evidence is sufficient, whether tools remain that could close the named "
              "gaps, and whether approved dynamic analysis is available."),
        ("figure", D + r"\activity.png", "Activity diagram of an investigation", 3.3),

        ("h2", "4.7 State Transition Diagram"),
        ("p", "Figure 4.7 shows the states of an analysis run. A run is queued when its sample is sealed, runs through "
              "collecting, assessing, escalating, weighing and concluding sub-states, and ends completed or failed. "
              "A run left queued or running by a server restart is closed as failed at start-up with an explanation, "
              "rather than appearing to run forever. Re-analysis creates a new run."),
        ("figure", D + r"\state.png", "State transition diagram of an analysis run", 6.0),

        ("h2", "4.8 Component Diagram"),
        ("p", "Figure 4.8 shows the software components (Python packages) and their dependencies. Native tools are "
              "reached only through the execution guard (security control SC-2), and the vault (SC-1) and path "
              "containment (SC-3) live in `malsight.core`."),
        ("figure", D + r"\component.png", "Component diagram", 6.5),

        ("h2", "4.9 Deployment Diagram"),
        ("p", "Figure 4.9 shows the deployment. MalSight runs in two Docker containers (application and PostgreSQL) on "
              "the analyst workstation, bound to 127.0.0.1. Sample material lives on a named volume that the web "
              "server never serves; encrypted sample archives are mounted read-only. For dynamic analysis a native "
              "run controls a Windows 10 VM in VMware Workstation through `vmrun`; the VM shares an isolated host-only "
              "network (VMnet3, no host adapter) with a Kali VM running INetSim. VirusTotal is contacted over HTTPS "
              "only when an analyst requests a hash lookup."),
        ("figure", D + r"\deployment.png", "Deployment diagram", 6.5),

        ("h2", "4.10 Data Flow Diagram (Level 0 & 1)"),
        ("p", "Figure 4.10 is the context diagram (level 0): analysts send samples, labels and queries and receive "
              "verdicts, evidence and reports; a senior analyst supplies detonation approvals; VirusTotal receives "
              "only hashes. Figure 4.11 decomposes the system into six processes and four data stores."),
        ("figure", D + r"\dfd0.png", "Data flow diagram, level 0 (context)", 5.5),
        ("figure", D + r"\dfd1.png", "Data flow diagram, level 1", 5.6),
        ("p", "Two properties are visible in the level-1 diagram. First, sample bytes leave the vault (D1) only "
              "into memory for process 3.0, never back to an executable file. Second, every process that changes "
              "state also writes to the audit log (D4), which supports the accountability goals in Chapter 5."),
    ]
    return b
