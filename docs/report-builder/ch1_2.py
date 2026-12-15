"""Chapters 1 and 2: the approved FYP-I text, revised to describe the system
as built (agentic orchestration, four file pipelines, transparency, EMBER2024,
approval-gated dynamic analysis) and given real references."""

TITLE = ("MalSight: Explainable Multi-Source Static Malware Analysis and Classification "
         "Framework for SOC-Oriented Threat Intelligence")

CH1 = [
    ("cover", 1, "Introduction & Background"),
    ("h1", "Chapter 1: Introduction"),
    ("p", "Cybersecurity has become one of the most important technological domains of the digital era "
          "because organisations depend on cloud computing, enterprise infrastructure, online communication "
          "and interconnected systems. Financial, healthcare, educational and government organisations "
          "continuously face ransomware, spyware, trojans, information stealers, advanced persistent threats "
          "(APTs) and fileless attacks. Among these threats, malware remains one of the most dangerous and "
          "fastest-evolving attack vectors [27], [34]."),
    ("p", "Modern malware defeats single defences in two ways. Before it runs, it hides behind packing, "
          "obfuscation and polymorphism, so a signature scanner or a static classifier sees only part of it. "
          "Once it runs, it acts quickly and quietly: ransomware can encrypt thousands of documents in minutes, "
          "and fileless malware lives in PowerShell, WMI and the registry instead of in a file that an "
          "antivirus product could scan. Analysts in a Security Operations Centre (SOC) therefore combine many "
          "separate tools by hand, and the classifiers they use often report a label without the evidence "
          "behind it [8], [14]."),
    ("p", "This project develops **MalSight**, an agentic malware analysis and detection platform. In FYP-I, "
          "MalSight was designed as an explainable static analysis and classification framework. During FYP-II "
          "the supervisor observed that integrating existing tools is not by itself a research contribution, and "
          "asked the team to build detection capabilities of its own. The scope was therefore revised to the "
          "following statement:"),
    ("p", "*MalSight is an agentic malware analysis and detection platform with its own behaviour-based "
          "ransomware detection, file integrity monitoring and detection of LLM-enabled malware, feeding a "
          "SIEM-style alert and investigation console.*"),
    ("p", "The scope proposal of December 2026 also listed fileless malware detection. It was ranked below "
          "file integrity monitoring and ransomware detection in the plan and was not completed in the time "
          "available, so it is reported as future work (Section 1.5). Analysis of malware that obtains its "
          "commands from a large language model (LLM) was added instead, because such malware appeared in the "
          "wild during the project [49], [50]."),
    ("p", "External tools such as YARA, capa, Ghidra and Sysmon remain sources of evidence. The detection "
          "engines, their rules, the agent that decides what to run, and the evaluation of all of them are the "
          "project's own design and code."),

    ("h2", "1.1 Background and Context"),
    ("p", "Organisations increasingly rely on cloud platforms, virtualised environments and interconnected "
          "networks. This has improved efficiency but has also widened the attack surface. Attackers deliver the "
          "first stage of an attack through documents and scripts rather than plain executables, use "
          "living-off-the-land binaries (LOLBins) such as PowerShell, mshta and regsvr32 so that no malicious "
          "file ever touches the disk, and finish with ransomware that encrypts data and deletes the backups "
          "that could restore it [18], [34]. Since 2025 a further class has appeared: malware that sends a "
          "prompt to an AI service and runs the code it receives in reply, so that the malicious logic is not "
          "in the file at all [49], [50]."),
    ("p", "Two families of defence respond to this. **Static analysis and machine learning** examine a file "
          "before it runs; models trained on benchmark datasets such as EMBER [1], [2] and BODMAS [3] reach high "
          "accuracy, but they degrade as malware changes over time [13], [14] and cannot see behaviour that only "
          "appears at run time. **Behavioural monitoring** watches what programs actually do: file integrity "
          "monitoring (FIM) records changes to important files [45], ransomware detectors look for the file "
          "activity that encryption leaves behind [41], [42], [43], and a Security Information and Event "
          "Management (SIEM) system collects events from many machines and raises alerts from rules [46], [47]. "
          "In practice these two families run as separate products, and the analyst must connect an alert on a "
          "machine to an analysis of the file that caused it."),
    ("p", "MalSight joins the two. An orchestrator agent runs the static tools and the machine-learning model on "
          "a suspicious file; MalSight's own engines watch file and process behaviour, either inside an isolated "
          "analysis virtual machine or on a monitored machine; and every alert is handed back to the agent, so "
          "the analyst receives one investigation that explains what happened and why."),
    ("h3", "1.1.1 Problem Domain and Motivation"),
    ("p", "The problem domain covers static malware analysis, explainable machine learning, behaviour-based "
          "behaviour-based ransomware detection, file integrity monitoring, SIEM-style alerting and LLM-enabled malware. Each area has "
          "its own difficulty. Static models suffer from concept drift [13]. Simple behavioural signals give "
          "false alarms: a file with high entropy may be encrypted, but it may equally be a ZIP archive, a JPEG "
          "photograph or a modern Office document, all of which are compressed. And a SIEM alert on its own says "
          "*that* something happened, not *what the responsible file is or does*."),
    ("p", "The motivation for MalSight is therefore practical. An analyst should be able to submit a suspicious "
          "file and receive a verdict that names its evidence, or receive an alert from a monitored machine that "
          "already contains an investigation of the file behind it. In both cases the result should state the "
          "ATT&CK techniques involved [18], the indicators to block, and, for ransomware, measured facts such as "
          "how many files were changed, how quickly, and how much their entropy rose."),

    ("h2", "1.2 Problem Statement"),
    ("p", "Signature-based antivirus and static classifiers miss packed, obfuscated and fileless malware, and "
          "they cannot observe the behaviour that identifies ransomware. Behavioural detectors that rely on a "
          "single signal, such as file entropy, raise false alarms on ordinary compressed files. SIEM products "
          "detect suspicious events but leave the analysis of the responsible file to a separate, manual "
          "workflow, while analysis tools such as Ghidra, YARA and capa must still be operated and correlated by "
          "hand. This increases triage time, false positives and analyst fatigue."),
    ("p", "There is a need for a platform that (i) analyses the file types attackers actually use and explains "
          "every verdict with traceable evidence; (ii) detects ransomware and unauthorised "
          "file changes from behaviour, combining several signals so that no single signal causes a false alarm; "
          "(iii) links each behavioural alert to an automatic investigation of the responsible file; and (iv) is "
          "evaluated honestly, with detection rate, false alarms, time to detect and files lost reported as "
          "measured. MalSight is designed to meet this need without running live malware anywhere except an "
          "isolated virtual machine, and only with recorded approval for each sample."),

    ("h2", "1.3 Objectives"),
    ("p", "The main objective is to design, build and evaluate an agentic malware analysis and detection "
          "platform with its own behaviour-based detection engines. The specific objectives are:"),
    ("numbers", [
        "**Secure multi-format static analysis.** Seal every sample in an encrypted quarantine vault and analyse "
        "Windows PE files, Office documents, PDF files and scripts without executing them, using 14 tools "
        "(among them LIEF, pefile, YARA, capa, FLOSS, Detect It Easy, Ghidra, oletools, a PDF analyser, a script "
        "de-obfuscator and an AI-service finder) as evidence sources.",
        "**Agentic orchestration.** Implement an orchestrator agent that runs a baseline tool set, measures "
        "whether the evidence is sufficient, chooses further tools only to close named gaps, and records the "
        "reason, command and result of every step so the analyst can follow it live.",
        "**Explainable machine learning.** Train and compare classifiers on EMBER 2018 and EMBER2024 with a "
        "time-ordered split, deploy the best model, and explain each prediction with SHAP.",
        "**File integrity monitoring engine.** Build a baseline of watched files (hash, size, owner, entropy, "
        "real type from magic bytes), detect changes in real time, protect the baseline against tampering with "
        "an HMAC signature, and map changes to MITRE ATT&CK.",
        "**Behaviour-based ransomware engine.** Detect ransomware from a weighted combination of signals (many "
        "files changed by one process, entropy rise together with loss of the file header, mass renaming, "
        "ransom notes, decoy files touched, recovery-inhibition commands) so that compressed files and normal "
        "work do not cause false alarms.",
        "**LLM-enabled malware analysis.** Find the AI services, models and prompts that a file names and, "
        "for an approved sample, imitate that AI service inside the virtual machine, so that MalSight records "
        "what the sample asks, what it is answered and what it does next, without connecting the machine to a "
        "network.",
        "**SIEM-style alert and investigation console.** Show file-integrity and ransomware alerts in the web "
        "console, express the main detections as ATT&CK-mapped Sigma rules [46], and hand suspicious files "
        "found by an alert to the agent for investigation.",
        "**Controlled dynamic analysis.** Run an approved sample in an isolated VMware virtual machine with no "
        "network, record its behaviour with Sysmon [31] and MalSight's own collector, feed it to the engines, "
        "and revert to a clean snapshot after every run.",
        "**Honest evaluation and SOC reporting.** Measure detection rate, false alarms, time to detect and files "
        "lost with harmless simulators and benign workloads, and produce reports with IOCs, ATT&CK mappings and "
        "remediation guidance in PDF, HTML and JSON.",
    ]),

    ("h2", "1.4 Significance and Motivation"),
    ("p", "MalSight is significant because it moves from integrating tools to detecting threats with its own "
          "methods, while keeping every decision explainable. Instead of a single score, the analyst sees the "
          "decisive finding, the evidence from each tool, the agent's reasoning, the model's feature "
          "attributions and, for behaviour, the exact rules that fired and the events behind them."),
    ("p", "Academically, the project combines reverse engineering, machine learning, explainable AI, "
          "behavioural detection and agent-based orchestration. It also addresses a concrete research question: "
          "entropy is widely used to recognise encryption, but compressed files have the same high entropy. "
          "MalSight measures how many false alarms an entropy-only detector raises on normal work and how many "
          "remain when entropy must be confirmed by loss of the file header and by other signals. The "
          "evaluation follows current guidance on security machine learning [13], [14]: models are tested on "
          "data from a later period than their training data, and false alarms are measured rather than hidden."),
    ("p", "Practically, MalSight reduces the number of tools an analyst must operate, turns an alert into a "
          "ready investigation (\"the SIEM detects, MalSight explains\"), and states how quickly ransomware was "
          "detected and how many files were lost before the alert, which are the figures an organisation needs "
          "to judge a detector."),

    ("h2", "1.5 Scope and Limitations"),
    ("p", "MalSight works in two modes. In **Mode A (sample analysis)** a user uploads a file; the agent analyses "
          "it statically and, with recorded approval, runs it in the isolated Windows 10 virtual machine, where "
          "the detection engines read the file and process events it causes. In **Mode B (monitoring)** a small "
          "MalSight sensor on a monitored machine streams file changes to the server; the engines raise alerts, "
          "and each alert hands the suspicious file to the agent."),
    ("p", "**In scope.** Static analysis of Windows PE files (.exe, .dll, .sys, .scr, .cpl), Office documents, "
          "PDF files and scripts (.ps1, .js, .vbs, .bat, .cmd, .hta, .wsf); encrypted ZIP intake and an AES-256 "
          "quarantine vault; agentic tool orchestration; XGBoost, Random Forest and LightGBM models on EMBER "
          "2018 and EMBER2024 with SHAP explanations; correlation, ATT&CK mapping and IOC extraction; the FIM "
          "engine with a signed baseline and decoy files; the ransomware engines for monitoring and for the "
          "analysis VM; analysis of LLM-enabled malware with a stand-in AI service in the VM; Sigma rules, an "
          "alert console and alert-to-agent hand-off; approval-gated dynamic analysis in VMware; VirusTotal comparison by hash "
          "only; PDF, HTML and JSON reports; a web console and REST API, deployed with Docker."),
    ("p", "**Out of scope (future work).** Fileless malware detection from PowerShell, WMI and Sysmon events "
          "and memory analysis with Volatility 3; a full SIEM product (forwarding alerts to Wazuh); the CAPEv2 sandbox; "
          "a production endpoint agent, kernel driver or automatic blocking of processes; Android, macOS and "
          "Linux malware; network traffic analysis (the analysis VM has no network); and any live malware "
          "outside the isolated VM."),
    ("p", "**Limitations.** The ransomware engines are evaluated with the project's own harmless simulators, "
          "which reproduce published encryption patterns but not every trick of every real family, so the "
          "results show that the engines work as designed rather than giving a detection rate in the wild. "
          "MalSight detects and explains; it does not stop a process, so fast ransomware still encrypts some "
          "files before the alert, and this loss is measured and reported. SHAP gives statistical attribution, "
          "not causal proof. The EMBER2024 model scores small unsigned benign programs high, which is reported "
          "as a known limitation rather than hidden by moving the threshold. Samples that detect the virtual "
          "machine, wait for a network server or wait longer than the observation time may show no behaviour. "
          "Only Windows executables are run in the virtual machine, and the monitoring sensor has so far been "
          "measured on Linux folders, not yet on a Windows machine."),

    ("h2", "1.6 Methodology Overview"),
    ("p", "The project follows an incremental, iterative development model (Chapter 3). Each increment was "
          "specified, implemented, covered by automated tests and verified manually before the next began. "
          "FYP-I and the first part of FYP-II delivered: (1) secure intake and the PE static pipeline; (2) the "
          "orchestrator agent and evidence assessment; (3) machine learning and SHAP; (4) correlation, ATT&CK "
          "mapping and reporting; (5) document and script pipelines; (6) transparency of the agent and VirusTotal "
          "comparison; (7) EMBER2024 models; and (8) approval-gated dynamic analysis. After the supervisor's "
          "feedback, the revised scope added: (9) the event store and FIM engine; (10) the ransomware engine and "
          "harmless simulator in monitoring mode; (11) FIM and ransomware detection inside the analysis VM; "
          "(12) a behaviour engine with its own kernel event collector, YAML rules and a risk score; (13) Sigma "
          "rules and the alert console; and (14) analysis of LLM-enabled malware."),
    ("p", "Evaluation uses only harmless material: inert test programs compiled from source, crafted documents "
          "and scripts, a ransomware simulator that encrypts copies of dummy files in a test folder, and test "
          "programs that ask a stand-in AI service for harmless commands. False alarms are measured on real benign software and on "
          "normal workloads such as archiving, saving Office files, photo imports, backups and installations. "
          "All behavioural tests run in the isolated virtual machine, which is reverted to a clean snapshot after "
          "every run. Metrics are ROC AUC and the detection rate at 1% false alarms for the models, and detection "
          "rate, false alarms, time to detect and files lost before the alert for the behavioural engines."),

    ("h2", "1.7 Structure of the Report"),
    ("p", "This report is organised into six chapters. **Chapter 1** introduces the problem, objectives, scope and "
          "methodology. **Chapter 2** reviews the literature on static analysis, machine learning, ransomware "
          "detection, file integrity monitoring, SIEM, LLM-enabled malware, and existing systems. **Chapter 3** analyses "
          "the stakeholders and the functional and non-functional requirements of both modes. **Chapter 4** "
          "presents the system design: architecture, detection engines, database design, and UML and data-flow "
          "diagrams. **Chapter 5** presents the threat model of the platform itself, including the monitoring "
          "sensor, using STRIDE, MITRE ATT&CK and OWASP. **Chapter 6** describes the implementation and the "
          "evaluation of the models and the detection engines."),

    ("h2", "1.8 Chapter Summary"),
    ("p", "This chapter introduced MalSight, an agentic malware analysis and detection platform. It explained "
          "why static analysis and behavioural monitoring are each insufficient alone, how the scope was revised "
          "after the supervisor's feedback to include the project's own ransomware and file integrity detection "
          "engines, analysis of LLM-enabled malware and a SIEM-style console, and set out the objectives, significance, scope, "
          "limitations and methodology. The next chapter reviews the research and the systems on which MalSight "
          "builds."),
]


CH2 = [
    ("cover", 2, "Literature Review / Related Work"),
    ("h1", "Chapter 2: Literature Review"),
    ("h2", "2.1 Introduction"),
    ("p", "Malware analysis and classification are active research areas because malware continually changes to "
          "evade detection. Researchers have applied machine learning, deep learning, feature fusion and "
          "explainable AI to improve detection, while practitioners rely on a toolbox of static analysers, "
          "sandboxes and multi-engine scanners."),
    ("p", "This chapter reviews the theoretical background, existing research, datasets and tools, and analyses "
          "their strengths and limitations. The aim is to identify the gaps that MalSight addresses and to "
          "justify its design choices."),

    ("h2", "2.2 Theoretical Background"),
    ("p", "**Malware and its delivery.** Malware is software designed to compromise systems, steal information, "
          "disrupt services or gain unauthorised access [27]. Categories include trojans, ransomware, worms, "
          "spyware, information stealers, remote-access trojans (RATs), rootkits and loaders. Most intrusions "
          "begin with a delivery document or script (a macro-enabled Office file, a PDF with JavaScript, a "
          "PowerShell one-liner) that downloads or unpacks a Windows executable [34]."),
    ("p", "**Static and dynamic analysis.** Static analysis examines a file without executing it: file format, "
          "headers, sections, imports, strings, entropy, signatures and disassembly. It is safe and fast but can "
          "be defeated by packing and encryption. Dynamic analysis executes the sample in an isolated sandbox and "
          "records its behaviour (processes, files, registry and network activity), which reveals what packing "
          "hides but requires strict isolation and is defeated by anti-sandbox checks [27], [28]."),
    ("p", "**The Portable Executable format.** Windows programs use the PE format: a DOS stub, PE and optional "
          "headers, a section table, and data directories for imports, exports, resources, TLS callbacks and "
          "Authenticode signatures. Features such as high section entropy, writable-and-executable sections, an "
          "entry point outside the first code section or a minimal import table are classic indicators of packing "
          "[1], [27]."),
    ("p", "**Signatures and capabilities.** YARA rules match byte and string patterns [22]. capa identifies "
          "capabilities such as process injection or keylogging from disassembled code and maps them to MITRE "
          "ATT&CK and the Malware Behavior Catalog [19]. FLOSS recovers stack-built and encoded strings by "
          "emulating decoding routines [20]. Ghidra disassembles and decompiles programs and provides function "
          "and control-flow information [21]."),
    ("p", "**Machine learning for malware.** Gradient-boosted decision trees (XGBoost [10], LightGBM [11]) and "
          "Random Forests [12] are the strongest models on tabular PE features; the EMBER baseline is a LightGBM "
          "model on 2,381 features [1]. Deep models learn from raw bytes (MalConv [5]) or from images of the "
          "binary [6], [7]. Surveys describe the field and its open problems [39], [40]."),
    ("p", "**Explainable AI.** LIME fits a local surrogate model around one prediction [9]; SHAP assigns each "
          "feature a Shapley-value contribution and has an exact, efficient algorithm for tree ensembles [8]. "
          "Security-specific studies show that explanations must be evaluated for faithfulness and stability "
          "before analysts rely on them [16], [17]."),
    ("p", "**Threat intelligence frameworks.** MITRE ATT&CK catalogues adversary tactics and techniques and is the "
          "common language of SOC reporting [18]. Indicators of compromise (hashes, domains, IP addresses, URLs) "
          "support blocking and hunting."),

    ("h2", "2.3 Review of Existing Research Works and Systems"),
    ("p", "Existing work falls into four groups: benchmark datasets, machine-learning detectors, explainability "
          "research, and practical analysis systems used by analysts. Table 2.1 summarises representative work "
          "and Table 2.2 compares systems with MalSight."),
    ("table", "Representative research works", ["Work", "Approach", "Contribution", "Limitation for SOC use"], [
        ["EMBER [1]", "LightGBM on 2,381 static PE features", "Open benchmark of 1.1M PE files; strong baseline",
         "No explanations; 2017-2018 data ages quickly"],
        ["EMBER2024 [2]", "Feature version 3 (2,568 features), 3.2M files, six file types",
         "Weekly time split, family and behaviour labels, an evasive challenge set",
         "Features only; tools must recompute the same features at analysis time"],
        ["BODMAS [3]", "Time-stamped PE features with family labels", "Studies temporal drift and families",
         "Same feature version as EMBER 2018 (older LIEF)"],
        ["MalConv [5]", "CNN over raw bytes", "No feature engineering", "Opaque; large compute; evasion-prone"],
        ["Malware images [6]", "Bytes rendered as images, texture classification", "Family classification",
         "Loses PE semantics and API context"],
        ["Saxe and Berlin [7]", "Neural network on byte and string statistics", "Early deep-learning detector",
         "No explanation of individual verdicts"],
        ["TESSERACT [13]", "Evaluation methodology", "Shows random splits inflate results; proposes time-aware evaluation",
         "Methodology, not a tool"],
        ["Dos and Don'ts [14]", "Survey of pitfalls", "Identifies sampling bias, data snooping and spurious correlations",
         "Methodology, not a tool"],
        ["DREBIN [15]", "Linear model with explanations (Android)", "Shows explanations help analysts",
         "Android only"],
        ["SHAP [8] / LIME [9]", "Model-agnostic attribution", "Per-prediction feature importance",
         "Statistical, not causal"],
    ], [1.3, 1.7, 1.9, 1.6]),

    ("h3", "2.3.1 Key Aspects of the Problem"),
    ("bullets", [
        "**Evasion.** Packing, encryption and string obfuscation hide code and indicators from static scanners; "
        "anti-VM and anti-debugging checks hide behaviour from sandboxes.",
        "**Fragmented workflow.** Analysts operate many tools separately and correlate their outputs by hand, which "
        "increases triage time and fatigue.",
        "**False positives.** Indicators such as an imported injection API are common in legitimate software; "
        "isolated indicators therefore produce excessive alerts.",
        "**Lack of explainability.** Black-box verdicts cannot be verified, so analysts either ignore them or must "
        "redo the analysis.",
        "**Concept drift and biased evaluation.** Models trained on old data degrade, and random train/test splits "
        "hide this degradation [13], [14].",
        "**Delivery formats.** Many detectors handle executables only, while initial access usually comes through "
        "documents and scripts.",
    ]),
    ("h3", "2.3.2 Current Solutions or Approaches"),
    ("p", "**Signature-based antivirus and multi-engine scanners.** Engines match known signatures and heuristics. "
          "VirusTotal aggregates around seventy engines [31]. These are effective for known malware but report a "
          "count of detections and generic names rather than the reasons a file is harmful, and new files are "
          "often detected by few engines."),
    ("p", "**Sandboxes.** Cuckoo-derived systems such as CAPE [28] and commercial sandboxes execute samples and "
          "report behaviour. They reveal unpacked behaviour but require dedicated infrastructure, are defeated by "
          "evasive samples, and their reports are long and unprioritised."),
    ("p", "**Static analysis tools.** capa [19], FLOSS [20], Ghidra [21], YARA [22], LIEF [23], Detect It Easy [37] "
          "and oletools [24] are individually excellent but each answers one question; none produces a verdict or "
          "report on its own."),
    ("p", "**Machine-learning classifiers.** Gradient-boosted models on EMBER-style features achieve ROC AUC above "
          "0.99 on in-period data [1], [2]. Deep-learning and image-based approaches achieve high benchmark "
          "accuracy for family classification [5], [6] but are harder to explain and to evaluate fairly."),
    ("table", "Comparison of existing systems with MalSight", [
        "Capability", "AV / VirusTotal", "Sandbox (CAPE)", "Single static tools", "ML detector (EMBER)", "MalSight"], [
        ["Static analysis of PE files", "Signatures", "Limited", "Yes, one aspect each", "Features only", "Yes, 13 tools"],
        ["Office, PDF and script analysis", "Signatures", "By execution", "oletools / pdfid separately", "No", "Yes"],
        ["Behaviour observation", "No", "Yes", "No", "No", "Approval-gated VM (extension)"],
        ["ML classification", "Vendor-internal", "No", "No", "Yes", "Yes (EMBER-trained)"],
        ["Explanation of verdict", "Name only", "Raw logs", "Per tool", "No", "Evidence + SHAP + agent trace"],
        ["ATT&CK mapping and IOCs", "Partial", "Yes", "capa only", "No", "Yes"],
        ["Adaptive tool selection", "No", "No", "No", "No", "Yes (orchestrator agent)"],
        ["SOC report (PDF/HTML/JSON)", "No", "Yes", "No", "No", "Yes"],
        ["Runs offline on a workstation", "No", "Needs infrastructure", "Yes", "Yes", "Yes (Docker)"],
    ], [1.6, 0.95, 0.95, 1.05, 0.95, 1.0]),

    ("h3", "2.3.3 Emerging Trends or Innovations"),
    ("bullets", [
        "**Time-aware evaluation and newer datasets.** EMBER2024 introduces weekly time splits, malware-family and "
        "behaviour labels, multiple file types and a challenge set of samples that antivirus engines initially "
        "missed [2].",
        "**Explainable security ML.** SHAP and related methods are being adopted, with growing attention to "
        "evaluating explanation quality in security settings [8], [16], [17].",
        "**Capability-centric analysis.** Tools such as capa describe *what code can do* in ATT&CK terms rather "
        "than matching byte signatures [19].",
        "**Agentic and LLM-assisted analysis.** Systems that interleave reasoning with tool use [29] are being "
        "explored for security triage; the challenge is to keep every conclusion grounded in evidence.",
        "**Multi-source fusion.** Combining metadata, capability, signature and structural evidence improves "
        "robustness against single-feature evasion.",
    ]),

    ("h2", "2.4 Critical Analysis"),
    ("p", "The reviewed work shows that static ML detectors are accurate on benchmark data, but four weaknesses "
          "limit their use in a SOC. First, most report a label without evidence an analyst can verify. Second, "
          "many evaluations use random splits, which overstate performance on new malware [13], [14]. Third, "
          "detectors rarely cover delivery documents and scripts. Fourth, each practical tool answers one question "
          "and leaves correlation to the analyst."),
    ("p", "Sandboxes provide behaviour but are expensive to operate safely and are evaded by anti-VM checks. "
          "Multi-engine scanners give a quick consensus but no explanation, and a new file can be detected by only "
          "a small fraction of engines even when it is clearly malicious. These observations motivate a system "
          "that fuses independent evidence, explains itself, is evaluated on later data, and adapts its analysis "
          "to the file in front of it."),

    ("h2", "2.5 Relevance to the Proposed Project"),
    ("p", "The literature supports MalSight's main design choices. Gradient-boosted trees on static features are "
          "the strongest practical models [1], [10], [11], and SHAP gives exact, efficient explanations for them "
          "[8]. Capability detection, string de-obfuscation and structural analysis provide evidence that a model "
          "trained on dataset features cannot see. Time-aware evaluation on EMBER2024 [2], [13] gives honest "
          "estimates of real-world performance."),
    ("p", "MalSight contributes an integration that the reviewed systems lack: an orchestrator agent that selects "
          "tools to close named evidence gaps, a verdict that combines corroborated evidence with a calibrated "
          "model score, and a complete, visible decision trace for every investigation."),

    ("h2", "2.6 Methodological Insights"),
    ("bullets", [
        "Feature extraction quality matters more than model choice; the same features must be computed at training "
        "and at analysis time.",
        "Evaluate on a later time period than the training data, report detection at a fixed low false-positive "
        "rate, and choose thresholds on validation data, never on the test set [13], [14].",
        "Measure false alarms on real benign software, not only on held-out dataset rows.",
        "Corroborate a malicious conclusion with independent sources before raising severity.",
        "Treat explanations as evidence to be checked, and show the evidence behind them [16].",
    ]),

    ("h2", "2.7 Conclusion"),
    ("p", "This chapter reviewed malware analysis theory, datasets, detection approaches, explainability research "
          "and practical analysis systems. The review identified gaps in explainability, workflow integration, "
          "delivery-format coverage and evaluation practice. These gaps justify MalSight's design as an explainable, "
          "agent-orchestrated, multi-source framework evaluated on time-ordered data. The next chapter specifies "
          "its requirements."),
]

REFERENCES = [
    'H. S. Anderson and P. Roth, "EMBER: An open dataset for training static PE malware machine learning models," arXiv:1804.04637, 2018.',
    'R. J. Joyce, G. Miller, P. Roth, R. Zak, E. Zaresky-Williams, H. Anderson, E. Raff, and J. Holt, "EMBER2024 - A benchmark dataset for holistic evaluation of malware classifiers," in Proc. 31st ACM SIGKDD Conf. Knowledge Discovery and Data Mining (KDD), 2025, doi: 10.1145/3711896.3737431.',
    'L. Yang, A. Ciptadi, I. Laziuk, A. Ahmadzadeh, and G. Wang, "BODMAS: An open dataset for learning based temporal analysis of PE malware," in Proc. IEEE Security and Privacy Workshops (Deep Learning and Security Workshop), 2021.',
    'R. Ronen, M. Radu, C. Feuerstein, E. Yom-Tov, and M. Ahmadi, "Microsoft malware classification challenge," arXiv:1802.10135, 2018.',
    'E. Raff, J. Barker, J. Sylvester, R. Brandon, B. Catanzaro, and C. Nicholas, "Malware detection by eating a whole EXE," in AAAI Workshop on Artificial Intelligence for Cyber Security, 2018.',
    'L. Nataraj, S. Karthikeyan, G. Jacob, and B. S. Manjunath, "Malware images: Visualization and automatic classification," in Proc. 8th Int. Symp. Visualization for Cyber Security (VizSec), 2011.',
    'J. Saxe and K. Berlin, "Deep neural network based malware detection using two dimensional binary program features," in Proc. 10th Int. Conf. Malicious and Unwanted Software (MALWARE), 2015.',
    'S. M. Lundberg and S.-I. Lee, "A unified approach to interpreting model predictions," in Advances in Neural Information Processing Systems 30 (NeurIPS), 2017.',
    'M. T. Ribeiro, S. Singh, and C. Guestrin, "\'Why should I trust you?\': Explaining the predictions of any classifier," in Proc. 22nd ACM SIGKDD Int. Conf. Knowledge Discovery and Data Mining, 2016.',
    'T. Chen and C. Guestrin, "XGBoost: A scalable tree boosting system," in Proc. 22nd ACM SIGKDD Int. Conf. Knowledge Discovery and Data Mining, 2016.',
    'G. Ke, Q. Meng, T. Finley, T. Wang, W. Chen, W. Ma, Q. Ye, and T.-Y. Liu, "LightGBM: A highly efficient gradient boosting decision tree," in Advances in Neural Information Processing Systems 30 (NeurIPS), 2017.',
    'L. Breiman, "Random forests," Machine Learning, vol. 45, no. 1, pp. 5-32, 2001.',
    'F. Pendlebury, F. Pierazzi, R. Jordaney, J. Kinder, and L. Cavallaro, "TESSERACT: Eliminating experimental bias in malware classification across space and time," in Proc. 28th USENIX Security Symposium, 2019.',
    'D. Arp, E. Quiring, F. Pendlebury, A. Warnecke, F. Pierazzi, C. Wressnegger, L. Cavallaro, and K. Rieck, "Dos and don\'ts of machine learning in computer security," in Proc. 31st USENIX Security Symposium, 2022.',
    'D. Arp, M. Spreitzenbarth, M. Hubner, H. Gascon, and K. Rieck, "DREBIN: Effective and explainable detection of Android malware in your pocket," in Proc. Network and Distributed System Security Symposium (NDSS), 2014.',
    'A. Warnecke, D. Arp, C. Wressnegger, and K. Rieck, "Evaluating explanation methods for deep learning in security," in Proc. IEEE European Symposium on Security and Privacy (EuroS&P), 2020.',
    'W. Guo, D. Mu, J. Xu, P. Su, G. Wang, and X. Xing, "LEMNA: Explaining deep learning based security applications," in Proc. ACM Conf. Computer and Communications Security (CCS), 2018.',
    'B. E. Strom, A. Applebaum, D. P. Miller, K. C. Nickels, A. G. Pennington, and C. B. Thomas, "MITRE ATT&CK: Design and philosophy," The MITRE Corporation, Tech. Rep., 2018.',
    'Mandiant, "capa: The FLARE team\'s open-source tool to identify capabilities in executable files," GitHub repository. [Online]. Available: https://github.com/mandiant/capa',
    'Mandiant, "FLARE Obfuscated String Solver (FLOSS)," GitHub repository. [Online]. Available: https://github.com/mandiant/flare-floss',
    'National Security Agency, "Ghidra software reverse engineering framework." [Online]. Available: https://ghidra-sre.org',
    'VirusTotal, "YARA: The pattern matching swiss knife for malware researchers." [Online]. Available: https://virustotal.github.io/yara/',
    'R. Thomas, "LIEF: Library to instrument executable formats." [Online]. Available: https://lief.re',
    'P. Lagadec, "oletools: Python tools to analyze MS OLE2 files and MS Office documents." [Online]. Available: https://github.com/decalage2/oletools',
    'D. Stevens, "PDF tools (pdfid, pdf-parser)." [Online]. Available: https://blog.didierstevens.com/programs/pdf-tools/',
    'A. Shostack, Threat Modeling: Designing for Security. Indianapolis, IN, USA: Wiley, 2014.',
    'M. Sikorski and A. Honig, Practical Malware Analysis: The Hands-On Guide to Dissecting Malicious Software. San Francisco, CA, USA: No Starch Press, 2012.',
    'K. O\'Reilly et al., "CAPE: Malware configuration and payload extraction (CAPEv2)." [Online]. Available: https://github.com/kevoreilly/CAPEv2',
    'S. Yao, J. Zhao, D. Yu, N. Du, I. Shafran, K. Narasimhan, and Y. Cao, "ReAct: Synergizing reasoning and acting in language models," in Proc. Int. Conf. Learning Representations (ICLR), 2023.',
    'M. Russinovich and T. Garnier, "Sysmon," Microsoft Sysinternals. [Online]. Available: https://learn.microsoft.com/sysinternals/downloads/sysmon',
    'VirusTotal, "VirusTotal API v3 reference." [Online]. Available: https://docs.virustotal.com/reference/overview',
    'OWASP Foundation, "OWASP Top 10: 2021." [Online]. Available: https://owasp.org/Top10/',
    'National Institute of Standards and Technology, "Guide for conducting risk assessments," NIST SP 800-30 Rev. 1, 2012.',
    'M. Souppaya and K. Scarfone, "Guide to malware incident prevention and handling for desktops and laptops," NIST SP 800-83 Rev. 1, 2013.',
    'Government of Pakistan, "Prevention of Electronic Crimes Act, 2016," Act No. XL of 2016.',
    'R. Harang and E. M. Rudd, "SOREL-20M: A large scale benchmark dataset for malicious PE detection," arXiv:2012.07634, 2020.',
    'H. Ianovsky (horsicq), "Detect It Easy (DIE)." [Online]. Available: https://github.com/horsicq/Detect-It-Easy',
    'S. Ramirez, "FastAPI." [Online]. Available: https://fastapi.tiangolo.com',
    'E. Raff and C. Nicholas, "A survey of machine learning methods and challenges for Windows malware classification," arXiv:2006.09271, 2020.',
    'D. Ucci, L. Aniello, and R. Baldoni, "Survey of machine learning techniques for malware analysis," Computers & Security, vol. 81, pp. 123-147, 2019.',
    'N. Scaife, H. Carter, P. Traynor, and K. R. B. Butler, "CryptoLock (and drop it): Stopping ransomware attacks on user data," in Proc. 36th IEEE Int. Conf. Distributed Computing Systems (ICDCS), 2016, pp. 303-312.',
    'A. Kharraz, S. Arshad, C. Mulliner, W. Robertson, and E. Kirda, "UNVEIL: A large-scale, automated approach to detecting ransomware," in Proc. 25th USENIX Security Symposium, 2016, pp. 757-772.',
    'A. Continella, A. Guagnelli, G. Zingaro, G. De Pasquale, A. Barenghi, S. Zanero, and F. Maggi, "ShieldFS: A self-healing, ransomware-aware filesystem," in Proc. 32nd Annual Computer Security Applications Conf. (ACSAC), 2016, pp. 336-347.',
    'A. Kharraz and E. Kirda, "Redemption: Real-time protection against ransomware at end-hosts," in Proc. 20th Int. Symp. Research in Attacks, Intrusions, and Defenses (RAID), 2017, pp. 98-119.',
    'G. H. Kim and E. H. Spafford, "The design and implementation of Tripwire: A file system integrity checker," in Proc. 2nd ACM Conf. Computer and Communications Security (CCS), 1994, pp. 18-29.',
    'SigmaHQ, "Sigma: Generic signature format for SIEM systems." [Online]. Available: https://github.com/SigmaHQ/sigma',
    'K. Kent and M. Souppaya, "Guide to computer security log management," NIST SP 800-92, 2006.',
    'Red Canary, "Atomic Red Team: Small and highly portable detection tests based on MITRE ATT&CK." [Online]. Available: https://github.com/redcanaryco/atomic-red-team',
    'ESET Research, "ESET discovers PromptLock, the first AI-powered ransomware," ESET, Aug. 2025. [Online]. Available: https://www.eset.com/us/about/newsroom/research/eset-discovers-promptlock-the-first-ai-powered-ransomware',
    'Google Threat Intelligence Group, "GTIG AI threat tracker: Advances in threat actor usage of AI tools," Google Cloud, Nov. 2025. [Online]. Available: https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools',
]


def references_blocks():
    return [("h2", "References")] + [("ref", i + 1, text) for i, text in enumerate(REFERENCES)]
