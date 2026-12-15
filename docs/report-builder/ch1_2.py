"""Chapters 1 and 2: the approved FYP-I text, revised to describe the system
as built (agentic orchestration, four file pipelines, transparency, EMBER2024,
approval-gated dynamic analysis) and given real references."""

TITLE = ("MalSight: An Agentic Platform for Malware Analysis and Behaviour-Based Detection of "
         "Ransomware and LLM-Powered Malware")

CH1 = [
    ("cover", 1, "Introduction & Background"),
    ("h1", "Chapter 1: Introduction"),
    ("p", "Cybersecurity has become one of the most important technological domains of the digital era "
          "because organisations depend on cloud computing, enterprise infrastructure, online communication "
          "and interconnected systems. Financial, healthcare, educational and government organisations "
          "continuously face ransomware, spyware, trojans, information stealers, advanced persistent threats "
          "(APTs) and AI-assisted malware. Among these threats, malware remains one of the most dangerous and "
          "fastest-evolving attack vectors [27], [34]."),
    ("p", "Modern malware defeats single defences in two ways. Before it runs, it hides behind packing, "
          "obfuscation and polymorphism, so a signature scanner or a static classifier sees only part of it. "
          "Once it runs, it acts quickly: ransomware can encrypt thousands of documents in minutes and delete "
          "the backups that could restore them. Analysts in a Security Operations Centre (SOC) therefore combine many "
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
    ("p", "Analysis of malware that obtains its commands from a large language model (LLM) was also added, "
          "because such malware appeared in the wild during the project [49], [50]."),
    ("p", "External tools such as YARA, capa, Ghidra and Sysmon remain sources of evidence. The detection "
          "engines, their rules, the agent that decides what to run, and the evaluation of all of them are the "
          "project's own design and code."),

    ("h2", "1.1 Background and Context"),
    ("p", "Organisations increasingly rely on cloud platforms, virtualised environments and interconnected "
          "networks. This has improved efficiency but has also widened the attack surface. Attackers deliver the "
          "first stage of an attack through documents and scripts rather than plain executables, and finish "
          "with ransomware that encrypts data and deletes the backups "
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
    ("p", "Signature-based antivirus and static classifiers miss packed and obfuscated malware, and "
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
        "network, record its behaviour with Sysmon [30] and MalSight's own collector, feed it to the engines, "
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
    ("p", "**Out of scope.** A full SIEM product; the CAPEv2 sandbox; a production endpoint agent or kernel "
          "driver; Android, macOS and Linux malware; network traffic analysis (the analysis VM has no network); "
          "and any live malware outside the isolated VM."),
    ("p", "**Future work towards industry use.** Forwarding alerts to an enterprise SIEM such as Wazuh or "
          "Splunk; a Windows endpoint sensor that names the responsible process and can suspend it "
          "automatically; user login, roles and a job queue for multi-analyst SOC use; a simulated internet in "
          "the analysis VM to observe command-and-control and data theft; and machine learning on behaviour "
          "recorded from a large set of real samples."),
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
    ("p", "Malware analysis and detection are active research areas because malware keeps changing to avoid "
          "being caught. Research has followed two lines. The first examines a file before it runs, with static "
          "analysis tools and machine-learning classifiers. The second watches what programs do once they run, "
          "with sandboxes, file integrity monitoring, behaviour-based ransomware detectors and the event "
          "collection and alerting of a Security Information and Event Management (SIEM) system. A third, very "
          "recent topic is malware that takes its instructions from a large language model (LLM)."),
    ("p", "This chapter reviews the theory, research and systems in each of these areas, and analyses their "
          "strengths and limitations. The aim is to identify the gaps that MalSight addresses and to justify "
          "its design choices."),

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
          "hides but requires strict isolation and can be defeated by anti-sandbox checks [27], [28]."),
    ("p", "**The Portable Executable format.** Windows programs use the PE format: a DOS stub, PE and optional "
          "headers, a section table, and data directories for imports, exports, resources, TLS callbacks and "
          "Authenticode signatures. High section entropy, writable-and-executable sections, an entry point "
          "outside the first code section or a minimal import table are classic indicators of packing [1], [27]."),
    ("p", "**Signatures and capabilities.** YARA rules match byte and string patterns [22]. capa identifies "
          "capabilities such as process injection or keylogging from disassembled code and maps them to MITRE "
          "ATT&CK [19]. FLOSS recovers stack-built and encoded strings by emulating decoding routines [20]. "
          "Ghidra disassembles and decompiles programs [21]."),
    ("p", "**Machine learning for malware.** Gradient-boosted decision trees (XGBoost [10], LightGBM [11]) and "
          "Random Forests [12] are the strongest models on tabular PE features; the EMBER baseline is a LightGBM "
          "model on 2,381 features [1], and EMBER2024 extends the feature set to 2,568 features [2]. Deep models "
          "learn from raw bytes (MalConv [5]) or from images of the binary [6], [7]. Surveys describe the field "
          "and its open problems [39], [40]."),
    ("p", "**Explainable AI.** LIME fits a local surrogate model around one prediction [9]; SHAP assigns each "
          "feature a Shapley-value contribution and has an exact, efficient algorithm for tree ensembles [8]. "
          "Security-specific studies show that explanations must be checked for faithfulness and stability "
          "before analysts rely on them [16], [17]."),
    ("p", "**Ransomware behaviour.** Crypto-ransomware reads a user's files, writes encrypted versions and "
          "removes the originals, usually leaving a ransom note in each folder and deleting shadow copies and "
          "backups so the data cannot be restored (ATT&CK T1486 and T1490) [18]. Encryption leaves measurable "
          "traces: the content of a file approaches maximum Shannon entropy (8 bits per byte), the file's "
          "format header disappears, and the similarity between the old and new content drops to zero [41]. "
          "Ransomware can write the encrypted data over the original, write it under a temporary name and move "
          "it back, or write a new file and delete the original; a detector must recognise all three patterns "
          "[41], [42]."),
    ("p", "**File integrity monitoring.** File integrity monitoring (FIM) records a baseline of trusted files "
          "(cryptographic hash, size, owner, permissions) and reports any change to them. Tripwire introduced "
          "this approach and showed that the baseline itself must be protected, because an attacker who can "
          "rewrite the baseline can hide any change [45]. Modern FIM adds real-time notification from the "
          "operating system (inotify on Linux, ReadDirectoryChangesW on Windows) to periodic rescans."),
    ("p", "**SIEM, event logs and detection rules.** A SIEM collects logs and events from many machines into "
          "one store, normalises them, and raises alerts when rules match [47]. On Windows, Sysmon records "
          "process creation with full command lines, file creation, registry changes and network connections "
          "[30], and Event Tracing for Windows (ETW) exposes file activity from the kernel. Sigma is an open, "
          "vendor-neutral format for writing detection rules once and converting them to the query language "
          "of any SIEM [46]."),
    ("p", "**LLM-enabled malware.** Since 2025, security vendors have reported malware that sends a prompt to "
          "an LLM and runs the code it receives in reply. ESET's PromptLock asks a locally hosted model to "
          "write Lua scripts that find and encrypt files [49], and Google's Threat Intelligence Group described "
          "families that query an LLM during execution to rewrite or obfuscate themselves [50]. Because the "
          "malicious logic is generated at run time, a static scanner sees only the prompt, and a sandbox "
          "without internet access sees a program that fails to connect."),
    ("p", "**Threat intelligence frameworks.** MITRE ATT&CK catalogues adversary tactics and techniques and is "
          "the common language of SOC reporting [18]. Indicators of compromise (hashes, domains, IP addresses, "
          "URLs) support blocking and hunting."),

    ("h2", "2.3 Review of Existing Research Works and Systems"),
    ("p", "Existing work falls into six groups: benchmark datasets and evaluation methodology, machine-learning "
          "detectors, explainability research, behaviour-based ransomware detection, integrity monitoring and "
          "SIEM, and reports on LLM-enabled malware. Table 2.1 summarises representative work and Table 2.2 "
          "compares existing systems with MalSight."),
    ("table", "Representative research works",
     ["Work", "Approach", "Contribution", "Limitation for SOC use"],
     [
         ["EMBER [1]", "LightGBM on 2,381 static PE features", "Open benchmark of 1.1M PE files; strong baseline",
          "No explanations; 2017-2018 data ages quickly"],
         ["EMBER2024 [2]", "2,568 features, 3.2M files, six file types",
          "Weekly time split, family labels, an evasive challenge set",
          "Features only; tools must recompute the same features at analysis time"],
         ["BODMAS [3]", "Time-stamped PE features with family labels", "Studies drift over time",
          "Older feature version"],
         ["MalConv [5]", "CNN over raw bytes", "No feature engineering", "Opaque; large compute; easy to evade"],
         ["TESSERACT [13]", "Evaluation methodology", "Shows random splits inflate results",
          "Methodology, not a tool"],
         ["Dos and Don'ts [14]", "Survey of pitfalls", "Sampling bias, data snooping, spurious correlations",
          "Methodology, not a tool"],
         ["SHAP [8] / LIME [9]", "Model-agnostic attribution", "Per-prediction feature importance",
          "Statistical, not causal"],
         ["CryptoDrop [41]", "Entropy, file type change and similarity per process",
          "Detects ransomware after a median of 10 files lost",
          "Entropy alone confuses encryption with compression"],
         ["UNVEIL [42]", "Sandbox with user-like files and I/O monitoring",
          "Found 13,637 ransomware samples, including new families", "Analysis only, no live monitoring"],
         ["ShieldFS [43]", "File-system driver with behaviour models", "Detects and restores encrypted files",
          "Kernel driver; recovery needs extra storage"],
         ["Redemption [44]", "Kernel-level I/O monitoring with a malice score",
          "Few files lost, low overhead", "Kernel driver; no link to file analysis"],
         ["Tripwire [45]", "Signed baseline of file hashes", "Detects unauthorised file changes",
          "Periodic only; does not judge the change"],
     ], [1.3, 1.7, 1.9, 1.6]),
    ("h3", "2.3.1 Key Aspects of the Problem"),
    ("bullets", [
        "**Evasion.** Packing, encryption and string obfuscation hide code and indicators from static scanners; "
        "anti-VM checks hide behaviour from sandboxes.",
        "**Fragmented workflow.** Analysts operate analysis tools, sandboxes and SIEM consoles separately and "
        "correlate their outputs by hand, which increases triage time and fatigue.",
        "**False positives.** Isolated indicators are common in legitimate software. In ransomware detection, "
        "high entropy is shared by encrypted files and by ZIP archives, JPEG photographs and modern Office "
        "documents, so an entropy-only detector raises false alarms on normal work [41].",
        "**Damage before detection.** A behavioural detector can only react after the first files are "
        "encrypted; the number of files lost before the alert is therefore a key measure [41], [44].",
        "**Lack of explainability.** Black-box verdicts and bare SIEM alerts cannot be verified without "
        "redoing the analysis.",
        "**Concept drift and biased evaluation.** Models trained on old data degrade, and random train/test "
        "splits hide this [13], [14].",
        "**Run-time generated code.** LLM-enabled malware carries a prompt instead of its payload, so neither "
        "static analysis nor an offline sandbox sees what it would do [49], [50].",
    ]),
    ("h3", "2.3.2 Current Solutions or Approaches"),
    ("p", "**Signature-based antivirus and multi-engine scanners.** Engines match known signatures and "
          "heuristics, and VirusTotal aggregates around seventy of them [31]. They are effective for known "
          "malware but report a count of detections and generic names rather than the reasons a file is harmful."),
    ("p", "**Sandboxes.** Cuckoo-derived systems such as CAPE [28] execute samples and report behaviour. They "
          "reveal unpacked behaviour but require dedicated infrastructure, are evaded by anti-VM checks, and "
          "produce long, unprioritised reports."),
    ("p", "**Static analysis tools.** capa [19], FLOSS [20], Ghidra [21], YARA [22], LIEF [23], Detect It Easy "
          "[37] and oletools [24] are individually excellent but each answers one question; none produces a "
          "verdict or report on its own."),
    ("p", "**Machine-learning classifiers.** Gradient-boosted models on EMBER-style features reach a ROC AUC "
          "above 0.99 on data from the training period [1], [2], but rarely explain individual verdicts."),
    ("p", "**Behaviour-based ransomware detectors.** Research detectors combine several file-activity signals "
          "per process: entropy change, change of file type, loss of similarity, mass deletion and renaming "
          "[41], [43], [44]. Some place decoy files where ransomware will reach them early. These systems "
          "detect ransomware quickly, but they are usually kernel drivers built for one purpose, and they do "
          "not analyse the file that caused the alert."),
    ("p", "**FIM and SIEM products.** Open-source platforms such as Wazuh combine file integrity monitoring, "
          "log collection and rule-based alerting [48]. They detect *that* a watched file changed or a rule "
          "matched, but leave the investigation of the responsible program to the analyst."),
    ("table", "Comparison of existing systems with MalSight",
     ["Capability", "AV / VirusTotal", "Sandbox (CAPE)", "ML detector (EMBER)", "FIM / SIEM (Wazuh)",
      "MalSight"],
     [
         ["Static analysis of PE, Office, PDF, scripts", "Signatures", "By execution", "PE features only", "No",
          "Yes, 14 tools"],
         ["ML classification with explanation", "Vendor-internal", "No", "Score only", "No",
          "Yes, with SHAP"],
         ["Behaviour in an isolated VM", "No", "Yes", "No", "No", "Yes, with approval"],
         ["Ransomware detection from file behaviour", "No", "Signatures on logs", "No", "Rules only",
          "Own weighted engines"],
         ["File integrity monitoring", "No", "No", "No", "Yes", "Yes, signed baseline"],
         ["Alert linked to file analysis", "No", "No", "No", "No", "Yes, hand-off to the agent"],
         ["LLM-enabled malware", "No", "Fails offline", "No", "No", "Stand-in AI service in the VM"],
         ["Adaptive tool selection with a visible trace", "No", "No", "No", "No", "Yes, orchestrator agent"],
         ["Runs offline on a workstation", "No", "Needs infrastructure", "Yes", "Server cluster",
          "Yes (Docker)"],
     ], [1.6, 0.95, 0.95, 0.95, 1.0, 1.05]),
    ("h3", "2.3.3 Emerging Trends or Innovations"),
    ("bullets", [
        "**Time-aware evaluation and newer datasets.** EMBER2024 introduces weekly time splits, family labels, "
        "several file types and a challenge set of samples that antivirus engines first missed [2].",
        "**Explainable security ML.** SHAP and related methods are being adopted, with growing attention to "
        "whether the explanations are faithful [8], [16], [17].",
        "**Capability-centric analysis.** Tools such as capa describe what code can do in ATT&CK terms rather "
        "than matching byte signatures [19].",
        "**Detection as code.** Detection rules are written in portable formats such as Sigma and kept under "
        "version control like software [46].",
        "**Deception.** Decoy (canary) files give ransomware detectors a signal that legitimate software almost "
        "never produces.",
        "**Agentic analysis.** Systems that interleave reasoning with tool use [29] are being explored for "
        "security triage; the challenge is to keep every conclusion grounded in evidence.",
        "**AI in malware.** Malware has begun to use LLMs to generate code at run time [49], [50], which calls for "
        "analysis that observes the conversation between the sample and the AI service.",
    ]),

    ("h2", "2.4 Critical Analysis"),
    ("p", "The reviewed work shows that static ML detectors are accurate on benchmark data, but they report a "
          "label without evidence an analyst can verify, many evaluations use random splits that overstate "
          "performance [13], [14], and each practical tool answers one question and leaves correlation to the "
          "analyst."),
    ("p", "Behaviour-based ransomware research has shown that encryption can be recognised from file activity "
          "[41], [42], [43], [44], but two problems remain for practical use. First, entropy, the most common "
          "signal, cannot separate encryption from compression, so detectors that lean on it raise false alarms "
          "on archives, photographs and Office documents. Second, research detectors and FIM or SIEM products "
          "stop at the alert: they do not explain what the responsible program is or does. In the other "
          "direction, sandboxes and analysis tools explain a file but do not watch a machine."),
    ("p", "Finally, LLM-enabled malware is too recent for established defences [49], [50]. An offline sandbox "
          "never sees its payload, and connecting a sandbox to a real AI service would let a sample act on "
          "live answers. These observations motivate a platform that fuses static and behavioural evidence, "
          "combines several behavioural signals instead of trusting one, links every alert to an explained "
          "investigation, and observes LLM-enabled malware safely."),

    ("h2", "2.5 Relevance to the Proposed Project"),
    ("p", "The literature supports MalSight's main design choices. Gradient-boosted trees on static features are "
          "the strongest practical models [1], [10], [11], and SHAP gives exact explanations for them [8]. "
          "Time-aware evaluation on EMBER2024 [2], [13] gives honest estimates of real-world performance."),
    ("p", "For behaviour, MalSight follows the multi-signal approach of CryptoDrop and Redemption [41], [44], "
          "and adds the requirement that a file counts as encrypted only when its format header is lost "
          "together with a rise in randomness, which addresses the compression problem. It uses decoy files, "
          "recognises all three encryption patterns, and protects its FIM baseline with a signature as Tripwire "
          "recommends [45]. Its main detections are also written as Sigma rules [46] so that they can be used "
          "in other SIEMs."),
    ("p", "MalSight contributes what the reviewed systems lack: an orchestrator agent that selects tools to "
          "close named evidence gaps and shows every step; detection engines whose alerts hand the responsible "
          "file to that agent; and a stand-in AI service inside the isolated virtual machine that records what "
          "LLM-enabled malware asks and what it does with the answer."),

    ("h2", "2.6 Methodological Insights"),
    ("bullets", [
        "The same features must be computed at training and at analysis time.",
        "Evaluate models on a later time period than the training data, report detection at a fixed low "
        "false-positive rate, and choose thresholds on validation data, never on the test set [13], [14].",
        "Measure false alarms on real benign software and on normal workloads such as archiving, Office saves "
        "and backups, not only on held-out dataset rows.",
        "For ransomware, report time to detect and files lost before the alert, not only the detection rate "
        "[41], [44].",
        "Compare a combined detector with a single-signal baseline (entropy only) on the same runs, so the "
        "value of each added signal is measured.",
        "Test behavioural detectors with harmless simulators that reproduce published patterns, inside an "
        "isolated machine that is restored after every run.",
        "Corroborate a malicious conclusion with independent sources, and show the evidence behind every "
        "explanation [16].",
    ]),

    ("h2", "2.7 Conclusion"),
    ("p", "This chapter reviewed malware analysis theory, machine learning and explainability, behaviour-based "
          "ransomware detection, file integrity monitoring, SIEM practice and the new class of LLM-enabled "
          "malware. The review identified gaps in explainability, in the false alarms of entropy-based "
          "detection, in the separation between alerts and file analysis, and in the analysis of malware that "
          "generates its code at run time. These gaps justify MalSight's design as an agent-orchestrated "
          "platform that combines static analysis, explainable machine learning and its own behavioural "
          "engines. The next chapter specifies its requirements."),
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
    'Wazuh Inc., "Wazuh: The open source security platform (documentation)." [Online]. Available: https://documentation.wazuh.com',
    'ESET Research, "ESET discovers PromptLock, the first AI-powered ransomware," ESET, Aug. 2025. [Online]. Available: https://www.eset.com/us/about/newsroom/research/eset-discovers-promptlock-the-first-ai-powered-ransomware',
    'Google Threat Intelligence Group, "GTIG AI threat tracker: Advances in threat actor usage of AI tools," Google Cloud, Nov. 2025. [Online]. Available: https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools',
]


def references_blocks():
    return [("h2", "References")] + [("ref", i + 1, text) for i, text in enumerate(REFERENCES)]
