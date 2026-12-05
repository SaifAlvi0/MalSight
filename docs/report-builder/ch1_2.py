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
          "(APTs) and polymorphic malware. Among these threats, malware remains one of the most dangerous and "
          "fastest-evolving attack vectors [27], [34]."),
    ("p", "Modern malware uses obfuscation, packing, anti-debugging, anti-virtualisation and polymorphism to "
          "bypass signature-based antivirus products. Analysts in a Security Operations Centre (SOC) therefore "
          "work with many separate tools for reverse engineering, PE metadata extraction, signature scanning "
          "and classification, and must combine their outputs by hand. At the same time, many machine-learning "
          "classifiers report a label without explaining which indicators drove the decision, which reduces "
          "analyst trust [8], [14]."),
    ("p", "This project develops **MalSight**, an explainable, multi-source malware analysis and classification "
          "framework for SOC-oriented threat intelligence. MalSight integrates structural analysis, PE metadata "
          "extraction, signature intelligence, capability detection, explainable machine learning and contextual "
          "reporting into one platform. During FYP-II the framework was extended in three directions that make it "
          "considerably more useful in practice: an **orchestrator agent** that decides which analysis tools to run "
          "and records why; **additional pipelines** for Office documents, PDF files and scripts, the most common "
          "malware delivery formats; and an **approval-gated dynamic analysis** path that can observe behaviour "
          "inside an isolated virtual machine."),

    ("h2", "1.1 Background and Context"),
    ("p", "Organisations increasingly rely on cloud platforms, virtualised environments and interconnected "
          "networks. This has improved efficiency but has also widened the attack surface. Attackers use "
          "ransomware, credential theft, fileless techniques and polymorphic code to bypass traditional defences, "
          "and they increasingly deliver the first stage of an attack through documents and scripts rather than "
          "plain executables."),
    ("p", "Machine-learning and deep-learning approaches have improved malware detection on benchmark datasets "
          "such as EMBER [1], BODMAS [3] and the Microsoft Malware Classification Challenge [4]. However, "
          "benchmark accuracy does not remove two operational problems: models that do not explain their "
          "decisions, and workflows that are fragmented across many tools. Recent work also shows that models "
          "evaluated on randomly split data overstate their real-world accuracy, because malware changes over "
          "time [13], [14]."),
    ("p", "MalSight addresses these issues by combining PE metadata extraction (LIEF, pefile), signature "
          "intelligence (YARA), capability detection (capa), string de-obfuscation (FLOSS), structural analysis "
          "(Ghidra), document and script analysis, gradient-boosted classification (XGBoost) and SHAP "
          "explanations into one investigation that an analyst can follow step by step."),
    ("h3", "1.1.1 Problem Domain and Motivation"),
    ("p", "The problem domain covers static malware analysis, malware classification, explainable artificial "
          "intelligence and threat contextualisation. Malware evolves through new packers, changing import "
          "tables and obfuscated strings, so models trained on historical data degrade over time (concept drift) "
          "[13]. Analysts also receive alerts that they cannot verify, because the tool does not show its "
          "evidence."),
    ("p", "The motivation for MalSight is therefore practical: an analyst should be able to submit a suspicious "
          "file and receive, within minutes, a verdict that names the evidence behind it, the tools that "
          "produced that evidence, the ATT&CK techniques involved [18], the indicators of compromise to block, "
          "and an honest statement of what could not be determined."),

    ("h2", "1.2 Problem Statement"),
    ("p", "Malware authors use obfuscation, packing, anti-debugging, anti-virtualisation, encrypted payloads and "
          "polymorphic code to bypass signature-based antivirus. Machine-learning detectors improve accuracy but "
          "usually operate as black boxes, and SOC analysts must still correlate the output of Ghidra, LIEF, "
          "YARA and separate classifiers manually. This increases triage time, false positives and analyst "
          "fatigue."),
    ("p", "There is a need for an integrated framework that (i) analyses the file types attackers actually use, "
          "(ii) chooses and runs the appropriate analysis tools automatically, (iii) explains every verdict with "
          "traceable evidence and model attributions, (iv) is evaluated honestly on data from a later period than "
          "its training data, and (v) produces SOC-ready reports. MalSight is designed to meet this need without "
          "executing malware unless a supervisor explicitly approves it inside an isolated environment."),

    ("h2", "1.3 Objectives"),
    ("p", "The main objective is to design and develop an explainable, multi-source malware analysis and "
          "classification framework for SOC environments. The specific objectives are:"),
    ("numbers", [
        "**Automated static analysis pipeline.** Analyse suspicious Windows PE files, Office documents, PDF files "
        "and scripts safely, without executing them, after sealing every sample in an encrypted quarantine vault.",
        "**Multi-source feature extraction.** Use LIEF, pefile, YARA, capa, FLOSS, Detect It Easy and Ghidra (and "
        "oletools, a PDF object walker and a script de-obfuscator for documents and scripts) to extract structural, "
        "metadata, capability and signature evidence.",
        "**Agentic orchestration.** Implement an orchestrator agent that runs a baseline tool set, measures whether "
        "the evidence is sufficient, and chooses further tools only to close named gaps, recording the reason for "
        "every choice.",
        "**Unified feature vector and machine-learning classification.** Fuse indicators into a feature vector and "
        "train Random Forest, XGBoost and LightGBM classifiers on the EMBER datasets, evaluated on a later time "
        "period.",
        "**Explainable AI.** Use SHAP to show which features drove each prediction, and show the agent's complete "
        "decision trace in the user interface.",
        "**Reduce false positives.** Corroborate findings across independent tools, use verified known-good "
        "reputation lists, and measure false alarms on real clean software.",
        "**SOC-oriented reporting.** Produce malware summaries, IOC lists, MITRE ATT&CK mappings, a written "
        "narrative and remediation guidance in PDF, HTML and JSON.",
        "**Controlled dynamic analysis (extension).** Provide an approval-gated path that detonates a sample in an "
        "isolated VMware virtual machine and records its behaviour with Sysmon, reverting to a clean snapshot "
        "after every run.",
    ]),

    ("h2", "1.4 Significance and Motivation"),
    ("p", "MalSight is significant because it improves explainability, operational usability and the integration "
          "of malware intelligence. Instead of a single score, the analyst sees the decisive finding, the evidence "
          "from each tool, the agent's reasoning and the model's feature attributions. Every finding is labelled "
          "with the tool and implementation that produced it, so the analyst can tell whether it came from the "
          "real tool or from MalSight's internal fallback parser."),
    ("p", "Academically, the project combines reverse engineering, feature engineering, machine learning, "
          "explainable AI and agent-based orchestration. It also follows current guidance on evaluating security "
          "machine learning [13], [14]: models are tested on data from a later period than their training data, "
          "and false-alarm rates are measured on real benign software rather than reported as accuracy alone."),
    ("p", "Practically, the framework reduces the number of tools an analyst must operate, shortens triage, and "
          "supports teaching and research by exposing the complete pipeline from raw bytes to verdict."),

    ("h2", "1.5 Scope and Limitations"),
    ("p", "**In scope.** Static analysis and classification of Windows PE files (.exe, .dll, .sys, .scr, .cpl), "
          "Office documents (.doc, .docx, .docm, .xls, .xlsx, .xlsm, .ppt, .pptx, .rtf), PDF documents and scripts "
          "(.ps1, .js, .vbs, .bat, .cmd, .hta, .wsf); encrypted ZIP intake; agentic tool orchestration; feature "
          "fusion; XGBoost, Random Forest and LightGBM models trained on EMBER 2018 and EMBER2024; SHAP "
          "explanations; ATT&CK mapping; IOC extraction; similarity clustering; VirusTotal comparison by hash; "
          "PDF/HTML/JSON reporting; a web dashboard and REST API, deployed with Docker."),
    ("p", "**Extension in progress.** Dynamic analysis in an isolated VMware virtual machine is implemented with "
          "isolation pre-flight checks, mandatory supervisor approval and automatic snapshot revert. It is "
          "disabled by default (a behavioural *projection* from static findings is shown instead) and is used "
          "only with written approval."),
    ("p", "**Out of scope.** Memory forensics, kernel-level analysis, Android and macOS malware, live network "
          "telemetry, real-time endpoint protection and automatic malware removal. Linux ELF analysis is planned "
          "future work."),
    ("p", "**Limitations.** ATT&CK mappings are evidence-based but not behaviour-confirmed unless dynamic analysis "
          "is performed. SHAP provides statistical attribution, not causal proof. The classifier scores Windows "
          "programs only; documents and scripts are judged on their evidence. Model quality depends on the "
          "training data, and EMBER provides features rather than binaries, so tool-derived signals such as capa "
          "and YARA reach the verdict through evidence correlation rather than through the model."),

    ("h2", "1.6 Methodology Overview"),
    ("p", "The project follows an incremental, iterative development model (Chapter 3). Each increment was "
          "specified, implemented, tested with an automated acceptance test, and verified manually before the "
          "next increment began. The increments were: (1) secure intake and the PE static pipeline; (2) the "
          "orchestrator agent and evidence assessment; (3) machine learning and SHAP; (4) correlation, ATT&CK "
          "mapping and reporting; (5) document and script pipelines; (6) transparency of the agent's decisions "
          "and VirusTotal comparison; (7) training and comparing models on EMBER2024; and (8) approval-gated "
          "dynamic analysis."),
    ("p", "Evaluation uses inert test corpora built from source (compiled C programs whose malicious code paths "
          "never run, crafted documents and scripts), real benign software for false-alarm measurement, and "
          "time-ordered splits of the EMBER datasets. Metrics include accuracy, precision, recall, F1, ROC AUC, "
          "the detection rate at a fixed false-positive rate, Brier score and confusion matrices."),

    ("h2", "1.7 Structure of the Report"),
    ("p", "This report is organised into six chapters. **Chapter 1** introduces the problem, objectives, scope and "
          "methodology. **Chapter 2** reviews the literature and existing systems. **Chapter 3** analyses the "
          "stakeholders and the functional and non-functional requirements, and presents the use cases and their "
          "traceability. **Chapter 4** presents the system design: architecture, domain model, database design, "
          "and the UML class, sequence, activity, state, component and deployment diagrams, with data-flow "
          "diagrams. **Chapter 5** presents the threat model of the platform itself, using STRIDE, MITRE ATT&CK "
          "and OWASP, with a risk assessment and the controls implemented. **Chapter 6** describes the "
          "implementation: control flow, libraries and APIs, deployment environment, tools and techniques, secure "
          "coding practices, version control, and the machine-learning training work."),

    ("h2", "1.8 Chapter Summary"),
    ("p", "This chapter introduced MalSight, an explainable, multi-source malware analysis and classification "
          "framework for SOC-oriented threat intelligence. It described the challenges of evasive malware, "
          "fragmented analysis workflows and black-box classifiers, and set out the objectives, significance, "
          "scope and methodology of the project, including the extensions made during FYP-II. The next chapter "
          "reviews the research and the systems on which MalSight builds."),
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
]


def references_blocks():
    return [("h2", "References")] + [("ref", i + 1, text) for i, text in enumerate(REFERENCES)]
