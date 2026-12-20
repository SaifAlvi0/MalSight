"""Chapters 1 and 2: the approved FYP-I text, revised to describe the system
as built (agentic orchestration, four file pipelines, transparency, EMBER2024,
approval-gated dynamic analysis) and given real references."""

from docbuild import REPORT_TITLE as TITLE  # noqa: E402

CH1 = [
    ("cover", 1, "Introduction & Background"),
    ("h1", "Chapter 1: Introduction"),
    ("p", "Banks, hospitals, universities and government offices now keep most of their records on networked "
          "computers, and malware is one of the main ways those records are stolen or locked. Ransomware "
          "alone can encrypt thousands of documents in a few minutes and delete the shadow copies that would "
          "restore them [27], [34]. Since 2025 there has also been malware that asks a large language model "
          "(LLM) for its commands while it runs, so part of its logic is never stored in the file [49], [50]."),
    ("p", "A single defence rarely stops this. Packing and obfuscation hide code from signature scanners and "
          "static classifiers before the program runs, and once it runs the damage is done quickly. Analysts in "
          "a Security Operations Centre (SOC) therefore run several tools by hand and combine the results "
          "themselves, and the classifiers they use usually give a label without the evidence behind it "
          "[8], [14]."),
    ("p", "This report presents *MalSight: An Explainable Agentic Platform for Malware Analysis, Ransomware "
          "Detection and File Integrity Monitoring*. In FYP-I, MalSight was designed as an explainable static "
          "analysis and classification framework. In FYP-II the scope was widened, on the supervisor's advice, "
          "so that the project also contributes detection methods of its own. The revised scope "
          "is:"),
    ("p", "*MalSight is an agentic malware analysis and detection platform with its own behaviour-based "
          "ransomware detection and file integrity monitoring, an analysis lab for AI-enabled malware, and a "
          "SIEM-style alert and investigation console.*"),
    ("p", "External tools such as YARA, capa, Ghidra and Sysmon are used as sources of evidence. The agent that "
          "decides which of them to run, the detection engines and their rules, and the evaluation of all of "
          "these are the project's own design and code. In this report, AI means two things: the agent's "
          "decision loop, which chooses evidence sources and stops when its sufficiency score is reached, and "
          "the machine-learning models the project trained. The written narrative of each investigation is "
          "produced by MalSight's own rule-based investigator from the stored evidence."),

    ("h2", "1.1 Background and Context"),
    ("p", "Most attacks no longer start with a plain executable. The first stage is usually a document or a "
          "script, such as a macro in a Word file or a PowerShell one-liner, which then downloads or unpacks a "
          "Windows program. Attacks that aim at money often end with ransomware, which encrypts the victim's "
          "files and deletes the backups [18], [34]. The newest variation sends a prompt to an AI service and "
          "runs the code that comes back [49], [50]."),
    ("p", "Defences against this fall into two groups. Static analysis and machine learning look at a file "
          "before it runs. Models trained on datasets such as EMBER [1], [2] and BODMAS [3] reach high accuracy, "
          "but their accuracy drops as malware changes over time [13], [14], and they cannot see behaviour that "
          "only appears at run time. Behavioural monitoring looks at what programs do. File integrity "
          "monitoring (FIM) records changes to important files [45], ransomware detectors look for the traces "
          "that mass encryption leaves [41], [42], [43], and a Security Information and Event Management (SIEM) "
          "system collects events from many machines and raises alerts from rules [46], [47]. In most "
          "organisations these are separate products, and the analyst has to connect an alert on a machine to "
          "an analysis of the file that caused it."),
    ("p", "MalSight puts both groups in one platform. An orchestrator agent runs static tools and a "
          "machine-learning model on a suspicious file. MalSight's own engines watch file and process "
          "behaviour, either inside an isolated analysis virtual machine (VM) or on watched folders of a "
          "monitored machine. A file found by a monitoring alert is handed back to the agent, so the analyst "
          "gets one investigation that covers both."),
    ("h3", "1.1.1 Problem Domain and Motivation"),
    ("p", "The project covers static malware analysis, explainable machine learning, behaviour-based "
          "ransomware detection, file integrity monitoring, SIEM-style alerting and LLM-enabled malware. Each "
          "area has a known difficulty. Static models lose accuracy on newer malware [13]. Simple behavioural "
          "signals cause false alarms: an encrypted file has high entropy, but so do ZIP archives, JPEG photos "
          "and modern Office documents, because they are compressed. A SIEM alert says that something happened "
          "on a machine, but not what the responsible file is or what else it does."),
    ("p", "An analyst should be able to submit a suspicious file and get a verdict "
          "that names its evidence, or receive an alert from a monitored machine that already has an "
          "investigation of the file behind it attached. In both cases the result should list the ATT&CK "
          "techniques involved [18] and the indicators to block. For ransomware it should also give measured "
          "facts: how many files were changed, how quickly, and how far their entropy rose."),

    ("h2", "1.2 Problem Statement"),
    ("p", "Signature-based antivirus and static classifiers miss much packed and obfuscated malware, and they "
          "cannot observe the behaviour that identifies ransomware. Behavioural detectors that rely on one "
          "signal, such as file entropy, raise false alarms on ordinary compressed files. SIEM products detect "
          "suspicious events but leave the analysis of the responsible file to a separate, manual workflow, in "
          "which tools such as Ghidra, YARA and capa are still run and compared by hand. The result is slow "
          "triage, many false positives and tired analysts."),
    ("p", "A platform is needed that (i) analyses the file types attackers actually use and explains every "
          "verdict with evidence that can be traced; (ii) detects ransomware and unauthorised file changes from "
          "behaviour, using several signals together so that one signal alone does not cause a false alarm; "
          "(iii) passes the file behind a behavioural alert to an automatic investigation; and (iv) is "
          "evaluated openly, with detection rate, false alarms, time to detect and files lost reported as "
          "measured. MalSight is built to meet this need. It runs a sample only inside an isolated VM, and only "
          "after an analyst has recorded an approval for that sample."),

    ("h2", "1.3 Objectives"),
    ("p", "The main objective is to design, build and evaluate an agentic malware analysis and detection "
          "platform with its own behaviour-based detection engines. The specific objectives are:"),
    ("numbers", [
        "To store every sample in an encrypted quarantine vault and analyse Windows PE files, Office documents, "
        "PDF files and scripts without running them, using 14 static tools as evidence sources (among them "
        "LIEF, pefile, YARA, capa, FLOSS, Detect It Easy, Ghidra, oletools, a PDF analyser, a script decoder "
        "and an AI-service finder).",
        "To build an orchestrator agent that runs a baseline set of tools, measures whether the evidence is "
        "sufficient, runs further tools only to close named gaps, and records the reason, command and result of "
        "each step so that the analyst can follow it live.",
        "To train and compare classifiers on EMBER 2018 and EMBER2024 with a split by time, deploy the best "
        "model, and explain each prediction with SHAP.",
        "To build a file integrity monitoring engine that keeps a baseline of watched files (hash, size, owner, "
        "entropy and real type from the file's first bytes), detects changes as they happen, signs the "
        "baseline with HMAC so that tampering with it is noticed, and maps changes to MITRE ATT&CK.",
        "To detect ransomware from a weighted combination of behavioural signals, so that compressed files and "
        "normal office work do not raise alarms. The signals are: many files changed quickly by one process, "
        "an entropy rise together with loss of the file header, mass renaming, ransom notes, touched decoy "
        "files and commands that delete backups.",
        "To find the AI services, models and prompts that a file names and, for an approved sample, to answer "
        "it with a stand-in AI service inside the VM, so that MalSight records what the sample asks, what it "
        "is told and what it does next, without connecting the VM to any network.",
        "To provide a SIEM-style console that shows file-integrity and ransomware alerts, to write the main "
        "detections as Sigma rules mapped to ATT&CK [46], to hand files found by an alert to the agent, and "
        "to show each analysis-VM run in the same console.",
        "To run an approved sample in an isolated VMware VM with no network adapter, record its behaviour with "
        "Sysmon [30] and MalSight's own event collector, pass the events to the engines, and revert the VM to "
        "a clean snapshot after every run.",
        "To measure detection rate, false alarms, time to detect and files lost with harmless simulators and "
        "normal workloads, and to produce PDF, HTML and JSON reports with indicators, ATT&CK mappings and "
        "recommended actions.",
        "To evaluate the complete platform on real malware samples, statically and in the isolated VM, to "
        "compare selected samples with a public online sandbox, and to report what MalSight detected, what it "
        "missed and what went wrong.",
    ]),

    ("h2", "1.4 Significance and Motivation"),
    ("p", "MalSight detects ransomware and file tampering with methods that were designed and measured in "
          "this project, and each of its decisions can be checked. The analyst sees the deciding finding, the evidence from each tool, the reason for each "
          "step of the agent, the features that moved the model's score and, for behaviour, the rules that "
          "fired and the events behind them."),
    ("p", "For the academic side, the project combines reverse engineering, machine learning, explainable AI, "
          "behavioural detection and an evidence-driven agent. It also answers a specific question. Entropy is "
          "the usual sign of encryption, but compressed files have the same high entropy. MalSight measures how "
          "many false alarms an entropy-only detector raises on normal work, and how many remain when a rise in "
          "entropy must be confirmed by loss of the file header and by other signals. Models are tested on data "
          "from a later period than their training data, and false alarms are reported, following [13] and "
          "[14]."),
    ("p", "For a SOC, MalSight means fewer tools to operate by hand and alerts that arrive with an "
          "investigation already done. It also reports how quickly ransomware was detected and how many files "
          "were lost before the alert, which are the numbers an organisation needs when it judges a detector."),

    ("h2", "1.5 Scope and Limitation"),
    ("p", "MalSight works in two modes. In Mode A (sample analysis) a user uploads a file. The agent analyses it "
          "statically and, with recorded approval, runs it in the isolated Windows 10 VM, where the detection "
          "engines read the file and process events it causes. In Mode B (monitoring) a MalSight sensor on a "
          "monitored machine sends file changes to the server. The engines raise alerts, and a new program or "
          "script found by the sensor is handed to the agent. The two modes meet in the analysis VM: because it "
          "has no network, its file changes and the sample's command lines are replayed into the monitoring "
          "console after every run, as if the VM were a monitored machine called win10-sandbox."),
    ("p", "The following is in scope: static analysis of Windows PE files (.exe, .dll, .sys, .scr, .cpl), "
          "Office documents, PDF files and scripts (.ps1, .js, .vbs, .bat, .cmd, .hta, .wsf); intake of "
          "encrypted ZIP files and an AES-256 quarantine vault; the orchestrator agent; XGBoost, Random Forest "
          "and LightGBM models trained on EMBER 2018 and EMBER2024 with SHAP explanations; correlation, ATT&CK "
          "mapping and indicator extraction; the FIM engine with a signed baseline and decoy files; the "
          "ransomware engines for monitoring and for the analysis VM; analysis of LLM-enabled malware with a "
          "stand-in AI service in the VM; Sigma rules, the alert console and the hand-off from an alert to the "
          "agent; dynamic analysis of Windows programs (.exe, .dll, .cpl) in an isolated VMware VM, with an "
          "approval recorded for each sample; evaluation on real malware; PDF, HTML and JSON reports; and a web "
          "console and JSON API deployed with Docker."),
    ("p", "The following is out of scope: a full SIEM product, the CAPEv2 sandbox, a production endpoint agent "
          "or kernel driver, memory forensics, Android, macOS and Linux malware, network traffic analysis (the "
          "analysis VM has no network), running scripts in the VM, and running live malware anywhere other "
          "than the isolated VM. The analysis runs offline: no sample, hash or evidence is sent to an outside "
          "service."),
    ("p", "Several extensions would be needed before MalSight could be used by a company's SOC. Alerts could be "
          "forwarded to an enterprise SIEM such as Wazuh or Splunk. A Windows endpoint sensor could name the "
          "process responsible for a change and suspend it. User login, roles and a job queue would allow "
          "several analysts to share one server. A simulated internet in the analysis VM would show "
          "command-and-control traffic and data theft, and behaviour recorded from many real samples could be "
          "used to train a model."),
    ("p", "The current system has these limitations. The ransomware engines were measured with the project's "
          "own harmless simulators. They copy published encryption patterns, but not every trick of every real "
          "family, so those results show that the engines work as designed; they are not a detection rate for "
          "ransomware in the wild. The platform as a whole was then run on 55 real malware samples, which is a "
          "small set. Seven of them ran in the VM but their event log could not be collected, probably because "
          "the sample deleted it, and samples that need a real AI service or a network were not observed doing "
          "so. MalSight detects and explains but does not stop a process, so fast "
          "ransomware still encrypts some files before the alert; this loss is measured and reported. SHAP "
          "shows statistical attribution, not cause. The EMBER2024 model gives small unsigned benign programs a "
          "high score. This is reported as a known limitation, and the threshold was not moved to "
          "hide it. The same model catches about half of the EMBER2024 challenge set of evasive malware (53.4%, "
          "or 50.4% of its Windows programs), against 94.4% of the ordinary test malware. The analysis VM has "
          "no network, so a sample that needs the internet cannot show that behaviour, and the VM can be "
          "recognised as VMware. Samples that detect the VM, wait for a network server or wait longer than "
          "the observation time may show no behaviour. A comparison of two real samples with the public "
          "sandbox ANY.RUN, which has internet and hides its virtual machine, showed this directly: ANY.RUN "
          "saw persistence and data theft that MalSight's VM did not, while MalSight's static analysis had "
          "already found many of the same capabilities in the file. Only Windows executables are run in the VM. The live sensor has been "
          "measured on Linux folders; on Windows, monitoring has been shown through the analysis VM, whose "
          "changes reach the console after each run, not while the sample runs."),

    ("h2", "1.6 Methodology Overview"),
    ("p", "The project follows an incremental, iterative development model (Chapter 3). Each increment was "
          "specified, built, covered by automated tests and checked by hand before the next one started. FYP-I "
          "and the first part of FYP-II delivered: (1) secure intake and the PE static pipeline; (2) the "
          "orchestrator agent and evidence assessment; (3) machine learning and SHAP; (4) correlation, ATT&CK "
          "mapping and reporting; (5) document and script pipelines; (6) the live agent trace; (7) EMBER2024 "
          "models; and (8) approval-gated dynamic analysis. The revised scope then "
          "added: (9) the event store and FIM engine; (10) the ransomware engine and a harmless simulator for "
          "monitoring mode; (11) FIM and ransomware detection inside the analysis VM; (12) a behaviour engine "
          "with its own kernel event collector, YAML rules and a risk score; (13) Sigma rules and the alert "
          "console; (14) analysis of LLM-enabled malware; (15) an evaluation on real malware, which also "
          "added safety checks to the VM runs; (16) a relay that replays every VM run into the monitoring "
          "console; and (17) a more realistic start of samples in the VM and family names taken from "
          "malware-specific rules, both prompted by a comparison with the public sandbox ANY.RUN."),
    ("p", "The detection engines were first measured with harmless material only: inert test programs compiled "
          "from source, crafted documents and scripts, a ransomware simulator that encrypts copies of dummy "
          "files in a test folder, and test programs that ask a stand-in AI service for harmless commands. False alarms are measured on real "
          "benign software and on normal workloads such as archiving, saving Office files, importing photos, "
          "backups and software installation. All behavioural tests run in the isolated VM, which is reverted "
          "to a clean snapshot after every run. The models are measured by ROC AUC and by the share of malware "
          "caught at 1% false alarms. The behavioural engines are measured by detection rate, false alarms, "
          "time to detect and files lost before the alert. Finally, 55 real malware samples received as "
          "encrypted archives were analysed inside Docker and, with approval, detonated in the isolated VM. Two "
          "of them were also compared with the report of the public sandbox ANY.RUN [54]."),

    ("h2", "1.7 Structure of the Report"),
    ("p", "The report has nine chapters. Chapter 1 introduces the problem, objectives, scope and methodology. "
          "Chapter 2 reviews the literature on static analysis, machine learning, ransomware detection, file "
          "integrity monitoring, SIEM and LLM-enabled malware, and compares existing systems. Chapter 3 lists "
          "the stakeholders and the functional and non-functional requirements of both modes. Chapter 4 "
          "presents the design: architecture, detection engines, database and the UML and data-flow diagrams. "
          "Chapter 5 is the threat model of the platform itself, including the monitoring sensor, using STRIDE, "
          "MITRE ATT&CK and OWASP. Chapter 6 describes the implementation: control flow, libraries, deployment, "
          "tools, coding practices, version control and the final system. Chapter 7 is a short business plan. "
          "Chapter 8 tests and evaluates the system, from use case test cases and unit tests to the evaluation "
          "of the models, the detection engines and the whole platform on 55 real malware samples. Chapter 9 "
          "states what was achieved, reviews the work critically, and lists the lessons learnt and future "
          "enhancements."),

    ("h2", "1.8 Chapter Summary"),
    ("p", "This chapter introduced MalSight and explained why static analysis and behavioural monitoring each "
          "leave gaps when used alone. It described how the scope was widened in FYP-II to include the "
          "project's own ransomware and file integrity engines, the analysis of LLM-enabled malware and a "
          "SIEM-style console, and it set out the objectives, scope, limitations and methodology. Chapter 2 "
          "reviews the research and the systems that MalSight builds on."),
]


CH2 = [
    ("cover", 2, "Literature Review / Related Work"),
    ("h1", "Chapter 2: Literature Review"),
    ("h2", "2.1 Introduction"),
    ("p", "MalSight draws on several research areas: static malware analysis, machine learning for malware "
          "detection, explainable AI, behavioural ransomware detection, file integrity monitoring, security "
          "event management and, most recently, malware that uses language models. Each area has its own "
          "literature and its own tools, and most published systems cover only one of them."),
    ("p", "This chapter first explains the background needed to read the rest of the report. It then reviews "
          "research work and existing systems, analyses their strengths and weaknesses, and shows which gaps "
          "MalSight addresses and why its design choices follow from the literature."),

    ("h2", "2.2 Theoretical Background"),
    ("h3", "2.2.1 Malware and Its Delivery"),
    ("p", "Malware is software written to damage systems, steal information, disrupt services or gain access "
          "that its author is not entitled to [27]. Common classes are trojans, ransomware, worms, spyware, "
          "information stealers, remote-access trojans (RATs), rootkits and loaders. Most intrusions begin with "
          "a document or script, such as a macro-enabled Office file, a PDF with JavaScript or a PowerShell "
          "command, which downloads or unpacks a Windows executable [34]."),
    ("h3", "2.2.2 Static and Dynamic Analysis"),
    ("p", "Static analysis examines a file without running it: its format, headers, sections, imported "
          "functions, strings, entropy, signatures and disassembled code. It is safe and fast, but packing and "
          "encryption can hide most of what it looks for. Dynamic analysis runs the sample in an isolated "
          "machine and records the processes, files, registry keys and network connections it touches. This "
          "shows what packing hides, but it needs strict isolation, and samples that recognise a virtual "
          "machine can stay quiet [27], [28]."),
    ("p", "Windows programs use the Portable Executable (PE) format: a DOS stub, PE and optional headers, a "
          "section table, and data directories for imports, exports, resources, TLS callbacks and Authenticode "
          "signatures. High section entropy, sections that are both writable and executable, an entry point "
          "outside the first code section and a very short import table are classic signs of packing [1], "
          "[27]. YARA rules match byte and string patterns [22]. capa finds capabilities such as process "
          "injection or keylogging in disassembled code and maps them to MITRE ATT&CK and the Malware Behavior "
          "Catalog [19]. FLOSS recovers strings that a program builds on the stack or decodes at run time [20], "
          "and Ghidra disassembles and decompiles programs [21]."),
    ("h3", "2.2.3 Machine Learning and Explainable AI"),
    ("p", "On tabular features extracted from PE files, gradient-boosted decision trees such as XGBoost [10] "
          "and LightGBM [11], and Random Forests [12], give the best results. The EMBER baseline is a LightGBM "
          "model on 2,381 features [1]. Deep models learn from the raw bytes (MalConv [5]) or from the file "
          "drawn as an image [6], [7]. Two surveys describe the field and its open problems [39], [40]."),
    ("p", "LIME explains one prediction by fitting a simple local model around it [9]. SHAP gives each feature "
          "a contribution based on Shapley values, and it has an exact and fast algorithm for tree ensembles "
          "[8]. Studies in security show that such explanations must be checked for faithfulness and stability "
          "before analysts rely on them [16], [17]."),
    ("h3", "2.2.4 Ransomware Behaviour"),
    ("p", "Ransomware encrypts the victim's files and asks for payment for the key. To do this it must read "
          "many user files and write encrypted content back in a short time, and this leaves traces in the "
          "file system. The research literature describes three ways of writing the result: overwriting the "
          "file in place, moving it away, encrypting it and moving it back, or writing an encrypted copy and "
          "deleting the original [41], [43]. Encrypted content has an entropy close to the maximum of 8 bits "
          "per byte, and the file no longer starts with the header of its type, for example a PDF that no "
          "longer begins with %PDF. Many families also rename files to one new extension, leave a ransom note "
          "in each folder, and delete Windows shadow copies with commands such as vssadmin delete shadows "
          "(MITRE ATT&CK T1490, Inhibit System Recovery) [18]."),
    ("p", "Entropy alone is a weak signal, because ZIP archives, JPEG photos and Office documents saved in the "
          "current format are compressed and have nearly the same entropy as encrypted data. Pont et al. "
          "showed that statistical tests of randomness cannot reliably tell encrypted files from compressed "
          "ones [51], so a detector that relies on entropy alone raises false alarms on normal work. Some recent "
          "families encrypt only part of each file, for example the first 4 KB or every other block, which "
          "keeps the average entropy lower and makes the attack faster."),
    ("h3", "2.2.5 File Integrity Monitoring"),
    ("p", "File integrity monitoring records a trusted baseline of important files, usually their "
          "cryptographic hash, size, owner and modification time, and reports any later difference. Tripwire "
          "introduced this approach for Unix systems and also protected its own database, because an attacker "
          "who can edit the baseline can hide any change [45]. Modern FIM tools combine a periodic rescan with "
          "real-time notification from the operating system (inotify on Linux, ReadDirectoryChangesW on "
          "Windows). Changes to certain locations map directly to ATT&CK techniques: a new file in a Startup "
          "folder is boot or logon autostart (T1547), and a changed hosts file or web page is data manipulation "
          "(T1565) [18]. In SIEM products FIM is usually one more event source: every change to a watched file "
          "becomes an event, and rules decide which changes deserve an alert. Without such rules, ordinary "
          "updates and saves produce a stream of changes that analysts learn to ignore."),
    ("h3", "2.2.6 SIEM, Event Logs and Detection Rules"),
    ("p", "A Security Information and Event Management (SIEM) system collects log events from many machines, "
          "stores them in one format and raises alerts when rules match [47]. On Windows the richest event "
          "source for this purpose is Sysmon, which logs process creation with full command lines, file "
          "creation, registry changes and network connections [30]. Event Tracing for Windows (ETW) gives "
          "lower-level file events that also name the process responsible. Sigma is an open, vendor-neutral "
          "format for writing detection rules once and converting them for different SIEM products [46]. "
          "Atomic Red Team provides small, harmless tests that trigger individual ATT&CK techniques so that "
          "such rules can be checked [48]."),
    ("h3", "2.2.7 LLM-Enabled Malware"),
    ("p", "In August 2025 ESET described PromptLock, a ransomware proof of concept that sends prompts to a "
          "locally hosted language model through the Ollama API and runs the Lua scripts it receives [49]. In "
          "November 2025 Google's Threat Intelligence Group reported malware families that query an LLM while "
          "they run, for example to obtain commands or to rewrite their own code [50]. In such malware the "
          "harmful logic is not stored in the file. A static scanner sees only an API address, a model name "
          "and a prompt, and a sandbox without network access sees a program that waits for an answer that "
          "never comes."),
    ("p", "MITRE ATT&CK is the common language of SOC reporting for all of the above. It catalogues attacker "
          "tactics and techniques [18]. Indicators of compromise (hashes, domains, IP addresses and URLs) are "
          "used for blocking and threat hunting."),

    ("h2", "2.3 Review of Existing Research Works and Systems"),
    ("p", "Existing work falls into five groups: benchmark datasets and machine-learning detectors, "
          "explainability research, behavioural ransomware detection, integrity monitoring and SIEM, and "
          "practical analysis systems. Table 2.1 summarises representative research work, and Table 2.2 "
          "compares existing systems with MalSight."),
    ("table", "Representative research works", ["Work", "Approach", "Contribution", "Limitation for SOC use"], [
        ["EMBER [1]", "LightGBM on 2,381 static PE features", "Open benchmark of 1.1 million PE files and a "
         "strong baseline", "No explanations; 2017-2018 data ages quickly"],
        ["EMBER2024 [2]", "Feature version 3 (2,568 features), 3.2 million files, six file types",
         "Weekly time split, family and behaviour labels, a challenge set of evasive malware",
         "Features only; a tool must compute the same features at analysis time"],
        ["BODMAS [3]", "Time-stamped PE features with family labels", "Studies drift over time and families",
         "Same feature version as EMBER 2018"],
        ["MalConv [5]", "Convolutional network over raw bytes", "No feature engineering",
         "Hard to explain; needs much compute; can be evaded"],
        ["Malware images [6]", "Bytes drawn as images, texture classification", "Family classification",
         "Loses PE structure and API context"],
        ["TESSERACT [13]", "Evaluation method", "Shows that random splits inflate results; proposes "
         "time-aware evaluation", "Method, not a tool"],
        ["Dos and Don'ts [14]", "Survey of pitfalls", "Names sampling bias, data snooping and spurious "
         "correlations", "Method, not a tool"],
        ["SHAP [8] / LIME [9]", "Model-agnostic attribution", "Feature importance for one prediction",
         "Statistical, not causal"],
        ["CryptoLock [41]", "File type change, similarity loss and entropy, scored together",
         "Early behaviour-based detector; measures files lost before detection", "Windows file-system "
         "driver; no analysis of the program that caused it"],
        ["UNVEIL [42]", "Automated sandbox with user-like files, watches file access patterns and desktop "
         "locking", "Large-scale detection of ransomware in a sandbox", "Sandbox only; not for monitored "
         "machines"],
        ["ShieldFS [43]", "Classifiers on file-system activity in a kernel filter, copies files before change",
         "Detects and restores encrypted files", "Kernel driver; recovery rather than explanation"],
        ["Redemption [44]", "Kernel module, malice score from content changes and access patterns",
         "Real-time protection with few files lost", "Needs a kernel component on every machine"],
        ["RTrap [53]", "Decoy files placed where ransomware reaches them first, chosen with machine learning",
         "Detects ransomware when it touches a decoy and contains it", "Decoys must be placed well; detection "
         "only, no analysis of the program"],
        ["CanCal [52]", "Lightweight real-time detection and response on file and process activity",
         "Low overhead and fast response in production environments", "Industrial deployment; no explanation "
         "of the program"],
        ["Tripwire [45]", "Signed baseline of file hashes and attributes", "Foundation of file integrity "
         "monitoring", "Reports changes, not whether they are malicious"],
    ], [1.15, 1.75, 1.85, 1.75]),

    ("h3", "2.3.1 Key Aspects of the Problem"),
    ("p", "The first difficulty is evasion. Packing, encryption and string obfuscation hide code and indicators "
          "from static scanners, and checks for virtual machines and debuggers hide behaviour from sandboxes. "
          "The second is the way analysts work: they run many tools one after another and compare the output "
          "by hand, which is slow and tiring."),
    ("p", "False positives are a third problem. An imported injection function also appears in debuggers and "
          "crash reporters, and high entropy is normal for compressed files, so a detector that trusts one "
          "indicator raises too many alerts. A verdict that gives no reasons makes this worse, because the "
          "analyst can only ignore it or repeat the work. Models trained on old data also lose accuracy over "
          "time, and random train and test splits hide that loss [13], [14]."),
    ("p", "Two gaps are specific to the newer scope of this project. A monitoring alert reports that files "
          "changed but says nothing about the program that changed them. And LLM-enabled malware receives its "
          "commands at run time, so static analysis and an offline sandbox both miss what it would do."),
    ("h3", "2.3.2 Current Solutions or Approaches"),
    ("p", "Signature-based antivirus engines match known signatures and heuristics. VirusTotal combines about "
          "seventy engines [31]. They work well for known malware, but they report a count of detections and "
          "generic names but do not say why a file is harmful, and a new file is often detected by only a "
          "few engines."),
    ("p", "Sandboxes such as CAPE [28], which grew out of Cuckoo, and commercial sandboxes run samples and "
          "report their behaviour. They show what packing hides, but they need dedicated infrastructure, are "
          "evaded by samples that detect them, and produce long reports without priorities. Interactive online "
          "sandboxes such as ANY.RUN [54] run the sample on a Windows machine with internet access, start it "
          "from the user's own folders under its original name, and take steps to hide the virtual machine, so "
          "network-dependent and evasive malware shows more of its behaviour there. The price is that the "
          "sample, and anything it sends, leaves the analyst's own network."),
    ("p", "Static analysis tools such as capa [19], FLOSS [20], Ghidra [21], YARA [22], LIEF [23], Detect It "
          "Easy [37] and oletools [24] each answer one question well. None of them produces a verdict or a "
          "report on its own."),
    ("p", "Machine-learning classifiers based on gradient-boosted trees over EMBER-style features reach a ROC "
          "AUC above 0.99 on data from their training period [1], [2]. Deep-learning and image-based methods "
          "reach high accuracy for family classification [5], [6], but they are harder to explain and to "
          "evaluate fairly."),
    ("p", "Anti-ransomware research systems watch file activity in the operating system kernel and combine "
          "several signals, such as entropy, loss of file type and the number of files changed [41], [43], "
          "[44]. Commercial endpoint products use similar ideas, together with protected folders and decoy "
          "files. File integrity monitoring and SIEM products, for example the open-source Wazuh, collect file "
          "changes and log events from many machines and match them against rules. They raise the alert, but "
          "the investigation of the file behind it is left to the analyst."),
    ("table", "Comparison of existing systems with MalSight", [
        "Capability", "AV / VirusTotal", "Sandbox (CAPE, ANY.RUN)", "Static tools", "ML detector (EMBER)",
        "FIM / SIEM (Wazuh)", "MalSight"], [
        ["Static analysis of PE files", "Signatures", "Limited", "One aspect each", "Features only", "No",
         "Yes, 14 tools"],
        ["Office, PDF and scripts", "Signatures", "By running them", "Separate tools", "No", "No", "Yes"],
        ["Behaviour of a sample", "No", "Yes", "No", "No", "No", "Approved runs in an isolated VM"],
        ["Ransomware from behaviour", "Vendor-internal", "Generic signatures", "No", "No", "Rules on events",
         "Own engines, weighted signals"],
        ["File integrity monitoring", "No", "No", "No", "No", "Yes", "Yes, signed baseline and decoys"],
        ["LLM-enabled malware", "No", "No network, no answer", "Strings only", "No", "No",
         "Finds AI services; stand-in AI service in the VM"],
        ["Explanation of the verdict", "Name only", "Raw logs", "Per tool", "No", "Rule name",
         "Evidence, SHAP and agent trace"],
        ["Alert leads to file analysis", "No", "No", "No", "No", "Manual", "Automatic hand-off to the agent"],
        ["Adaptive choice of tools", "No", "No", "No", "No", "No", "Yes, orchestrator agent"],
        ["Runs offline on one workstation", "No", "Needs infrastructure or a cloud service", "Yes", "Yes",
         "Needs a server",
         "Yes (Docker)"],
    ], [1.35, 0.8, 0.85, 0.75, 0.8, 0.85, 1.1]),

    ("h3", "2.3.3 Emerging Trends or Innovations"),
    ("p", "Evaluation practice has changed. EMBER2024 splits its data by week, adds family and behaviour labels "
          "and several file types, and includes a challenge set of samples that antivirus engines first missed "
          "[2]. Explanations are also being studied more closely: SHAP and similar methods are now common, and "
          "papers measure whether the explanations are faithful [8], [16], [17]. capa reflects a shift from "
          "byte signatures to descriptions of what code can do, written in ATT&CK terms [19]."),
    ("p", "On the defensive side, decoy files are used by research systems such as RTrap [53] and by several "
          "commercial anti-ransomware products. A change to a file that no user opens is a strong sign of "
          "ransomware. Detection rules are increasingly written in a portable format such as Sigma [46], kept "
          "in version control and tested with harmless simulations such as Atomic Red Team [48]."),
    ("p", "Language models appear on both sides. Systems that alternate reasoning with tool use [29] are being "
          "tried for triage, and the open question is how to tie each conclusion to evidence. At the same time, "
          "malware that asks a language model for its code at run time was reported in real samples in 2025 "
          "[49], [50], and methods for analysing it are only starting to appear."),

    ("h2", "2.4 Critical Analysis"),
    ("p", "Static machine-learning detectors are accurate on benchmark data, but four weaknesses limit their "
          "use in a SOC. Most give a label without evidence that an analyst can check. Many are evaluated with "
          "random splits, which overstate their accuracy on new malware [13], [14]. Few cover documents and "
          "scripts. And each practical tool answers one question, leaving the analyst to combine the answers."),
    ("p", "Sandboxes show behaviour but are costly to operate safely and are evaded by checks for virtual "
          "machines. Behaviour-based ransomware detectors in the research literature combine several signals "
          "and measure how many files are lost [41], [44], which MalSight adopts. They are, however, built as "
          "kernel components for protecting one machine, and they do not explain or analyse the program that "
          "caused the alert. FIM and SIEM products have the opposite gap: they collect events from many "
          "machines but treat each rule match as the end of their work. None of the reviewed systems "
          "addresses malware that receives its logic from a language model."),
    ("p", "These observations call for a system that combines independent evidence, explains itself, is "
          "evaluated on later data, detects ransomware with several confirming signals, and joins a behavioural "
          "alert to an analysis of the responsible file."),

    ("h2", "2.5 Relevance to the Proposed Project"),
    ("p", "The literature supports MalSight's main design choices. Gradient-boosted trees on static features are "
          "the strongest practical models [1], [10], [11], and SHAP gives exact and fast explanations for them "
          "[8]. Capability detection, string recovery and structural analysis provide evidence that a model "
          "trained on dataset features cannot see. Time-aware evaluation on EMBER2024 [2], [13] gives honest "
          "estimates of performance on new files."),
    ("p", "For behaviour, MalSight follows the ransomware literature and combines several signals, because "
          "entropy alone is unreliable [41], [43]. It also requires the loss of the file header before an entropy rise counts. It "
          "takes the signed baseline from Tripwire [45], decoy files from current practice, and Sigma [46] as "
          "the format for its detection rules. To these MalSight adds an orchestrator agent that chooses tools "
          "to close named evidence gaps, a hand-off from every monitoring alert to that agent, a stand-in AI "
          "service for analysing LLM-enabled malware without a network, and a visible record of every "
          "decision."),

    ("h2", "2.6 Comparative Analysis of Methodologies"),
    ("p", "The studies reviewed in this chapter use a small number of methods again and again. Table 2.3 "
          "compares them by what each one can see, where it fails, and how MalSight uses it."),
    ("table", "Comparison of analysis and detection methodologies", ["Methodology", "Strength", "Weakness",
                                                                    "Use in MalSight"], [
        ["Signatures and YARA rules", "Fast, exact, easy to explain", "Miss new, packed and changed samples",
         "One evidence source among 14; community rules give family names"],
        ["Static ML on PE features [1], [2]", "Scores unseen files in milliseconds", "Accuracy falls on later "
         "malware [13]; label without reasons", "Tuned XGBoost on EMBER2024, split by time, explained with "
         "SHAP"],
        ["Dynamic analysis in a sandbox", "Shows what the program actually does", "Slow; evasive samples stay "
         "quiet; risk if isolation fails", "Approval-gated runs in an isolated VM with no network"],
        ["Entropy-based ransomware detection [41]", "Simple and fast", "ZIP, JPEG and Office files have high "
         "entropy too", "Used only with header loss and other signals [43]"],
        ["Decoy files [42], [44]", "A touch is almost certainly malicious", "Malware can learn to avoid them",
         "Planted in both modes; one signal among several"],
        ["File integrity monitoring [45]", "Detects any change to watched files", "Reports changes, not intent",
         "HMAC-signed baseline, changes mapped to ATT&CK"],
        ["SIEM rules in Sigma [46]", "Portable, shared by the industry", "Alert does not explain the file",
         "Three Sigma rules; alert handed to the agent"],
    ], [1.45, 1.45, 1.65, 1.95]),
    ("p", "Three lessons about method come out of this comparison. Evaluation should use a later time period "
          "than the training data and fix the threshold on validation data, never on the test set [13], [14]. "
          "False alarms should be measured on ordinary work and real benign software as well as on held-out "
          "dataset rows. For ransomware, the time to detect and the number of files lost before the alert are "
          "as important as the detection rate [41], [44], and detection rules are best tested with harmless "
          "simulations of each technique [48], keeping live malware inside an isolated machine."),

    ("h2", "2.7 Conclusion"),
    ("p", "This chapter reviewed malware analysis, datasets, machine-learning detectors, explainability, "
          "behavioural ransomware detection, file integrity monitoring, SIEM and LLM-enabled malware. The "
          "review found gaps in explanation, in joining alerts to file analysis, in the handling of compressed "
          "files by entropy-based detectors, in evaluation practice, and in the analysis of malware that gets "
          "its logic from a language model. These gaps explain the design of MalSight. Chapter 3 specifies its "
          "requirements."),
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
    'J. Pont, B. Arief, and J. Hernandez-Castro, "Why current statistical approaches to ransomware detection fail," in Information Security (ISC 2020), Lecture Notes in Computer Science, vol. 12472. Cham, Switzerland: Springer, 2020, doi: 10.1007/978-3-030-62974-8_12.',
    'S. Wang, F. Dong, H. Yang, J. Xu, and H. Wang, "CanCal: Towards real-time and lightweight ransomware detection and response in industrial environments," in Proc. ACM SIGSAC Conf. Computer and Communications Security (CCS), 2024, doi: 10.1145/3658644.3690269.',
    'G. O. Ganfure, C.-F. Wu, Y.-H. Chang, and W.-K. Shih, "RTrap: Trapping and containing ransomware with machine learning," IEEE Trans. Information Forensics and Security, vol. 18, pp. 1433-1447, 2023, doi: 10.1109/TIFS.2023.3240025.',
    'ANY.RUN, "ANY.RUN interactive online malware sandbox." [Online]. Available: https://any.run',
]


def references_blocks():
    return [("h2", "References")] + [("ref", i + 1, text) for i, text in enumerate(REFERENCES)]
