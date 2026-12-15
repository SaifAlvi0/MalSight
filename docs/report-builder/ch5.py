"""Chapter 5: Threat Modeling and Security Analysis of the platform itself."""
D = str(__import__("pathlib").Path(__file__).resolve().parent / "diagrams")

RISKS = [
    # id, threat, likelihood, impact, controls, residual
    ("R1", "Malicious sample exploits a parser (LIEF, pefile, oletools, pypdf) to run code in the application", 2, 5, "Container isolation, non-root user, no capabilities, timeouts, in-memory parsing, pinned versions", "Medium"),
    ("R2", "Sample is accidentally executed on the host", 2, 5, "SC-1 vault (no runnable copy on disk), non-executable temporary copies, no execution path outside the VM backend", "Low"),
    ("R3", "Executed malware escapes the analysis VM or reaches a network", 2, 5, "No network adapter, isolation check before each run, no shared folders, clipboard or drag-and-drop, approval, snapshot revert", "Medium"),
    ("R4", "Command injection through tool arguments or file names", 2, 4, "SC-2: no shell, binary allow-list, argument checks, cleaned file names", "Low"),
    ("R5", "Path traversal from archive members or report paths", 3, 4, "Base-name-only members, resolve_within(), reports served by database id", "Low"),
    ("R6", "Zip bomb or huge file exhausts memory or disk", 3, 3, "Compression-ratio and member caps, 128 MB upload limit, 6 GB memory limit per tool, bounded output", "Low"),
    ("R7", "Hostile input stalls the analysis (regular-expression or decoder blow-up)", 3, 3, "Linear matchers, bounded decoding depth, time limit per tool", "Low"),
    ("R8", "Cross-site scripting through strings recovered from a sample", 3, 4, "Jinja2 autoescaping; indicators shown defanged", "Low"),
    ("R9", "Cross-site request forgery from another web page against the local server", 3, 3, "Same-origin check on Sec-Fetch-Site and Origin for every state-changing request; 127.0.0.1 binding; audit log", "Low"),
    ("R10", "Unauthorised use because the application has no login", 2, 4, "Bound to 127.0.0.1; designed to sit behind an authenticating proxy", "Medium"),
    ("R11", "Leak of API keys, the sensor token or the vault key", 2, 4, "Keys only in .env; cleaned child environments; redacted logs; .env not in Git", "Low"),
    ("R12", "Tampering with stored samples or evidence", 1, 4, "AES-256-GCM tag, embedded SHA-256, audit log", "Low"),
    ("R13", "Supply-chain compromise of native tools or rule sets", 2, 4, "SHA-256 pinning of tool downloads (tools.sha256), pinned Python packages", "Low"),
    ("R14", "Model evasion or poisoning (adversarial PE, false labels)", 3, 3, "Model is one input among confirmed evidence; retraining needs 40 labels; time-split evaluation", "Medium"),
    ("R15", "Data sent to external services", 2, 3, "VirusTotal receives only the SHA-256, on request; Claude receives evidence only and is off by default", "Low"),
    ("R16", "An analyst denies an action such as approving a live run", 2, 2, "Audit log with actor, address, time and outcome", "Low"),
    ("R17", "A forged sensor sends false events or floods the server", 2, 3, "Shared token compared in constant time; API off when no token is set; 8 MB limit per batch", "Medium"),
    ("R18", "Ransomware or an attacker edits the FIM baseline to hide changes", 2, 4, "HMAC-SHA-256 signed baseline; server keeps the digest from registration", "Low"),
    ("R19", "Ransomware avoids the detector (slow, partial or in-place encryption, no decoys touched)", 3, 4, "Several weighted signals, intermittent-encryption rule, slow-encryption rule (RDX-015), decoys, 120 s window in the VM", "Medium"),
    ("R20", "A sample or the stand-in AI service is used to move data or files out of the VM", 2, 4, "Only expected files taken from the VM after name and size checks; harmless scripted answers; hash-chained log", "Low"),
]


def level(score):
    return "Critical" if score >= 15 else "High" if score >= 10 else "Medium" if score >= 5 else "Low"




def ch5_blocks():
    b = [
        ("cover", 5, "Threat Modeling and Security Analysis"),
        ("h1", "Chapter 5: Threat Modeling"),
        ("h2", "5.1 Introduction to Threat Modeling"),
        ("p", "Threat modelling is a structured way of finding what can go wrong in a system before an attacker "
              "does. It asks four questions: what are we building, what can go wrong, what are we doing about it, "
              "and did we do a good job [26]. For MalSight the questions are pressing, because its normal input is "
              "hostile. Every sample is data controlled by an attacker, some samples are written to attack "
              "analysis tools, and in FYP-II the platform also receives events from monitored machines and runs "
              "samples that may talk to an AI service."),
        ("p", "This chapter models the platform itself, not the malware it analyses. It lists the assets and "
              "security objectives, analyses the attack surface, identifies threats with STRIDE and maps them to "
              "MITRE ATT&CK and the OWASP Top 10 [18], [32], rates risk with a likelihood-times-impact matrix "
              "following NIST SP 800-30 [33], and describes the controls and how they were checked. Figure 5.1 "
              "shows the data flows and the six trust boundaries used in the analysis."),
        ("figure", D + "/threat_dfd.png", "Threat model data flow with trust boundaries (TB1-TB6)", 6.5),

        ("h2", "5.2 Identification of Assets and Security Objectives"),
        ("table", "Assets and security objectives", ["Asset", "Description", "C", "I", "A", "Objective"], [
            ["Malware samples", "Live malicious files in the vault", "High", "High", "Med", "Never runnable outside "
             "the approved VM; never leaked"],
            ["Host workstation", "Analyst machine running MalSight", "High", "High", "High", "Must not be infected "
             "by any sample"],
            ["Evidence, verdicts and alerts", "Findings, runs, alerts and reports in the database", "Med", "High",
             "Med", "Accurate and traceable"],
            ["Vault key, API keys, sensor token", "AES key, VirusTotal and Claude keys, sensor secret", "High",
             "High", "Low", "Never shown to tools, logs or the browser"],
            ["FIM baseline", "Signed record of watched files on a monitored machine", "Low", "High", "Med",
             "Any edit is detected"],
            ["Trained models", "Classifier files and model cards", "Low", "High", "Med", "Not poisoned; "
             "versioned"],
            ["Analysis VM", "Windows 10 VM, its snapshot and the stand-in AI service", "Med", "High", "Med",
             "Isolated; returned to the clean snapshot"],
            ["AI evidence", "Prompts, answers and links of an AI case", "Med", "High", "Low", "Tamper-evident"],
            ["Audit log", "Record of security-relevant actions", "Med", "High", "Med", "Complete, attributable"],
        ], [1.3, 1.9, 0.4, 0.4, 0.45, 2.05]),
        ("p", "C, I and A give the importance of confidentiality, integrity and availability for each asset."),

        ("h2", "5.3 Attack Surface Analysis"),
        ("table", "Attack surface (entry points)", ["Entry point", "Data crossing it", "Trust boundary",
                                                    "Exposure"], [
            ["POST /upload (web and API)", "Sample bytes, archive, password", "TB1", "Hostile content by design"],
            ["Other POST actions (re-analyse, label, report, dynamic, VirusTotal, retrain, alert status)",
             "Identifiers and short form fields", "TB1", "Cross-site requests from another page"],
            ["GET pages and /api/*", "Stored results", "TB1", "Shows strings controlled by the attacker"],
            ["Sensor API (/api/monitor/register, events, handoff)", "File events, baseline digest, dropped files",
             "TB5", "Forged or flooded events"],
            ["In-process parsers", "Sample bytes in memory", "TB3", "Parser vulnerabilities"],
            ["Native tools (capa, FLOSS, DIE, Ghidra, UPX)", "Temporary non-executable copy", "TB3",
             "Tool vulnerabilities, resource use"],
            ["Database and volumes", "Evidence, encrypted samples", "TB2", "Container compromise"],
            ["vmrun and the guest", "Sample, lab files, collector, stand-in AI service", "TB4", "VM escape, "
             "files taken out of the VM"],
            ["VirusTotal and Claude APIs", "Hash; evidence text", "TB6", "Data disclosure, false replies"],
            ["Configuration (.env)", "Keys, token and settings", "Host", "Secret disclosure"],
        ], [2.1, 1.6, 1.0, 1.8]),

        ("h2", "5.4 Threat Identification (STRIDE / MITRE ATT&CK / OWASP Mapping)"),
        ("table", "STRIDE analysis of the platform", ["STRIDE category", "Threat to MalSight", "Component",
                                                      "Control"], [
            ["Spoofing", "A request pretends to come from the analyst (cross-site request)", "Web app",
             "Same-origin check, 127.0.0.1 binding"],
            ["Spoofing", "A program pretends to be a registered sensor", "Sensor API", "Shared token, constant-time "
             "comparison"],
            ["Tampering", "Stored sample or evidence changed on disk", "Vault, database", "AES-256-GCM tag, "
             "embedded hash, audit log"],
            ["Tampering", "FIM baseline edited to hide changes", "Sensor", "HMAC signature, digest kept by the "
             "server"],
            ["Tampering", "AI prompts or answers altered after the run", "LLM-malware engine", "Hash-chained log "
             "and case manifest"],
            ["Repudiation", "Analyst denies approving a live run", "Dynamic analysis", "Approval note, actor and "
             "time stored and audited"],
            ["Information disclosure", "API keys reach a child process or a log", "Exec guard, logging",
             "Cleaned environment, redaction"],
            ["Information disclosure", "Sample details sent to third parties", "External lookups", "Hash only, on "
             "request; Claude off by default"],
            ["Denial of service", "Zip bomb, huge file, hostile regular-expression input, event flood",
             "Intake, script tool, sensor API", "Size and ratio caps, linear matchers, time limits, 8 MB batch "
             "limit"],
            ["Elevation of privilege", "Parser or tool exploit gains code execution", "Tools", "Container, "
             "non-root, no capabilities"],
            ["Elevation of privilege", "Malware escapes the analysis VM", "VMware backend", "No network adapter, "
             "isolation check, revert"],
        ], [1.3, 2.0, 1.2, 2.0]),
        ("table", "Mapping of platform threats to MITRE ATT&CK techniques", ["Technique", "How it applies to "
                                                                             "MalSight", "Control"], [
            ["T1203 Exploitation for Client Execution", "A crafted document or PE targets a parser",
             "Container, in-memory parsing, pinned versions"],
            ["T1204 User Execution", "An analyst opens a sample by mistake", "No runnable copy outside the vault"],
            ["T1497 Virtualization/Sandbox Evasion", "A sample stays quiet in the VM", "Reported as evidence; "
             "static analysis still applies"],
            ["T1611 Escape to Host", "A sample breaks out of the container or VM", "Isolation check, no shared "
             "folders, snapshot revert"],
            ["T1041 Exfiltration Over C2 Channel", "A running sample sends data out", "VM has no network adapter; "
             "AI service answered inside the VM"],
            ["T1486 / T1490 Data Encrypted for Impact, Inhibit System Recovery", "Ransomware on a monitored "
             "machine", "FIM, decoys, weighted ransomware score, alert"],
            ["T1565 Data Manipulation", "An attacker edits the FIM baseline or watched files", "Signed baseline, "
             "change alerts"],
            ["T1499 Endpoint Denial of Service", "Resource exhaustion through crafted input", "Caps and time "
             "limits"],
            ["T1195 Supply Chain Compromise", "A tampered tool or rule set", "Hash-pinned downloads"],
            ["T1552 Unsecured Credentials", "Keys or token in files or the environment", ".env outside Git, "
             "cleaned child environments"],
        ], [2.1, 2.3, 2.1]),
        ("table", "Mapping to the OWASP Top 10 (2021)", ["OWASP category", "Relevance", "Status in MalSight"], [
            ["A01 Broken Access Control", "No login; path traversal", "127.0.0.1 binding; resolve_within(); "
             "reports by id. Login is future work"],
            ["A02 Cryptographic Failures", "Storage of samples, baseline signing", "AES-256-GCM; HMAC-SHA-256; "
             "keys from the environment"],
            ["A03 Injection", "Tool arguments, SQL, templates", "No shell, allow-list; SQLAlchemy parameters; "
             "autoescaping"],
            ["A04 Insecure Design", "Handling live malware", "Controls SC-1 to SC-3 present from the first "
             "increment"],
            ["A05 Security Misconfiguration", "Open port, debug mode", "127.0.0.1 binding, production mode, no "
             "debug pages"],
            ["A06 Vulnerable Components", "Parsers and native tools", "Pinned versions and hashes"],
            ["A07 Identification and Authentication Failures", "No login; sensor token", "Documented limitation; "
             "constant-time token check"],
            ["A08 Software and Data Integrity Failures", "Tools, rules, models, baselines", "Hash pinning, model "
             "cards, vault tag, signed baseline"],
            ["A09 Security Logging and Monitoring Failures", "Accountability", "Audit log of uploads, approvals, "
             "exports, lookups, alert changes"],
            ["A10 Server-Side Request Forgery", "Outbound requests", "Only fixed VirusTotal and Claude endpoints; "
             "no URL from the user is fetched"],
        ], [2.0, 1.8, 2.7]),

        ("h2", "5.5 Risk Assessment (Likelihood × Impact Matrix)"),
        ("p", "Each threat was rated for likelihood and impact from 1 (very low) to 5 (very high). The inherent "
              "risk score is their product: 1-4 Low, 5-9 Medium, 10-14 High and 15-25 Critical [33]. The risk "
              "register lists each risk, the controls applied and the residual risk after them."),
        ("table", "Risk register", ["ID", "Threat", "L", "I", "Score", "Level", "Controls", "Residual"],
         [[r[0], r[1], str(r[2]), str(r[3]), str(r[2] * r[3]), level(r[2] * r[3]), r[4], r[5]] for r in RISKS],
         [0.4, 1.75, 0.3, 0.3, 0.45, 0.6, 1.9, 0.8]),
    ]
    grid = []
    for likelihood in range(5, 0, -1):
        row = ["L{0}".format(likelihood)]
        for impact in range(1, 6):
            ids = [r[0] for r in RISKS if r[2] == likelihood and r[3] == impact]
            row.append(", ".join(ids) if ids else "")
        grid.append(row)
    medium = [r[0] for r in RISKS if r[5].startswith("Medium")]
    b += [
        ("table", "Likelihood × impact matrix (inherent risk, before controls)", ["Likelihood \\ Impact", "I1",
                                                                                   "I2", "I3", "I4", "I5"],
         grid, [1.3, 1.0, 1.0, 1.0, 1.1, 1.1]),
        ("p", "No risk stays High or Critical after its controls. The residual Medium risks are {0}. R1 and R3 are "
              "exploits of parsers and of the VM, which no software can rule out completely. R10 is the missing "
              "login, acceptable only while the server listens on the loopback interface. R14 is evasion of the "
              "model, reduced by never letting the model decide alone. R17 is the single shared sensor token, and "
              "R19 is ransomware written to stay under the detector's thresholds; both are discussed "
              "below.".format(", ".join(medium))),

        ("h2", "5.6 Vulnerability Analysis"),
        ("p", "The design was reviewed component by component. The findings and their status are:"),
        ("bullets", [
            "No login (open). Anyone who can reach port 8000 on the workstation can use MalSight. The port is bound "
            "to 127.0.0.1, and for a shared server an authenticating reverse proxy is required. User accounts and "
            "roles are future work.",
            "Cross-site request forgery (fixed). A web page open in the analyst's browser could have sent a form "
            "to the local server. Every state-changing request is now refused when the browser marks it as coming "
            "from another site (Sec-Fetch-Site or Origin).",
            "Shared sensor token (accepted). All sensors use one token over HTTP on localhost. A sensor on another "
            "machine needs TLS in front of the server and, ideally, a token per sensor.",
            "Native parser memory safety (accepted). LIEF, YARA and the native tools are written in C and C++ and "
            "may have memory-safety bugs. They run in the container as a non-root user with time and memory "
            "limits, and native tools get only a temporary non-executable copy.",
            "Thresholds of the ransomware engines (accepted). The thresholds were chosen from the literature and "
            "the project's implementation guide and then checked on the project's own simulators. A family "
            "written to stay under them would be detected later or not at all. Decoy files and the "
            "slow-encryption rule reduce this risk but do not remove it.",
            "Detection without containment (accepted). MalSight raises an alert but does not stop the process, so "
            "files are lost before the alert. The number is measured and reported in Chapter 6.",
            "Over-trust in one indicator (fixed). A rule fired on legitimate crash reporters and debuggers. Rules "
            "now require the deciding API, and a malicious verdict needs confirmation from independent tools.",
            "Windows' own changes in the VM (fixed). Windows updates its scheduled tasks during a run, which first "
            "looked like persistence. MalSight now compares what each task runs and under which account, and "
            "unchanged commands carry no weight.",
        ]),

        ("h2", "5.7 Security Controls and Mitigation Strategies"),
        ("table", "Implemented security controls", ["Control", "Mechanism", "Threats addressed"], [
            ["SC-1 Quarantine vault", "Samples stored in the MSVIR format with AES-256-GCM, the plaintext SHA-256 "
             "embedded, written atomically with mode 0600; temporary copies are non-executable and deleted",
             "R2, R12"],
            ["SC-2 Tool execution guard", "No shell, binary allow-list, argument checks, cleaned environment, time "
             "limits that end the whole process tree, bounded output, 6 GB memory limit per tool on Linux",
             "R1, R4, R6, R7, R11"],
            ["SC-3 Path containment", "Sample material under data/, never served by the web server; "
             "resolve_within() blocks traversal and symbolic-link escapes", "R5"],
            ["Archive safety", "In-memory opening, ratio and member caps, base-name-only members", "R5, R6"],
            ["Output encoding", "Jinja2 autoescaping; indicators defanged (hxxp, [.])", "R8"],
            ["Same-origin check", "State-changing requests from another site refused", "R9"],
            ["Network exposure", "Ports bound to 127.0.0.1; container without capabilities, user 10001", "R1, R10"],
            ["VM isolation", "vm-check before each run (no network adapter, shared folders, clipboard or "
             "drag-and-drop), approval note, snapshot revert after every run including failed ones", "R3"],
            ["AI service inside the VM", "Hosts file and a per-run certificate point AI names to the VM; harmless "
             "scripted answers; only expected files taken out", "R3, R20"],
            ["Sensor authentication", "Token compared in constant time; API off without a token; batch limit",
             "R17"],
            ["Signed baseline", "HMAC-SHA-256 over the baseline; digest kept by the server", "R18"],
            ["Layered ransomware signals", "Weighted signals, decoys, intermittent and slow encryption rules",
             "R19"],
            ["Supply-chain integrity", "Native tools checked against SHA-256 pins; Python packages pinned", "R13"],
            ["Privacy minimisation", "VirusTotal gets only the hash; Claude gets evidence only and is optional",
             "R15"],
            ["Accountability", "Audit log of uploads, approvals, labels, exports, lookups and alert changes",
             "R16"],
        ], [1.5, 3.6, 1.4]),

        ("h2", "5.8 Secure Architecture Validation"),
        ("p", "The controls are checked by automated tests that run on every push in GitHub Actions, and by manual "
              "checks:"),
        ("table", "Validation of security controls", ["Control", "Validation", "Result"], [
            ["SC-1 vault", "Round trip, MZ header never on disk, tamper and truncation detected", "Pass"],
            ["SC-2 execution guard", "No shell anywhere in the guard; binary outside the allow-list refused; "
             "injection-shaped arguments rejected; secrets absent from the child environment; process tree killed "
             "on time-out", "Pass"],
            ["SC-3 containment", "Traversal blocked; quarantine outside the web root", "Pass"],
            ["Archive safety", "Zip bomb refused before decompression; member cap; members never written in plain "
             "form", "Pass"],
            ["Same-origin check", "Cross-site POST refused; requests from the sensor and the test client "
             "accepted", "Pass"],
            ["Sensor API", "Requests without the token or with a wrong token refused", "Pass"],
            ["Signed baseline", "An edited baseline fails the signature check", "Pass"],
            ["Stand-in AI service", "Each run gets fresh certificates and no lab key; only the expected files are "
             "taken from the guest", "Pass"],
            ["VM isolation", "vm-check on the hardened VM reports it safe; a VM with a network adapter or shared "
             "folder is refused", "Pass"],
            ["Full test suite", "549 tests passed and 6 skipped on the laptop (547 and 8 in CI)", "Pass"],
        ], [1.4, 3.9, 1.2]),

        ("h2", "5.9 Compliance and Regulatory Considerations"),
        ("bullets", [
            "Prevention of Electronic Crimes Act 2016 (Pakistan) [35]. Possessing and handling malicious code is "
            "lawful here only for research and defence. MalSight keeps samples encrypted, never distributes them "
            "and requires a recorded approval for any execution.",
            "Institutional approval. Live malware is analysed only with the supervisor's approval. Samples arrive "
            "as password-protected archives and are never unpacked on the host.",
            "NIST guidance. The risk assessment follows NIST SP 800-30 [33], malware handling follows the "
            "isolation practices of NIST SP 800-83 [34], and the event and alert design follows the log "
            "management guidance of NIST SP 800-92 [47].",
            "Data protection. Only hashes leave the machine for comparison. A monitored machine sends file paths "
            "and hashes, not file contents, except for new programs and scripts handed to the agent.",
            "Licences and terms. EMBER2024 and the vendored thrember extractor are under the Apache 2.0 licence. "
            "Third-party tools and rule sets are used under their own licences and downloaded rather than "
            "redistributed, and VirusTotal is used with the analyst's own key within its terms.",
        ]),

        ("h2", "5.10 Chapter Summary"),
        ("p", "This chapter modelled the threats to MalSight itself, including the monitoring sensor, the signed "
              "baseline and the stand-in AI service added in FYP-II. It identified nine assets, ten entry points "
              "and six trust boundaries, analysed threats with STRIDE and mapped them to ATT&CK and the OWASP Top "
              "10, and rated {0} risks, none of which stays High or Critical after its controls. The open "
              "weaknesses are stated: no login, one shared sensor token, thresholds that a determined family "
              "could stay under, and detection without containment. Chapter 6 describes the "
              "implementation.".format(len(RISKS))),
    ]
    return b
