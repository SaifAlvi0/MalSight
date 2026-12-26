"""Chapter 5: Threat Modeling and Security Analysis of the platform itself.

Rewritten 20 Dec 2026 from docs/report-builder/CHAPTER_UPDATE_BRIEF.md: no
external services, the sensor and its API, the signed baseline, the decoys,
the detonation incidents of the real-malware evaluation, and the AI lab."""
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
    ("R11", "Leak of the vault key or the sensor token", 2, 4, "Secrets only in .env; cleaned child environments; redacted logs; .env not in Git", "Low"),
    ("R12", "Tampering with stored samples or evidence", 1, 4, "AES-256-GCM tag, embedded SHA-256, audit log", "Low"),
    ("R13", "Supply-chain compromise of native tools or rule sets", 2, 4, "SHA-256 pinning of tool downloads (tools.sha256), pinned Python packages", "Low"),
    ("R14", "Model evasion or poisoning (adversarial PE, false labels)", 3, 3, "Model is one input among confirmed evidence; the correlation engine can overrule it; time-split evaluation", "Medium"),
    ("R15", "Sample data leaves the analysis machine", 1, 3, "No outbound request during an analysis; the optional external narrative backend is off by default and was not used", "Low"),
    ("R16", "An analyst denies an action such as approving a live run", 2, 2, "Audit log with actor, address, time and outcome", "Low"),
    ("R17", "Stolen sensor token or a fake sensor sends forged events", 2, 3, "Shared token compared in constant time; sensor API off when no token is set; baseline digest checked at registration", "Medium"),
    ("R18", "A sensor or attacker floods the server with events", 2, 3, "8 MB limit per request body; at most 5,000 events read from one batch", "Low"),
    ("R19", "Ransomware or an attacker edits the FIM baseline to hide changes", 2, 4, "HMAC-SHA-256 signed baseline with a key derived from the sensor secret; server keeps the digest from registration and raises a tamper alert", "Low"),
    ("R20", "Ransomware avoids the decoys or stays under the thresholds (slow, partial or in-place encryption)", 3, 4, "Several weighted signals, intermittent-encryption rule, slow-encryption rule (RDX-015), 120 s window in the VM", "Medium"),
    ("R21", "A detonated sample fills the host drive that holds the VM", 3, 4, "Refuse to detonate with less than 8 GB free; the VM's change disk is discarded at revert", "Low"),
    ("R22", "A failed stop leaves the VM running with the sample inside", 3, 4, "After every stop the VM process is looked up and killed if still present; power off on a failed revert", "Low"),
    ("R23", "A sample deletes its Sysmon event log (T1070.001)", 3, 3, "Verdict falls back to the static evidence; the missing log is reported in the run", "Medium"),
    ("R24", "A sample or the stand-in AI service is used to move data or files out of the VM", 2, 4, "AI names resolve to 127.0.0.1 in the guest; per-run certificate; no network adapter; only expected files taken from the VM after name and size checks", "Low"),
]


def level(score):
    return "Critical" if score >= 15 else "High" if score >= 10 else "Medium" if score >= 5 else "Low"


def ch5_blocks():
    b = [
        ("cover", 5, "Threat Modeling & Security Analysis"),
        ("h1", "Chapter 5: Threat Modeling & Security Analysis"),
        ("h2", "5.1 Introduction to Threat Modeling"),
        ("p", "Threat modelling is a structured way of finding what can go wrong in a system before an attacker "
              "does. It asks four questions: what are we building, what can go wrong, what are we doing about it, "
              "and did we do a good job [24]. For MalSight these questions matter more than usual, because its "
              "normal input is hostile. Every sample is data controlled by an attacker, and some samples are "
              "written to attack analysis tools. In FYP-II the platform also receives events from monitored "
              "machines through a sensor API, runs approved samples in a VM on the analyst's own workstation, and "
              "answers samples that try to reach an AI service."),
        ("p", "This chapter models the platform itself, not the malware it analyses. It lists the assets and "
              "security objectives, analyses the attack surface, identifies threats with STRIDE and maps them to "
              "MITRE ATT&CK and the OWASP Top 10 [17], [30], rates risk with a likelihood-times-impact matrix "
              "following NIST SP 800-30 [31], and describes the controls and how they were checked. Two threats "
              "in this chapter are not hypothetical: a sample filled the host drive and a failed stop left the "
              "VM running during the real-malware evaluation of 19-20 December 2026. Both are described in "
              "Section 5.6 together with the fixes. Figure 5.1 shows the data flows and the five trust boundaries "
              "used in the analysis."),
        ("figure", D + "/threat_dfd.png", "Threat model data flow with trust boundaries (TB1-TB5)", 6.5),
        ("p", "MalSight has no external service in its threat model. The analysis runs offline: no sample, hash "
              "or piece of evidence is sent outside the workstation, and the analysis VM has no network adapter."),

        ("h2", "5.2 Identification of Assets and Security Objectives"),
        ("table", "Assets and security objectives", ["Asset", "Description", "C", "I", "A", "Objective"], [
            ["Malware samples", "Live malicious files in the vault", "High", "High", "Med", "Never runnable outside "
             "the approved VM; never leaked"],
            ["Host workstation", "Analyst machine running MalSight and VMware, and its disk", "High", "High",
             "High", "Must not be infected or filled by any sample"],
            ["Evidence, verdicts and alerts", "Findings, runs, alerts and reports in the database", "Med", "High",
             "Med", "Accurate and traceable"],
            ["Vault key and sensor token", "AES key of the vault and the shared sensor secret, from which the "
             "baseline HMAC key is derived", "High", "High", "Low", "Never shown to tools, logs or the browser"],
            ["FIM baseline", "Signed record of watched files on a monitored machine", "Low", "High", "Med",
             "Any edit is detected"],
            ["Decoy files", "Files planted in watched folders that no user should open", "Med", "High", "Low",
             "Look like real documents; any change raises an alert"],
            ["Trained models", "Classifier files and model cards", "Low", "High", "Med", "Not poisoned; "
             "versioned"],
            ["Analysis VM", "Windows 10 VM, its snapshot, Sysmon log, ETW collector and stand-in AI service",
             "Med", "High", "Med", "Isolated; telemetry collected; returned to the clean snapshot"],
            ["AI evidence", "Prompts, answers and links of an AI case", "Med", "High", "Low", "Tamper-evident"],
            ["Audit log", "Record of security-relevant actions", "Med", "High", "Med", "Complete, attributable"],
        ], [1.3, 1.9, 0.4, 0.4, 0.45, 2.05]),
        ("p", "C, I and A give the importance of confidentiality, integrity and availability for each asset."),

        ("h2", "5.3 Attack Surface Analysis"),
        ("table", "Attack surface (entry points)", ["Entry point", "Data crossing it", "Trust boundary",
                                                    "Exposure"], [
            ["POST /upload (web and API)", "Sample bytes, archive, password", "TB1", "Hostile content by design"],
            ["Other POST actions (re-analyse, label, report, dynamic, retrain, alert status)",
             "Identifiers and short form fields", "TB1", "Cross-site requests from another page"],
            ["GET pages and /api/*", "Stored results", "TB1", "Shows strings controlled by the attacker"],
            ["Sensor API (/api/monitor/register, /events, /handoff)", "Registration, file events, heartbeats, "
             "baseline digest, dropped files", "TB5", "Token theft, fake sensor, forged or flooded events"],
            ["In-process parsers", "Sample bytes in memory", "TB3", "Parser vulnerabilities"],
            ["Native tools (capa, FLOSS, DIE, Ghidra, UPX)", "Temporary non-executable copy", "TB3",
             "Tool vulnerabilities, resource use"],
            ["Database and volumes", "Evidence, encrypted samples", "TB2", "Container compromise"],
            ["vmrun and the guest", "Sample, lab files, collector, stand-in AI service", "TB4", "VM escape, "
             "files taken out of the VM, VM left running"],
            ["Host disk holding the VM", "The VM's change disk, which grows with what the sample writes",
             "TB4", "Disk filled by a sample"],
            ["Guest event log and file-lab scans", "Sysmon and collector events and the lab scans read after "
             "the run, then relayed to the Monitor as sensor win10-sandbox", "TB4", "Deleted, emptied or "
             "forged by the sample"],
            ["Configuration (.env)", "Vault key, sensor token, VM guest login and settings", "Host",
             "Secret disclosure"],
        ], [2.1, 1.6, 1.0, 1.8]),

        ("h2", "5.4 Threat Identification (STRIDE / MITRE ATT&CK / OWASP Mapping)"),
        ("table", "STRIDE analysis of the platform", ["STRIDE category", "Threat to MalSight", "Component",
                                                      "Control"], [
            ["Spoofing", "A request pretends to come from the analyst (cross-site request)", "Web app",
             "Same-origin check, 127.0.0.1 binding"],
            ["Spoofing", "A stolen token or a fake program pretends to be a registered sensor", "Sensor API",
             "Shared token, constant-time comparison, API off without a token, baseline digest kept by the "
             "server"],
            ["Tampering", "Forged file events hide an attack or raise false alerts", "Sensor API, monitor "
             "service", "Token check; every event is stored with the sensor that sent it and can be traced"],
            ["Tampering", "A sample forges the guest's file-lab scan so that the relayed run looks harmless "
             "in the Monitor", "VM relay", "The relay only replays a run; the verdict still comes from the "
             "behaviour engine, the in-VM FIM checks and static analysis, and each relayed alert names its sample"],
            ["Tampering", "Stored sample or evidence changed on disk", "Vault, database", "AES-256-GCM tag, "
             "embedded hash, audit log"],
            ["Tampering", "FIM baseline edited to hide changes", "Sensor", "HMAC signature with a purpose-bound "
             "key, digest kept by the server, tamper alert"],
            ["Tampering", "Ransomware skips files that look like decoys", "Ransomware engines", "Decoys are only "
             "one of six signals; encryption plus mass modification still alerts"],
            ["Tampering", "AI prompts or answers altered after the run", "LLM-malware engine", "Hash-chained log "
             "and case manifest"],
            ["Repudiation", "Analyst denies approving a live run", "Dynamic analysis", "Approval note, actor and "
             "time stored and audited"],
            ["Repudiation", "A sample deletes the event log that records what it did", "VMware backend",
             "Verdict falls back to static evidence; the missing log is reported"],
            ["Information disclosure", "Secrets reach a child process or a log", "Exec guard, logging",
             "Cleaned environment, redaction"],
            ["Information disclosure", "A key found in a sample is shown in full", "AI-service finder",
             "Only the first characters and the SHA-256 of a key are stored"],
            ["Denial of service", "Zip bomb, huge file, hostile regular-expression input", "Intake, script tool",
             "Size and ratio caps, linear matchers, time limits"],
            ["Denial of service", "Event flood from a sensor", "Sensor API", "8 MB body limit, 5,000 events per "
             "batch"],
            ["Denial of service", "A sample fills the host drive or leaves the VM running", "VMware backend",
             "8 GB free-disk check, process check after every stop, power off on a failed revert"],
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
            ["T1497 Virtualization/Sandbox Evasion", "A sample recognises the VMware VM or its start "
             "location and stays quiet", "Started from the guest Temp folder under its own name; verdict rests "
             "on static evidence; VM hiding is future work"],
            ["T1611 Escape to Host", "A sample breaks out of the container or VM", "Isolation check, no shared "
             "folders, snapshot revert"],
            ["T1041 Exfiltration Over C2 Channel", "A running sample sends data out", "VM has no network adapter; "
             "AI names answered inside the VM"],
            ["T1070.001 Clear Windows Event Logs", "A sample removes the Sysmon log before it is collected",
             "Static verdict kept; missing log reported"],
            ["T1486 / T1490 Data Encrypted for Impact, Inhibit System Recovery", "Ransomware on a monitored "
             "machine", "FIM, decoys, weighted ransomware score, alert"],
            ["T1565 Data Manipulation", "An attacker edits the FIM baseline or watched files", "Signed baseline, "
             "server digest, change alerts"],
            ["T1499 Endpoint Denial of Service", "Crafted input, an event flood or a sample that fills the disk",
             "Caps, time limits, batch limits, free-disk check"],
            ["T1195 Supply Chain Compromise", "A tampered tool or rule set", "Hash-pinned downloads"],
            ["T1552 Unsecured Credentials", "Vault key or sensor token in files or the environment", ".env "
             "outside Git, cleaned child environments"],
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
             "exports, sensor registrations, hand-offs and alert changes"],
            ["A10 Server-Side Request Forgery", "Outbound requests", "No outbound request is made during an "
             "analysis; no URL taken from a user or a sample is fetched"],
        ], [2.0, 1.8, 2.7]),

        ("h2", "5.5 Risk Assessment (Likelihood × Impact Matrix)"),
        ("p", "Each threat was rated for likelihood and impact from 1 (very low) to 5 (very high). The inherent "
              "risk score is their product: 1-4 Low, 5-9 Medium, 10-14 High and 15-25 Critical [31]. The risk "
              "register lists each risk, the controls applied and the residual risk after them. R21 and R22 were "
              "given a likelihood of 3 because both happened during the evaluation."),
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
    high = [r[0] for r in RISKS if level(r[2] * r[3]) in ("High", "Critical")]
    b += [
        ("table", "Likelihood × impact matrix (inherent risk, before controls)", ["Likelihood \\ Impact", "I1",
                                                                                   "I2", "I3", "I4", "I5"],
         grid, [1.3, 1.0, 1.0, 1.0, 1.1, 1.1]),
        ("p", "Before controls, {0} risks are High ({1}); none is Critical. No risk stays High or Critical after "
              "its controls. The residual Medium risks are {2}. R1 and R3 are exploits of parsers and of the VM, "
              "which no software can rule out completely. R10 is the missing login, acceptable only while the "
              "server listens on the loopback interface. R14 is evasion of the model, reduced by never letting "
              "the model decide alone. R17 is the single shared sensor token. R20 is ransomware written to stay "
              "under the detector's thresholds, and R23 is a sample that destroys its own event log; both are "
              "discussed below.".format(len(high), ", ".join(high), ", ".join(medium))),

        ("h2", "5.6 Vulnerability Analysis"),
        ("p", "The design was reviewed component by component, and the real-malware evaluation of 19-20 December "
              "2026 tested the dynamic part against 55 real samples. Table 5.8 lists what was found. A fixed "
              "finding has a code change and a test; an accepted one is a known limit of the design."),
        ("table", "Findings of the vulnerability review", ["Finding", "Status", "What was found and what was "
                                                                                  "done"], [
            ["Host drive filled by a sample", "Fixed", "During the evaluation one sample kept writing inside the "
             "VM until the VM's change disk had used about 44 GB of the host drive within minutes, and VMware "
             "paused the VM. MalSight now refuses to start a detonation with less than 8 GB free on the drive "
             "that holds the VM, and the change disk is discarded at the next revert. A test checks the refusal."],
            ["VM left running after a failed stop", "Fixed", "In the same incident vmrun answered the stop command "
             "with an error and the VM kept running. After every stop MalSight now looks for the VM's own "
             "vmware-vmx process and ends it if it is still there; a failed revert also powers the VM off. A test "
             "covers the case."],
            ["Event log destroyed by the sample", "Open", "Seven of the 55 samples ran, but their Sysmon log could "
             "not be collected, most likely because the sample cleared it (T1070.001). The verdict falls back to "
             "the static evidence, so these samples are still flagged, but their behaviour is lost."],
            ["No login", "Open", "Anyone who can reach port 8000 on the workstation can use MalSight. The port is "
             "bound to 127.0.0.1; a shared server would need an authenticating reverse proxy."],
            ["Cross-site request forgery", "Fixed", "A page open in the analyst's browser could have posted a form "
             "to the local server. State-changing requests marked as coming from another site (Sec-Fetch-Site or "
             "Origin) are now refused."],
            ["Shared sensor token", "Accepted", "All sensors use one token over plain HTTP. A sensor on another "
             "machine needs TLS in front of the server, and a token per sensor would be better."],
            ["Decoy avoidance and thresholds", "Accepted", "In the monitoring evaluation every decoy-avoiding "
             "attack was still detected, but later and with more files lost. A family written to stay "
             "under all thresholds would be caught late or not at all; the slow-encryption rule narrows this gap."],
            ["Detection without containment", "Accepted", "MalSight raises an alert but does not stop the "
             "process, so some files are lost first."],
            ["Native parser memory safety", "Accepted", "LIEF, YARA and the native tools are written in C and C++. "
             "They run in the container as a non-root user with time and memory limits, and native tools get only "
             "a temporary non-executable copy."],
            ["Sandbox evasion", "Partly fixed", "About half of the 43 real samples run in the VM exited within "
             "nine seconds; sample db28d5d2 exited 0.02 s after it started and Umbral Stealer showed no network, "
             "registry or persistence activity, although static analysis had found both capabilities. MalSight "
             "used to start samples as C:\\malsight\\<id>.exe, an unusual folder and an "
             "obviously renamed file; it now starts them from the guest user's Temp folder under their own "
             "name. In one run each after the change, db28d5d2 still exited at once (0.05 s) and Umbral wrote 7 "
             "registry values that Windows records when a program loads its network library. The VM is still "
             "recognisable as VMware and has no network, which are the likely reasons."],
            ["Wrong malware family in the report", "Fixed", "Families were guessed from capabilities: Akira "
             "was labelled a process injector and Umbral Stealer a remote access trojan. The classification "
             "engine now names a family only from family-specific signatures, needs two rule authors for high "
             "confidence, reports Unknown when two families tie, and states its confidence."],
            ["Over-trust in one indicator", "Fixed", "A rule fired on legitimate crash reporters and debuggers. "
             "Rules now require the deciding API, and a malicious verdict needs confirmation from independent "
             "tools."],
        ], [1.5, 0.8, 4.2]),

        ("h2", "5.7 Remediation and Implementation of Fixes"),
        ("p", "The main risks from Sections 5.4 to 5.6 were traced to the code and closed with changes that are "
              "covered by automated tests. This section lists the threat behind each fix and what was changed. Two of the fixes, the disk guard and the power-off check, came from incidents during "
              "the real-malware evaluation in December 2026."),
        ("h3", "5.7.1 Host Drive Filled by a Sample - Free-Disk Guard"),
        ("p", "**Threat:** A sample can write inside the VM until the VM's change disk fills the host drive. In the "
              "evaluation one sample used about 44 GB of the host drive within minutes and VMware paused the VM "
              "(R21)."),
        ("p", "**Remediation:** The VMware backend now checks the free space on the drive that holds the VM before "
              "every detonation and refuses to start with less than 8 GB free. The change disk is discarded at "
              "the next snapshot revert, so the space comes back. A unit test checks the refusal."),
        ("h3", "5.7.2 VM Left Running - Power-Off Check"),
        ("p", "**Threat:** If vmrun reports an error on the stop command, the VM keeps running with the sample "
              "still active and the next run starts from a dirty state (R22)."),
        ("p", "**Remediation:** After every stop MalSight looks for the VM's own vmware-vmx process and ends it if "
              "it is still there. A failed revert also powers the VM off, a VM that freezes during a run is "
              "forced off and the run repeated, and only one detonation runs at a time."),
        ("h3", "5.7.3 Cross-Site Request Forgery - Same-Origin Check"),
        ("p", "**Threat:** The console has no login. A web page open in the analyst's browser could post a form to "
              "the local server and start an analysis, approve a live run or change an alert (R9)."),
        ("p", "**Remediation:** Every state-changing request is checked in malsight/web/app.py. A request whose "
              "Sec-Fetch-Site or Origin header shows that it came from another site is refused. Requests from the "
              "same origin, from the sensor and from command-line clients are accepted. Five tests send "
              "cross-site requests in different forms and check that each is refused."),
        ("h3", "5.7.4 Fake Sensor and Event Flooding - Token and Size Limits"),
        ("p", "**Threat:** Anyone who can reach the server could register a fake sensor, send invented file events "
              "to raise false alerts, or send huge batches to slow the server down (R17, R18)."),
        ("p", "**Remediation:** The sensor API is off unless a sensor token is set. Each request must carry the token "
              "in the X-MalSight-Sensor-Token header, and it is compared in constant time. Request bodies are "
              "limited to 8 MB and batches to 5,000 events. A test checks that requests without the token or "
              "with a wrong one are refused."),
        ("h3", "5.7.5 Baseline Tampering - HMAC-Signed Baseline"),
        ("p", "**Threat:** Malware on a monitored machine could edit the FIM baseline so that its own changes look "
              "normal (R19)."),
        ("p", "**Remediation:** The baseline is signed with HMAC-SHA-256 using a key derived from the sensor secret "
              "for this purpose only, and the server keeps the baseline digest it received at registration. A "
              "sensor that finds a bad signature on restart refuses the baseline, and a changed digest raises a "
              "tamper alert mapped to T1562.001. Tests edit and replace the baseline and check both reactions."),
        ("h3", "5.7.6 Command Injection Through Tool Arguments - Execution Guard (SC-2)"),
        ("p", "**Threat:** A file name or a string taken from a sample could be passed to a native tool and run as "
              "a command (R1, R4)."),
        ("p", "**Remediation:** All native tools are started through exec_guard. It never uses a shell, accepts "
              "only binaries on an allow-list, rejects arguments shaped like injections (semicolons, pipes, "
              "back-ticks, $( ), new lines and null bytes), removes secrets from the child environment, and "
              "ends the whole process tree at the time limit. On Linux each tool also has a 6 GB memory limit."),
        ("h3", "5.7.7 Accidental Execution of a Stored Sample - Quarantine Vault (SC-1)"),
        ("p", "**Threat:** A sample stored on disk in its original form could be opened or run by mistake, or "
              "picked up by another program (R2, R12)."),
        ("p", "**Remediation:** Samples are stored only in the MSVIR format, encrypted with AES-256-GCM and "
              "written atomically with mode 0600, so the MZ header of a Windows program never reaches the disk. "
              "The SHA-256 of the plain file is kept inside the container and checked when it is opened. "
              "Temporary copies for native tools are non-executable and deleted afterwards, even when the "
              "tool fails."),
        ("h3", "5.7.8 Path Traversal and Archive Bombs - Containment and Archive Limits"),
        ("p", "**Threat:** A crafted archive could write outside the data folder through names such as "
              "../../etc/passwd, or exhaust memory by expanding to a huge size (R5, R6)."),
        ("p", "**Remediation:** Archives are opened in memory, member names are reduced to a base name, the number "
              "of members is capped and a zip bomb is refused before decompression. Every file path is checked "
              "with resolve_within(), which blocks traversal and symbolic-link escapes, and sample material is "
              "kept outside the web root (SC-3)."),
        ("h3", "5.7.9 Over-Trust in One Indicator - Independent Confirmation"),
        ("p", "**Threat:** A single rule could decide a verdict on its own. One rule fired on legitimate crash "
              "reporters and debuggers and called them malicious."),
        ("p", "**Remediation:** Capability rules now require the API that decides the behaviour, and a malicious "
              "verdict needs confirmation from independent tools. False-alarm tests on clean Windows programs run "
              "with the rest of the test suite."),
        ("h3", "5.7.10 Escape Through the Stand-In AI Service - No Network"),
        ("p", "**Threat:** AI-enabled malware expects to reach an AI service. Giving the VM a network for it would "
              "let the sample reach the host or the internet (R24)."),
        ("p", "**Remediation:** The VM has no network adapter. The stand-in AI service runs inside the guest, the "
              "guest's hosts file points the AI service names to 127.0.0.1, each run gets a fresh certificate, "
              "the answers are harmless scripted text, and only the expected log files are copied out of the "
              "guest. Tests check that no lab key leaves the run archive."),

        ("h2", "5.8 Security Controls and Mitigation Strategies"),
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
            ["Network exposure", "Ports bound to 127.0.0.1; container without capabilities, user 10001; no "
             "outbound requests during an analysis", "R1, R10, R15"],
            ["VM isolation", "vm-check before each run (no network adapter, shared folders, clipboard or "
             "drag-and-drop), approval note, snapshot revert after every run including failed ones", "R3"],
            ["VM resource guard", "Detonation refused below 8 GB free; vmware-vmx process checked and ended after "
             "every stop; power off on a failed revert; one detonation at a time", "R21, R22"],
            ["Static fallback", "When telemetry is missing the verdict rests on the static evidence and the run "
             "states that the log was not collected", "R23"],
            ["AI service inside the VM", "Hosts file points AI names to 127.0.0.1 in the guest; per-run "
             "certificate; harmless scripted answers; only expected files taken out", "R3, R24"],
            ["Sensor authentication", "Token compared in constant time; API off without a token; 8 MB body limit; "
             "5,000 events per batch", "R17, R18"],
            ["Signed baseline", "HMAC-SHA-256 over the baseline with a purpose-bound key derived from the sensor secret; "
             "digest kept by the server; tamper alert (T1562.001) on mismatch", "R19"],
            ["Layered ransomware signals", "Six weighted signals, decoys, header loss required with entropy, "
             "intermittent and slow encryption rules", "R20"],
            ["Supply-chain integrity", "Native tools checked against SHA-256 pins; Python packages pinned", "R13"],
            ["Accountability", "Audit log of uploads, approvals, labels, exports, sensor registrations, hand-offs "
             "and alert changes", "R16"],
        ], [1.5, 3.6, 1.4]),

        ("h2", "5.9 Secure Architecture Validation"),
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
            ["VM resource guard", "Detonation refused when the VM's disk is nearly full; a VM that vmrun leaves "
             "running is ended; one detonation at a time", "Pass"],
            ["Stand-in AI service", "Each run gets fresh certificates and no lab key; only the expected files are "
             "taken from the guest", "Pass"],
            ["VM isolation", "vm-check on the hardened VM reports it safe; a VM with a network adapter or shared "
             "folder is refused", "Pass"],
            ["Host name check", "A request that names an unknown host is refused, which stops DNS rebinding", "Pass"],
            ["Upload of a padded archive", "A 61 KB zip that expands to 60 MB is taken in 6.8 s while other pages "
             "answer at once; before the fix a 21 KB zip blocked the server for 157 s", "Pass"],
            ["Unsealed samples", "Samples left by a killed analysis are shredded at the next start", "Pass"],
            ["Full test suite", "706 passed and 6 skipped on the development machine (27 Dec 2026); the skipped tests "
             "need real Windows System32 files", "Pass"],
        ], [1.4, 3.9, 1.2]),

        ("h2", "5.10 Compliance and Regulatory Considerations"),
        ("p", "Under the Prevention of Electronic Crimes Act 2016 of Pakistan [33], possessing and handling "
              "malicious code is lawful only for research and defence. MalSight keeps samples encrypted, never "
              "distributes them and requires a recorded approval for every execution. Live malware was analysed "
              "only with the supervisor's approval; samples arrived as password-protected archives and were never "
              "unpacked on the host."),
        ("p", "The risk assessment follows NIST SP 800-30 [31], malware handling follows the isolation practices "
              "of NIST SP 800-83 [32], and the event and alert design follows the log management guidance of NIST "
              "SP 800-92 [43]. Nothing about a sample leaves the analysis machine. A monitored machine sends file "
              "paths, hashes and content statistics, but no file contents except the new programs and scripts it "
              "hands to the agent. EMBER2024 and the vendored thrember extractor are under the Apache 2.0 licence, "
              "and third-party tools and rule sets are downloaded under their own licences, not redistributed."),

        ("h2", "5.11 Chapter Summary"),
        ("p", "This chapter modelled the threats to MalSight itself, including the monitoring sensor and its API, "
              "the signed baseline, the decoys, the detonation VM and the stand-in AI service added in FYP-II. It "
              "identified ten assets, eleven entry points and five trust boundaries, analysed threats with STRIDE "
              "and mapped them to ATT&CK and the OWASP Top 10, and rated {0} risks, none of which stays High or "
              "Critical after its controls. Two incidents from the real-malware evaluation, a filled host drive "
              "and a VM left running, led to controls that are now tested. The open weaknesses are stated: no "
              "login, one shared sensor token, samples that destroy their event log, a VM that evasive malware can "
              "recognise, thresholds that a determined family could stay under, and detection without "
              "containment. Chapter 6 describes the implementation.".format(len(RISKS))),
    ]
    return b
