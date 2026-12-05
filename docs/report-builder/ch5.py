"""Chapter 5: Threat Modeling and Security Analysis of the platform itself."""
D = str(__import__("pathlib").Path(__file__).resolve().parent / "diagrams")

RISKS = [
    # id, threat, likelihood, impact, controls, residual
    ("R1", "Malicious sample exploits a parser (LIEF, pefile, oletools, pypdf) to run code in the application", 2, 5, "Container isolation, non-root user, timeouts, in-memory parsing, pinned versions", "Medium"),
    ("R2", "Sample is accidentally executed on the host", 2, 5, "SC-1 sealing (no MZ on disk), non-executable temp suffix, shredding, no execute path outside the VM backend", "Low"),
    ("R3", "Detonated malware escapes the analysis VM or reaches the network", 2, 5, "Isolation pre-flight, host-only VMnet3 without host adapter, no shared folders/clipboard, approval, snapshot revert", "Medium"),
    ("R4", "Command injection through tool arguments or file names", 2, 4, "SC-2: shell=False, binary allowlist, argument character-class validation, sanitised names", "Low"),
    ("R5", "Path traversal from archive members or report paths", 3, 4, "Basename-only members, resolve_within(), reports served by database id", "Low"),
    ("R6", "Zip bomb or huge file exhausts memory or disk", 3, 3, "Compression-ratio and member caps, 128 MiB upload limit, bounded output capture", "Low"),
    ("R7", "Pathological input stalls analysis (regex or decoder blow-up)", 3, 3, "Linear matchers, bounded decoding depth and layers, per-tool wall-clock timeouts", "Low"),
    ("R8", "Cross-site scripting through strings recovered from a sample", 3, 4, "Jinja2 autoescaping; indicators shown defanged", "Low"),
    ("R9", "Cross-site request forgery from another web page against the local server", 2, 3, "Bound to 127.0.0.1; actions audited", "Medium (no CSRF tokens yet)"),
    ("R10", "Unauthorised use because the application has no login", 2, 4, "Bound to 127.0.0.1; designed to sit behind an SSO proxy (X-Forwarded-User)", "Medium"),
    ("R11", "Leak of API keys (VirusTotal, Claude) or the vault key", 2, 4, "Keys only in .env; scrubbed child environments; redacted logs; .env not in Git", "Low"),
    ("R12", "Tampering with sealed samples or evidence", 1, 4, "AES-256-GCM authentication tag, embedded SHA-256, audit log", "Low"),
    ("R13", "Supply-chain compromise of native tools or rule sets", 2, 4, "SHA-256 pinning of tool downloads (tools.sha256), pinned Python packages", "Low"),
    ("R14", "Model evasion or poisoning (adversarial PE, poisoned labels)", 3, 3, "Model is one input among corroborated evidence; retraining needs labelled samples; time-split evaluation", "Medium"),
    ("R15", "Privacy leak to external services", 2, 3, "VirusTotal receives only the SHA-256, on request; Claude backend sends evidence only and is off by default", "Low"),
    ("R16", "Repudiation of analyst actions", 2, 2, "Append-only audit log with actor, IP, outcome", "Low"),
]


def level(score):
    return "Critical" if score >= 15 else "High" if score >= 10 else "Medium" if score >= 5 else "Low"


def ch5_blocks():
    b = [
        ("cover", 5, "Threat Modeling and Security Analysis"),
        ("h1", "Chapter 5: Threat Modeling"),
        ("h2", "5.1 Introduction to Threat Modeling"),
        ("p", "Threat modelling is a structured way to find what can go wrong in a system before an attacker does, "
              "by asking four questions: what are we building, what can go wrong, what are we doing about it, and did "
              "we do a good job [26]. It matters especially for MalSight, because its normal input is hostile: every "
              "sample is attacker-controlled data, and some samples are designed to attack analysis tools."),
        ("p", "This chapter models the platform itself, not the malware it analyses. It identifies the assets and "
              "security objectives, analyses the attack surface, identifies threats with STRIDE and maps them to MITRE "
              "ATT&CK and the OWASP Top 10 [18], [32], assesses risk with a likelihood-times-impact matrix following "
              "NIST SP 800-30 [33], and describes the controls implemented and how they were validated."),
        ("figure", D + r"\threat_dfd.png", "Threat model data flow with trust boundaries (TB1-TB5)", 6.5),

        ("h2", "5.2 Identification of Assets and Security Objectives"),
        ("table", "Assets and security objectives", ["Asset", "Description", "C", "I", "A", "Objective"], [
            ["Malware samples", "Live malicious files in the vault", "High", "High", "Med", "Never executable outside the approved VM; never leaked"],
            ["Host workstation", "Analyst machine running MalSight", "High", "High", "High", "Must not be infected by any sample"],
            ["Evidence and verdicts", "Database of findings, runs and reports", "Med", "High", "Med", "Findings must be accurate and traceable"],
            ["Vault key and API keys", "AES key, VirusTotal and Claude keys", "High", "High", "Low", "Never disclosed to tools, logs or the browser"],
            ["Trained models", "Classifier and model cards", "Low", "High", "Med", "Not poisoned; versioned"],
            ["Analysis VM", "Windows 10 detonation VM and Kali", "Med", "High", "Med", "Isolated; returned to clean snapshot"],
            ["Audit log", "Record of security-relevant actions", "Med", "High", "Med", "Complete and append-only"],
            ["Analyst identity and labels", "Who did what; ground-truth labels", "Med", "High", "Low", "Attributable; not forgeable"],
        ], [1.3, 1.9, 0.4, 0.4, 0.45, 2.05]),
        ("p", "C, I and A give the importance of confidentiality, integrity and availability for each asset."),

        ("h2", "5.3 Attack Surface Analysis"),
        ("table", "Attack surface (entry points)", ["Entry point", "Data crossing it", "Trust boundary", "Exposure"], [
            ["POST /upload (web and API)", "Sample bytes, archive, password", "TB1 browser to server", "Hostile content by design"],
            ["Other POST actions (re-analyse, label, report, dynamic, VirusTotal, retrain)", "Identifiers and short form fields", "TB1", "CSRF if a malicious page is open"],
            ["GET pages and /api/*", "Stored results", "TB1", "Displays attacker-controlled strings"],
            ["In-process parsers", "Sample bytes in memory", "TB3", "Parser vulnerabilities"],
            ["Native tools (capa, FLOSS, DIE, Ghidra, UPX)", "Temporary non-executable copy", "TB3", "Tool vulnerabilities, resource exhaustion"],
            ["Database and volumes", "Evidence, sealed samples", "TB2", "Container compromise"],
            ["vmrun / VMware guest", "Sample copied into the VM", "TB4", "VM escape, network egress"],
            ["VirusTotal and Claude APIs", "Hash; evidence text", "TB5", "Data disclosure, response tampering"],
            ["Configuration (.env)", "Keys and settings", "Host", "Secret disclosure"],
        ], [2.1, 1.6, 1.2, 1.6]),

        ("h2", "5.4 Threat Identification (STRIDE / MITRE ATT&CK / OWASP Mapping)"),
        ("table", "STRIDE analysis of the platform", ["STRIDE category", "Threat to MalSight", "Component", "Control"], [
            ["Spoofing", "Requests pretend to come from a trusted analyst", "Web app", "Localhost binding; X-Forwarded-User from an SSO proxy"],
            ["Spoofing", "A forged response from an external API", "VirusTotal client", "HTTPS; result stored as comparison only, never changes the verdict"],
            ["Tampering", "Sealed sample or evidence modified on disk", "Vault, database", "AES-256-GCM tag, embedded hash, audit log"],
            ["Tampering", "Training labels or model files altered", "ML", "Labels audited; model cards record source and metrics"],
            ["Repudiation", "Analyst denies approving a detonation", "Dynamic analysis", "Approval note, actor and time stored and audited"],
            ["Information disclosure", "API keys reach a child process or a log", "Exec guard, logging", "Scrubbed environment, redaction"],
            ["Information disclosure", "Sample details sent to third parties", "External lookups", "Hash only, on request; AI backend off by default"],
            ["Denial of service", "Zip bomb, huge file, hostile regex input", "Intake, script tool", "Size and ratio caps, linear matchers, timeouts"],
            ["Elevation of privilege", "Parser or tool exploit gains code execution", "Tools", "Container, non-root, temp files non-executable"],
            ["Elevation of privilege", "Malware escapes the detonation VM", "VMware backend", "Isolation pre-flight, host-only network, revert"],
        ], [1.3, 2.0, 1.2, 2.0]),
        ("table", "Mapping of platform threats to MITRE ATT&CK techniques", ["Technique", "How it applies to MalSight", "Control"], [
            ["T1203 Exploitation for Client Execution", "A crafted document or PE targets a parser", "Containerised, memory-only parsing, pinned versions"],
            ["T1204 User Execution", "An analyst opens a sample by mistake", "No runnable copy exists outside the vault"],
            ["T1497 Virtualization/Sandbox Evasion", "Sample hides behaviour in the VM", "Detected as evidence; static analysis still applies"],
            ["T1611 Escape to Host", "Sample breaks out of the container or VM", "Isolation pre-flight, no shared folders, snapshot revert"],
            ["T1048 / T1041 Exfiltration", "Detonated sample sends data out", "Host-only network with INetSim; no internet in the VM"],
            ["T1499 Endpoint Denial of Service", "Resource exhaustion through crafted input", "Caps and timeouts"],
            ["T1195 Supply Chain Compromise", "A tampered tool or rule set", "Hash-pinned downloads"],
            ["T1552 Unsecured Credentials", "Keys in files or environment", ".env outside Git, scrubbed child environments"],
        ], [2.1, 2.3, 2.1]),
        ("table", "Mapping to the OWASP Top 10 (2021)", ["OWASP category", "Relevance", "Status in MalSight"], [
            ["A01 Broken Access Control", "No authentication; path traversal", "Localhost binding; resolve_within(); reports by id. Login is future work"],
            ["A02 Cryptographic Failures", "Sealing of samples", "AES-256-GCM with authentication; key from environment"],
            ["A03 Injection", "Tool arguments, SQL, templates", "No shell, allowlist; SQLAlchemy parameters; autoescaping"],
            ["A04 Insecure Design", "Handling live malware", "Security controls SC-1 to SC-3 designed in from the first increment"],
            ["A05 Security Misconfiguration", "Exposed port, debug mode", "127.0.0.1 binding, production mode in Docker, no debug pages"],
            ["A06 Vulnerable Components", "Parsers and native tools", "Pinned versions and hashes; update process documented"],
            ["A07 Identification and Authentication Failures", "No login", "Documented limitation; proxy integration supported"],
            ["A08 Software and Data Integrity Failures", "Tools, rules, models", "Hash pinning; model cards; vault integrity tag"],
            ["A09 Security Logging and Monitoring Failures", "Accountability", "Audit log of uploads, approvals, exports, lookups"],
            ["A10 Server-Side Request Forgery", "Outbound requests", "Only fixed VirusTotal and Claude endpoints; no user-supplied URLs fetched"],
        ], [2.0, 1.8, 2.7]),

        ("h2", "5.5 Risk Assessment (Likelihood × Impact Matrix)"),
        ("p", "Each threat was rated for likelihood and impact on a scale of 1 (very low) to 5 (very high), and the "
              "inherent risk score is their product: 1-4 Low, 5-9 Medium, 10-14 High, 15-25 Critical [33]. Table "
              "5.7 lists the risks, the controls applied and the residual risk after those controls."),
        ("table", "Risk register", ["ID", "Threat", "L", "I", "Score", "Level", "Controls", "Residual"],
         [[r[0], r[1], str(r[2]), str(r[3]), str(r[2] * r[3]), level(r[2] * r[3]), r[4], r[5]] for r in RISKS],
         [0.35, 1.75, 0.3, 0.3, 0.45, 0.6, 1.95, 0.8]),
    ]
    grid = []
    for likelihood in range(5, 0, -1):
        row = ["L{0}".format(likelihood)]
        for impact in range(1, 6):
            ids = [r[0] for r in RISKS if r[2] == likelihood and r[3] == impact]
            row.append(", ".join(ids) if ids else "")
        grid.append(row)
    b += [
        ("table", "Likelihood × impact matrix (inherent risk, before controls)", ["Likelihood \\ Impact", "I1", "I2", "I3", "I4", "I5"],
         grid, [1.3, 1.0, 1.0, 1.0, 1.1, 1.1]),
        ("p", "No risk remains Critical or High after controls. The Medium residual risks are R1 and R3 (exploitation "
              "of parsers and of the VM by hostile samples, which no software can rule out completely), R9 and R10 "
              "(the absence of authentication and CSRF tokens, acceptable only because the service listens on the "
              "loopback interface) and R14 (adversarial evasion of the model, mitigated by never letting the model "
              "decide alone)."),

        ("h2", "5.6 Vulnerability Analysis"),
        ("p", "The design was reviewed component by component for weaknesses. The findings and their status are:"),
        ("bullets", [
            "**No authentication or CSRF protection (open).** Any process on the workstation, or a malicious web page "
            "open in the analyst's browser, could send requests to the local server. Mitigation: loopback binding and "
            "audit logging. Planned fix: CSRF tokens on all forms and an authenticating reverse proxy for multi-user use.",
            "**Native parser memory safety (accepted).** LIEF, YARA and the native tools are written in C and C++ and may "
            "contain memory-safety bugs. Mitigation: the analysis runs in a container as a non-root user, with timeouts, "
            "and native tools receive only a temporary non-executable copy.",
            "**Regular-expression and decoder blow-up (fixed).** Early script rules showed quadratic behaviour on large "
            "files. They were replaced by linear matchers with bounded decoding depth (24 layers, depth 6) and are "
            "covered by hostile-input tests.",
            "**Over-trust in a single indicator (fixed).** A rule fired on legitimate crash reporters and debuggers "
            "(thread-context functions). Rules now require the decisive API (remote allocation or an unmap) and "
            "malicious verdicts require corroboration from independent tools.",
            "**Stuck runs after restart (fixed).** Runs left in progress by a restart now close with an explanation.",
            "**Model limitations (accepted).** The model scores Windows programs only and can be evaded by adversarial "
            "modifications; its output is weighted by its validation quality and combined with evidence.",
        ]),

        ("h2", "5.7 Security Controls and Mitigation Strategies"),
        ("table", "Implemented security controls", ["Control", "Mechanism", "Threats addressed"], [
            ["SC-1 Defang staging", "Samples sealed in an MSVIR container with AES-256-GCM (XOR fallback), the plaintext SHA-256 embedded, written atomically with 0600 permissions; the MZ magic never reaches disk; temporary copies are non-executable, overwritten and deleted in a finally block", "R2, R12"],
            ["SC-2 Hardened tool execution", "shell=False, binary allowlist resolved to real files, argument validation, scrubbed environment, wall-clock timeouts that kill the whole process tree, bounded output", "R1, R4, R6, R7, R11"],
            ["SC-3 Storage containment", "All sample material under data/, never served by the web server; resolve_within() blocks traversal and symlink escapes; reports served by database id", "R5"],
            ["Archive safety", "In-memory opening, compression-ratio and member-count caps, basename-only member names, wrong-password errors", "R5, R6"],
            ["Output encoding", "Jinja2 autoescaping; indicators defanged (hxxp, [.])", "R8"],
            ["Network exposure", "Ports bound to 127.0.0.1 in Docker Compose", "R9, R10"],
            ["Dynamic isolation", "vm-check pre-flight (no NAT, no shared folders, no clipboard or drag-and-drop, host-only network), approval note, snapshot revert on every run including failures", "R3"],
            ["Supply-chain integrity", "Native tools downloaded against SHA-256 pins; Python packages pinned in requirements.txt", "R13"],
            ["Privacy minimisation", "VirusTotal receives only the hash; Claude receives evidence only and is optional", "R15"],
            ["Accountability", "Audit log of uploads, approvals, labels, exports and lookups", "R16"],
            ["Honest uncertainty", "Unreadable or encrypted files are reported as unknown, never benign", "Analytical integrity"],
        ], [1.4, 3.6, 1.5]),

        ("h2", "5.8 Secure Architecture Validation"),
        ("p", "The controls are verified by automated tests that run on every change in GitHub Actions, and by manual "
              "checks:"),
        ("table", "Validation of security controls", ["Control", "Validation", "Result"], [
            ["SC-1 sealing", "Round-trip, MZ-destruction, tamper and truncation detection, shredding even when the caller raises (test_security)", "Pass"],
            ["SC-2 execution guard", "No shell=True anywhere in the guard; non-allowlisted binary refused; injection-shaped arguments rejected; secrets absent from child environment; whole process tree killed on timeout", "Pass"],
            ["SC-3 containment", "Traversal blocked; quarantine outside web root; writing into the static root refused", "Pass"],
            ["Archive safety", "Zip bomb refused before decompression; member cap; basename reduction; members sealed, never written plain (test_archive)", "Pass"],
            ["Hostile input", "Corrupted, truncated, empty and junk files analysed or rejected without a crash; pathological script input finishes in bounded time", "Pass"],
            ["Isolation pre-flight", "vm-check on the real VM correctly reports it NOT ISOLATED (NAT adapter, shared folder, clipboard); detonation is refused until hardened", "Pass (refusal works)"],
            ["Privacy", "VirusTotal client test confirms only the hash path and key are sent", "Pass"],
            ["Full suite", "375 automated tests, 1 skipped", "Pass"],
        ], [1.4, 3.9, 1.2]),

        ("h2", "5.9 Compliance and Regulatory Considerations"),
        ("bullets", [
            "**Prevention of Electronic Crimes Act 2016 (Pakistan)** [35]: possessing and handling malicious code is "
            "lawful here only for research and defence. MalSight keeps samples sealed, never distributes them, and "
            "requires recorded approval for any execution.",
            "**Institutional approval:** live malware is analysed only with the supervisor's written approval; samples "
            "are obtained as password-protected archives and never unpacked on the host.",
            "**NIST guidance:** risk assessment follows NIST SP 800-30 [33]; malware handling follows the isolation "
            "and containment practices of NIST SP 800-83 [34].",
            "**Data protection:** only hashes leave the machine for comparison; no personal data is processed.",
            "**Licences and terms:** EMBER2024 is published under the Apache 2.0 licence; third-party tools and rule sets "
            "are used under their own licences and fetched rather than redistributed; VirusTotal is used through the "
            "analyst's own key within its terms of service.",
        ]),

        ("h2", "5.10 Chapter Summary"),
        ("p", "This chapter modelled the threats to MalSight itself. It identified eight assets, nine entry points "
              "and five trust boundaries; analysed threats with STRIDE and mapped them to ATT&CK and the OWASP Top 10; "
              "and assessed sixteen risks, none of which remains High or Critical after controls. The chapter also "
              "reported open weaknesses honestly, namely the absence of authentication and CSRF tokens, and showed how "
              "the security controls are validated by automated tests. The next chapter describes the implementation."),
    ]
    return b
