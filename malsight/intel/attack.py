"""
MalSight :: Component 12 - MITRE ATT&CK technique catalogue and mapping.

A local catalogue of the techniques MalSight's rules and heuristics can
reference, with their tactic placement.  Shipping a local table rather than
querying ATT&CK at runtime keeps the platform offline-capable and makes a
report reproducible years later, when the live framework has moved on.  The
catalogue version is recorded alongside every mapping.

Mapping philosophy: every technique assigned to a run must be traceable to
specific evidence.  A mapping with no evidence behind it is a guess dressed up
as intelligence, and an ATT&CK matrix full of unsupported techniques is worse
than an empty one.  :func:`map_evidence_to_attack` therefore only emits a
technique when at least one evidence row named it, and carries the evidence
ids and a confidence derived from how many independent tools agreed.
"""
from __future__ import annotations

from dataclasses import dataclass

CATALOG_VERSION = "ATT&CK Enterprise v15 (local subset)"

TACTICS: dict[str, str] = {
    "TA0001": "Initial Access",
    "TA0002": "Execution",
    "TA0003": "Persistence",
    "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion",
    "TA0006": "Credential Access",
    "TA0007": "Discovery",
    "TA0008": "Lateral Movement",
    "TA0009": "Collection",
    "TA0010": "Exfiltration",
    "TA0011": "Command and Control",
    "TA0040": "Impact",
}


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic_id: str
    parent: str | None = None

    @property
    def tactic(self) -> str:
        return TACTICS.get(self.tactic_id, "Unknown")

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/{0}/".format(self.id.replace(".", "/"))

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "tactic_id": self.tactic_id,
            "tactic": self.tactic,
            "parent": self.parent,
            "url": self.url,
        }


def _t(technique_id: str, name: str, tactic_id: str) -> Technique:
    parent = technique_id.split(".")[0] if "." in technique_id else None
    return Technique(technique_id, name, tactic_id, parent)


TECHNIQUES: dict[str, Technique] = {t.id: t for t in (
    # --- Initial Access ---
    _t("T1566", "Phishing", "TA0001"),
    _t("T1566.001", "Spearphishing Attachment", "TA0001"),

    # --- Execution ---
    _t("T1059", "Command and Scripting Interpreter", "TA0002"),
    _t("T1059.001", "PowerShell", "TA0002"),
    _t("T1059.003", "Windows Command Shell", "TA0002"),
    _t("T1059.005", "Visual Basic", "TA0002"),
    _t("T1059.007", "JavaScript", "TA0002"),
    _t("T1106", "Native API", "TA0002"),
    _t("T1129", "Shared Modules", "TA0002"),
    _t("T1203", "Exploitation for Client Execution", "TA0002"),
    _t("T1204", "User Execution", "TA0002"),
    _t("T1204.002", "Malicious File", "TA0002"),
    _t("T1053.005", "Scheduled Task", "TA0002"),
    _t("T1047", "Windows Management Instrumentation", "TA0002"),
    _t("T1559", "Inter-Process Communication", "TA0002"),
    _t("T1559.002", "Dynamic Data Exchange", "TA0002"),

    # --- Persistence ---
    _t("T1547", "Boot or Logon Autostart Execution", "TA0003"),
    _t("T1547.001", "Registry Run Keys / Startup Folder", "TA0003"),
    _t("T1543", "Create or Modify System Process", "TA0003"),
    _t("T1543.003", "Windows Service", "TA0003"),
    _t("T1546.015", "Component Object Model Hijacking", "TA0003"),
    _t("T1136.001", "Local Account", "TA0003"),
    _t("T1197", "BITS Jobs", "TA0003"),
    _t("T1137", "Office Application Startup", "TA0003"),
    _t("T1137.001", "Office Template Macros", "TA0003"),

    # --- Privilege Escalation ---
    _t("T1134", "Access Token Manipulation", "TA0004"),
    _t("T1134.001", "Token Impersonation/Theft", "TA0004"),
    _t("T1134.002", "Create Process with Token", "TA0004"),
    _t("T1548.002", "Bypass User Account Control", "TA0004"),
    _t("T1068", "Exploitation for Privilege Escalation", "TA0004"),

    # --- Defense Evasion ---
    _t("T1027", "Obfuscated Files or Information", "TA0005"),
    _t("T1027.002", "Software Packing", "TA0005"),
    _t("T1027.009", "Embedded Payloads", "TA0005"),
    _t("T1027.010", "Command Obfuscation", "TA0005"),
    _t("T1027.013", "Encrypted/Encoded File", "TA0005"),
    _t("T1055", "Process Injection", "TA0005"),
    _t("T1055.001", "Dynamic-link Library Injection", "TA0005"),
    _t("T1055.002", "Portable Executable Injection", "TA0005"),
    _t("T1055.004", "Asynchronous Procedure Call", "TA0005"),
    _t("T1055.012", "Process Hollowing", "TA0005"),
    _t("T1036.001", "Invalid Code Signature", "TA0005"),
    _t("T1070.001", "Clear Windows Event Logs", "TA0005"),
    _t("T1070.004", "File Deletion", "TA0005"),
    _t("T1070.006", "Timestomp", "TA0005"),
    _t("T1112", "Modify Registry", "TA0005"),
    _t("T1140", "Deobfuscate/Decode Files or Information", "TA0005"),
    _t("T1218", "System Binary Proxy Execution", "TA0005"),
    _t("T1218.002", "Control Panel", "TA0005"),
    _t("T1218.005", "Mshta", "TA0005"),
    _t("T1218.010", "Regsvr32", "TA0005"),
    _t("T1218.011", "Rundll32", "TA0005"),
    _t("T1221", "Template Injection", "TA0005"),
    _t("T1222.001", "Windows File and Directory Permissions Modification", "TA0005"),
    _t("T1480", "Execution Guardrails", "TA0005"),
    _t("T1497", "Virtualization/Sandbox Evasion", "TA0005"),
    _t("T1497.001", "System Checks", "TA0005"),
    _t("T1497.003", "Time Based Evasion", "TA0005"),
    _t("T1553.002", "Code Signing", "TA0005"),
    _t("T1562", "Impair Defenses", "TA0005"),
    _t("T1562.001", "Disable or Modify Tools", "TA0005"),
    _t("T1562.004", "Disable or Modify System Firewall", "TA0005"),
    _t("T1564", "Hide Artifacts", "TA0005"),
    _t("T1564.001", "Hidden Files and Directories", "TA0005"),
    _t("T1564.003", "Hidden Window", "TA0005"),
    _t("T1564.007", "VBA Stomping", "TA0005"),
    _t("T1620", "Reflective Code Loading", "TA0005"),
    _t("T1622", "Debugger Evasion", "TA0005"),

    # --- Credential Access ---
    _t("T1003", "OS Credential Dumping", "TA0006"),
    _t("T1003.001", "LSASS Memory", "TA0006"),
    _t("T1003.002", "Security Account Manager", "TA0006"),
    _t("T1003.004", "LSA Secrets", "TA0006"),
    _t("T1555", "Credentials from Password Stores", "TA0006"),
    _t("T1555.003", "Credentials from Web Browsers", "TA0006"),
    _t("T1555.004", "Windows Credential Manager", "TA0006"),
    _t("T1056", "Input Capture", "TA0006"),
    _t("T1056.001", "Keylogging", "TA0006"),

    # --- Discovery ---
    _t("T1010", "Application Window Discovery", "TA0007"),
    _t("T1012", "Query Registry", "TA0007"),
    _t("T1016", "System Network Configuration Discovery", "TA0007"),
    _t("T1033", "System Owner/User Discovery", "TA0007"),
    _t("T1057", "Process Discovery", "TA0007"),
    _t("T1082", "System Information Discovery", "TA0007"),
    _t("T1083", "File and Directory Discovery", "TA0007"),
    _t("T1087.002", "Domain Account Discovery", "TA0007"),
    _t("T1135", "Network Share Discovery", "TA0007"),
    _t("T1518.001", "Security Software Discovery", "TA0007"),
    _t("T1614.001", "System Language Discovery", "TA0007"),

    # --- Lateral Movement ---
    _t("T1021.002", "SMB/Windows Admin Shares", "TA0008"),

    # --- Collection ---
    _t("T1074.001", "Local Data Staging", "TA0009"),
    _t("T1113", "Screen Capture", "TA0009"),
    _t("T1115", "Clipboard Data", "TA0009"),
    _t("T1123", "Audio Capture", "TA0009"),
    _t("T1125", "Video Capture", "TA0009"),
    _t("T1560", "Archive Collected Data", "TA0009"),

    # --- Command and Control ---
    _t("T1071", "Application Layer Protocol", "TA0011"),
    _t("T1071.001", "Web Protocols", "TA0011"),
    _t("T1071.004", "DNS", "TA0011"),
    _t("T1095", "Non-Application Layer Protocol", "TA0011"),
    _t("T1105", "Ingress Tool Transfer", "TA0011"),
    _t("T1571", "Non-Standard Port", "TA0011"),
    _t("T1573", "Encrypted Channel", "TA0011"),

    # --- Exfiltration ---
    _t("T1041", "Exfiltration Over C2 Channel", "TA0010"),
    _t("T1567", "Exfiltration Over Web Service", "TA0010"),

    # --- Impact ---
    _t("T1485", "Data Destruction", "TA0040"),
    _t("T1486", "Data Encrypted for Impact", "TA0040"),
    _t("T1489", "Service Stop", "TA0040"),
    _t("T1490", "Inhibit System Recovery", "TA0040"),
    _t("T1496", "Resource Hijacking", "TA0040"),
)}


def lookup(technique_id: str) -> Technique | None:
    if not technique_id:
        return None
    technique = TECHNIQUES.get(technique_id)
    if technique:
        return technique
    # Unknown sub-technique: fall back to its parent so the tactic is still right.
    if "." in technique_id:
        return TECHNIQUES.get(technique_id.split(".")[0])
    return None


def map_evidence_to_attack(evidence_items: list) -> list:
    """Aggregate evidence into ATT&CK mappings with provenance.

    Confidence rises with the number of *independent tools* that produced
    evidence for the technique, not with the number of evidence rows: ten rows
    from one tool are one opinion, while two rows from two tools are
    corroboration.
    """
    grouped: dict[str, dict] = {}

    for item in evidence_items:
        technique_id = _get(item, "attack_technique")
        if not technique_id:
            continue
        # Context rows carry a technique id for reference but no weight - they
        # record that an API exists, not that the sample uses it for that
        # purpose. Mapping them produced an ATT&CK matrix where notepad.exe
        # showed sixteen techniques, which is worse than showing none.
        if float(_get(item, "weight", 0.0) or 0.0) <= 0.0:
            continue
        technique = lookup(technique_id)
        if technique is None:
            continue

        bucket = grouped.setdefault(technique_id, {
            "technique": technique,
            "evidence_refs": [],
            "tools": set(),
            "descriptions": [],
            "max_confidence": 0.0,
            "sources": set(),
            "weight": 0.0,
        })
        bucket["evidence_refs"].append(_get(item, "evidence_id", "") or _get(item, "key", ""))
        bucket["tools"].add(_get(item, "source_tool", "unknown"))
        bucket["sources"].add(_get(item, "source_component", "static"))
        bucket["max_confidence"] = max(bucket["max_confidence"],
                                       float(_get(item, "confidence", 0.5) or 0.5))
        bucket["weight"] += float(_get(item, "weight", 0.0) or 0.0)
        description = _get(item, "description", "")
        if description and len(bucket["descriptions"]) < 4:
            bucket["descriptions"].append(str(description)[:220])

    mappings = []
    for technique_id, bucket in grouped.items():
        technique = bucket["technique"]
        tool_count = len(bucket["tools"])
        # One tool: cap at its own confidence. Two: corroborated. Three+: strong.
        corroboration = min(1.0, 0.55 + 0.18 * (tool_count - 1))
        confidence = round(min(bucket["max_confidence"], corroboration), 3)

        is_subtechnique = "." in technique.id
        mappings.append({
            "tactic_id": technique.tactic_id,
            "tactic_name": technique.tactic,
            "technique_id": technique.parent if is_subtechnique else technique.id,
            "technique_name": (TECHNIQUES[technique.parent].name
                               if is_subtechnique and technique.parent in TECHNIQUES
                               else technique.name),
            "subtechnique_id": technique.id if is_subtechnique else None,
            "subtechnique_name": technique.name if is_subtechnique else None,
            "confidence": confidence,
            "evidence_count": len(bucket["evidence_refs"]),
            "evidence_refs": [ref for ref in bucket["evidence_refs"][:20] if ref],
            "rationale": "Supported by {0} finding(s) from {1}: {2}".format(
                len(bucket["evidence_refs"]),
                ", ".join(sorted(bucket["tools"])),
                " | ".join(bucket["descriptions"][:2]),
            ),
            "source": ("dynamic" if "dynamic" in bucket["sources"] and
                       len(bucket["sources"]) == 1 else
                       "combined" if len(bucket["sources"]) > 1 else "static"),
            "weight": round(bucket["weight"], 3),
        })

    mappings.sort(key=lambda m: (m["confidence"], m["weight"]), reverse=True)
    return mappings


def build_matrix(mappings: list) -> dict:
    """Group mappings by tactic for the dashboard's ATT&CK matrix widget."""
    matrix: dict[str, dict] = {}
    for tactic_id, tactic_name in TACTICS.items():
        matrix[tactic_id] = {"tactic_id": tactic_id, "tactic": tactic_name,
                             "techniques": []}
    for mapping in mappings:
        bucket = matrix.get(mapping["tactic_id"])
        if bucket is not None:
            bucket["techniques"].append(mapping)
    # Keep only tactics that were actually reached.
    return {k: v for k, v in matrix.items() if v["techniques"]}


def kill_chain_coverage(mappings: list) -> dict:
    """How far along the kill chain the sample's capabilities reach.

    A sample with impact techniques is at a different stage of the attack
    lifecycle than one with only discovery, and that distinction drives triage
    priority more than raw technique count does.
    """
    reached = {m["tactic_id"] for m in mappings}
    ordered = ["TA0001", "TA0002", "TA0003", "TA0004", "TA0005", "TA0006",
               "TA0007", "TA0008", "TA0009", "TA0011", "TA0010", "TA0040"]
    return {
        "reached": [{"tactic_id": t, "tactic": TACTICS[t], "present": t in reached}
                    for t in ordered],
        "tactic_count": len(reached),
        "has_impact": "TA0040" in reached,
        "has_credential_access": "TA0006" in reached,
        "has_c2": "TA0011" in reached,
        "coverage_ratio": round(len(reached) / len(ordered), 3),
    }


def _get(item, attribute: str, default=None):
    if isinstance(item, dict):
        return item.get(attribute, default)
    return getattr(item, attribute, default)
