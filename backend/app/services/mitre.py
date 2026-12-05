"""MITRE ATT&CK (Enterprise) reference data used to tag detection rules.

The tactic list is complete. The technique list is a curated subset of the
techniques that SIEM rules map to most often; any well-formed technique ID
(T1234 or T1234.001) is still accepted for rules, so the list can stay short.
"""
import re

TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")

# (id, name) in kill-chain order.
TACTICS: list[tuple[str, str]] = [
    ("TA0043", "Reconnaissance"),
    ("TA0042", "Resource Development"),
    ("TA0001", "Initial Access"),
    ("TA0002", "Execution"),
    ("TA0003", "Persistence"),
    ("TA0004", "Privilege Escalation"),
    ("TA0005", "Defense Evasion"),
    ("TA0006", "Credential Access"),
    ("TA0007", "Discovery"),
    ("TA0008", "Lateral Movement"),
    ("TA0009", "Collection"),
    ("TA0011", "Command and Control"),
    ("TA0010", "Exfiltration"),
    ("TA0040", "Impact"),
]

TACTIC_NAMES: dict[str, str] = dict(TACTICS)

_REC, _INI, _EXE, _PER, _PRV, _DEF = "TA0043", "TA0001", "TA0002", "TA0003", "TA0004", "TA0005"
_CRD, _DIS, _LAT, _COL, _C2, _EXF, _IMP = (
    "TA0006", "TA0007", "TA0008", "TA0009", "TA0011", "TA0010", "TA0040",
)

# id -> (name, tactics the technique belongs to)
TECHNIQUES: dict[str, tuple[str, tuple[str, ...]]] = {
    "T1595": ("Active Scanning", (_REC,)),
    "T1595.001": ("Active Scanning: Scanning IP Blocks", (_REC,)),
    "T1595.002": ("Active Scanning: Vulnerability Scanning", (_REC,)),
    "T1190": ("Exploit Public-Facing Application", (_INI,)),
    "T1133": ("External Remote Services", (_PER, _INI)),
    "T1566": ("Phishing", (_INI,)),
    "T1566.001": ("Phishing: Spearphishing Attachment", (_INI,)),
    "T1078": ("Valid Accounts", (_DEF, _PER, _PRV, _INI)),
    "T1078.002": ("Valid Accounts: Domain Accounts", (_DEF, _PER, _PRV, _INI)),
    "T1078.003": ("Valid Accounts: Local Accounts", (_DEF, _PER, _PRV, _INI)),
    "T1059": ("Command and Scripting Interpreter", (_EXE,)),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", (_EXE,)),
    "T1059.003": ("Command and Scripting Interpreter: Windows Command Shell", (_EXE,)),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", (_EXE,)),
    "T1204": ("User Execution", (_EXE,)),
    "T1204.002": ("User Execution: Malicious File", (_EXE,)),
    "T1569": ("System Services", (_EXE,)),
    "T1569.002": ("System Services: Service Execution", (_EXE,)),
    "T1053": ("Scheduled Task/Job", (_EXE, _PER, _PRV)),
    "T1053.003": ("Scheduled Task/Job: Cron", (_EXE, _PER, _PRV)),
    "T1053.005": ("Scheduled Task/Job: Scheduled Task", (_EXE, _PER, _PRV)),
    "T1136": ("Create Account", (_PER,)),
    "T1136.001": ("Create Account: Local Account", (_PER,)),
    "T1136.002": ("Create Account: Domain Account", (_PER,)),
    "T1098": ("Account Manipulation", (_PER, _PRV)),
    "T1543": ("Create or Modify System Process", (_PER, _PRV)),
    "T1543.003": ("Create or Modify System Process: Windows Service", (_PER, _PRV)),
    "T1547": ("Boot or Logon Autostart Execution", (_PER, _PRV)),
    "T1547.001": ("Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder", (_PER, _PRV)),
    "T1548": ("Abuse Elevation Control Mechanism", (_PRV, _DEF)),
    "T1548.002": ("Abuse Elevation Control Mechanism: Bypass User Account Control", (_PRV, _DEF)),
    "T1548.003": ("Abuse Elevation Control Mechanism: Sudo and Sudo Caching", (_PRV, _DEF)),
    "T1068": ("Exploitation for Privilege Escalation", (_PRV,)),
    "T1484": ("Domain or Tenant Policy Modification", (_PRV, _DEF)),
    "T1484.001": ("Domain or Tenant Policy Modification: Group Policy Modification", (_PRV, _DEF)),
    "T1562": ("Impair Defenses", (_DEF,)),
    "T1562.001": ("Impair Defenses: Disable or Modify Tools", (_DEF,)),
    "T1562.002": ("Impair Defenses: Disable Windows Event Logging", (_DEF,)),
    "T1562.004": ("Impair Defenses: Disable or Modify System Firewall", (_DEF,)),
    "T1070": ("Indicator Removal", (_DEF,)),
    "T1070.001": ("Indicator Removal: Clear Windows Event Logs", (_DEF,)),
    "T1070.003": ("Indicator Removal: Clear Command History", (_DEF,)),
    "T1027": ("Obfuscated Files or Information", (_DEF,)),
    "T1036": ("Masquerading", (_DEF,)),
    "T1055": ("Process Injection", (_DEF, _PRV)),
    "T1112": ("Modify Registry", (_DEF,)),
    "T1222": ("File and Directory Permissions Modification", (_DEF,)),
    "T1553": ("Subvert Trust Controls", (_DEF,)),
    "T1110": ("Brute Force", (_CRD,)),
    "T1110.001": ("Brute Force: Password Guessing", (_CRD,)),
    "T1110.002": ("Brute Force: Password Cracking", (_CRD,)),
    "T1110.003": ("Brute Force: Password Spraying", (_CRD,)),
    "T1110.004": ("Brute Force: Credential Stuffing", (_CRD,)),
    "T1003": ("OS Credential Dumping", (_CRD,)),
    "T1003.001": ("OS Credential Dumping: LSASS Memory", (_CRD,)),
    "T1003.003": ("OS Credential Dumping: NTDS", (_CRD,)),
    "T1552": ("Unsecured Credentials", (_CRD,)),
    "T1557": ("Adversary-in-the-Middle", (_CRD, _COL)),
    "T1558": ("Steal or Forge Kerberos Tickets", (_CRD,)),
    "T1558.003": ("Steal or Forge Kerberos Tickets: Kerberoasting", (_CRD,)),
    "T1621": ("Multi-Factor Authentication Request Generation", (_CRD,)),
    "T1046": ("Network Service Discovery", (_DIS,)),
    "T1018": ("Remote System Discovery", (_DIS,)),
    "T1087": ("Account Discovery", (_DIS,)),
    "T1083": ("File and Directory Discovery", (_DIS,)),
    "T1135": ("Network Share Discovery", (_DIS,)),
    "T1201": ("Password Policy Discovery", (_DIS,)),
    "T1021": ("Remote Services", (_LAT,)),
    "T1021.001": ("Remote Services: Remote Desktop Protocol", (_LAT,)),
    "T1021.002": ("Remote Services: SMB/Windows Admin Shares", (_LAT,)),
    "T1021.004": ("Remote Services: SSH", (_LAT,)),
    "T1005": ("Data from Local System", (_COL,)),
    "T1039": ("Data from Network Shared Drive", (_COL,)),
    "T1560": ("Archive Collected Data", (_COL,)),
    "T1071": ("Application Layer Protocol", (_C2,)),
    "T1071.001": ("Application Layer Protocol: Web Protocols", (_C2,)),
    "T1071.004": ("Application Layer Protocol: DNS", (_C2,)),
    "T1105": ("Ingress Tool Transfer", (_C2,)),
    "T1041": ("Exfiltration Over C2 Channel", (_EXF,)),
    "T1048": ("Exfiltration Over Alternative Protocol", (_EXF,)),
    "T1567": ("Exfiltration Over Web Service", (_EXF,)),
    "T1486": ("Data Encrypted for Impact", (_IMP,)),
    "T1489": ("Service Stop", (_IMP,)),
    "T1490": ("Inhibit System Recovery", (_IMP,)),
    "T1496": ("Resource Hijacking", (_IMP,)),
    "T1498": ("Network Denial of Service", (_IMP,)),
}


def catalog() -> dict:
    """Shape returned to the UI for the tactic and technique pickers."""
    return {
        "tactics": [{"id": i, "name": n} for i, n in TACTICS],
        "techniques": [
            {"id": tid, "name": name, "tactics": list(tactics)}
            for tid, (name, tactics) in TECHNIQUES.items()
        ],
    }


def resolve(tactic_id: str, technique_id: str, technique_name: str | None) -> tuple[str, str, str]:
    """Validate a mapping and return (tactic_name, technique_id, technique_name).

    Raises ValueError with a readable message when the mapping is invalid.
    """
    tactic_id = tactic_id.strip().upper()
    technique_id = technique_id.strip().upper()

    if tactic_id not in TACTIC_NAMES:
        raise ValueError(f"Unknown MITRE tactic {tactic_id}")
    if not TECHNIQUE_ID_RE.match(technique_id):
        raise ValueError("MITRE technique must look like T1110 or T1110.001")

    known = TECHNIQUES.get(technique_id)
    if known:
        name, tactics = known
        if tactic_id not in tactics:
            allowed = ", ".join(f"{t} {TACTIC_NAMES[t]}" for t in tactics)
            raise ValueError(f"{technique_id} does not belong to {tactic_id}; it belongs to: {allowed}")
        return TACTIC_NAMES[tactic_id], technique_id, name

    name = (technique_name or "").strip()
    if not name:
        raise ValueError(f"{technique_id} is not in the built-in list; provide mitre_technique_name")
    return TACTIC_NAMES[tactic_id], technique_id, name[:255]
