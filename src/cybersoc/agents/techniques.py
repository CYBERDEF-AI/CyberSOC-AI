"""The ATT&CK techniques that Triage may choose from: "ID Name", names as in our external corpus.

All 22 are active techniques in external-knowledge-normalized-2026.12
(data/processed/external/.../records/mitre_attack/technique.jsonl); a test checks each one.
"""

TECHNIQUES = (
    "T1110 Brute Force",
    "T1078 Valid Accounts",
    "T1098 Account Manipulation",
    "T1136 Create Account",
    "T1566 Phishing",
    "T1204 User Execution",
    "T1059 Command and Scripting Interpreter",
    "T1190 Exploit Public-Facing Application",
    "T1133 External Remote Services",
    "T1021 Remote Services",
    "T1046 Network Service Discovery",
    "T1071 Application Layer Protocol",
    "T1048 Exfiltration Over Alternative Protocol",
    "T1489 Service Stop",
    "T1486 Data Encrypted for Impact",
    "T1070 Indicator Removal",
    "T1053 Scheduled Task/Job",
    "T1543 Create or Modify System Process",
    "T1505 Server Software Component",
    "T1219 Remote Access Tools",
    "T1565 Data Manipulation",
    "T1499 Endpoint Denial of Service",
)
NO_TECHNIQUE = "none"


def technique_id(entry: str) -> str | None:
    """The id of a menu entry, or None for "none"."""
    if entry == NO_TECHNIQUE:
        return None
    if entry not in TECHNIQUES:
        raise ValueError(f"{entry!r} is not in the technique menu")
    return entry.split(" ", 1)[0]
