"""Read the fixed investigation query format, so retrieval can seed from similar past cases.

The format has one line per field (Alert, Category, Initial severity, Host, Detector, Observation),
then "Evidence:" and one "- source: observation" line per item. Any other text gives None, and
retrieval then uses the general seeds only.

Alert text can hold words that an attacker wrote. So the first value of a field wins, and no field
is read after "Evidence:". This cannot protect a caller that puts line breaks inside the alert
title: the caller must remove them.
"""

from dataclasses import dataclass

FIELDS = ("Alert", "Category", "Initial severity", "Host", "Detector", "Observation")


@dataclass(frozen=True)
class InvestigationQuery:
    alert: str
    category: str
    host: str
    detector: str
    observation: str
    evidence: tuple[str, ...]


def parse_investigation(text: str) -> InvestigationQuery | None:
    values: dict[str, str] = {}
    evidence: list[str] = []
    in_evidence = False
    for line in text.splitlines():
        if line.strip() == "Evidence:":
            in_evidence = True
        elif in_evidence and line.startswith("- "):
            evidence.append(line[2:].strip())
        elif not in_evidence:
            name, separator, value = line.partition(": ")
            if separator and name in FIELDS:
                values.setdefault(name, value.strip())
    if not values.get("Alert") or not values.get("Category"):
        return None
    return InvestigationQuery(
        alert=values["Alert"],
        category=values["Category"],
        host=values.get("Host", ""),
        detector=values.get("Detector", ""),
        observation=values.get("Observation", ""),
        evidence=tuple(evidence),
    )
