"""The alerts that a user may start. Only input files are read here, never an answer file.

The AVE alerts are left out on purpose: they are kept for scoring the verdicts.
"""

import json
from collections.abc import Mapping
from pathlib import Path

from cybersoc.benchmark.representative_inputs import INPUTS_FILE, PRIVATE_CASE_MARKER, Inputs
from cybersoc.data.evaluation import PRIVATE_MARKERS
from cybersoc.data.schemas.evaluation import InvestigationInput

REPRESENTATIVE = Path("data/evaluation/representative/aster-vale-enterprise-1.1.0") / INPUTS_FILE
INVENTED = Path("scripts/agents/cases/brute-force.json")

Alerts = Mapping[str, InvestigationInput]


def load_alerts(root: Path) -> Alerts:
    """The 12 AVX alerts and one invented alert, by ID."""
    rows = Inputs.model_validate_json((root / REPRESENTATIVE).read_bytes()).cases
    alerts = {r.case_id: r.payload for r in rows if isinstance(r.payload, InvestigationInput)}
    # The file also holds invented findings. A real run must not use them.
    invented = json.loads((root / INVENTED).read_bytes())["input"]
    alerts[INVENTED.stem] = InvestigationInput.model_validate_json(json.dumps(invented))
    for alert_id, alert in alerts.items():
        text = alert.model_dump_json()
        if PRIVATE_MARKERS.search(text) or PRIVATE_CASE_MARKER.search(text):
            raise ValueError(f"evaluation metadata in alert {alert_id}")
    return alerts
