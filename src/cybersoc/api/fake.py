"""The fake mode: invented alerts and model answers. The graph, executor and sandbox are real."""

import time
from datetime import UTC, datetime, timedelta

from cybersoc.agents.fakes import FakeInvestigator
from cybersoc.agents.interfaces import InvestigationOutput
from cybersoc.agents.llm import LLMError, LLMResult, T
from cybersoc.agents.state import Finding, ResponseAnswer
from cybersoc.agents.triage import TriageAnswer
from cybersoc.data.schemas.evaluation import AlertInput, InitialEvidence, InvestigationInput
from cybersoc.data.schemas.normalized import NormalizedRef

DETECTED = datetime(2026, 12, 20, 9, tzinfo=UTC)


def _alert(title, category, host, observation) -> InvestigationInput:
    return InvestigationInput(
        alert=AlertInput(
            title=title,
            category=category,
            initial_severity="high",
            host=host,
            source="Wazuh agent",
            detected_at=DETECTED,
            observation=observation,
        ),
        assessment_at=DETECTED + timedelta(minutes=30),
        initial_evidence=[
            InitialEvidence(
                source="Fake evidence",
                observed_at=DETECTED,
                available_at=DETECTED + timedelta(minutes=5),
                observation=observation,
            )
        ],
    )


FAKE_ALERTS = {
    "DEMO-001": _alert(
        "Repeated connections from an outside address",
        "network_anomaly",
        "app-01.astervale.example",
        "The outside address 192.0.2.98 keeps trying a monitored port.",
    ),
    "DEMO-002": _alert(
        "Finance account added to an administrator group",
        "authentication_anomaly",
        "dc-01.astervale.example",
        "The account nadia.benali received rights that nobody approved.",
    ),
    "DEMO-003": _alert(
        "Proposal for a host that does not exist",
        "endpoint_security",
        "ws-03.astervale.example",
        "The host ws-99.astervale.example is not in the inventory, so the executor refuses it.",
    ),
    "DEMO-004": _alert(
        "Case where the model fails",
        "endpoint_security",
        "ws-01.astervale.example",
        "The fake model gives no answer, so the case fails.",
    ),
}
ACTIONS = {  # no action for DEMO-004: its model call fails
    "DEMO-001": ("block_ip", "192.0.2.98"),
    "DEMO-002": ("disable_user", "nadia.benali"),
    "DEMO-003": ("isolate_host", "ws-99.astervale.example"),
}


class FakeModel:
    """Answers after `delay` seconds, so that a case is seen running."""

    def __init__(self, delay: float) -> None:
        self.delay = delay

    def complete(self, system: str, user: str, schema: type[T]) -> LLMResult[T]:
        time.sleep(self.delay)
        [alert_id] = [name for name, item in FAKE_ALERTS.items() if item.alert.title in user]
        if schema is TriageAnswer:
            answer = TriageAnswer(
                suspicious=True,
                technique="none",
                priority="high",
                reasoning="Fake triage, no model was called.",
            )
        elif alert_id not in ACTIONS:
            raise LLMError("api", "the fake model fails on purpose")
        else:
            action, target = ACTIONS[alert_id]
            answer = ResponseAnswer(
                classification="true_positive",
                severity="high",
                confidence="medium",
                action=action,
                target=target,
                explanation="Fake verdict, no model was called.",
                limitations=("Invented case for the API and the dashboard.",),
            )
        return LLMResult(answer, model="fake", prompt_tokens=0, completion_tokens=0, latency_ms=0)


def fake_investigator() -> FakeInvestigator:
    ref = NormalizedRef(
        dataset="internal", dataset_version="fake", record_id="revision:" + "0" * 64
    )
    finding = Finding(
        id="F1",
        source="rag",
        status="found",
        summary="Fake finding, no search was made.",
        refs=(ref,),
    )
    return FakeInvestigator(InvestigationOutput((finding,), ()))
