"""Three invented cases, until `agents/graph.py` exists. Only the executor and sandbox are real."""

from datetime import UTC, datetime, timedelta
from threading import Lock

from cybersoc.agents.executor import Approval, ExecutionResult, Executor, ProposedAction
from cybersoc.api.models import CaseDetail, CaseSummary, Finding, Verdict
from cybersoc.data.schemas.evaluation import AlertInput, InitialEvidence, InvestigationInput

DETECTED = datetime(2026, 12, 20, 9, tzinfo=UTC)


def _case(case_id, title, category, host, observation, action, target) -> CaseDetail:
    return CaseDetail(
        case_id=case_id,
        source="fake",
        status="waiting",
        input=InvestigationInput(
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
        ),
        findings=[Finding(source="rag", summary="Fake finding, no search was made.", refs=[])],
        verdict=Verdict(
            classification="true_positive",
            severity="high",
            confidence="medium",
            explanation="Fake verdict, no model was called.",
            limitations=["Invented case for the API and the dashboard."],
        ),
        proposed_action=ProposedAction(action=action, target=target, reason="Fake proposal."),
    )


def fake_cases() -> list[CaseDetail]:
    return [
        _case(
            "DEMO-001",
            "Repeated connections from an outside address",
            "network_anomaly",
            "app-01.astervale.example",
            "One outside address keeps trying a monitored port.",
            "block_ip",
            "192.0.2.98",
        ),
        _case(
            "DEMO-002",
            "Finance account added to an administrator group",
            "authentication_anomaly",
            "dc-01.astervale.example",
            "The account received rights that nobody approved.",
            "disable_user",
            "nadia.benali",
        ),
        _case(
            "DEMO-003",
            "Proposal for a host that does not exist",
            "endpoint_security",
            "ws-03.astervale.example",
            "The proposed host is not in the inventory, so the executor refuses it.",
            "isolate_host",
            "ws-99.astervale.example",
        ),
    ]


class FakeWorkflow:
    def __init__(self, executor: Executor) -> None:
        self.executor = executor
        self.cases = {case.case_id: case for case in fake_cases()}
        self.lock = Lock()

    def list_cases(self) -> list[CaseSummary]:
        return [
            CaseSummary(
                case_id=case.case_id,
                source=case.source,
                title=case.input.alert.title,
                host=case.input.alert.host,
                detected_at=case.input.alert.detected_at,
                severity=case.input.alert.initial_severity,
                status=case.status,
            )
            for case in self.cases.values()
        ]

    def get_case(self, case_id: str) -> CaseDetail | None:
        return self.cases.get(case_id)

    def resume(self, approval: Approval) -> ExecutionResult:
        """A refused case keeps waiting, as in the real workflow."""
        with self.lock:
            case = self.cases[approval.case_id]
            result = self.executor.execute(case.case_id, case.proposed_action, approval)
            if case.status == "waiting":
                status = "waiting" if result.status == "refused" else result.status
                self.cases[case.case_id] = case.model_copy(
                    update={"status": status, "execution_result": result}
                )
            return result
