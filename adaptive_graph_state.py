
from typing import TypedDict

from adaptive_investigation import (
    InvestigationPlan,
    InvestigationProgress,
    StopReason,
)

from investigation_evaluation import RetrievalObservation
from safe_evidence import QualifiedEvidenceBatch


class AdaptiveGraphState(TypedDict, total=False):

    investigation_id: str
    incident_family: str
    execution_scope: dict

    plan: dict
    progress: dict

    selected_decision: dict | None
    selected_binding: dict | None

    decisions: list[dict]
    observations: list[dict]
    qualified_evidence_batches: list[dict]

    stop_reason: str | None

    requires_human_review: bool
    conclusion_established: bool
    action_executed: bool


def validate_adaptive_checkpoint(
    state: AdaptiveGraphState,
    *,
    investigation_id: str,
) -> None:

    if state.get("investigation_id") != investigation_id:
        raise PermissionError("Investigation identity mismatch")

    if (
        state.get("action_executed") is not False
        or state.get("conclusion_established") is not False
        or state.get("requires_human_review") is not True
    ):
        raise PermissionError("Invalid investigation safety state")

    plan = InvestigationPlan.model_validate(state["plan"])

    progress = InvestigationProgress.model_validate(
        state["progress"]
    )

    if (
        progress.retrieval_count > plan.budget.max_retrievals
        or progress.record_count > plan.budget.max_records
        or progress.planner_decisions >
            plan.budget.max_planner_decisions
    ):
        raise ValueError("Checkpoint budget exceeded")

    observations = [
        RetrievalObservation.model_validate(item)
        for item in state["observations"]
    ]

    evidence_ids = set()

    for raw_batch in state["qualified_evidence_batches"]:

        batch = QualifiedEvidenceBatch.model_validate(
            raw_batch
        )

        if batch.case_id != investigation_id:
            raise ValueError("Checkpoint evidence identity mismatch")

        for record in batch.records:

            if record.evidence_id in evidence_ids:
                raise ValueError("Duplicate checkpoint evidence")

            evidence_ids.add(record.evidence_id)

    observed_ids = [
        identifier
        for observation in observations
        for identifier in observation.evidence_ids
    ]

    if (
        len(observed_ids) != len(set(observed_ids))
        or set(observed_ids) != evidence_ids
        or len(evidence_ids) != progress.record_count
    ):
        raise ValueError("Checkpoint evidence reconciliation failed")

    if len(observations) > progress.retrieval_count:
        raise ValueError("Invalid observation history")

    decisions = state["decisions"]

    if (
        len(decisions) > progress.planner_decisions
        or len(decisions) < progress.retrieval_count
    ):
        raise ValueError("Invalid decision history")

    stop_reason = state.get("stop_reason")

    if stop_reason is not None:
        StopReason(stop_reason)


def initialize_adaptive_state(
    *,
    investigation_id,
    incident_family,
    plan,
) -> AdaptiveGraphState:

    state = {
        "investigation_id": investigation_id,
        "incident_family": incident_family.value,
        "plan": plan.model_dump(mode="json"),
        "progress": InvestigationProgress().model_dump(
            mode="json"
        ),
        "selected_decision": None,
        "selected_binding": None,
        "decisions": [],
        "observations": [],
        "qualified_evidence_batches": [],
        "stop_reason": None,
        "requires_human_review": True,
        "conclusion_established": False,
        "action_executed": False,
    }

    validate_adaptive_checkpoint(
        state,
        investigation_id=investigation_id,
    )

    return state
