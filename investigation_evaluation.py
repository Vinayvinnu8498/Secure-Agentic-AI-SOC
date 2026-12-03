
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field

from adaptive_investigation import (
    EvidenceCapability,
    InvestigationObjective,
    InvestigationPlan,
    InvestigationProgress,
    RetrievalDecision,
    OBJECTIVE_CAPABILITIES,
    authorize_retrieval,
)

from safe_evidence import QualifiedEvidenceBatch


class EvidenceOutcome(str, Enum):
    OBSERVED = "observed"
    EMPTY = "empty"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"


class RetrievalObservation(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
    )

    objective: InvestigationObjective
    capability: EvidenceCapability
    outcome: EvidenceOutcome

    record_count: int = Field(
        ge=0, le=100, strict=True
    )

    evidence_ids: tuple[str, ...] = ()

    truncated: bool = False


class ObjectiveAssessment(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
    )

    objective: InvestigationObjective

    observed_capabilities: tuple[EvidenceCapability, ...]
    unresolved_capabilities: tuple[EvidenceCapability, ...]
    unavailable_capabilities: tuple[EvidenceCapability, ...]

    conclusion_established: bool = False


def evaluate_retrieval(
    decision: RetrievalDecision,
    result: dict,
    *,
    case_id: str,
) -> RetrievalObservation:

    if (
        not isinstance(result, dict)
        or result.get("action_executed") is not False
        or type(result.get("truncated")) is not bool
        or type(result.get("record_count")) is not int
    ):
        raise ValueError("Invalid retrieval result")

    count = result["record_count"]
    truncated = result["truncated"]

    if not 0 <= count <= decision.record_limit:
        raise ValueError("Retrieval record budget exceeded")

    raw_batch = result.get("qualified_evidence")

    if raw_batch is None:
        if count != 0:
            raise ValueError("Missing evidence batch")

        evidence_ids = ()

    else:
        batch = QualifiedEvidenceBatch.model_validate(raw_batch)

        if batch.case_id != case_id:
            raise ValueError("Evidence case mismatch")

        if len(batch.records) != count:
            raise ValueError("Evidence count mismatch")

        evidence_ids = tuple(
            record.evidence_id
            for record in batch.records
        )

        if len(set(evidence_ids)) != count:
            raise ValueError("Duplicate evidence identifiers")

    if truncated:
        outcome = EvidenceOutcome.PARTIAL
    elif count == 0:
        outcome = EvidenceOutcome.EMPTY
    else:
        outcome = EvidenceOutcome.OBSERVED

    return RetrievalObservation(
        objective=decision.objective,
        capability=decision.capability,
        outcome=outcome,
        record_count=count,
        evidence_ids=evidence_ids,
        truncated=truncated,
    )


def advance_progress(
    plan: InvestigationPlan,
    progress: InvestigationProgress,
    decision: RetrievalDecision,
    observation: RetrievalObservation,
) -> InvestigationProgress:

    authorize_retrieval(plan, progress, decision)

    if (
        observation.objective != decision.objective
        or observation.capability != decision.capability
        or observation.record_count > decision.record_limit
    ):
        raise ValueError("Observation decision mismatch")

    if len(set(observation.evidence_ids)) != observation.record_count:
        raise ValueError("Observation evidence mismatch")

    updated = InvestigationProgress(
        attempted_capabilities=(
            progress.attempted_capabilities
            | {decision.capability}
        ),
        retrieval_count=progress.retrieval_count + 1,
        record_count=(
            progress.record_count
            + observation.record_count
        ),
        planner_decisions=progress.planner_decisions + 1,
    )

    if updated.record_count > plan.budget.max_records:
        raise PermissionError("Investigation budget exceeded")

    return updated


def assess_objectives(
    plan: InvestigationPlan,
    observations: tuple[RetrievalObservation, ...],
) -> tuple[ObjectiveAssessment, ...]:

    assessments = []

    observed = {
        item.capability
        for item in observations
        if item.outcome in {
            EvidenceOutcome.OBSERVED,
            EvidenceOutcome.PARTIAL,
        }
        and item.record_count > 0
    }

    complete_retrievals = {
        item.capability
        for item in observations
        if item.outcome == EvidenceOutcome.OBSERVED
        and not item.truncated
    }

    for objective in plan.objectives:

        relevant = OBJECTIVE_CAPABILITIES[objective]

        available = relevant & plan.authorized_capabilities

        unavailable = relevant - plan.authorized_capabilities

        assessments.append(
            ObjectiveAssessment(
                objective=objective,
                observed_capabilities=tuple(
                    sorted(observed & available, key=lambda x: x.value)
                ),
                unresolved_capabilities=tuple(
                    sorted(
                        available - complete_retrievals,
                        key=lambda x: x.value,
                    )
                ),
                unavailable_capabilities=tuple(
                    sorted(unavailable, key=lambda x: x.value)
                ),
                conclusion_established=False,
            )
        )

    return tuple(assessments)
