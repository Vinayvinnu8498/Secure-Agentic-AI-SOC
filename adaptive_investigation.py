
from enum import Enum

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    model_validator,
)


class EvidenceCapability(str, Enum):
    IDENTITY_SIGNINS = "identity_signins"
    ENDPOINT_ALERTS = "endpoint_alerts"
    ENDPOINT_PROCESSES = "endpoint_processes"
    FILE_ACTIVITY = "file_activity"
    NETWORK_ACTIVITY = "network_activity"
    PRIVILEGE_ACTIVITY = "privilege_activity"
    EMAIL_ACTIVITY = "email_activity"


class InvestigationObjective(str, Enum):
    VALIDATE_ALERT = "validate_alert"
    ESTABLISH_IDENTITY_ACTIVITY = "establish_identity_activity"
    ESTABLISH_ENDPOINT_ACTIVITY = "establish_endpoint_activity"
    DETERMINE_DATA_EXPOSURE = "determine_data_exposure"
    ESTABLISH_NETWORK_ACTIVITY = "establish_network_activity"
    ASSESS_PRIVILEGE_CHANGES = "assess_privilege_changes"
    ESTABLISH_EMAIL_ACTIVITY = "establish_email_activity"


class StopReason(str, Enum):
    SUFFICIENT_EVIDENCE = "sufficient_evidence"
    BUDGET_EXHAUSTED = "budget_exhausted"
    CAPABILITIES_EXHAUSTED = "capabilities_exhausted"
    EVIDENCE_UNAVAILABLE = "evidence_unavailable"
    POLICY_REJECTED = "policy_rejected"
    PLANNER_FAILURE = "planner_failure"
    # Verification-driven policy: open explanations remain, and no remaining
    # authorized retrieval can discriminate them.
    DISCRIMINATION_EXHAUSTED = "discrimination_exhausted"
    # Verification-driven policy (plan 1.2): every relevant authorized source
    # was tried and none returned a record. Never reported as sufficient.
    NO_EVIDENCE_FOUND = "no_evidence_found"


OBJECTIVE_CAPABILITIES = {
    InvestigationObjective.VALIDATE_ALERT: frozenset(
        EvidenceCapability
    ),
    InvestigationObjective.ESTABLISH_IDENTITY_ACTIVITY: frozenset({
        EvidenceCapability.IDENTITY_SIGNINS,
    }),
    InvestigationObjective.ESTABLISH_ENDPOINT_ACTIVITY: frozenset({
        EvidenceCapability.ENDPOINT_ALERTS,
        EvidenceCapability.ENDPOINT_PROCESSES,
    }),
    InvestigationObjective.DETERMINE_DATA_EXPOSURE: frozenset({
        EvidenceCapability.FILE_ACTIVITY,
        EvidenceCapability.NETWORK_ACTIVITY,
    }),
    InvestigationObjective.ESTABLISH_NETWORK_ACTIVITY: frozenset({
        EvidenceCapability.NETWORK_ACTIVITY,
    }),
    InvestigationObjective.ASSESS_PRIVILEGE_CHANGES: frozenset({
        EvidenceCapability.PRIVILEGE_ACTIVITY,
    }),
    InvestigationObjective.ESTABLISH_EMAIL_ACTIVITY: frozenset({
        EvidenceCapability.EMAIL_ACTIVITY,
    }),
}


class InvestigationBudget(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
    )

    max_retrievals: int = Field(
        default=4, ge=1, le=8, strict=True
    )

    max_records: int = Field(
        default=200, ge=1, le=500, strict=True
    )

    max_planner_decisions: int = Field(
        default=6, ge=1, le=12, strict=True
    )


class InvestigationPlan(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
    )

    objectives: tuple[InvestigationObjective, ...] = Field(
        min_length=1, max_length=7
    )

    authorized_capabilities: frozenset[EvidenceCapability]

    budget: InvestigationBudget = Field(
        default_factory=InvestigationBudget
    )

    @model_validator(mode="after")
    def validate_objectives(self):
        if len(set(self.objectives)) != len(self.objectives):
            raise ValueError("Duplicate investigation objectives")

        return self


class RetrievalDecision(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
    )

    objective: InvestigationObjective
    capability: EvidenceCapability

    record_limit: int = Field(
        default=50, ge=1, le=100, strict=True
    )


class InvestigationProgress(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
    )

    attempted_capabilities: frozenset[EvidenceCapability] = (
        frozenset()
    )

    retrieval_count: int = Field(
        default=0, ge=0, strict=True
    )

    record_count: int = Field(
        default=0, ge=0, strict=True
    )

    planner_decisions: int = Field(
        default=0, ge=0, strict=True
    )

    @model_validator(mode="after")
    def validate_progress(self):
        if self.retrieval_count != len(
            self.attempted_capabilities
        ):
            raise ValueError("Inconsistent retrieval history")

        if self.retrieval_count > self.planner_decisions:
            raise ValueError("Inconsistent planner history")

        return self


def eligible_capabilities(
    plan: InvestigationPlan,
    progress: InvestigationProgress,
) -> frozenset[EvidenceCapability]:

    relevant = frozenset().union(*(
        OBJECTIVE_CAPABILITIES[objective]
        for objective in plan.objectives
    ))

    return (
        plan.authorized_capabilities
        & relevant
    ) - progress.attempted_capabilities


def mandatory_stop_reason(
    plan: InvestigationPlan,
    progress: InvestigationProgress,
) -> StopReason | None:

    budget = plan.budget

    if (
        progress.retrieval_count >= budget.max_retrievals
        or progress.record_count >= budget.max_records
        or progress.planner_decisions >= budget.max_planner_decisions
    ):
        return StopReason.BUDGET_EXHAUSTED

    if not eligible_capabilities(plan, progress):
        return StopReason.CAPABILITIES_EXHAUSTED

    return None


def authorize_retrieval(
    plan: InvestigationPlan,
    progress: InvestigationProgress,
    decision: RetrievalDecision,
) -> RetrievalDecision:

    if mandatory_stop_reason(plan, progress) is not None:
        raise PermissionError("Investigation cannot continue")

    if decision.objective not in plan.objectives:
        raise PermissionError("Unapproved investigation objective")

    if decision.capability not in eligible_capabilities(
        plan, progress
    ):
        raise PermissionError("Evidence capability not authorized")

    if decision.capability not in OBJECTIVE_CAPABILITIES[
        decision.objective
    ]:
        raise PermissionError("Capability does not serve objective")

    remaining_records = (
        plan.budget.max_records - progress.record_count
    )

    if decision.record_limit > remaining_records:
        raise PermissionError("Evidence record budget exceeded")

    return decision
