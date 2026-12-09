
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
    reasoning_policy: str
    temporal_policy_version: str
    focus_family: str

    plan: dict
    progress: dict

    selected_decision: dict | None
    selected_decision_trace: dict | None
    selected_binding: dict | None

    decisions: list[dict]
    observations: list[dict]
    qualified_evidence_batches: list[dict]
    correlation: dict
    verification_plan: list[dict]
    progress_authority: bool
    synthesis_report: dict
    synthesis_failure: str
    synthesis_review: dict | None
    synthesis_seal: dict

    stop_reason: str | None

    requires_human_review: bool
    conclusion_established: bool
    action_executed: bool



def validate_decision_trace(trace, capability):

    from investigation_priority import (
        PRIORITY_POLICY_VERSION,
        SIGNAL_PRIORITIES,
        CORRELATION_PRIORITIES,
    )

    expected_fields = {
        "decision_source",
        "priority_score",
        "supporting_signals",
        "candidate_count",
        "highest_priority_candidate_count",
        "policy_version",
    }

    if (
        not isinstance(trace, dict)
        or set(trace) != expected_fields
    ):
        raise ValueError("Invalid decision trace structure")

    version = trace["policy_version"]
    if version == "4.0-verification-driven":
        from investigation_discrimination import validate_trace

        validate_trace(trace, capability)
        return
    if version == "3.0-evidence-guided":
        from investigation_reasoning_evidence import validate_reasoning_trace

        validate_reasoning_trace(trace, capability)
        return
    from investigation_selective import TRACE_SOURCES, TRACE_VERSION
    if version == TRACE_VERSION:
        count = trace["candidate_count"]
        eligible = trace["highest_priority_candidate_count"]
        source = trace["decision_source"]
        if (
            type(source) is not str or source not in TRACE_SOURCES
            or type(count) is not int or type(eligible) is not int or not 1 <= eligible <= count <= 42
            or type(trace["priority_score"]) is not int or trace["priority_score"] != 0
            or trace["supporting_signals"] != []
            or (source != "domain_priority" and eligible < 2)
        ):
            raise ValueError("Invalid selective retrieval trace")
        return

    if version not in ("1.0", PRIORITY_POLICY_VERSION):
        raise ValueError("Unsupported priority policy version")

    weights_by_signal = dict(SIGNAL_PRIORITIES)

    if version == "1.1":
        weights_by_signal.update(CORRELATION_PRIORITIES)

    score = trace["priority_score"]
    count = trace["candidate_count"]
    highest_count = trace["highest_priority_candidate_count"]

    if (
        type(score) is not int
        or score < 0
        or type(count) is not int
        or not 1 <= count <= 42
        or type(highest_count) is not int
        or not 1 <= highest_count <= count
    ):
        raise ValueError("Invalid decision trace metrics")

    signals = trace["supporting_signals"]

    if (
        not isinstance(signals, list)
        or any(type(signal) is not str for signal in signals)
        or signals != sorted(set(signals))
    ):
        raise ValueError("Invalid supporting signals")

    weights = []

    for signal in signals:

        weight = weights_by_signal.get(
            signal, {}
        ).get(capability, 0)

        if weight <= 0:
            raise ValueError("Unsupported decision signal")

        weights.append(weight)

    if sum(weights) != score:
        raise ValueError("Decision priority score mismatch")

    if count == 1:
        expected_source = "ollama_single_option"

    elif score > 0 and highest_count == 1:
        expected_source = "deterministic_priority"

    else:
        expected_source = "ollama_tiebreak"

        if highest_count < 2:
            raise ValueError("Invalid tiebreak candidate count")

        if score == 0 and highest_count != count:
            raise ValueError("Invalid zero-priority candidate count")

    deterministic_sources = {
        "ollama_single_option": "deterministic_single_option",
        "ollama_tiebreak": "deterministic_tiebreak",
        "deterministic_priority": "deterministic_priority",
    }
    if trace["decision_source"] not in (expected_source, deterministic_sources[expected_source]):
        raise ValueError("Decision source mismatch")


def validate_adaptive_checkpoint(
    state: AdaptiveGraphState,
    *,
    investigation_id: str,
    unpublished_review: bool = False,
) -> None:

    if state.get("investigation_id") != investigation_id:
        raise PermissionError("Investigation identity mismatch")
    if state.get("reasoning_policy") not in (None, "selective", "evidence_guided", "verification_driven"):
        raise ValueError("Unknown investigation reasoning policy")
    if (state.get("temporal_policy_version") not in (None, "1.1")
            or ("temporal_policy_version" in state
                and state.get("reasoning_policy") not in ("evidence_guided", "verification_driven"))):
        raise ValueError("Unknown or unscoped temporal reasoning policy")
    if "focus_family" in state:
        from investigation_capabilities import IncidentFamily
        if state.get("reasoning_policy") != "selective":
            raise ValueError("Unscoped investigation focus")
        IncidentFamily(state["focus_family"])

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


    # Historical checkpoints created before trace support may
    # lack trace fields. Validate all traces that are present.

    for item in decisions:

        if "decision_trace" in item:
            validate_decision_trace(
                item["decision_trace"],
                item["capability"],
            )
            if (item["decision_trace"]["policy_version"] == "3.0-evidence-guided"
                    and state.get("reasoning_policy") != "evidence_guided"):
                raise ValueError("Evidence-guided decision outside its policy")
            if ((item["decision_trace"]["policy_version"] == "4.0-verification-driven")
                    != (state.get("reasoning_policy") == "verification_driven")):
                raise ValueError("Verification-driven decision outside its policy")

    pending = state.get("selected_decision")
    pending_trace = state.get("selected_decision_trace")

    if pending_trace is not None:

        if pending is None:
            raise ValueError("Orphaned pending decision trace")
        validate_decision_trace(
            pending_trace,
            pending["capability"],
        )
        if (pending_trace["policy_version"] == "3.0-evidence-guided"
                and state.get("reasoning_policy") != "evidence_guided"):
            raise ValueError("Evidence-guided decision outside its policy")
        if ((pending_trace["policy_version"] == "4.0-verification-driven")
                != (state.get("reasoning_policy") == "verification_driven")):
            raise ValueError("Verification-driven decision outside its policy")

    # Recompute derived findings from admitted evidence.
    # Persisted correlation must not introduce unsupported
    # evidence relationships or altered conclusions.

    if "correlation" in state:

        from investigation_correlation import (
            correlate_identity_and_alerts,
        )

        expected_correlation = (
            correlate_identity_and_alerts(
                state["qualified_evidence_batches"],
                investigation_id=investigation_id,
            )
        )

        if state["correlation"] != expected_correlation:
            raise ValueError(
                "Checkpoint correlation reconciliation failed"
            )

    if pending_trace is not None and pending_trace["policy_version"] == "3.0-evidence-guided":
        from investigation_reasoning_evidence import observations_from_evidence, validate_question_basis

        observations = observations_from_evidence(state["qualified_evidence_batches"],
            investigation_id=investigation_id, correlation=state["correlation"])
        validate_question_basis(state["incident_family"], observations, pending_trace, pending["capability"])

    stop_reason = state.get("stop_reason")

    if stop_reason is not None:
        StopReason(stop_reason)

    # Every verification-driven decision and planner stop is recomputed from
    # the evidence that had been admitted before it was made.
    from investigation_discrimination import validate_verification_plan

    validate_verification_plan(state, investigation_id=investigation_id)

    if any(k in state for k in ("synthesis_report", "synthesis_review", "synthesis_failure", "synthesis_seal")):
        from investigation_synthesis import validate_report_review
        validate_report_review(state, investigation_id=investigation_id, unpublished_review=unpublished_review)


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
