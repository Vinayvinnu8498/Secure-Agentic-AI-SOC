
from dataclasses import dataclass

from langgraph.types import Command
from soc_graph import soc_graph, validate_current_review_report


AUTHORIZED_REVIEWER_ROLES = frozenset({
    "security_analyst",
    "incident_manager"
})


@dataclass(frozen=True)
class ReviewerContext:
    user_id: str
    role: str


def resume_review(
    thread_id: str,
    decision: str,
    reviewer: ReviewerContext,
    corrected_report: dict | None = None,
) -> dict:

    if not isinstance(reviewer, ReviewerContext):
        raise PermissionError("Reviewer context required")

    if (
        not isinstance(reviewer.user_id, str)
        or not reviewer.user_id.strip()
        or reviewer.role not in AUTHORIZED_REVIEWER_ROLES
    ):
        raise PermissionError("Reviewer is not authorized")

    if decision not in ("approve", "reject"):
        raise ValueError("Invalid review decision")

    if not isinstance(thread_id, str) or not thread_id.strip():
        raise ValueError("Valid thread ID required")

    config = {
        "configurable": {
            "thread_id": thread_id
        }
    }

    state = soc_graph.get_state(config)

    if state.next != ("review_pending",):
        raise ValueError("No pending review for this thread")

    if decision == "approve":
        validate_current_review_report(state.values or {})

    if corrected_report is not None and decision != "approve":
        raise ValueError("Corrections require explicit approval")

    resume_payload = (
        {"decision": "approve", "corrected_report": corrected_report}
        if corrected_report is not None else decision
    )
    return soc_graph.invoke(
        Command(resume=resume_payload),
        config=config
    )
