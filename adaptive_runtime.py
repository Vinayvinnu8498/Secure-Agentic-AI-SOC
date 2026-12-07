
from datetime import datetime, timezone
from threading import Lock
from uuid import UUID

from review_service import ReviewerContext
from persistent_state import PersistentInvestigationOwners

from adaptive_graph_state import (
    initialize_adaptive_state,
    validate_adaptive_checkpoint,
)

from adaptive_investigation import InvestigationBudget

from investigation_capabilities import (
    IncidentFamily,
    build_investigation_plan,
)

from microsoft_runtime import (
    resolve_authorized_planning_scope,
)


_ACTIVE_RUNS = set()
_RUN_LOCK = Lock()


def require_authorized_owner(actor, thread_id):

    if (
        not isinstance(actor, ReviewerContext)
        or actor.role not in {
            "security_analyst",
            "incident_manager",
        }
        or not isinstance(actor.user_id, str)
        or not actor.user_id.strip()
    ):
        raise PermissionError("Unauthorized investigator")

    try:
        identifier = UUID(thread_id)

        if identifier.version != 4 or str(identifier) != thread_id:
            raise ValueError("Invalid investigation identifier")

    except (ValueError, TypeError, AttributeError):
        raise PermissionError(
            "Invalid investigation identifier"
        ) from None

    owners = PersistentInvestigationOwners()

    if owners.get(thread_id) != actor.user_id:
        raise PermissionError("Investigation unavailable")


def normalize_window(start, end):

    if (
        not isinstance(start, datetime)
        or not isinstance(end, datetime)
        or start.utcoffset() is None
        or end.utcoffset() is None
        or start >= end
        or (end - start).total_seconds() > 86400
    ):
        raise ValueError("Invalid investigation window")

    return (
        start.astimezone(timezone.utc),
        end.astimezone(timezone.utc),
    )


async def start_authorized_adaptive_run(
    graph,
    *,
    actor,
    thread_id,
    incident_family,
    start,
    end,
    reasoning_policy="standard",
):

    require_authorized_owner(actor, thread_id)

    if not isinstance(incident_family, IncidentFamily):
        raise ValueError("Invalid incident family")
    if reasoning_policy not in ("standard", "selective", "evidence_guided", "verification_driven"):
        raise ValueError("Invalid reasoning policy")

    start, end = normalize_window(start, end)

    bindings = resolve_authorized_planning_scope(
        actor,
        thread_id,
        start=start,
        end=end,
    )

    # The caller and model cannot supply arbitrary budgets.
    budget = (
        InvestigationBudget(max_retrievals=8, max_records=400, max_planner_decisions=8)
        if incident_family is IncidentFamily.COMBINED
        else InvestigationBudget()
    )
    plan = build_investigation_plan(
        incident_family=incident_family,
        bindings=bindings,
        budget=budget,
    )

    config = {
        "configurable": {
            "thread_id": thread_id,
            "checkpoint_ns": "",
        }
    }

    with _RUN_LOCK:
        if thread_id in _ACTIVE_RUNS:
            raise RuntimeError("Investigation already running")

        _ACTIVE_RUNS.add(thread_id)

    try:

        existing = await graph.aget_state(config)

        if existing.values or existing.next:
            raise RuntimeError(
                "Existing investigation cannot be restarted"
            )

        initial = initialize_adaptive_state(
            investigation_id=thread_id,
            incident_family=incident_family,
            plan=plan,
        )
        if reasoning_policy != "standard":
            initial["reasoning_policy"] = reasoning_policy
        if reasoning_policy in ("evidence_guided", "verification_driven"):
            initial["temporal_policy_version"] = "1.1"
        if reasoning_policy == "verification_driven":
            initial["verification_plan"] = []

        initial["execution_scope"] = {
            "owner_id": actor.user_id,
            "start": start.isoformat(),
            "end": end.isoformat(),
        }

        context = {
            "actor": actor,
            "thread_id": thread_id,
            "start": start,
            "end": end,
        }

        result = await graph.ainvoke(
            initial,
            config=config,
            context=context,
        )

        validate_adaptive_checkpoint(
            result,
            investigation_id=thread_id,
        )

        if result.get("execution_scope") != initial["execution_scope"]:
            raise PermissionError("Investigation scope changed")

        if result.get("stop_reason") is None:
            raise RuntimeError("Incomplete investigation execution")

        # Expose metadata only through this execution boundary.
        return {
            "thread_id": thread_id,
            "incident_family": incident_family.value,
            "progress": result["progress"],
            "stop_reason": result["stop_reason"],
            "synthesis_outcome": (result.get("synthesis_report") or {}).get("synthesis_outcome", result.get("synthesis_failure")),
            "requires_human_review": True,
            "conclusion_established": False,
            "action_executed": False,
        }

    finally:
        with _RUN_LOCK:
            _ACTIVE_RUNS.discard(thread_id)
