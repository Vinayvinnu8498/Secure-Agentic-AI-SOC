
from typing import TypedDict, Literal

from langgraph.graph import StateGraph, START, END

from secure_microsoft_node import (
    MicrosoftAcquisitionContext,
    secure_microsoft_acquisition_node,
)


class MicrosoftAcquisitionState(TypedDict, total=False):
    qualified_evidence: dict | None
    acquisition_status: Literal[
        "retrieved",
        "partial",
        "empty",
        "rejected",
    ]
    acquisition_record_count: int
    acquisition_truncated: bool
    action_executed: bool
    requires_human_review: bool


def finalize_acquisition(state: MicrosoftAcquisitionState):
    return {
        "requires_human_review": True,
        "action_executed": False,
    }


def build_microsoft_acquisition_graph(*, checkpointer):
    if checkpointer is None:
        raise ValueError("Persistent checkpointer required")

    builder = StateGraph(
        MicrosoftAcquisitionState,
        context_schema=MicrosoftAcquisitionContext,
    )

    builder.add_node(
        "authorized_acquisition",
        secure_microsoft_acquisition_node,
    )

    builder.add_node(
        "finalize_acquisition",
        finalize_acquisition,
    )

    builder.add_edge(START, "authorized_acquisition")
    builder.add_edge(
        "authorized_acquisition",
        "finalize_acquisition",
    )
    builder.add_edge("finalize_acquisition", END)

    return builder.compile(checkpointer=checkpointer)


async def run_authorized_acquisition(
    graph,
    *,
    actor,
    thread_id,
    capability,
    start,
    end,
    limit=50,
):
    from datetime import datetime
    from uuid import UUID

    from review_service import ReviewerContext
    from persistent_state import PersistentInvestigationOwners
    from microsoft_connector_config import MicrosoftConnectorConfig
    from microsoft_runtime import build_microsoft_gateway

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
        raise PermissionError("Invalid investigation identifier") from None

    owners = PersistentInvestigationOwners()

    if owners.get(thread_id) != actor.user_id:
        raise PermissionError("Investigation ownership denied")

    config = MicrosoftConnectorConfig.from_environment()

    if config is None or capability not in config.capabilities:
        raise PermissionError("Microsoft capability unavailable")

    if (
        not isinstance(start, datetime)
        or not isinstance(end, datetime)
        or start.utcoffset() is None
        or end.utcoffset() is None
        or start >= end
        or (end - start).total_seconds() > 86400
        or type(limit) is not int
        or not 1 <= limit <= 100
    ):
        raise ValueError("Invalid acquisition query")

    # Validate runtime configuration before checkpoint creation.
    # The MCP gateway still enforces the evidence grant on retrieval.
    build_microsoft_gateway(actor, thread_id)

    graph_config = {
        "configurable": {
            "thread_id": thread_id,
            "checkpoint_ns": "",
        }
    }

    context = {
        "actor": actor,
        "thread_id": thread_id,
        "capability": capability,
        "start": start,
        "end": end,
        "limit": limit,
    }

    return await graph.ainvoke(
        {},
        config=graph_config,
        context=context,
    )
