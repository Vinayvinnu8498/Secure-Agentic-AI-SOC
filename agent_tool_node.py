
from typing import TypedDict, NotRequired

from langgraph.runtime import Runtime

from review_service import ReviewerContext
from tool_gateway import execute_agent_tool


class ToolContext(TypedDict):
    actor: ReviewerContext
    thread_id: NotRequired[str]


def secure_alert_lookup_node(
    state: dict,
    runtime: Runtime[ToolContext]
) -> dict:

    # Require trusted runtime context.
    context = runtime.context

    if not isinstance(context, dict):
        raise PermissionError(
            "Authenticated tool context required"
        )

    actor = context.get("actor")

    if not isinstance(actor, ReviewerContext):
        raise PermissionError(
            "Authenticated actor required"
        )

    # Obtain the workflow thread ID.
    thread_id = context.get("thread_id")

    if thread_id is not None and (
        not isinstance(thread_id, str)
        or not thread_id.strip()
    ):
        raise ValueError(
            "Invalid workflow thread ID"
        )

    # Validate investigation state.
    alert = state.get("alert")

    if not isinstance(alert, dict):
        raise ValueError(
            "Valid investigation alert required"
        )

    # The tool name is fixed in application code.
    result = execute_agent_tool(
        tool_name="lookup_simulated_alert",
        arguments={
            "alert_id": alert.get("alert_id")
        },
        actor=actor,
        thread_id=thread_id
    )

    return {
        "tool_lookup": result
    }
