
import pytest

from typing import TypedDict, NotRequired

from langgraph.graph import StateGraph, START, END
from pydantic import ValidationError

from agent_tool_node import (
    secure_alert_lookup_node,
    ToolContext
)
from review_service import ReviewerContext


class ToolState(TypedDict):
    alert: dict
    tool_lookup: NotRequired[dict]


# Build a small test graph without changing
# our main SOC investigation workflow.
def create_test_graph():
    builder = StateGraph(
        ToolState,
        context_schema=ToolContext
    )

    builder.add_node(
        "secure_lookup",
        secure_alert_lookup_node
    )

    builder.add_edge(START, "secure_lookup")
    builder.add_edge("secure_lookup", END)

    return builder.compile()


# TEST 1: Authorized analyst can use the tool.
def test_authorized_agent_tool_execution():
    graph = create_test_graph()

    analyst = ReviewerContext(
        user_id="analyst-001",
        role="security_analyst"
    )

    result = graph.invoke(
        {"alert": {"alert_id": "SOC-001"}},
        context={"actor": analyst}
    )

    assert result["tool_lookup"]["status"] == "success"
    assert result["tool_lookup"]["data"]["alert_id"] == "SOC-001"
    assert result["tool_lookup"]["action_executed"] is False


# TEST 2: Unauthorized viewer is blocked.
def test_unauthorized_agent_tool_execution():
    graph = create_test_graph()

    viewer = ReviewerContext(
        user_id="viewer-001",
        role="soc_viewer"
    )

    with pytest.raises(PermissionError):
        graph.invoke(
            {"alert": {"alert_id": "SOC-001"}},
            context={"actor": viewer}
        )


# TEST 3: Missing actor context is blocked.
def test_missing_actor_context_blocked():
    graph = create_test_graph()

    with pytest.raises(PermissionError):
        graph.invoke(
            {"alert": {"alert_id": "SOC-001"}},
            context={}
        )


# TEST 4: Malformed tool input is rejected.
def test_malformed_tool_input_blocked():
    graph = create_test_graph()

    analyst = ReviewerContext(
        user_id="analyst-001",
        role="security_analyst"
    )

    with pytest.raises(ValidationError):
        graph.invoke(
            {
                "alert": {
                    "alert_id": "SOC-001; DROP TABLE"
                }
            },
            context={"actor": analyst}
        )
