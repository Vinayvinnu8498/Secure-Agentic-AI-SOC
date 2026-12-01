
import asyncio
from uuid import uuid4

import secure_mcp_node
import soc_graph as graph_module

from review_service import ReviewerContext
from soc_graph import soc_graph


def test_mcp_investigation_reaches_human_review(
    monkeypatch,
):
    execution_order = []

    # Simulate server-side credential issuance.
    def fake_issue_token(actor):
        execution_order.append("credential_issued")

        assert actor.user_id == "analyst-166"
        return "private-test-mcp-token"

    # Simulate an authenticated MCP lookup.
    async def fake_mcp_lookup(
        alert_id,
        *,
        mcp_token,
    ):
        execution_order.append("mcp_lookup")

        assert mcp_token == "private-test-mcp-token"
        assert alert_id == "SOC-001"

        return {
            "tool": "lookup_simulated_alert",
            "status": "success",
            "data": {
                "alert_id": "SOC-001",
                "source": "identity-sim",
                "severity": "high",
                "summary": "Synthetic failed login activity",
            },
            "action_executed": False,
        }

    # Simulate AI analysis without calling Ollama.
    def fake_ai_analysis(alert):
        execution_order.append("ai_investigation")

        return (
            "The alert reports suspicious authentication activity.\n"
            "No supported MITRE mapping\n"
            "Human review is required."
        )

    monkeypatch.setattr(
        secure_mcp_node,
        "issue_internal_mcp_token",
        fake_issue_token,
    )

    monkeypatch.setattr(
        secure_mcp_node,
        "lookup_alert_via_mcp",
        fake_mcp_lookup,
    )

    monkeypatch.setattr(
        graph_module,
        "analyze_alert_with_ollama",
        fake_ai_analysis,
    )

    actor = ReviewerContext(
        user_id="analyst-166",
        role="security_analyst",
    )

    alert = {
        "alert_id": "SOC-001",
        "source": "identity-sim",
        "severity": "high",
        "description": (
            "Multiple failed authentication attempts "
            "detected in a simulated environment."
        ),
    }

    thread_id = str(uuid4())

    config = {
        "configurable": {
            "thread_id": thread_id
        }
    }

    # The MCP branch requires async execution.
    result = asyncio.run(
        soc_graph.ainvoke(
            {
                "alert": alert,
                "request_tool_lookup": True,
                "use_mcp_lookup": True,
            },
            config=config,
            context={
                "actor": actor,
                "thread_id": thread_id,
            },
        )
    )

    # Verify actual graph execution order.
    assert execution_order == [
        "credential_issued",
        "mcp_lookup",
        "ai_investigation",
    ]

    # The investigation must pause for review.
    assert "__interrupt__" in result

    snapshot = soc_graph.get_state(config)

    assert snapshot.next == ("review_pending",)

    state = snapshot.values

    # Verify synthetic MCP evidence.
    assert state["tool_lookup"]["status"] == "success"
    assert (
        state["tool_lookup"]["data"]["alert_id"]
        == "SOC-001"
    )

    # Verify guardrails remain active.
    assert state["analysis_status"] == "unverified"
    assert state["guardrail_blocked"] is False
    assert state["requires_human_review"] is True
    assert state["action_executed"] is False

    # Verify credentials are not checkpointed.
    assert "private-test-mcp-token" not in str(state)
    assert "private-test-mcp-token" not in str(result)
