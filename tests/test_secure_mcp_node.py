
import asyncio
from typing import TypedDict, NotRequired

import pytest
from pydantic import ValidationError

from langgraph.graph import StateGraph, START, END

import secure_mcp_node
from review_service import ReviewerContext
from secure_mcp_node import (
    SecureMCPContext,
    secure_mcp_lookup_node,
)


# Renamed from TestState to avoid
# PytestCollectionWarning.
class MCPNodeState(TypedDict):
    alert: dict
    tool_lookup: NotRequired[dict]


def create_test_graph():
    builder = StateGraph(
        MCPNodeState,
        context_schema=SecureMCPContext,
    )

    builder.add_node(
        "secure_mcp_lookup",
        secure_mcp_lookup_node,
    )

    builder.add_edge(
        START,
        "secure_mcp_lookup",
    )

    builder.add_edge(
        "secure_mcp_lookup",
        END,
    )

    return builder.compile()


# ---------------------------------------------
# TEST 1: Authorized Investigator
# ---------------------------------------------

def test_authorized_mcp_node(monkeypatch):
    graph = create_test_graph()

    calls = []

    def fake_issue_token(actor):
        calls.append(("issued", actor.user_id))
        return "unit-test-credential"

    async def fake_lookup(alert_id, *, mcp_token):
        calls.append(("lookup", alert_id, mcp_token))

        return {
            "tool": "lookup_simulated_alert",
            "status": "success",
            "data": {"alert_id": alert_id},
            "action_executed": False,
        }

    monkeypatch.setattr(
        secure_mcp_node,
        "issue_internal_mcp_token",
        fake_issue_token,
    )

    monkeypatch.setattr(
        secure_mcp_node,
        "lookup_alert_via_mcp",
        fake_lookup,
    )

    actor = ReviewerContext(
        user_id="analyst-163",
        role="security_analyst",
    )

    result = asyncio.run(
        graph.ainvoke(
            {"alert": {"alert_id": "SOC-001"}},
            context={"actor": actor},
        )
    )

    assert result["tool_lookup"]["status"] == "success"
    assert result["tool_lookup"]["data"]["alert_id"] == "SOC-001"

    assert calls == [
        ("issued", "analyst-163"),
        ("lookup", "SOC-001", "unit-test-credential"),
    ]

    # Credentials must not enter graph state.
    assert "unit-test-credential" not in str(result)
    assert "mcp_token" not in result


# ---------------------------------------------
# TEST 2: Unauthorized SOC Viewer
# ---------------------------------------------

def test_unauthorized_viewer_blocked():
    graph = create_test_graph()

    viewer = ReviewerContext(
        user_id="viewer-163",
        role="soc_viewer",
    )

    with pytest.raises(PermissionError):
        asyncio.run(
            graph.ainvoke(
                {"alert": {"alert_id": "SOC-001"}},
                context={"actor": viewer},
            )
        )


# ---------------------------------------------
# TEST 3: Missing Identity
# ---------------------------------------------

def test_missing_identity_blocked():
    graph = create_test_graph()

    with pytest.raises(PermissionError):
        asyncio.run(
            graph.ainvoke(
                {"alert": {"alert_id": "SOC-001"}},
                context={},
            )
        )


# ---------------------------------------------
# TEST 4: Spoofed Identity
# ---------------------------------------------

def test_spoofed_identity_blocked():
    graph = create_test_graph()

    fake_actor = {
        "user_id": "admin-163",
        "role": "incident_manager",
    }

    with pytest.raises(PermissionError):
        asyncio.run(
            graph.ainvoke(
                {"alert": {"alert_id": "SOC-001"}},
                context={"actor": fake_actor},
            )
        )


# ---------------------------------------------
# TEST 5: Invalid Alert ID
# ---------------------------------------------

def test_invalid_alert_id_rejected():
    graph = create_test_graph()

    actor = ReviewerContext(
        user_id="analyst-163",
        role="security_analyst",
    )

    with pytest.raises(ValidationError):
        asyncio.run(
            graph.ainvoke(
                {
                    "alert": {
                        "alert_id": "SOC-001; whoami"
                    }
                },
                context={"actor": actor},
            )
        )


# ---------------------------------------------
# TEST 6: Credential Generation Failure
# ---------------------------------------------

def test_credential_failure_stops_lookup(monkeypatch):
    graph = create_test_graph()

    def reject_credential(actor):
        raise RuntimeError(
            "MCP signing secret unavailable"
        )

    async def forbidden_lookup(*args, **kwargs):
        raise AssertionError(
            "Lookup must not execute"
        )

    monkeypatch.setattr(
        secure_mcp_node,
        "issue_internal_mcp_token",
        reject_credential,
    )

    monkeypatch.setattr(
        secure_mcp_node,
        "lookup_alert_via_mcp",
        forbidden_lookup,
    )

    actor = ReviewerContext(
        user_id="analyst-163",
        role="security_analyst",
    )

    with pytest.raises(RuntimeError):
        asyncio.run(
            graph.ainvoke(
                {"alert": {"alert_id": "SOC-001"}},
                context={"actor": actor},
            )
        )
