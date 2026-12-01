
import asyncio
import json
import secrets
from uuid import uuid4

import httpx2

import audit_log
import secure_mcp_node
import soc_graph as graph_module

from mcp_server import mcp
from mcp_client_adapter import lookup_alert_via_mcp
from review_service import ReviewerContext
from soc_graph import soc_graph


def test_real_mcp_http_in_main_soc_graph(
    monkeypatch,
    tmp_path,
):
    # Configure an isolated development secret.
    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)

    # Keep audit records isolated to this test.
    log_path = tmp_path / "step167_audit.jsonl"

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        log_path,
    )

    # Use the actual MCP server over in-memory HTTP.
    app = mcp.streamable_http_app()
    transport = httpx2.ASGITransport(app=app)

    async def real_mcp_lookup(
        alert_id,
        *,
        mcp_token,
    ):
        return await lookup_alert_via_mcp(
            alert_id,
            mcp_token=mcp_token,
            transport=transport,
        )

    # Only replace the network transport.
    # JWT issuance, MCP authentication, and the
    # secure tool gateway remain real.
    monkeypatch.setattr(
        secure_mcp_node,
        "lookup_alert_via_mcp",
        real_mcp_lookup,
    )

    # Isolate MCP testing from Ollama behavior.
    def fake_ai_analysis(alert):
        return (
            "The alert reports suspicious authentication activity.\n"
            "No supported MITRE mapping\n"
            "Human review is required."
        )

    monkeypatch.setattr(
        graph_module,
        "analyze_alert_with_ollama",
        fake_ai_analysis,
    )

    actor = ReviewerContext(
        user_id="analyst-167",
        role="security_analyst",
    )

    alert = {
        "alert_id": "SOC-001",
        "source": "identity-sim",
        "severity": "high",
        "description": (
            "Multiple failed authentication attempts "
            "detected in a simulated account."
        ),
    }

    thread_id = str(uuid4())

    config = {
        "configurable": {
            "thread_id": thread_id,
        }
    }

    async def run_investigation():
        async with mcp.session_manager.run():
            return await soc_graph.ainvoke(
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

    result = asyncio.run(run_investigation())

    # The graph must pause before approval.
    assert "__interrupt__" in result

    snapshot = soc_graph.get_state(config)

    assert snapshot.next == ("review_pending",)

    state = snapshot.values

    # Actual MCP lookup must have succeeded.
    tool_result = state["tool_lookup"]

    assert tool_result["status"] == "success"
    assert tool_result["tool"] == (
        "lookup_simulated_alert"
    )
    assert tool_result["data"]["alert_id"] == "SOC-001"
    assert tool_result["action_executed"] is False

    # AI guardrails and review must remain active.
    assert state["analysis_status"] == "unverified"
    assert state["guardrail_blocked"] is False
    assert state["requires_human_review"] is True
    assert state["action_executed"] is False

    # The real tool gateway must write an audit.
    assert log_path.exists()

    events = [
        json.loads(line)
        for line in log_path.read_text(
            encoding="utf-8"
        ).splitlines()
    ]

    allowed = [
        event
        for event in events
        if event["event_type"]
        == "tool_access_allowed"
    ]

    assert len(allowed) == 1

    event = allowed[0]

    assert event["actor_id"] == "analyst-167"
    assert event["alert_id"] == "SOC-001"
    assert event["tool_name"] == (
        "lookup_simulated_alert"
    )

    # Do not expose secret signing material.
    assert secret not in str(state)
    assert secret not in str(result)
    assert secret not in log_path.read_text(
        encoding="utf-8"
    )
