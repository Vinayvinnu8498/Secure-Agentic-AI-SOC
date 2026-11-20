
from uuid import uuid4

from review_service import ReviewerContext
from soc_graph import soc_graph


def test_authorized_tool_lookup_in_main_soc_graph(monkeypatch):

    # Simulate the Ollama response.
    def fake_ai_analysis(alert):
        return (
            "Possible T1211 activity detected. "
            "Further investigation required."
        )

    monkeypatch.setattr(
        "soc_graph.analyze_alert_with_ollama",
        fake_ai_analysis
    )

    # Synthetic alert available in our tool gateway.
    alert = {
        "alert_id": "SOC-001",
        "source": "identity-sim",
        "severity": "high",
        "description": (
            "Multiple failed login attempts "
            "detected for a simulated account."
        )
    }

    # Simulated authorized identity.
    analyst = ReviewerContext(
        user_id="analyst-001",
        role="security_analyst"
    )

    config = {
        "configurable": {
            "thread_id": str(uuid4())
        }
    }

    # Run the main graph with secure tool lookup enabled.
    result = soc_graph.invoke(
        {
            "alert": alert,
            "request_tool_lookup": True
        },
        config=config,
        context={"actor": analyst}
    )

    # Confirm tool lookup succeeded.
    assert result["tool_lookup"]["status"] == "success"

    assert result["tool_lookup"]["tool"] == (
        "lookup_simulated_alert"
    )

    assert result["tool_lookup"]["data"]["alert_id"] == (
        "SOC-001"
    )

    # Confirm investigation continued.
    assert result["priority"] == "P2"

    # Unreviewed AI output must be quarantined.
    assert result["analysis_status"] == "quarantined"
    assert result["workflow_route"] == "quarantine"
    assert result["guardrail_blocked"] is True
    assert result["ai_analysis"] is None

    # No remediation actions.
    assert result["action_executed"] is False
    assert result["tool_lookup"]["action_executed"] is False
