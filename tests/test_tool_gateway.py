
import pytest
from pydantic import ValidationError

from review_service import ReviewerContext
from tool_gateway import execute_agent_tool


@pytest.fixture(autouse=True)
def isolate_audit_log(monkeypatch, tmp_path):
    # Keep automated test audit events separate
    # from the project's normal audit log.
    import audit_log

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        tmp_path / "audit.jsonl"
    )


# TEST 1: Authorized analyst can read synthetic alerts.
def test_authorized_alert_lookup():
    analyst = ReviewerContext(
        user_id="analyst-001",
        role="security_analyst"
    )

    result = execute_agent_tool(
        tool_name="lookup_simulated_alert",
        arguments={"alert_id": "SOC-001"},
        actor=analyst
    )

    assert result["status"] == "success"
    assert result["tool"] == "lookup_simulated_alert"
    assert result["data"]["alert_id"] == "SOC-001"
    assert result["action_executed"] is False


# TEST 2: Unauthorized SOC viewer is denied.
def test_unauthorized_viewer_blocked():
    viewer = ReviewerContext(
        user_id="viewer-001",
        role="soc_viewer"
    )

    with pytest.raises(PermissionError):
        execute_agent_tool(
            tool_name="lookup_simulated_alert",
            arguments={"alert_id": "SOC-001"},
            actor=viewer
        )


# TEST 3: Unknown or dangerous tools are denied.
def test_unapproved_tool_blocked():
    analyst = ReviewerContext(
        user_id="analyst-001",
        role="security_analyst"
    )

    with pytest.raises(PermissionError):
        execute_agent_tool(
            tool_name="execute_system_command",
            arguments={"command": "whoami"},
            actor=analyst
        )


# TEST 4: Unexpected arguments are rejected.
def test_unexpected_tool_arguments_rejected():
    analyst = ReviewerContext(
        user_id="analyst-001",
        role="security_analyst"
    )

    with pytest.raises(ValidationError):
        execute_agent_tool(
            tool_name="lookup_simulated_alert",
            arguments={
                "alert_id": "SOC-001",
                "admin_override": True
            },
            actor=analyst
        )


# TEST 5: Malformed alert IDs are rejected.
def test_malformed_alert_id_rejected():
    analyst = ReviewerContext(
        user_id="analyst-001",
        role="security_analyst"
    )

    with pytest.raises(ValidationError):
        execute_agent_tool(
            tool_name="lookup_simulated_alert",
            arguments={
                "alert_id": "SOC-001; DELETE ALL"
            },
            actor=analyst
        )


# TEST 6: Unknown simulated alerts are rejected.
def test_unknown_alert_rejected():
    analyst = ReviewerContext(
        user_id="analyst-001",
        role="security_analyst"
    )

    with pytest.raises(LookupError):
        execute_agent_tool(
            tool_name="lookup_simulated_alert",
            arguments={"alert_id": "SOC-999"},
            actor=analyst
        )
