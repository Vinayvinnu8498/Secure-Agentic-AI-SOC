
import json

import pytest
from pydantic import ValidationError

import audit_log
from review_service import ReviewerContext
from tool_gateway import execute_agent_tool


# ---------------------------------------------
# Isolated Audit Log Fixture
# ---------------------------------------------

@pytest.fixture
def audit_path(tmp_path, monkeypatch):
    path = tmp_path / "tool_events.jsonl"

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        path
    )

    return path


def read_event(path):
    records = [
        json.loads(line)
        for line in path.read_text(
            encoding="utf-8"
        ).splitlines()
    ]

    assert len(records) == 1
    return records[0]


# ---------------------------------------------
# TEST 1: Successful Tool Access
# ---------------------------------------------

def test_successful_tool_lookup_logged(audit_path):
    analyst = ReviewerContext(
        user_id="analyst-138",
        role="security_analyst"
    )

    result = execute_agent_tool(
        tool_name="lookup_simulated_alert",
        arguments={"alert_id": "SOC-001"},
        actor=analyst,
        thread_id="thread-138"
    )

    assert result["status"] == "success"

    event = read_event(audit_path)

    assert event["event_type"] == "tool_access_allowed"
    assert event["outcome"] == "success"
    assert event["actor_id"] == "analyst-138"
    assert event["tool_name"] == "lookup_simulated_alert"
    assert event["alert_id"] == "SOC-001"
    assert event["thread_id"] == "thread-138"


# ---------------------------------------------
# TEST 2: Unauthorized Viewer
# ---------------------------------------------

def test_unauthorized_viewer_logged(audit_path):
    viewer = ReviewerContext(
        user_id="viewer-138",
        role="soc_viewer"
    )

    with pytest.raises(PermissionError):
        execute_agent_tool(
            tool_name="lookup_simulated_alert",
            arguments={"alert_id": "SOC-001"},
            actor=viewer
        )

    event = read_event(audit_path)

    assert event["event_type"] == "tool_access_denied"
    assert event["outcome"] == "denied"
    assert event["actor_id"] == "viewer-138"


# ---------------------------------------------
# TEST 3: Unapproved Tool
# ---------------------------------------------

def test_unapproved_tool_logged(audit_path):
    analyst = ReviewerContext(
        user_id="analyst-138",
        role="security_analyst"
    )

    with pytest.raises(PermissionError):
        execute_agent_tool(
            tool_name="execute_system_command",
            arguments={"command": "whoami"},
            actor=analyst
        )

    event = read_event(audit_path)

    assert event["event_type"] == "tool_access_denied"
    assert event["outcome"] == "denied"
    assert event["tool_name"] == "execute_system_command"


# ---------------------------------------------
# TEST 4: Invalid Tool Arguments
# ---------------------------------------------

def test_invalid_arguments_logged(audit_path):
    analyst = ReviewerContext(
        user_id="analyst-138",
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

    event = read_event(audit_path)

    assert event["event_type"] == "tool_access_denied"
    assert event["outcome"] == "denied"


# ---------------------------------------------
# TEST 5: Failed Synthetic Alert Lookup
# ---------------------------------------------

def test_missing_alert_logged_as_failure(audit_path):
    analyst = ReviewerContext(
        user_id="analyst-138",
        role="security_analyst"
    )

    with pytest.raises(LookupError):
        execute_agent_tool(
            tool_name="lookup_simulated_alert",
            arguments={"alert_id": "SOC-999"},
            actor=analyst
        )

    event = read_event(audit_path)

    assert event["event_type"] == "tool_execution_failed"
    assert event["outcome"] == "failed"
    assert event["alert_id"] == "SOC-999"
