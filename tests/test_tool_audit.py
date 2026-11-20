
import json

import pytest

import audit_log


@pytest.fixture
def isolated_audit_log(tmp_path, monkeypatch):
    path = tmp_path / "tool_audit.jsonl"

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        path
    )

    return path


# Test allowed, denied, and failed tool events.
@pytest.mark.parametrize(
    "event_type,outcome",
    [
        ("tool_access_allowed", "success"),
        ("tool_access_denied", "denied"),
        ("tool_execution_failed", "failed"),
    ]
)
def test_tool_audit_event_recorded(
    isolated_audit_log,
    event_type,
    outcome
):
    event = audit_log.write_audit_event(
        event_type=event_type,
        outcome=outcome,
        alert_id="SOC-001",
        thread_id="test-thread-136",
        actor_id="analyst-136",
        tool_name="lookup_simulated_alert"
    )

    assert isolated_audit_log.exists()

    records = [
        json.loads(line)
        for line in isolated_audit_log.read_text(
            encoding="utf-8"
        ).splitlines()
    ]

    assert len(records) == 1

    record = records[0]

    assert record == event
    assert record["timestamp"]
    assert record["event_type"] == event_type
    assert record["outcome"] == outcome

    assert record["alert_id"] == "SOC-001"
    assert record["thread_id"] == "test-thread-136"
    assert record["actor_id"] == "analyst-136"
    assert record["tool_name"] == (
        "lookup_simulated_alert"
    )


# Invalid outcomes must be rejected.
def test_invalid_tool_outcome_rejected(
    isolated_audit_log
):
    with pytest.raises(ValueError):
        audit_log.write_audit_event(
            event_type="tool_access_allowed",
            outcome="unknown",
            tool_name="lookup_simulated_alert"
        )

    assert not isolated_audit_log.exists()


# Sensitive, unsupported audit fields are rejected.
def test_sensitive_metadata_not_accepted(
    isolated_audit_log
):
    with pytest.raises(TypeError):
        audit_log.write_audit_event(
            event_type="tool_access_allowed",
            outcome="success",
            tool_name="lookup_simulated_alert",
            jwt_token="secret-test-token"
        )

    assert not isolated_audit_log.exists()
