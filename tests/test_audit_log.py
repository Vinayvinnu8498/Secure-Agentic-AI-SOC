
import json

import pytest

import audit_log
from audit_log import write_audit_event


# TEST 1: Record a human approval event.
def test_audit_event_recorded(tmp_path, monkeypatch):

    log_path = tmp_path / "audit.jsonl"

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        log_path
    )

    event = write_audit_event(
        event_type="human_review_approved",
        outcome="success",
        alert_id="SOC-021",
        thread_id="test-thread-021",
        actor_id="analyst-001"
    )

    assert log_path.exists()

    with log_path.open("r", encoding="utf-8") as file:
        recorded = json.loads(file.readline())

    assert recorded == event
    assert recorded["event_type"] == "human_review_approved"
    assert recorded["outcome"] == "success"
    assert recorded["alert_id"] == "SOC-021"
    assert recorded["thread_id"] == "test-thread-021"
    assert recorded["actor_id"] == "analyst-001"
    assert recorded["timestamp"]


# TEST 2: Verify multiple events are preserved.
def test_multiple_audit_events_recorded(tmp_path, monkeypatch):

    log_path = tmp_path / "audit.jsonl"

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        log_path
    )

    write_audit_event(
        event_type="investigation_started",
        outcome="success",
        alert_id="SOC-022"
    )

    write_audit_event(
        event_type="human_review_requested",
        outcome="pending",
        alert_id="SOC-022"
    )

    with log_path.open("r", encoding="utf-8") as file:
        events = [json.loads(line) for line in file]

    assert len(events) == 2
    assert events[0]["event_type"] == "investigation_started"
    assert events[1]["event_type"] == "human_review_requested"


# TEST 3: Reject unsupported audit events.
def test_invalid_audit_event_rejected():

    with pytest.raises(ValueError):
        write_audit_event(
            event_type="unauthorized_unknown_event",
            outcome="success"
        )


# TEST 4: Reject unsupported outcomes.
def test_invalid_audit_outcome_rejected():

    with pytest.raises(ValueError):
        write_audit_event(
            event_type="human_review_approved",
            outcome="unknown"
        )
