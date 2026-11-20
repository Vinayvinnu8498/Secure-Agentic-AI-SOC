
import json
import secrets
import time

import jwt

from fastapi.testclient import TestClient

import audit_log
import main

from auth import JWT_ISSUER, JWT_AUDIENCE


def test_tool_audit_matches_investigation_thread(
    monkeypatch,
    tmp_path
):
    # Isolate test audit records.
    log_path = tmp_path / "correlation_audit.jsonl"

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        log_path
    )

    # Create a temporary development JWT.
    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)

    now = int(time.time())

    token = jwt.encode(
        {
            "sub": "analyst-140",
            "role": "security_analyst",
            "iss": JWT_ISSUER,
            "aud": JWT_AUDIENCE,
            "iat": now,
            "nbf": now,
            "exp": now + 300
        },
        secret,
        algorithm="HS256"
    )

    # Avoid calling the live Ollama model.
    monkeypatch.setattr(
        "soc_graph.analyze_alert_with_ollama",
        lambda alert: (
            "Potential T1211 activity detected. "
            "Further verification required."
        )
    )

    alert = {
        "alert_id": "SOC-001",
        "source": "identity-sim",
        "severity": "high",
        "description": (
            "Multiple failed login attempts "
            "detected for a simulated account."
        )
    }

    client = TestClient(main.app)

    response = client.post(
        "/alerts/agent/investigate"
        "?request_tool_lookup=true",
        headers={
            "Authorization": f"Bearer {token}"
        },
        json=alert
    )

    assert response.status_code == 200

    investigation = response.json()
    thread_id = investigation["thread_id"]

    # Read the actual JSONL audit records.
    assert log_path.exists()

    events = [
        json.loads(line)
        for line in log_path.read_text(
            encoding="utf-8"
        ).splitlines()
    ]

    # Find the successful tool access event.
    tool_events = [
        event
        for event in events
        if event["event_type"] == "tool_access_allowed"
    ]

    assert len(tool_events) == 1

    tool_event = tool_events[0]

    # Verify investigation correlation.
    assert tool_event["thread_id"] == thread_id
    assert tool_event["alert_id"] == "SOC-001"
    assert tool_event["actor_id"] == "analyst-140"

    assert tool_event["tool_name"] == (
        "lookup_simulated_alert"
    )

    assert tool_event["outcome"] == "success"

    # Confirm investigation and tool logs match.
    started_events = [
        event
        for event in events
        if event["event_type"] == "investigation_started"
    ]

    assert len(started_events) == 1

    assert started_events[0]["thread_id"] == (
        thread_id
    )

    # Confirm no JWT or raw AI analysis was logged.
    audit_contents = log_path.read_text(
        encoding="utf-8"
    )

    assert token not in audit_contents
    assert "Potential T1211 activity" not in audit_contents

    # No remediation was performed.
    assert investigation["action_executed"] is False
