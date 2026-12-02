
import json
import secrets
import time

import jwt
from fastapi.testclient import TestClient

import audit_log
from auth import JWT_ISSUER, JWT_AUDIENCE
from main import app
from soc_graph import soc_graph


client = TestClient(app)


def create_auth_headers(monkeypatch):
    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)

    now = int(time.time())

    claims = {
        "sub": "analyst-001",
        "role": "security_analyst",
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "iat": now,
        "nbf": now,
        "exp": now + 300
    }

    token = jwt.encode(
        claims,
        secret,
        algorithm="HS256"
    )

    return {
        "Authorization": f"Bearer {token}"
    }


# TEST 1: Quarantined investigation audit events
def test_quarantined_investigation_creates_audit_events(
    monkeypatch, tmp_path
):
    log_path = tmp_path / "audit.jsonl"

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        log_path
    )

    def fake_ai_analysis(alert):
        return (
            "Possible T1211 activity. "
            "Further verification needed."
        )

    monkeypatch.setattr(
        "soc_graph.analyze_standard_alert",
        fake_ai_analysis
    )

    alert = {
        "alert_id": "SOC-023",
        "source": "identity-sim",
        "severity": "high",
        "description": (
            "Multiple suspicious login attempts detected "
            "for a simulated user account."
        )
    }

    response = client.post(
        "/alerts/agent/investigate",
        headers=create_auth_headers(monkeypatch),
        json=alert
    )

    assert response.status_code == 200

    result = response.json()

    assert result["analysis_status"] == "quarantined"
    assert result["action_executed"] is False
    assert log_path.exists()

    with log_path.open("r", encoding="utf-8") as file:
        events = [json.loads(line) for line in file]

    assert len(events) == 3

    assert [
        event["event_type"] for event in events
    ] == [
        "privacy_protection_applied",
        "investigation_started",
        "investigation_quarantined"
    ]

    ingress, *lifecycle = events
    assert ingress["workflow"] == "alert_ingress"
    assert ingress["outcome"] == "success"
    assert ingress["actor_id"] == "analyst-001"
    assert ingress["alert_id"] == result["alert_id"]
    assert ingress["thread_id"] == result["thread_id"]
    for event in lifecycle:
        assert event["alert_id"] == "SOC-023"
        assert event["thread_id"] == result["thread_id"]
        assert event["timestamp"]
        assert event["actor_id"] is None


# TEST 2: Pending human review audit events
def test_pending_human_review_creates_audit_events(
    monkeypatch, tmp_path
):
    log_path = tmp_path / "audit.jsonl"

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        log_path
    )

    def fake_ai_analysis(alert):
        return (
            "The alert reports suspicious authentication activity.\n"
            "No supported MITRE mapping\n"
            "Authentication logs require human review."
        )

    monkeypatch.setattr(
        "soc_graph.analyze_standard_alert",
        fake_ai_analysis
    )

    alert = {
        "alert_id": "SOC-024",
        "source": "identity-sim",
        "severity": "high",
        "description": (
            "Multiple failed login attempts detected "
            "for a simulated user account."
        )
    }

    response = client.post(
        "/alerts/agent/investigate",
        headers=create_auth_headers(monkeypatch),
        json=alert
    )

    assert response.status_code == 200

    result = response.json()

    assert result["analysis_status"] == "unverified"
    assert result["workflow_status"] == "awaiting_human_review"
    assert result["requires_human_review"] is True
    assert result["action_executed"] is False
    assert "ai_analysis" not in result

    assert log_path.exists()

    with log_path.open("r", encoding="utf-8") as file:
        events = [json.loads(line) for line in file]

    assert len(events) == 3

    assert [
        event["event_type"] for event in events
    ] == [
        "privacy_protection_applied",
        "investigation_started",
        "human_review_requested"
    ]

    ingress, *lifecycle = events
    assert ingress["workflow"] == "alert_ingress"
    assert ingress["outcome"] == "success"
    assert ingress["actor_id"] == "analyst-001"
    assert ingress["alert_id"] == result["alert_id"]
    assert ingress["thread_id"] == result["thread_id"]
    for event in lifecycle:
        assert event["alert_id"] == "SOC-024"
        assert event["thread_id"] == result["thread_id"]
        assert event["outcome"] == "pending"
        assert event["timestamp"]

    config = {
        "configurable": {
            "thread_id": result["thread_id"]
        }
    }

    saved_state = soc_graph.get_state(config)

    assert saved_state.next == ("review_pending",)
    assert saved_state.values["action_executed"] is False
