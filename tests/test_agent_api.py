
import secrets
import time
from uuid import UUID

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


# TEST 1: Authenticated quarantine investigation
def test_agent_api_quarantines_unreviewed_output(
    monkeypatch, tmp_path
):
    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        tmp_path / "audit.jsonl"
    )

    def fake_ai_analysis(alert):
        return (
            "Possible T1211 activity in the simulated alert. "
            "Further verification required."
        )

    monkeypatch.setattr(
        "soc_graph.analyze_alert_with_ollama",
        fake_ai_analysis
    )

    alert = {
        "alert_id": "SOC-018",
        "source": "identity-sim",
        "severity": "high",
        "description": (
            "Multiple suspicious authentication events "
            "detected for a simulated account."
        )
    }

    response = client.post(
        "/alerts/agent/investigate",
        headers=create_auth_headers(monkeypatch),
        json=alert
    )

    assert response.status_code == 200

    result = response.json()

    assert result["alert_id"] == "SOC-018"
    UUID(result["thread_id"])

    assert result["priority"] == "P2"
    assert result["analysis_status"] == "quarantined"
    assert result["workflow_status"] == "completed"
    assert result["guardrail_blocked"] is True
    assert result["requires_human_review"] is True
    assert result["action_executed"] is False

    # Never expose quarantined AI output.
    assert "ai_analysis" not in result


# TEST 2: Authenticated investigation awaiting review
def test_agent_api_pauses_for_human_review(
    monkeypatch, tmp_path
):
    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        tmp_path / "audit.jsonl"
    )

    def fake_ai_analysis(alert):
        return (
            "The alert reports suspicious authentication activity.\n"
            "No supported MITRE mapping\n"
            "Authentication evidence requires analyst review."
        )

    monkeypatch.setattr(
        "soc_graph.analyze_alert_with_ollama",
        fake_ai_analysis
    )

    alert = {
        "alert_id": "SOC-019",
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

    assert result["alert_id"] == "SOC-019"
    UUID(result["thread_id"])

    assert result["priority"] == "P2"
    assert result["analysis_status"] == "unverified"
    assert result["workflow_status"] == "awaiting_human_review"
    assert result["guardrail_blocked"] is False
    assert result["requires_human_review"] is True
    assert result["action_executed"] is False

    # Unapproved analysis must not appear in API response.
    assert "ai_analysis" not in result

    config = {
        "configurable": {
            "thread_id": result["thread_id"]
        }
    }

    saved_state = soc_graph.get_state(config)

    assert saved_state.next == ("review_pending",)
    assert saved_state.values["analysis_status"] == "unverified"
    assert saved_state.values["action_executed"] is False
