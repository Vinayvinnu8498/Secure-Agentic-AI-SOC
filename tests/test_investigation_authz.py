
import secrets
import time

import jwt
from fastapi.testclient import TestClient

from auth import JWT_ISSUER, JWT_AUDIENCE
from main import app


client = TestClient(app)


def test_soc_viewer_cannot_start_investigation(monkeypatch):

    # Generate a temporary development signing secret.
    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)

    now = int(time.time())

    # Create a valid JWT for an unauthorized SOC viewer.
    claims = {
        "sub": "viewer-001",
        "role": "soc_viewer",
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

    # Fail the test if the AI investigation is executed.
    def unauthorized_ai_call(alert):
        raise AssertionError(
            "Unauthorized user triggered AI investigation"
        )

    monkeypatch.setattr(
        "soc_graph.analyze_alert_with_ollama",
        unauthorized_ai_call
    )

    alert = {
        "alert_id": "SOC-026",
        "source": "identity-sim",
        "severity": "high",
        "description": (
            "Multiple suspicious login attempts detected "
            "for a simulated user account."
        )
    }

    response = client.post(
        "/alerts/agent/investigate",
        headers={
            "Authorization": f"Bearer {token}"
        },
        json=alert
    )

    # Viewer must not be permitted to investigate.
    assert response.status_code == 403

    assert response.json()["detail"] == (
        "Insufficient permissions to investigate alerts"
    )

def test_security_analyst_can_start_investigation(
    monkeypatch, tmp_path
):
    import audit_log

    # Use a temporary audit file.
    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        tmp_path / "audit.jsonl"
    )

    # Generate a development signing secret.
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

    # Mock Ollama so the test is repeatable.
    def fake_ai_analysis(alert):
        return (
            "Possible T1211 activity detected. "
            "Additional verification required."
        )

    monkeypatch.setattr(
        "soc_graph.analyze_alert_with_ollama",
        fake_ai_analysis
    )

    alert = {
        "alert_id": "SOC-027",
        "source": "identity-sim",
        "severity": "high",
        "description": (
            "Multiple suspicious login attempts detected "
            "for a simulated user account."
        )
    }

    response = client.post(
        "/alerts/agent/investigate",
        headers={
            "Authorization": f"Bearer {token}"
        },
        json=alert
    )

    assert response.status_code == 200

    result = response.json()

    assert result["alert_id"] == "SOC-027"
    assert result["priority"] == "P2"
    assert result["analysis_status"] == "quarantined"
    assert result["workflow_status"] == "completed"
    assert result["guardrail_blocked"] is True
    assert result["action_executed"] is False

    # Quarantined AI output must not be exposed.
    assert "ai_analysis" not in result

    # Verify the investigation generated audit records.
    assert (
        tmp_path / "audit.jsonl"
    ).exists()
