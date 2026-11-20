import secrets
import time

import jwt
import pytest
from fastapi.testclient import TestClient

import agent_tool_node
import audit_log
import main
from auth import JWT_AUDIENCE, JWT_ISSUER


ALERT = {
    "alert_id": "SOC-001",
    "source": "identity-sim",
    "severity": "high",
    "description": (
        "Multiple suspicious login attempts "
        "detected for a simulated account."
    ),
}


@pytest.fixture
def auth_headers(monkeypatch, tmp_path):
    # Keep test audit records separate from local project records.
    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        tmp_path / "audit.jsonl",
    )

    # Use an isolated local JWT signing secret.
    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)

    # Keep the test independent of the running Ollama model.
    monkeypatch.setattr(
        "soc_graph.analyze_alert_with_ollama",
        lambda alert: (
            "Potential T1211 activity. "
            "Additional verification required."
        ),
    )

    def create_headers(role="security_analyst"):
        now = int(time.time())
        token = jwt.encode(
            {
                "sub": "analyst-step139",
                "role": role,
                "iss": JWT_ISSUER,
                "aud": JWT_AUDIENCE,
                "iat": now,
                "nbf": now,
                "exp": now + 300,
            },
            secret,
            algorithm="HS256",
        )
        return {"Authorization": f"Bearer {token}"}

    return create_headers


def test_authorized_api_tool_lookup(auth_headers, monkeypatch):
    calls = []
    original_execute = agent_tool_node.execute_agent_tool

    def recording_execute(tool_name, arguments, actor, *, thread_id=None):
        calls.append(
            {
                "tool_name": tool_name,
                "arguments": arguments,
                "user_id": actor.user_id,
                "role": actor.role,
                "thread_id": thread_id,
            }
        )
        return original_execute(
            tool_name=tool_name,
            arguments=arguments,
            actor=actor,
            thread_id=thread_id,
        )

    monkeypatch.setattr(
        agent_tool_node,
        "execute_agent_tool",
        recording_execute,
    )

    client = TestClient(main.app)
    response = client.post(
        "/alerts/agent/investigate?request_tool_lookup=true",
        headers=auth_headers(),
        json=ALERT,
    )

    assert response.status_code == 200
    assert len(calls) == 1
    assert calls[0]["tool_name"] == "lookup_simulated_alert"
    assert calls[0]["arguments"] == {"alert_id": "SOC-001"}
    assert calls[0]["user_id"] == "analyst-step139"
    assert calls[0]["role"] == "security_analyst"

    result = response.json()
    assert calls[0]["thread_id"] == result["thread_id"]
    assert result["priority"] == "P2"
    assert result["analysis_status"] == "quarantined"
    assert result["action_executed"] is False
    assert "ai_analysis" not in result
    assert "tool_lookup" not in result


def test_unauthorized_viewer_blocked(auth_headers, monkeypatch):
    def forbidden_execute(*args, **kwargs):
        raise AssertionError("Unauthorized tool execution attempted")

    monkeypatch.setattr(
        agent_tool_node,
        "execute_agent_tool",
        forbidden_execute,
    )

    client = TestClient(main.app)
    response = client.post(
        "/alerts/agent/investigate?request_tool_lookup=true",
        headers=auth_headers("soc_viewer"),
        json=ALERT,
    )

    assert response.status_code == 403


def test_missing_jwt_blocked(auth_headers):
    client = TestClient(main.app)
    response = client.post(
        "/alerts/agent/investigate?request_tool_lookup=true",
        json=ALERT,
    )
    assert response.status_code == 401


def test_default_investigation_skips_tool(auth_headers, monkeypatch):
    def forbidden_execute(*args, **kwargs):
        raise AssertionError("Tool should not run by default")

    monkeypatch.setattr(
        agent_tool_node,
        "execute_agent_tool",
        forbidden_execute,
    )

    client = TestClient(main.app)
    response = client.post(
        "/alerts/agent/investigate",
        headers=auth_headers(),
        json=ALERT,
    )

    assert response.status_code == 200
    assert response.json()["action_executed"] is False
