
import secrets
import time
from types import SimpleNamespace

import jwt
from fastapi.testclient import TestClient

import audit_log
import main

from auth import JWT_ISSUER, JWT_AUDIENCE
from review_service import ReviewerContext
from soc_graph import soc_graph


def test_authenticated_identity_reaches_langgraph(
    monkeypatch, tmp_path
):
    # Keep test audit records separate.
    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        tmp_path / "audit.jsonl"
    )

    # Generate a temporary local signing secret.
    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)

    now = int(time.time())

    claims = {
        "sub": "analyst-131",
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

    # Simulate Ollama output.
    def fake_ai_analysis(alert):
        return (
            "Possible T1211 activity. "
            "Additional verification required."
        )

    monkeypatch.setattr(
        "soc_graph.analyze_alert_with_ollama",
        fake_ai_analysis
    )

    # Capture context passed from FastAPI to LangGraph.
    captured_contexts = []
    original_invoke = soc_graph.invoke

    def recording_invoke(
        graph_input,
        *,
        config,
        context=None
    ):
        captured_contexts.append(context)

        return original_invoke(
            graph_input,
            config=config,
            context=context
        )

    # Wrap the graph without changing its execution.
    monkeypatch.setattr(
        main,
        "soc_graph",
        SimpleNamespace(
            invoke=recording_invoke,
            get_state=soc_graph.get_state
        )
    )

    alert = {
        "alert_id": "SOC-131",
        "source": "identity-sim",
        "severity": "high",
        "description": (
            "Multiple suspicious login attempts "
            "detected for a simulated account."
        )
    }

    client = TestClient(main.app)

    response = client.post(
        "/alerts/agent/investigate",
        headers={
            "Authorization": f"Bearer {token}"
        },
        json=alert
    )

    assert response.status_code == 200

    # Confirm the graph received runtime context.
    assert len(captured_contexts) == 1

    context = captured_contexts[0]

    assert isinstance(context, dict)
    assert "actor" in context

    actor = context["actor"]

    assert isinstance(actor, ReviewerContext)
    assert actor.user_id == "analyst-131"
    assert actor.role == "security_analyst"

    # No remediation was executed.
    result = response.json()

    assert result["analysis_status"] == "quarantined"
    assert result["action_executed"] is False
