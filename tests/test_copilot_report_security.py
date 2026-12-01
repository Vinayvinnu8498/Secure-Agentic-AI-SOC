
import secrets
import time

import jwt
from fastapi.testclient import TestClient

import audit_log
import soc_graph as graph_module

from auth import (
    JWT_ALGORITHM,
    JWT_ISSUER,
    JWT_AUDIENCE,
)
from main import app


def create_token(secret, user_id, role):
    now = int(time.time())

    return jwt.encode(
        {
            "sub": user_id,
            "role": role,
            "iss": JWT_ISSUER,
            "aud": JWT_AUDIENCE,
            "iat": now,
            "nbf": now,
            "exp": now + 300,
        },
        secret,
        algorithm=JWT_ALGORITHM,
    )


def test_copilot_report_access_controls(
    monkeypatch,
    tmp_path,
):
    # Temporary signing secret and audit file.
    secret = secrets.token_urlsafe(48)

    monkeypatch.setenv(
        "SOC_JWT_SECRET",
        secret,
    )

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        tmp_path / "copilot_audit.jsonl",
    )

    # Simulate a valid AI investigation.
    # No real Ollama call is needed here.
    monkeypatch.setattr(
        graph_module,
        "analyze_alert_with_ollama",
        lambda alert: (
            "The alert reports suspicious authentication activity.\n"
            "No supported MITRE mapping\n"
            "Further authentication evidence "
            "is required."
        ),
    )

    analyst_token = create_token(
        secret,
        "analyst-186",
        "security_analyst",
    )

    other_token = create_token(
        secret,
        "other-analyst-186",
        "security_analyst",
    )

    viewer_token = create_token(
        secret,
        "viewer-186",
        "soc_viewer",
    )

    def headers(token):
        return {
            "Authorization": f"Bearer {token}"
        }

    alert = {
        "alert_id": "SOC-186",
        "source": "identity-sim",
        "severity": "high",
        "description": (
            "Multiple failed login attempts "
            "followed by a suspicious login."
        ),
    }

    with TestClient(app) as client:

        # Start an authenticated investigation.
        started = client.post(
            "/alerts/agent/investigate",
            json=alert,
            headers=headers(analyst_token),
        )

        assert started.status_code == 200

        investigation = started.json()

        assert (
            investigation["workflow_status"]
            == "awaiting_human_review"
        )

        thread_id = investigation["thread_id"]

        report_url = (
            f"/copilot/investigations/{thread_id}"
        )

        # 1. Missing authentication is denied.
        missing_auth = client.get(report_url)

        assert missing_auth.status_code == 401

        # 2. Viewer role is denied.
        viewer = client.get(
            report_url,
            headers=headers(viewer_token),
        )

        assert viewer.status_code == 403

        # 3. Unapproved AI report is denied.
        pending = client.get(
            report_url,
            headers=headers(analyst_token),
        )

        assert pending.status_code == 409

        # 4. Another analyst cannot access it.
        other_user = client.get(
            report_url,
            headers=headers(other_token),
        )

        assert other_user.status_code == 404

        # 5. Authorized human approval.
        review = client.post(
            f"/alerts/agent/review/{thread_id}",
            json={"decision": "approve"},
            headers=headers(analyst_token),
        )

        assert review.status_code == 200

        assert (
            review.json()["analysis_status"]
            == "human_approved"
        )

        # 6. Original analyst can retrieve
        # the approved report.
        approved = client.get(
            report_url,
            headers=headers(analyst_token),
        )

        assert approved.status_code == 200

        data = approved.json()

        assert (
            data["analysis_status"]
            == "human_approved"
        )

        assert "No supported MITRE mapping" in data["ai_analysis"]

        assert "T1110" not in data["ai_analysis"]

        assert data["action_executed"] is False

        assert (
            approved.headers["cache-control"]
            == "no-store"
        )

        # 7. Approval does not bypass ownership.
        other_after_approval = client.get(
            report_url,
            headers=headers(other_token),
        )

        assert (
            other_after_approval.status_code
            == 404
        )

        # Never expose credentials.
        assert secret not in approved.text
        assert analyst_token not in approved.text


def test_unknown_investigation_returns_404(
    monkeypatch,
):
    secret = secrets.token_urlsafe(48)

    monkeypatch.setenv(
        "SOC_JWT_SECRET",
        secret,
    )

    token = create_token(
        secret,
        "analyst-186",
        "security_analyst",
    )

    with TestClient(app) as client:
        response = client.get(
            "/copilot/investigations/"
            "00000000-0000-4000-8000-000000000000",
            headers={
                "Authorization": f"Bearer {token}"
            },
        )

    assert response.status_code == 404
