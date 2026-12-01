
import secrets
import time
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

import jwt
import pytest
from fastapi.testclient import TestClient

import main
from auth import (
    JWT_ALGORITHM,
    JWT_AUDIENCE,
    JWT_ISSUER,
)


# ---------------------------------------------
# Test Setup
# ---------------------------------------------

@pytest.fixture
def case_setup(monkeypatch):

    monkeypatch.setenv(
        "SOC_JWT_SECRET",
        secrets.token_urlsafe(48),
    )

    thread_id = str(uuid4())

    with main.INVESTIGATION_OWNER_LOCK:
        main.INVESTIGATION_OWNERS[
            thread_id
        ] = "analyst-a"

    def authorization(user_id):
        now = int(time.time())

        token = jwt.encode(
            {
                "sub": user_id,
                "role": "security_analyst",
                "iss": JWT_ISSUER,
                "aud": JWT_AUDIENCE,
                "iat": now,
                "nbf": now,
                "exp": now + 300,
            },
            secrets_for_test(),
            algorithm=JWT_ALGORITHM,
        )

        return {
            "Authorization": "Bearer " + token
        }

    def secrets_for_test():
        import os
        return os.environ["SOC_JWT_SECRET"]

    yield {
        "client": TestClient(main.app),
        "thread_id": thread_id,
        "authorization": authorization,
        "url": (
            f"/copilot/investigations/"
            f"{thread_id}/ask"
        ),
    }

    with main.INVESTIGATION_OWNER_LOCK:
        main.INVESTIGATION_OWNERS.pop(
            thread_id,
            None,
        )


# ---------------------------------------------
# Synthetic Investigation State
# ---------------------------------------------

def fake_snapshot(
    *,
    analysis_status="quarantined",
    guardrail_blocked=True,
    requires_human_review=True,
    next_nodes=(),
):

    return SimpleNamespace(
        next=next_nodes,
        values={
            "alert": {
                "alert_id": "SOC-001"
            },
            "priority": "P2",
            "analysis_status": analysis_status,
            "guardrail_blocked": guardrail_blocked,
            "requires_human_review":
                requires_human_review,
            "action_executed": False,
            "ai_analysis":
                "PRIVATE_SYNTHETIC_TEST_REPORT",
        },
    )


# ---------------------------------------------
# Test 1: Missing JWT
# ---------------------------------------------

def test_copilot_requires_jwt(case_setup):

    response = case_setup["client"].post(
        case_setup["url"],
        json={
            "question": "Explain the investigation."
        },
    )

    assert response.status_code == 401


# ---------------------------------------------
# Test 2: Cross-User Access
# ---------------------------------------------

def test_copilot_denies_other_analyst(
    case_setup,
):

    with patch.object(
        main.soc_graph,
        "get_state",
    ) as mock_state, patch.object(
        main,
        "answer_approved_report_with_ollama",
    ) as mock_ollama:

        response = case_setup["client"].post(
            case_setup["url"],
            json={
                "question": "Explain the investigation."
            },
            headers=case_setup["authorization"](
                "analyst-b"
            ),
        )

        assert response.status_code == 404

        mock_state.assert_not_called()
        mock_ollama.assert_not_called()


# ---------------------------------------------
# Test 3: Quarantined Report
# ---------------------------------------------

def test_copilot_blocks_quarantined_report(
    case_setup,
):

    snapshot = fake_snapshot()

    with patch.object(
        main.soc_graph,
        "get_state",
        return_value=snapshot,
    ), patch.object(
        main,
        "answer_approved_report_with_ollama",
    ) as mock_ollama:

        response = case_setup["client"].post(
            case_setup["url"],
            json={
                "question": "Explain this case."
            },
            headers=case_setup["authorization"](
                "analyst-a"
            ),
        )

        assert response.status_code == 409
        assert (
            "PRIVATE_SYNTHETIC_TEST_REPORT"
            not in response.text
        )

        mock_ollama.assert_not_called()


# ---------------------------------------------
# Test 4: Pending Human Review
# ---------------------------------------------

def test_copilot_blocks_pending_review(
    case_setup,
):

    snapshot = fake_snapshot(
        analysis_status="pending",
        guardrail_blocked=False,
        requires_human_review=True,
        next_nodes=("review_pending",),
    )

    with patch.object(
        main.soc_graph,
        "get_state",
        return_value=snapshot,
    ), patch.object(
        main,
        "answer_approved_report_with_ollama",
    ) as mock_ollama:

        response = case_setup["client"].post(
            case_setup["url"],
            json={
                "question": "What happened?"
            },
            headers=case_setup["authorization"](
                "analyst-a"
            ),
        )

        assert response.status_code == 409

        mock_ollama.assert_not_called()


# ---------------------------------------------
# Test 5: Legacy Approved Report Protection
# ---------------------------------------------

def test_copilot_blocks_unrestricted_legacy_generation(
    case_setup,
):

    snapshot = fake_snapshot(
        analysis_status="human_approved",
        guardrail_blocked=False,
        requires_human_review=False,
        next_nodes=(),
    )

    question = "Was compromise confirmed?"

    with patch.object(
        main.soc_graph,
        "get_state",
        return_value=snapshot,
    ), patch.object(
        main,
        "answer_approved_report_with_ollama",
    ) as mock_ollama:

        response = case_setup["client"].post(
            case_setup["url"],
            json={
                "question": question
            },
            headers=case_setup["authorization"](
                "analyst-a"
            ),
        )

        assert response.status_code == 200

        data = response.json()

        assert data["analysis_status"] == (
            "human_approved"
        )

        assert data["action_executed"] is False
        assert data["model_output_verified"] is False

        assert "answer" in data
        assert "ai_analysis" not in data

        # Legacy reports cannot reach unrestricted
        # model generation.
        mock_ollama.assert_not_called()

        # Verify the reinvestigation guidance.
        answer = data["answer"].lower()

        assert "evidence-grounded" in answer
        assert "reinvestigate" in answer
        assert "read-only" in answer

        # Prevent private report disclosure.
        assert (
            "PRIVATE_SYNTHETIC_TEST_REPORT"
            not in response.text
        )
