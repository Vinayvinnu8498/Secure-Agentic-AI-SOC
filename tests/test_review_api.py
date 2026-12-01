
import secrets
import time
from uuid import uuid4

import jwt
from fastapi.testclient import TestClient

import main
from main import app
from soc_graph import soc_graph
from auth import JWT_ISSUER, JWT_AUDIENCE


client = TestClient(app)

TEST_OWNER_ID = "test-reviewer-001"


# --------------------------------------------------
# JWT Test Helper
# --------------------------------------------------

def create_token(
    monkeypatch,
    role="security_analyst",
    user_id=TEST_OWNER_ID,
):
    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv(
        "SOC_JWT_SECRET",
        secret,
    )

    now = int(time.time())

    claims = {
        "sub": user_id,
        "role": role,
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "iat": now,
        "nbf": now,
        "exp": now + 300,
    }

    return jwt.encode(
        claims,
        secret,
        algorithm="HS256",
    )


# --------------------------------------------------
# Step 198E - Investigation Ownership Test Helper
# --------------------------------------------------

def register_test_owner(
    monkeypatch,
    thread_id,
    user_id=TEST_OWNER_ID,
):
    """
    Register an investigation owner for testing.

    This uses the same ownership registry checked
    by the production API.

    The monkeypatch fixture restores the registry
    after the test.

    This function does not bypass authorization.
    """

    with main.INVESTIGATION_OWNER_LOCK:
        monkeypatch.setitem(
            main.INVESTIGATION_OWNERS,
            thread_id,
            user_id,
        )


# --------------------------------------------------
# Existing Pending Investigation Test Helper
# --------------------------------------------------

def start_pending_investigation(monkeypatch):

    def fake_ai_analysis(alert):
        return (
            "The alert reports suspicious authentication activity.\n"
            "No supported MITRE mapping\n"
            "Human review is required."
        )

    monkeypatch.setattr(
        "soc_graph.analyze_alert_with_ollama",
        fake_ai_analysis,
    )

    thread_id = str(uuid4())

    alert = {
        "alert_id": "SOC-020",
        "source": "identity-sim",
        "severity": "high",
        "description": (
            "Multiple failed login attempts detected "
            "for a simulated user account."
        ),
    }

    config = {
        "configurable": {
            "thread_id": thread_id,
        }
    }

    paused = soc_graph.invoke(
        {"alert": alert},
        config=config,
    )

    assert "__interrupt__" in paused

    return thread_id


# --------------------------------------------------
# TEST 1 - Missing JWT
# --------------------------------------------------

def test_review_api_rejects_missing_token():

    response = client.post(
        f"/alerts/agent/review/{uuid4()}",
        json={"decision": "approve"},
    )

    assert response.status_code == 401


# --------------------------------------------------
# TEST 2 - Invalid JWT
# --------------------------------------------------

def test_review_api_rejects_invalid_token(monkeypatch):

    create_token(monkeypatch)

    response = client.post(
        f"/alerts/agent/review/{uuid4()}",
        headers={
            "Authorization": "Bearer invalid.token.value",
        },
        json={"decision": "approve"},
    )

    assert response.status_code == 401


# --------------------------------------------------
# TEST 3 - Unauthorized Viewer Cannot Approve
# --------------------------------------------------

def test_review_api_rejects_soc_viewer(monkeypatch):

    thread_id = start_pending_investigation(
        monkeypatch
    )

    token = create_token(
        monkeypatch,
        role="soc_viewer",
    )

    # Register ownership to verify that
    # ownership alone does not permit approval.
    register_test_owner(
        monkeypatch,
        thread_id,
    )

    response = client.post(
        f"/alerts/agent/review/{thread_id}",
        headers={
            "Authorization": f"Bearer {token}",
        },
        json={"decision": "approve"},
    )

    assert response.status_code == 403

    config = {
        "configurable": {
            "thread_id": thread_id,
        }
    }

    saved_state = soc_graph.get_state(config)

    assert saved_state.next == ("review_pending",)
    assert saved_state.values["action_executed"] is False


# --------------------------------------------------
# TEST 4 - Authorized Analyst Can Approve
# --------------------------------------------------

def test_review_api_allows_authorized_analyst(monkeypatch):

    thread_id = start_pending_investigation(
        monkeypatch
    )

    token = create_token(
        monkeypatch,
        role="security_analyst",
    )

    # Register legitimate ownership.
    register_test_owner(
        monkeypatch,
        thread_id,
    )

    response = client.post(
        f"/alerts/agent/review/{thread_id}",
        headers={
            "Authorization": f"Bearer {token}",
        },
        json={"decision": "approve"},
    )

    assert response.status_code == 200

    result = response.json()

    assert result["analysis_status"] == "human_approved"
    assert result["workflow_status"] == "completed"
    assert result["requires_human_review"] is False
    assert result["action_executed"] is False
    assert "ai_analysis" not in result


# --------------------------------------------------
# TEST 5 - Completed Investigation Cannot Be
# Approved Again
# --------------------------------------------------

def test_review_api_rejects_nonpending_thread(monkeypatch):

    thread_id = start_pending_investigation(
        monkeypatch
    )

    token = create_token(monkeypatch)

    register_test_owner(
        monkeypatch,
        thread_id,
    )

    # First approval should succeed.
    first_response = client.post(
        f"/alerts/agent/review/{thread_id}",
        headers={
            "Authorization": f"Bearer {token}",
        },
        json={"decision": "approve"},
    )

    assert first_response.status_code == 200

    # A second approval must be rejected.
    response = client.post(
        f"/alerts/agent/review/{thread_id}",
        headers={
            "Authorization": f"Bearer {token}",
        },
        json={"decision": "approve"},
    )

    assert response.status_code == 409


# --------------------------------------------------
# TEST 6 - Unknown Investigation Returns 404
# --------------------------------------------------

def test_review_api_rejects_unknown_thread(monkeypatch):

    token = create_token(monkeypatch)

    response = client.post(
        f"/alerts/agent/review/{uuid4()}",
        headers={
            "Authorization": f"Bearer {token}",
        },
        json={"decision": "approve"},
    )

    assert response.status_code == 404


# --------------------------------------------------
# TEST 7 - Authorized Analyst Can Reject
# --------------------------------------------------

def test_review_api_allows_authorized_rejection(monkeypatch):

    thread_id = start_pending_investigation(
        monkeypatch
    )

    token = create_token(
        monkeypatch,
        role="security_analyst",
    )

    register_test_owner(
        monkeypatch,
        thread_id,
    )

    response = client.post(
        f"/alerts/agent/review/{thread_id}",
        headers={
            "Authorization": f"Bearer {token}",
        },
        json={"decision": "reject"},
    )

    assert response.status_code == 200

    result = response.json()

    assert result["thread_id"] == thread_id
    assert result["analysis_status"] == "human_rejected"
    assert result["workflow_status"] == "completed"
    assert result["action_executed"] is False

    # Rejected analysis must be withheld.
    config = {
        "configurable": {
            "thread_id": thread_id,
        }
    }

    saved_state = soc_graph.get_state(config)

    assert saved_state.next == ()
    assert saved_state.values["ai_analysis"] is None
    assert (
        saved_state.values["analysis_status"]
        == "human_rejected"
    )
    assert saved_state.values["action_executed"] is False


# --------------------------------------------------
# TEST 8 - Approved Review Creates Audit Record
# --------------------------------------------------

def test_authorized_approval_creates_audit_record(
    monkeypatch,
    tmp_path,
):
    import json
    import audit_log

    log_path = tmp_path / "audit.jsonl"

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        log_path,
    )

    thread_id = start_pending_investigation(
        monkeypatch
    )

    token = create_token(
        monkeypatch,
        role="security_analyst",
    )

    register_test_owner(
        monkeypatch,
        thread_id,
    )

    response = client.post(
        f"/alerts/agent/review/{thread_id}",
        headers={
            "Authorization": f"Bearer {token}",
        },
        json={"decision": "approve"},
    )

    assert response.status_code == 200
    assert (
        response.json()["analysis_status"]
        == "human_approved"
    )
    assert response.json()["action_executed"] is False

    # Verify audit record.
    assert log_path.exists()

    with log_path.open("r", encoding="utf-8") as file:
        events = [
            json.loads(line)
            for line in file
        ]

    assert len(events) == 1

    event = events[0]

    assert event["event_type"] == "human_review_approved"
    assert event["outcome"] == "success"
    assert event["alert_id"] == "SOC-020"
    assert event["thread_id"] == thread_id
    assert event["actor_id"] == TEST_OWNER_ID
    assert event["timestamp"]


# --------------------------------------------------
# TEST 9 - Rejected Review Creates Audit Record
# --------------------------------------------------

def test_authorized_rejection_creates_audit_record(
    monkeypatch,
    tmp_path,
):
    import json
    import audit_log

    log_path = tmp_path / "audit.jsonl"

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        log_path,
    )

    thread_id = start_pending_investigation(
        monkeypatch
    )

    token = create_token(
        monkeypatch,
        role="security_analyst",
    )

    register_test_owner(
        monkeypatch,
        thread_id,
    )

    response = client.post(
        f"/alerts/agent/review/{thread_id}",
        headers={
            "Authorization": f"Bearer {token}",
        },
        json={"decision": "reject"},
    )

    assert response.status_code == 200

    result = response.json()

    assert result["analysis_status"] == "human_rejected"
    assert result["action_executed"] is False

    # Verify audit record.
    assert log_path.exists()

    with log_path.open("r", encoding="utf-8") as file:
        events = [
            json.loads(line)
            for line in file
        ]

    assert len(events) == 1

    event = events[0]

    assert event["event_type"] == "human_review_rejected"
    assert event["outcome"] == "success"
    assert event["alert_id"] == "SOC-020"
    assert event["thread_id"] == thread_id
    assert event["actor_id"] == TEST_OWNER_ID
    assert event["timestamp"]

    # Rejected analysis must remain withheld.
    config = {
        "configurable": {
            "thread_id": thread_id,
        }
    }

    saved_state = soc_graph.get_state(config)

    assert saved_state.values["ai_analysis"] is None
    assert saved_state.values["action_executed"] is False


# --------------------------------------------------
# TEST 10 - Denied Reviewer Creates Audit Record
# --------------------------------------------------

def test_denied_reviewer_creates_audit_record(
    monkeypatch,
    tmp_path,
):
    import json
    import audit_log

    log_path = tmp_path / "audit.jsonl"

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        log_path,
    )

    thread_id = start_pending_investigation(
        monkeypatch
    )

    token = create_token(
        monkeypatch,
        role="soc_viewer",
    )

    register_test_owner(
        monkeypatch,
        thread_id,
    )

    response = client.post(
        f"/alerts/agent/review/{thread_id}",
        headers={
            "Authorization": f"Bearer {token}",
        },
        json={"decision": "approve"},
    )

    assert response.status_code == 403

    # Verify denied access is audited.
    assert log_path.exists()

    with log_path.open("r", encoding="utf-8") as file:
        events = [
            json.loads(line)
            for line in file
        ]

    assert len(events) == 1

    event = events[0]

    assert event["event_type"] == "review_access_denied"
    assert event["outcome"] == "denied"
    assert event["thread_id"] == thread_id
    assert event["actor_id"] == TEST_OWNER_ID
    assert event["timestamp"]

    # Unauthorized review must not resume the graph.
    config = {
        "configurable": {
            "thread_id": thread_id,
        }
    }

    saved_state = soc_graph.get_state(config)

    assert saved_state.next == ("review_pending",)
    assert saved_state.values["action_executed"] is False


# --------------------------------------------------
# TEST 11 - Case Owner Can Preview Pending Report
# --------------------------------------------------

def test_pending_review_preview_allows_owner(monkeypatch):

    thread_id = start_pending_investigation(
        monkeypatch
    )

    token = create_token(monkeypatch)

    register_test_owner(
        monkeypatch,
        thread_id,
    )

    response = client.get(
        f"/alerts/agent/review/{thread_id}/preview",
        headers={
            "Authorization": f"Bearer {token}",
        },
    )

    assert response.status_code == 200

    assert (
        response.headers["cache-control"]
        == "no-store, private"
    )

    data = response.json()

    assert data["thread_id"] == thread_id
    assert data["alert_id"] == "SOC-020"
    assert data["analysis_status"] == "unverified"
    assert "No supported MITRE mapping" in data["ai_analysis"]
    assert "T1110" not in data["ai_analysis"]
    assert data["allowed_decisions"] == [
        "approve",
        "reject",
    ]
    assert data["action_executed"] is False


# --------------------------------------------------
# TEST 12 - Another Analyst Cannot Preview or Approve
# --------------------------------------------------

def test_nonowner_cannot_preview_or_approve(monkeypatch):

    thread_id = start_pending_investigation(
        monkeypatch
    )

    register_test_owner(
        monkeypatch,
        thread_id,
    )

    other_token = create_token(
        monkeypatch,
        role="security_analyst",
        user_id="another-analyst-002",
    )

    headers = {
        "Authorization": f"Bearer {other_token}",
    }

    preview_response = client.get(
        f"/alerts/agent/review/{thread_id}/preview",
        headers=headers,
    )

    approval_response = client.post(
        f"/alerts/agent/review/{thread_id}",
        headers=headers,
        json={"decision": "approve"},
    )

    assert preview_response.status_code == 404
    assert approval_response.status_code == 404

    # Investigation must remain paused.
    config = {
        "configurable": {
            "thread_id": thread_id,
        }
    }

    state = soc_graph.get_state(config)

    assert state.next == ("review_pending",)
    assert state.values["action_executed"] is False


# --------------------------------------------------
# TEST 13 - Approved Case Cannot Be Previewed
# Through the Pending Review Endpoint
# --------------------------------------------------

def test_preview_rejects_already_approved_case(monkeypatch):

    thread_id = start_pending_investigation(
        monkeypatch
    )

    token = create_token(monkeypatch)

    register_test_owner(
        monkeypatch,
        thread_id,
    )

    headers = {
        "Authorization": f"Bearer {token}",
    }

    approval_response = client.post(
        f"/alerts/agent/review/{thread_id}",
        headers=headers,
        json={"decision": "approve"},
    )

    assert approval_response.status_code == 200

    preview_response = client.get(
        f"/alerts/agent/review/{thread_id}/preview",
        headers=headers,
    )

    assert preview_response.status_code == 409
