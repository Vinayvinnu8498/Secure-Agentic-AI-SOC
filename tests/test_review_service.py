
from uuid import uuid4

import pytest

from soc_graph import soc_graph
from review_service import ReviewerContext, resume_review


def test_unauthorized_reviewer_cannot_approve(monkeypatch):

    def fake_ai_analysis(alert):
        return (
            "The alert reports suspicious authentication activity.\n"
            "No supported MITRE mapping"
        )

    monkeypatch.setattr(
        "soc_graph.analyze_alert_with_ollama",
        fake_ai_analysis
    )

    alert = {
        "alert_id": "SOC-016",
        "source": "identity-sim",
        "severity": "high",
        "description": (
            "Multiple failed login attempts detected "
            "for a simulated user account."
        )
    }

    thread_id = str(uuid4())

    config = {
        "configurable": {
            "thread_id": thread_id
        }
    }

    # Start the investigation.
    paused = soc_graph.invoke(
        {"alert": alert},
        config=config
    )

    assert "__interrupt__" in paused

    # Simulate a user without approval permissions.
    reviewer = ReviewerContext(
        user_id="viewer-001",
        role="soc_viewer"
    )

    with pytest.raises(PermissionError):
        resume_review(
            thread_id=thread_id,
            decision="approve",
            reviewer=reviewer
        )

    # Confirm the workflow remains paused.
    saved_state = soc_graph.get_state(config)

    assert saved_state.next == ("review_pending",)
    assert saved_state.values["action_executed"] is False

def test_authorized_security_analyst_can_approve(monkeypatch):

    def fake_ai_analysis(alert):
        return (
            "The alert reports suspicious authentication activity.\n"
            "No supported MITRE mapping\n"
            "Authentication logs require further review."
        )

    monkeypatch.setattr(
        "soc_graph.analyze_alert_with_ollama",
        fake_ai_analysis
    )

    alert = {
        "alert_id": "SOC-017",
        "source": "identity-sim",
        "severity": "high",
        "description": (
            "Multiple failed login attempts detected "
            "for a simulated user account."
        )
    }

    thread_id = str(uuid4())

    config = {
        "configurable": {
            "thread_id": thread_id
        }
    }

    # Start investigation and wait for human review.
    paused = soc_graph.invoke(
        {"alert": alert},
        config=config
    )

    assert "__interrupt__" in paused

    # Simulate an authorized reviewer.
    reviewer = ReviewerContext(
        user_id="analyst-001",
        role="security_analyst"
    )

    result = resume_review(
        thread_id=thread_id,
        decision="approve",
        reviewer=reviewer
    )

    assert result["analysis_status"] == "human_approved"
    assert result["requires_human_review"] is False
    assert result["workflow_route"] == "review_pending"

    # Approval must not execute remediation.
    assert result["action_executed"] is False

    # Approved analysis remains available.
    assert "No supported MITRE mapping" in result["ai_analysis"]
    assert "T1110" not in result["ai_analysis"]

    # Confirm the workflow completed.
    saved_state = soc_graph.get_state(config)
    assert saved_state.next == ()
