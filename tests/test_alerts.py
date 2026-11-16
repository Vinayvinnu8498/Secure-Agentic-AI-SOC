
from fastapi.testclient import TestClient
from main import app

client = TestClient(app)


def test_valid_soc_alert():
    payload = {
        "alert_id": "SOC-001",
        "source": "identity-sim",
        "severity": "high",
        "description": "Multiple failed login attempts detected for a simulated user account."
    }

    response = client.post("/alerts/validate", json=payload)

    assert response.status_code == 200
    assert response.json() == {
        "alert_id": "SOC-001",
        "status": "validated",
        "severity": "high",
        "action_executed": False
    }

def test_invalid_alert_severity():
    payload = {
        "alert_id": "SOC-002",
        "source": "identity-sim",
        "severity": "urgent",
        "description": "Multiple failed login attempts detected for a simulated user account."
    }

    response = client.post("/alerts/validate", json=payload)

    assert response.status_code == 422

    errors = response.json()["detail"]

    assert any(
        error["loc"] == ["body", "severity"]
        and error["type"] == "literal_error"
        for error in errors
    )

def test_unexpected_field_rejected():
    payload = {
        "alert_id": "SOC-003",
        "source": "identity-sim",
        "severity": "high",
        "description": "Multiple failed login attempts detected for a simulated user account.",
        "admin_override": True
    }

    response = client.post("/alerts/validate", json=payload)

    assert response.status_code == 422

    errors = response.json()["detail"]

    assert any(
        error["loc"] == ["body", "admin_override"]
        and error["type"] == "extra_forbidden"
        for error in errors
    )

def test_high_severity_triage_api():
    payload = {
        "alert_id": "SOC-004",
        "source": "identity-sim",
        "severity": "high",
        "description": "Multiple failed login attempts detected for a simulated user account."
    }

    response = client.post("/alerts/triage", json=payload)

    assert response.status_code == 200
    assert response.json() == {
        "alert_id": "SOC-004",
        "severity": "high",
        "priority": "P2",
        "requires_human_review": True,
        "action_executed": False
    }

def test_ai_investigation_quarantines_unreviewed_reference(monkeypatch):
    # Simulate an AI response containing an incorrect ATT&CK claim.
    def fake_ai_analysis(alert):
        return "T1211 - Unauthorized Access detected."

    monkeypatch.setattr(
        "main.analyze_alert_with_ollama",
        fake_ai_analysis
    )

    payload = {
        "alert_id": "SOC-008",
        "source": "identity-sim",
        "severity": "high",
        "description": "Multiple failed login attempts detected for a simulated user account."
    }

    response = client.post("/alerts/investigate", json=payload)

    assert response.status_code == 200

    result = response.json()

    assert result["priority"] == "P2"
    assert result["analysis_status"] == "quarantined"
    assert result["guardrail_blocked"] is True
    assert result["ai_analysis"] is None
    assert result["requires_human_review"] is True
    assert result["action_executed"] is False

    assert result["mitre_reference_check"]["unverified_references"] == [
        "T1211"
    ]

def test_ai_output_without_mitre_ids_is_quarantined(monkeypatch):

    def fake_ai_analysis(alert):
        return (
            "Possible phishing and insider threat activity. "
            "The account may have been compromised."
        )

    monkeypatch.setattr(
        "main.analyze_alert_with_ollama",
        fake_ai_analysis
    )

    payload = {
        "alert_id": "SOC-009",
        "source": "identity-sim",
        "severity": "high",
        "description": "Multiple failed login attempts detected for a simulated user account."
    }

    response = client.post("/alerts/investigate", json=payload)

    assert response.status_code == 200

    result = response.json()

    assert result["priority"] == "P2"
    assert result["analysis_status"] == "quarantined"
    assert result["guardrail_blocked"] is True
    assert result["ai_analysis"] is None
    assert result["requires_human_review"] is True
    assert result["action_executed"] is False

    assert result["mitre_reference_check"]["candidate_references"] == []
    assert result["mitre_reference_check"]["unverified_references"] == []
