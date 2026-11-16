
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
