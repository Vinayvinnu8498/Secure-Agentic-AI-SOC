
from fastapi.testclient import TestClient
from main import app


client = TestClient(app)


# TEST 1: Valid SOC alert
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


# TEST 2: Reject invalid alert severity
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


# TEST 3: Reject unexpected fields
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
        error["loc"] == ["body"]
        and error["type"] == "extra_forbidden"
        for error in errors
    )


def test_rejected_body_does_not_echo_sensitive_fields_or_values():
    canaries = ("unknown-canary@soc.example.test", "198.51.100.71", "VALIDATION_FIXTURE_SECRET")
    response = client.post("/alerts/validate", json={
        "alert_id": "SOC-PRIVACY", "source": "identity-sim", "severity": "high",
        "description": f"{canaries[1]} " + ("x" * 500), canaries[0]: canaries[2],
    })
    assert response.status_code == 422
    assert response.headers["Cache-Control"] == "no-store"
    assert all(value not in response.text for value in canaries)
    assert {item["type"] for item in response.json()["detail"]} == {"string_too_long", "extra_forbidden"}


# TEST 4: High-severity SOC triage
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


# TEST 5: Legacy investigation endpoint retired
def test_legacy_investigation_endpoint_retired():
    alert = {
        "alert_id": "SOC-029",
        "source": "identity-sim",
        "severity": "high",
        "description": (
            "Multiple suspicious login attempts "
            "detected for a simulated user."
        )
    }

    response = client.post(
        "/alerts/investigate",
        json=alert
    )

    assert response.status_code == 410
    assert "retired" in response.json()["detail"].lower()


# TEST 6: Legacy endpoint must not invoke AI
def test_legacy_endpoint_cannot_invoke_ai(monkeypatch):

    # Fail immediately if the retired endpoint calls Ollama.
    def forbidden_ai_call(alert):
        raise AssertionError(
            "Retired endpoint must not invoke Ollama"
        )

    monkeypatch.setattr(
        "main.analyze_alert_with_ollama",
        forbidden_ai_call
    )

    alert = {
        "alert_id": "SOC-030",
        "source": "identity-sim",
        "severity": "high",
        "description": (
            "Multiple simulated failed authentication "
            "events detected for an account."
        )
    }

    response = client.post(
        "/alerts/investigate",
        json=alert
    )

    assert response.status_code == 410

    result = response.json()

    assert "retired" in result["detail"].lower()

    # Retired endpoint must not return AI investigation data.
    assert "priority" not in result
    assert "ai_analysis" not in result
    assert "analysis_status" not in result
    assert "mitre_reference_check" not in result


def test_alert_identifier_rejects_non_identifier_data():
    response = client.post('/alerts/validate', json={
        'alert_id': 'synthetic@example.invalid', 'source': 'identity-sim',
        'severity': 'medium', 'description': 'Synthetic alert validation test.'})
    assert response.status_code == 422
