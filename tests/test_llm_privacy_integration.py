"""Verify privacy enforcement at the Ollama request boundary."""

import copy
import io
import json

import pytest

import llm_client
from privacy_protection import PrivacyProtectionError


def test_alert_payload_removes_sensitive_values(monkeypatch):
    captured = []

    alert = {
        "alert_id": "SOC-001",
        "source": "identity-sim",
        "severity": "high",
        "description": (
            "12 failed logins from 198.51.100.24; "
            "contact analyst@example.com; "
            "password=DEMO_PASSWORD_7291"
        ),
        "metadata": {
            "api_key": "DEMO_API_KEY_8291",
            "device": "Device-77",
        },
    }
    original = copy.deepcopy(alert)

    def fake_urlopen(request, timeout):
        captured.append(json.loads(request.data.decode("utf-8")))
        return io.BytesIO(json.dumps({
            "done": True,
            "done_reason": "stop",
            "response": json.dumps({"recommendation": "authentication"}),
        }).encode("utf-8"))

    monkeypatch.setattr(llm_client, "urlopen", fake_urlopen)
    result = llm_client.analyze_alert_with_ollama(alert)
    assert len(captured) == 1

    prompt = captured[0]["prompt"]
    for secret in ("analyst@example.com", "DEMO_PASSWORD_7291", "DEMO_API_KEY_8291"):
        assert secret not in json.dumps(captured[0])
        assert secret not in result

    assert "SOC-001" in prompt
    assert "198.51.100.24" in prompt
    assert "Device-77" in prompt
    assert "[REDACTED]" in prompt

    model_alert = json.loads(prompt.split("\nAlert data: ", 1)[1])
    assert model_alert["metadata"]["api_key"] == "[REDACTED]"
    assert captured[0]["format"]["properties"]["recommendation"]["enum"] == [
        "authentication", "source_event"
    ]
    assert result.splitlines().count("No supported MITRE mapping") == 1
    assert "AI-selected read-only recommendation: Review authentication logs, login outcomes and MFA telemetry." in result
    assert "198.51.100.24" in result
    assert alert == original


def test_copilot_payload_removes_sensitive_values(monkeypatch):
    captured = []

    approved_report = (
        "EV-001: 12 failed logins from 198.51.100.24. "
        "Contact analyst@example.com."
    )

    question = (
        "Investigate this event. "
        "password=DEMO_PASSWORD_7291"
    )

    def fake_urlopen(request, timeout):
        captured.append(
            json.loads(request.data.decode("utf-8"))
        )

        return io.BytesIO(
            json.dumps({
                "message": {
                    "content": "Compromise is not confirmed."
                }
            }).encode("utf-8")
        )

    monkeypatch.setattr(
        llm_client,
        "urlopen",
        fake_urlopen,
    )

    answer = llm_client.answer_approved_report_with_ollama(
        approved_report,
        question,
    )

    assert answer == "Compromise is not confirmed."
    assert len(captured) == 1

    messages = captured[0]["messages"]

    assert messages[0]["role"] == "system"
    assert messages[1]["role"] == "user"

    model_input = json.loads(messages[1]["content"])

    report = model_input["approved_report"]
    user_question = model_input["analyst_question"]

    assert "analyst@example.com" not in report
    assert "DEMO_PASSWORD_7291" not in user_question

    assert "EV-001" in report
    assert "198.51.100.24" in report

    assert "[REDACTED]" in report
    assert "[REDACTED]" in user_question


@pytest.mark.parametrize(
    "workflow",
    ["alert", "copilot"],
)
def test_privacy_failure_blocks_ollama(monkeypatch, workflow):
    requests = []

    def failing_privacy_engine(text):
        raise PrivacyProtectionError(
            "Local privacy protection failed"
        )

    def forbidden_urlopen(*args, **kwargs):
        requests.append(True)
        pytest.fail("Ollama must not receive a request")

    monkeypatch.setattr(
        llm_client,
        "protect_text",
        failing_privacy_engine,
    )

    monkeypatch.setattr(
        llm_client,
        "urlopen",
        forbidden_urlopen,
    )

    with pytest.raises(PrivacyProtectionError):

        if workflow == "alert":
            llm_client.analyze_alert_with_ollama({
                "alert_id": "SOC-001",
                "description": "Synthetic login alert",
            })

        else:
            llm_client.answer_approved_report_with_ollama(
                "Synthetic approved report",
                "Summarize the investigation",
            )

    assert requests == []


def test_sensitive_alert_field_names_rejected():
    with pytest.raises(PrivacyProtectionError):
        llm_client._protect_alert_data({
            "analyst@example.com": "test value",
        })


def test_nested_credential_fields_redacted():
    original = {
        "records": [
            {
                "password": "DEMO_PASSWORD_7291",
                "client_secret": "DEMO_SECRET_8291",
                "device": "Device-77",
            }
        ]
    }

    sanitized = llm_client._protect_alert_data(original)

    record = sanitized["records"][0]

    assert record["password"] == "[REDACTED]"
    assert record["client_secret"] == "[REDACTED]"
    assert record["device"] == "Device-77"

    assert original["records"][0]["password"] == (
        "DEMO_PASSWORD_7291"
    )


# --------------------------------------------------
# Agentic planner privacy integration
# --------------------------------------------------


def test_planner_payload_removes_sensitive_values(monkeypatch):
    captured = []

    alert = {
        "alert_id": "SOC-001",
        "source": "identity-sim",
        "severity": "high",
        "description": (
            "Failed login alert involving analyst@example.com"
        ),
    }

    verified_case = {
        "case_id": "CASE-001",
        "events": [
            {
                "event_id": "EV-001",
                "time": "2026-11-29T18:42:52Z",
                "source": "identity-sim",
                "type": "successful_login",
                "details": (
                    "Successful login from 198.51.100.24 "
                    "for user-042; "
                    "password=DEMO_PASSWORD_7291"
                ),
            }
        ],
        "known_gaps": [
            "Verify MFA outcome",
            "Contact +1 202-555-0147",
        ],
    }

    original_alert = copy.deepcopy(alert)
    original_case = copy.deepcopy(verified_case)

    available_categories = ["device", "file"]

    def fake_urlopen(request, timeout):
        captured.append(
            json.loads(request.data.decode("utf-8"))
        )

        return io.BytesIO(
            json.dumps({
                "message": {
                    "content": json.dumps({
                        "decision": "device"
                    })
                }
            }).encode("utf-8")
        )

    monkeypatch.setattr(
        llm_client,
        "urlopen",
        fake_urlopen,
    )

    decision = (
        llm_client.plan_next_evidence_category_with_ollama(
            alert,
            verified_case,
            available_categories,
        )
    )

    assert decision == {
        "action": "select",
        "category": "device",
    }

    assert len(captured) == 1

    # Sensitive values must not reach the model.
    serialized = json.dumps(captured[0])

    assert "analyst@example.com" not in serialized
    assert "DEMO_PASSWORD_7291" not in serialized
    assert "+1 202-555-0147" not in serialized

    model_input = json.loads(
        captured[0]["messages"][1]["content"]
    )

    event = model_input["verified_events"][0]

    # Preserve investigation-critical evidence.
    assert event["event_id"] == "EV-001"
    assert event["type"] == "successful_login"
    assert event["time"] == "2026-11-29T18:42:52Z"
    assert event["source"] == "identity-sim"
    assert "198.51.100.24" in event["details"]
    assert "user-042" in event["details"]
    assert "[REDACTED]" in event["details"]

    # Preserve planner authorization and decision schema.
    assert model_input["available_categories"] == [
        "device", "file"
    ]

    assert model_input["has_verified_evidence"] is True

    assert captured[0]["format"]["properties"]["decision"]["enum"] == [
        "device", "file", "finish"
    ]

    # Preserve original validated evidence.
    assert alert == original_alert
    assert verified_case == original_case
    assert available_categories == ["device", "file"]


def test_planner_privacy_failure_blocks_ollama(monkeypatch):
    requests = []

    def failing_privacy_engine(text):
        raise PrivacyProtectionError(
            "Local privacy protection failed"
        )

    def forbidden_urlopen(*args, **kwargs):
        requests.append(True)
        pytest.fail("Planner must not contact Ollama")

    monkeypatch.setattr(
        llm_client,
        "protect_text",
        failing_privacy_engine,
    )

    monkeypatch.setattr(
        llm_client,
        "urlopen",
        forbidden_urlopen,
    )

    with pytest.raises(PrivacyProtectionError):
        llm_client.plan_next_evidence_category_with_ollama(
            {
                "alert_id": "SOC-001",
                "source": "identity-sim",
                "description": "Synthetic login alert",
            },
            None,
            ["authentication"],
        )

    assert requests == []
