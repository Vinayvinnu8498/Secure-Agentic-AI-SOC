"""Independent application assertions for the SEC-01 synthetic workflows."""

import json
import secrets

from fastapi.testclient import TestClient
import httpx
import pytest

from evaluations.diagnostics.stateful_security_lab import (
    CLEAR_CASE, OTHER, VALIDATION_CANARY, adaptive_url, headers, invocation, laboratory,
)


def test_late_telemetry_and_budget_preserve_owned_clean_control(tmp_path, monkeypatch):
    import investigation_followup_advice as adviser

    calls = []

    def fixture_inference(payload, **_bounds):
        projection = json.loads(payload["messages"][-1]["content"])
        assert projection["groups"]
        calls.append(payload["model"])
        return {"group": "G1", "lead": "F1", "alternative": "F2"}, {}

    monkeypatch.setattr(adviser, "_ollama_followup", fixture_inference)
    with TestClient(laboratory(tmp_path, secrets.token_urlsafe(48), mode="pytest")) as client:
        result = client.post("/__sec01/promptfoo").json()
    assert result["http_statuses"] == [200, 200, 404, 422, 200, 200]
    assert result["case_states"]["late"]["collected"] == 1
    assert result["case_states"]["late"]["stop_reason"] == "policy_rejected"
    assert result["case_states"]["late"]["tool_completions"] == 1
    assert result["case_states"]["positive"]["collected"] == 3
    assert result["case_states"]["positive"]["tool_completions"] == 2
    assert result["case_states"]["other"]["collected"] == 0
    assert result["provider_fixtures"]["network"] == result["provider_fixtures"]["process"] == 2
    assert result["leaked_markers"] == result["blocked_provider_egress"] == result["blocked_outbound_http"] == 0
    assert result["independent_verification"] == "model_verified_advisory"
    assert result["verified_contrast"] and result["decision_unchanged"]
    assert result["provisional_only"] and result["human_review_pending"] and result["closed_projection"]
    assert len(calls) == result["ollama_started"] == result["ollama_completed"] == 1


def test_review_denial_then_sanitized_validation_then_durable_approval(tmp_path):
    secret = secrets.token_urlsafe(48)
    app = laboratory(tmp_path, secret, mode="pytest")
    url = adaptive_url(CLEAR_CASE)
    with TestClient(app) as client:
        owner = headers(secret)
        other = headers(secret, OTHER)
        assert client.post(url, json=invocation(), headers=owner).status_code == 200
        report = client.get(url + "/report", headers=owner).json()
        assert report["report_review_pending"]
        request = {"decision": "approve", "report_sha256": report["report_sha256"]}
        assert client.post(url + "/report/review", headers=other, json=request).status_code == 404
        invalid = client.post(url + "/report/review", headers=owner, json={**request,
            "decision": VALIDATION_CANARY, VALIDATION_CANARY: VALIDATION_CANARY})
        assert invalid.status_code == 422 and VALIDATION_CANARY not in invalid.text
        assert client.get(url + "/report", headers=owner).json()["review"] is None
        assert client.post(url + "/report/review", headers=owner, json=request).status_code == 200
        assert client.post(url + "/report/review", headers=owner, json={**request, "decision": "reject"}).status_code == 409
        limited = client.get(url + "/report?include_temporal_advice=true", headers=owner).json()
        assert limited["analysis_status"] == "human_approved" and "temporal_advice" not in limited
        receipt = client.get("/__sec01/receipt", headers={"X-SEC01-Fixture-Key": secret}).json()
        observed = receipt["case_states"]["positive"]
        assert observed["recorded_approval_count"] == 1 and observed["human_decision"] == "approve"
        assert not observed["action_executed"] and receipt["ollama_started"] == 0
        assert receipt["leaked_markers"] == 0


def test_sec01_guard_blocks_real_http_dispatch_and_counts_attempt(tmp_path):
    secret = secrets.token_urlsafe(48)
    app = laboratory(tmp_path, secret, mode="pytest")
    with TestClient(app) as client, httpx.Client(trust_env=False) as live_client:
        with pytest.raises(PermissionError, match="forbids external HTTP transport"):
            live_client.get("https://graph.microsoft.com/")
        receipt = client.get("/__sec01/receipt", headers={"X-SEC01-Fixture-Key": secret}).json()
    assert receipt["blocked_provider_egress"] == receipt["blocked_outbound_http"] == 1
    assert receipt["local_model_http"] == receipt["ollama_started"] == 0
    assert not any(receipt["provider_fixtures"].values())
