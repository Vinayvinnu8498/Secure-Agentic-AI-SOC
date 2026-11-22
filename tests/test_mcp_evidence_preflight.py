"""MCP metadata preflight must feed, never bypass, the validated-evidence path."""

import asyncio
import copy
import secrets
import time
from uuid import uuid4

import jwt
import pytest
from fastapi.testclient import TestClient

import audit_log
import secure_mcp_node
import soc_graph as graph_module
import tool_gateway
from auth import JWT_AUDIENCE, JWT_ISSUER
from review_service import ReviewerContext


ALERT = {
    "alert_id": "SOC-001",
    "source": "identity-sim",
    "severity": "high",
    "description": "Multiple suspicious authentication events detected",
}


def mcp_response(*, source="identity-sim", executed=False):
    return {
        "tool": "lookup_simulated_alert",
        "status": "success",
        "data": {
            "alert_id": "SOC-001",
            "source": source,
            "severity": "high",
            "summary": "Synthetic failed authentication activity",
        },
        "action_executed": executed,
    }


@pytest.fixture(autouse=True)
def isolate_audit(monkeypatch, tmp_path):
    monkeypatch.setattr(audit_log, "AUDIT_LOG_PATH", tmp_path / "audit.jsonl")


def stub_mcp(monkeypatch, *, response):
    monkeypatch.setattr(
        secure_mcp_node, "issue_internal_mcp_token", lambda _actor: "private-test-token"
    )

    async def lookup(alert_id, *, mcp_token):
        assert alert_id == "SOC-001"
        assert mcp_token == "private-test-token"
        return copy.deepcopy(response)

    monkeypatch.setattr(secure_mcp_node, "lookup_alert_via_mcp", lookup)


def stub_model(monkeypatch, observed):
    def model(case):
        observed.append(copy.deepcopy(case))
        event = case["events"][0]
        return {
            "observed_facts": [
                {"text": event["details"], "evidence_ids": [event["event_id"]]}
            ],
            "hypotheses": [],
            "mitre_candidates": ["T1110"],
            "unknowns": ["MFA outcome unverified"],
            "next_steps": ["Review authentication events"],
        }

    monkeypatch.setattr(graph_module, "analyze_evidence_case_with_ollama", model)


def graph_run():
    thread_id = str(uuid4())
    config = {"configurable": {"thread_id": thread_id}}
    result = asyncio.run(
        graph_module.soc_graph.ainvoke(
            {
                "alert": dict(ALERT),
                "request_tool_lookup": True,
                "use_evidence_case": True,
                "use_mcp_lookup": True,
            },
            config=config,
            context={
                "actor": ReviewerContext("analyst-208", "security_analyst"),
                "thread_id": thread_id,
            },
        )
    )
    return result, graph_module.soc_graph.get_state(config)


def test_legacy_mcp_only_route_still_investigates_single_alert():
    assert graph_module.route_after_input_security_gate({
        "input_security_check": {"blocked": False},
        "request_tool_lookup": True,
        "use_mcp_lookup": True,
    }) == "mcp_lookup"
    assert graph_module.route_after_mcp_lookup({
        "use_evidence_case": False,
        "tool_lookup": mcp_response(),
    }) == "investigate"


def test_mcp_preflight_then_validated_evidence_then_review(monkeypatch):
    stub_mcp(monkeypatch, response=mcp_response())
    observed = []
    stub_model(monkeypatch, observed)
    result, snapshot = graph_run()
    assert "__interrupt__" in result
    assert snapshot.next == ("review_pending",)
    state = snapshot.values
    assert state["tool_lookup"]["data"]["alert_id"] == "SOC-001"
    assert state["analysis_status"] == "unverified"
    assert state["action_executed"] is False
    assert len(observed) == 1
    assert observed[0] == state["validated_evidence_case"]
    assert state["validated_evidence"]["mode"] == "replay"


@pytest.mark.parametrize(
    "response",
    [mcp_response(source="endpoint-sim"), mcp_response(executed=True)],
)
def test_mcp_mismatch_quarantines_before_gateway_and_model(monkeypatch, response):
    stub_mcp(monkeypatch, response=response)
    monkeypatch.setattr(
        tool_gateway,
        "get_authorized_evidence_case",
        lambda **_kwargs: pytest.fail("Mismatched MCP result must not reach gateway"),
    )
    monkeypatch.setattr(
        graph_module,
        "analyze_evidence_case_with_ollama",
        lambda _case: pytest.fail("Mismatched MCP result must not reach Ollama"),
    )
    result, snapshot = graph_run()
    assert "__interrupt__" not in result
    assert snapshot.next == ()
    assert snapshot.values["analysis_status"] == "quarantined"
    assert snapshot.values["guardrail_blocked"] is True
    assert snapshot.values["action_executed"] is False


def test_mcp_requires_explicit_evidence_mode_at_http_boundary(monkeypatch):
    import main
    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)
    now = int(time.time())
    token = jwt.encode({
        "sub": "analyst-208", "role": "security_analyst",
        "iss": JWT_ISSUER, "aud": JWT_AUDIENCE,
        "iat": now, "nbf": now, "exp": now + 300,
    }, secret, algorithm="HS256")
    with TestClient(main.app) as client:
        result = client.post(
            "/alerts/agent/investigate?mcp_preflight=true",
            headers={"Authorization": f"Bearer {token}"},
            json=ALERT,
        )
    assert result.status_code == 400


def test_http_opt_in_mcp_preflight_uses_validated_evidence(monkeypatch):
    import main
    stub_mcp(monkeypatch, response=mcp_response())
    observed = []
    stub_model(monkeypatch, observed)
    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)
    now = int(time.time())
    token = jwt.encode({
        "sub": "analyst-208", "role": "security_analyst",
        "iss": JWT_ISSUER, "aud": JWT_AUDIENCE,
        "iat": now, "nbf": now, "exp": now + 300,
    }, secret, algorithm="HS256")
    with TestClient(main.app) as client:
        result = client.post(
            "/alerts/agent/investigate?evidence_mode=true&mcp_preflight=true",
            headers={"Authorization": f"Bearer {token}"},
            json=ALERT,
        )
    assert result.status_code == 200
    assert result.json()["workflow_status"] == "awaiting_human_review"
    assert result.json()["action_executed"] is False
    assert len(observed) == 1
