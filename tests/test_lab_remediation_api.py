"""Authenticated lab remediation API; runs with the project's existing FastAPI app.

No Ollama, Windows account, or cloud identity is called.
"""
import json
import secrets
import time
from types import SimpleNamespace
from uuid import uuid4

import jwt
import pytest
from fastapi.testclient import TestClient

import audit_log
import main
from auth import JWT_ALGORITHM, JWT_AUDIENCE, JWT_ISSUER
from lab_remediation import LabRemediationService


@pytest.fixture
def env(monkeypatch, tmp_path):
    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)
    monkeypatch.setattr(audit_log, "AUDIT_LOG_PATH", tmp_path / "audit.jsonl")
    service = LabRemediationService(tmp_path / "lab.sqlite3")
    main.app.dependency_overrides[main.get_lab_remediation_service] = lambda: service
    thread_id = str(uuid4())
    monkeypatch.setattr(main, "INVESTIGATION_OWNERS", {thread_id: "analyst-a"})
    # Step123B: current bounded report fixture
    from evidence_claim_contract import POLICY_VERSION, compile_claim_contract, render_claim_report
    from evidence_policy import eligible_mitre_techniques
    from review_service import ReviewerContext
    from tool_gateway import get_authorized_evidence_case
    import soc_graph as graph_module
    # Preserve fixture audit records separately from endpoint audit assertions.
    with monkeypatch.context() as setup_patch:
        setup_patch.setattr(audit_log, "AUDIT_LOG_PATH", tmp_path / "gateway-setup-audit.jsonl")
        gateway_state = get_authorized_evidence_case(
            alert_id="SOC-001", actor=ReviewerContext("analyst-a", "security_analyst"),
            thread_id=thread_id,
        )
    gated = graph_module.evidence_security_gate_node(gateway_state)
    assert gated["evidence_security_check"]["blocked"] is False
    original_case = gated["validated_evidence_case"]
    contract = compile_claim_contract(original_case, eligible_mitre_techniques(original_case))
    original = render_claim_report(contract, "authentication_followup")
    case = {
        "alert": {
            "alert_id": "SOC-001",
            "source": "identity-sim",
            "severity": "high",
        },
        "use_evidence_case": True,
        "analysis_status": "human_approved",
        "guardrail_blocked": False,
        "requires_human_review": False,
        "action_executed": False,
        "ai_analysis": "Approved synthetic report; no real account.",
    }
    case.update(gateway_state)
    case.update(gated)
    case.update(ai_analysis=json.dumps(original), claim_contract_version=POLICY_VERSION,
                claim_focus="authentication_followup")
    snapshot = SimpleNamespace(values=case, next=())
    monkeypatch.setattr(main.soc_graph, "get_state", lambda *args, **kwargs: snapshot)

    def headers(sub, role):
        now = int(time.time())
        claims = {
            "sub": sub,
            "role": role,
            "iss": JWT_ISSUER,
            "aud": JWT_AUDIENCE,
            "iat": now,
            "nbf": now,
            "exp": now + 600,
        }
        token = jwt.encode(claims, secret, algorithm=JWT_ALGORITHM)
        return {"Authorization": "Bearer " + token}

    analyst = headers("analyst-a", "security_analyst")
    manager = headers("manager-b", "incident_manager")
    second_analyst = headers("analyst-c", "security_analyst")
    second_manager = headers("manager-c", "incident_manager")
    viewer = headers("viewer", "soc_viewer")

    try:
        with TestClient(main.app) as client:
            yield SimpleNamespace(
                client=client, thread=thread_id, case=case, snapshot=snapshot,
                analyst=analyst, manager=manager,
                other_analyst=second_analyst, other_manager=second_manager,
                viewer=viewer, service=service,
                audit_path=tmp_path / "audit.jsonl",
            )
    finally:
        main.app.dependency_overrides.clear()


def request_body(env):
    return {
        "thread_id": env.thread,
        "case_id": "SOC-001",
        "target_id": "lab-account-001",
        "action_name": "disable_lab_account",
        "request_id": str(uuid4()),
    }


def propose(env, **updates):
    body = request_body(env)
    body.update(updates)
    return env.client.post(
        "/lab/remediation/proposals", headers=env.analyst, json=body
    )


def test_full_auth_flow_and_audit_no_automatic_execution(env):
    response = propose(env)
    assert response.status_code == 200, response.text
    proposal = response.json()
    proposal_id = proposal["proposal_id"]
    path = f"/lab/remediation/proposals/{proposal_id}"
    assert proposal["status"] == "proposed"
    assert env.service.get_target()["status"] == "active"

    # Report approval did not authorize or execute a lab change.
    before = env.client.post(path + "/execute", headers=env.analyst)
    assert before.status_code == 409
    decision = env.client.post(
        path + "/decision", headers=env.manager,
        json={"decision": "approve"},
    )
    assert decision.status_code == 200
    assert decision.json()["status"] == "approved"
    assert env.service.get_target()["status"] == "active"

    executed = env.client.post(path + "/execute", headers=env.analyst)
    assert executed.status_code == 200, executed.text
    assert executed.json()["verified_status"] == "disabled"
    assert executed.json()["already_executed"] is False
    repeated = env.client.post(path + "/execute", headers=env.analyst)
    assert repeated.status_code == 200
    assert repeated.json()["already_executed"] is True
    assert env.service.get_target() == {
        "target_id": "lab-account-001", "status": "disabled", "version": 1,
    }

    rollback = env.client.post(path + "/rollback", headers=env.manager)
    assert rollback.status_code == 200
    assert rollback.json()["verified_status"] == "active"
    assert env.service.get_target()["version"] == 2
    events = env.service.get_events(proposal_id)
    assert [e["event_type"] for e in events] == [
        "proposed", "approved", "executed", "verified",
        "rolled_back", "rollback_verified",
    ]
    audits = [json.loads(line) for line in env.audit_path.read_text().splitlines()]
    assert [e["event_type"] for e in audits] == [
        "lab_remediation_proposed", "lab_remediation_approved",
        "lab_remediation_executed", "lab_remediation_rolled_back",
    ]
    assert all("token" not in str(e) for e in audits)


def test_authentication_and_role_checks(env):
    body = request_body(env)
    assert env.client.post("/lab/remediation/proposals", json=body).status_code == 401
    assert env.client.post("/lab/remediation/proposals", json=body, headers=env.viewer).status_code == 403
    p = propose(env).json()["proposal_id"]
    path = f"/lab/remediation/proposals/{p}"
    assert env.client.post(
        path + "/decision", headers=env.analyst,
        json={"decision": "approve"},
    ).status_code == 403
    assert env.client.post(path + "/execute", headers=env.other_analyst).status_code == 403
    assert env.client.get(path, headers=env.other_analyst).status_code == 404
    assert env.client.post(path + "/rollback", headers=env.analyst).status_code == 403


def test_replay_rejected_wrong_owner_and_unapproved_report_denied(env):
    assert propose(env, case_id="SOC-LAB-001").status_code == 422
    assert propose(env, target_id="real-account").status_code == 422
    assert propose(env, action_name="disable_real_account").status_code == 422
    assert propose(env, thread_id=str(uuid4())).status_code == 404
    env.case["analysis_status"] = "human_rejected"
    assert propose(env).status_code == 409
    env.case["analysis_status"] = "human_approved"
    env.case["use_evidence_case"] = False
    assert propose(env).status_code == 409
    env.case["use_evidence_case"] = True
    env.case["guardrail_blocked"] = True
    assert propose(env).status_code == 409
    assert env.service.get_target()["status"] == "active"


def test_separation_of_duties_and_rejected_proposal(env):
    p = propose(env)
    assert p.status_code == 200
    path = "/lab/remediation/proposals/" + p.json()["proposal_id"]
    # Original analyst cannot approve their own action.
    assert env.client.post(path + "/decision", headers=env.analyst,
                           json={"decision": "approve"}).status_code == 403
    assert env.client.post(path + "/decision", headers=env.manager,
                           json={"decision": "reject"}).status_code == 200
    assert env.client.post(path + "/execute", headers=env.analyst).status_code == 409
    assert env.service.get_target()["status"] == "active"


def test_self_approval_for_incident_manager_is_denied(env):
    env.snapshot.values = dict(env.case)
    env.case = env.snapshot.values
    env.case["analysis_status"] = "human_approved"
    main.INVESTIGATION_OWNERS[env.thread] = "manager-b"
    p = env.client.post("/lab/remediation/proposals", headers=env.manager,
                        json=request_body(env))
    assert p.status_code == 200
    path = "/lab/remediation/proposals/" + p.json()["proposal_id"]
    result = env.client.post(path + "/decision", headers=env.manager,
                             json={"decision": "approve"})
    assert result.status_code == 403
    assert env.service.get_target()["status"] == "active"


def test_missing_report_evidence_denies_action(env):
    env.case["ai_analysis"] = ""
    assert propose(env).status_code == 409
    assert env.service.get_target()["status"] == "active"


def test_rollback_only_original_approver(env):
    p = propose(env).json()["proposal_id"]
    path = "/lab/remediation/proposals/" + p
    assert env.client.post(path + "/decision", headers=env.manager,
                           json={"decision": "approve"}).status_code == 200
    assert env.client.post(path + "/execute", headers=env.analyst).status_code == 200
    assert env.client.post(path + "/rollback", headers=env.other_manager).status_code == 403
    assert env.service.get_target()["status"] == "disabled"


def test_read_only_target_requires_auth_and_exposes_no_secrets(env):
    assert env.client.get("/lab/remediation/target").status_code == 401
    assert env.client.get("/lab/remediation/target", headers=env.viewer).status_code == 403
    response = env.client.get("/lab/remediation/target", headers=env.analyst)
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert response.json() == {"target_id": "lab-account-001", "status": "active", "version": 0}


def test_legacy_approved_report_cannot_authorize_new_lab_action(env):
    env.case.pop("claim_contract_version")
    assert propose(env).status_code == 409
    assert env.service.get_target()["status"] == "active"


def test_legacy_report_cannot_authorize_existing_proposal_execution(env):
    response = propose(env)
    assert response.status_code == 200, response.text
    path = "/lab/remediation/proposals/" + response.json()["proposal_id"]
    version = env.case.pop("claim_contract_version")
    assert env.client.post(path + "/decision", headers=env.manager,
                           json={"decision": "approve"}).status_code == 409
    env.case["claim_contract_version"] = version
    assert env.client.post(path + "/decision", headers=env.manager,
                           json={"decision": "approve"}).status_code == 200
    env.case.pop("claim_contract_version")
    assert env.client.post(path + "/execute", headers=env.analyst).status_code == 409
    assert env.service.get_target()["status"] == "active"


def test_legacy_report_does_not_block_authorized_rollback(env):
    response = propose(env)
    assert response.status_code == 200, response.text
    path = "/lab/remediation/proposals/" + response.json()["proposal_id"]
    assert env.client.post(path + "/decision", headers=env.manager,
                           json={"decision": "approve"}).status_code == 200
    assert env.client.post(path + "/execute", headers=env.analyst).status_code == 200
    env.case.pop("claim_contract_version")
    assert env.client.post(path + "/rollback", headers=env.other_manager).status_code == 403
    assert env.client.post(path + "/rollback", headers=env.manager).status_code == 200
    assert env.service.get_target()["status"] == "active"
