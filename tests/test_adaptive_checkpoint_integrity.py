"""Terminal adaptive report authentication and owner-bound durable review."""

import asyncio
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import jwt
import pytest
from fastapi.testclient import TestClient

import adaptive_runtime
import audit_log
from adaptive_checkpoint_integrity import checkpoint_integrity_update
from adaptive_claim_contract import digest, verify_adaptive_report
from adaptive_graph import build_adaptive_graph
from auth import JWT_ALGORITHM, JWT_AUDIENCE, JWT_ISSUER
from investigation_capabilities import IncidentFamily
from investigation_correlation import correlate_identity_and_alerts
from investigation_synthesis import report_view
from persistent_state import PersistentInvestigationOwners, create_checkpointer
from review_service import ReviewerContext
from test_adaptive_synthesis import CASE, report_for, scenario_records, state_for


@pytest.fixture
def integrity_key(monkeypatch):
    key = "34" * 32
    monkeypatch.setenv("SOC_ADAPTIVE_CHECKPOINT_INTEGRITY_KEY", key)
    return key


def sign_report(state):
    report = report_for(state)
    return {**state, "synthesis_report": report, **checkpoint_integrity_update(state, report=report)}


@pytest.mark.parametrize("change", ("owner", "evidence", "review", "missing_seal", "changed_seal", "case"))
def test_reconciled_mutations_and_replay_fail_checkpoint_authentication(integrity_key, change):
    sealed = sign_report(state_for(scenario_records("weak")))
    assert report_view(sealed, investigation_id=CASE)["report_review_pending"] is True
    altered = deepcopy(sealed)
    if change == "owner":
        altered["execution_scope"]["owner_id"] = "other-authorized-analyst"
    elif change == "evidence":
        replacement = state_for(scenario_records("authentication"))
        altered.update(replacement)
    elif change == "case":
        altered.update(state_for([]))
        altered["investigation_id"] = str(uuid4())
        altered["correlation"] = correlate_identity_and_alerts([], investigation_id=altered["investigation_id"])
    elif change == "missing_seal":
        altered.pop("synthesis_seal")
    elif change == "changed_seal":
        altered["synthesis_seal"]["tag"] = "0" * 64
    case_id = altered["investigation_id"]
    if change == "case":
        from adaptive_claim_contract import compile_adaptive_contract, render_adaptive_report

        contract = compile_adaptive_contract(altered, investigation_id=case_id)
        altered["synthesis_report"] = render_adaptive_report(contract, contract[2], "no_evidence")
    else:
        altered["synthesis_report"] = report_for(altered)
    if change == "review":
        altered["synthesis_review"] = {
            "decision": "approve", "reviewer_id": altered["execution_scope"]["owner_id"],
            "report_sha256": digest(altered["synthesis_report"]), "reviewed_at": datetime.now(timezone.utc).isoformat(),
        }
    # A structurally valid report alone cannot authenticate the changed state.
    verify_adaptive_report(altered, altered["synthesis_report"], investigation_id=case_id)
    with pytest.raises(ValueError, match="seal verification failed"):
        report_view(altered, investigation_id=case_id)


def test_legacy_and_configured_checkpoint_modes_are_explicit(integrity_key, monkeypatch):
    sealed = sign_report(state_for([]))
    monkeypatch.setenv("SOC_ADAPTIVE_CHECKPOINT_INTEGRITY_KEY", "56" * 32)
    with pytest.raises(ValueError, match="seal verification failed"):
        report_view(sealed, investigation_id=CASE)
    monkeypatch.setenv("SOC_ADAPTIVE_CHECKPOINT_INTEGRITY_KEY", "")
    with pytest.raises(ValueError, match="Invalid checkpoint integrity configuration"):
        report_view(sealed, investigation_id=CASE)
    monkeypatch.delenv("SOC_ADAPTIVE_CHECKPOINT_INTEGRITY_KEY")
    with pytest.raises(ValueError, match="configured key"):
        report_view(sealed, investigation_id=CASE)
    sealed.pop("synthesis_seal")
    assert report_view(sealed, investigation_id=CASE)["report_review_pending"] is True


def test_finalized_report_and_review_survive_reopen_and_reject_persisted_edits(integrity_key, tmp_path, monkeypatch):
    from main import app

    jwt_key = "synthetic-jwt-key-for-integrity-fixture"
    monkeypatch.setenv("SOC_JWT_SECRET", jwt_key)
    monkeypatch.setenv("SOC_STATE_DB_PATH", str(tmp_path / "owners.sqlite3"))
    monkeypatch.setattr(audit_log, "AUDIT_LOG_PATH", tmp_path / "audit.jsonl")
    monkeypatch.setattr(adaptive_runtime, "resolve_authorized_planning_scope", lambda *_args, **_kwargs: ())
    actor = ReviewerContext("fixture-owner", "security_analyst")
    case_id = str(uuid4())
    PersistentInvestigationOwners()[case_id] = actor.user_id
    database = tmp_path / "adaptive_investigations.sqlite3"
    config = {"configurable": {"thread_id": case_id, "checkpoint_ns": ""}}
    now = datetime.now(timezone.utc)
    saver = create_checkpointer(database)
    try:
        graph = build_adaptive_graph(checkpointer=saver)
        summary = asyncio.run(adaptive_runtime.start_authorized_adaptive_run(
            graph, actor=actor, thread_id=case_id, incident_family=IncidentFamily.IDENTITY,
            start=now - timedelta(minutes=5), end=now, reasoning_policy="selective"))
        assert summary["synthesis_outcome"] == "no_evidence"
        original_seal = graph.get_state(config).values["synthesis_seal"]
    finally:
        saver.conn.close()

    token = jwt.encode({"sub": actor.user_id, "role": actor.role, "iss": JWT_ISSUER,
                        "aud": JWT_AUDIENCE, "iat": now, "nbf": now, "exp": now + timedelta(minutes=5)},
                       jwt_key, algorithm=JWT_ALGORITHM)
    owner_headers = {"Authorization": f"Bearer {token}"}
    url = f"/alerts/agent/investigations/{case_id}/adaptive/report"
    with TestClient(app) as client:
        pending = client.get(url, headers=owner_headers)
        assert pending.status_code == 200
        assert pending.json()["report_review_pending"] is True
        approved = client.post(url + "/review", headers=owner_headers,
                               json={"report_sha256": pending.json()["report_sha256"], "decision": "approve"})
        assert approved.status_code == 200
        assert approved.json()["analysis_status"] == "human_approved"
        assert client.get(url, headers=owner_headers).json() == approved.json()
        assert integrity_key not in approved.text
        assert original_seal["tag"] not in approved.text

    reopened = create_checkpointer(database)
    try:
        graph = build_adaptive_graph(checkpointer=reopened)
        snapshot = graph.get_state(config)
        assert snapshot.values["synthesis_seal"] != original_seal
        original = deepcopy(snapshot.values["synthesis_review"])
        graph.update_state(snapshot.config, {"synthesis_review": {**original, "decision": "reject"}}, as_node="finalize")
    finally:
        reopened.conn.close()
    with TestClient(app) as client:
        denied = client.get(url, headers=owner_headers)
        assert denied.status_code == 503
        assert denied.json() == {"detail": "Adaptive report unavailable"}
    assert integrity_key not in (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
