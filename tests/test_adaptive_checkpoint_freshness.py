"""Independent monotonic checkpoint acceptance and replay regression fixtures."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
import sqlite3
from uuid import uuid4

from fastapi.testclient import TestClient
import jwt
import pytest

import adaptive_runtime
import audit_log
from adaptive_checkpoint_integrity import checkpoint_integrity_update, publish_checkpoint_review
from adaptive_claim_contract import digest
from adaptive_graph import build_adaptive_graph
from auth import JWT_ALGORITHM, JWT_AUDIENCE, JWT_ISSUER
from investigation_capabilities import IncidentFamily
from investigation_synthesis import audit, report_view
from persistent_state import PersistentInvestigationOwners, create_checkpointer
from review_service import ReviewerContext
from test_adaptive_synthesis import CASE, report_for, state_for


@pytest.fixture
def fresh_authority(tmp_path, monkeypatch):
    path = tmp_path / "authority" / "case-heads.sqlite3"
    path.parent.mkdir()
    monkeypatch.setenv("SOC_ADAPTIVE_CHECKPOINT_INTEGRITY_KEY", "34" * 32)
    monkeypatch.setenv("SOC_ADAPTIVE_CHECKPOINT_KEY_ID", "first")
    monkeypatch.setenv("SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_KEY", "65" * 32)
    monkeypatch.setenv("SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_PATH", str(path))
    monkeypatch.setenv("SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_NAMESPACE", "fixture-authority")
    monkeypatch.setattr(audit_log, "AUDIT_LOG_PATH", tmp_path / "audit.jsonl")
    return path


def pending_report():
    state = state_for([])
    report = report_for(state)
    return {**state, "synthesis_report": report, **checkpoint_integrity_update(state, report=report)}


def publish_fixture_review(state):
    review = state["synthesis_review"]
    event = "adaptive_report_review_approved" if review["decision"] == "approve" else "adaptive_report_review_rejected"
    actor = ReviewerContext(review["reviewer_id"], "security_analyst")
    audit(event, "success", actor=actor, investigation_id=state["investigation_id"])
    publish_checkpoint_review(state)


def reviewed_report(state, *, decision="approve", publish=True):
    report = state["synthesis_report"]
    review = {"decision": decision, "reviewer_id": state["execution_scope"]["owner_id"],
              "report_sha256": digest(report), "reviewed_at": "2024-01-01T00:00:00+00:00"}
    sealed = checkpoint_integrity_update(state, report=report, review=review)
    updated = {**state, "synthesis_review": review, **sealed}
    if publish:
        publish_fixture_review(updated)
    return updated


def test_reserved_review_is_private_until_terminal_audit_and_publication(fresh_authority):
    from adaptive_graph_state import validate_adaptive_checkpoint

    pending = pending_report()
    reserved = reviewed_report(pending, publish=False)
    validate_adaptive_checkpoint(reserved, investigation_id=CASE, unpublished_review=True)
    for state in (pending, reserved):
        with pytest.raises(ValueError, match="freshness verification failed"):
            report_view(state, investigation_id=CASE)
    assert not audit_log.AUDIT_LOG_PATH.exists()
    publish_fixture_review(reserved)
    assert report_view(reserved, investigation_id=CASE)["analysis_status"] == "human_approved"
    assert '"event_type": "adaptive_report_review_approved"' in audit_log.AUDIT_LOG_PATH.read_text(encoding="utf-8")
    with pytest.raises(ValueError, match="transition rejected"):
        publish_checkpoint_review(reserved)


def test_generation_supersedes_old_authentic_state_even_when_clock_moves_back(fresh_authority):
    pending = pending_report()
    assert pending["synthesis_seal"]["generation"] == 1
    assert report_view(pending, investigation_id=CASE)["report_review_pending"]
    reviewed = reviewed_report(pending)
    assert reviewed["synthesis_seal"]["generation"] == 2
    assert reviewed["synthesis_seal"]["previous_tag"] == pending["synthesis_seal"]["tag"]
    assert report_view(reviewed, investigation_id=CASE)["analysis_status"] == "human_approved"
    with pytest.raises(ValueError, match="freshness verification failed"):
        report_view(pending, investigation_id=CASE)
    with pytest.raises(ValueError, match="transition rejected"):
        reviewed_report(pending, decision="reject")


def test_stale_or_missing_authority_never_reauthorizes_old_state(fresh_authority, monkeypatch):
    pending = pending_report()
    reviewed = reviewed_report(pending)
    assert report_view(reviewed, investigation_id=CASE)["analysis_status"] == "human_approved"
    restored = fresh_authority.read_bytes()
    with closing(sqlite3.connect(fresh_authority)) as connection, connection:
        connection.execute("UPDATE checkpoint_heads_v1 SET generation = 1")
    for state in (pending, reviewed):
        with pytest.raises(ValueError, match="failed authentication"):
            report_view(state, investigation_id=CASE)

    fresh_authority.unlink()
    with pytest.raises(ValueError, match="authority unavailable"):
        report_view(reviewed, investigation_id=CASE)
    fresh_authority.write_bytes(restored)
    assert report_view(reviewed, investigation_id=CASE)["analysis_status"] == "human_approved"

    for suffix in ("PATH", "KEY", "NAMESPACE"):
        monkeypatch.delenv("SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_" + suffix)
    monkeypatch.delenv("SOC_ADAPTIVE_CHECKPOINT_KEY_ID")
    with pytest.raises(ValueError, match="freshness authority is required"):
        report_view(reviewed, investigation_id=CASE)


def test_older_signed_generation_is_rejected_after_signing_key_rotation(fresh_authority, monkeypatch):
    pending = pending_report()
    monkeypatch.setenv("SOC_ADAPTIVE_CHECKPOINT_INTEGRITY_KEY", "78" * 32)
    monkeypatch.setenv("SOC_ADAPTIVE_CHECKPOINT_KEY_ID", "second")
    with pytest.raises(ValueError, match="seal verification failed"):
        report_view(pending, investigation_id=CASE)
    monkeypatch.setenv("SOC_ADAPTIVE_CHECKPOINT_VERIFY_KEYS", json.dumps({"first": "34" * 32}))
    assert report_view(pending, investigation_id=CASE)["analysis_status"] == "unverified"
    reviewed = reviewed_report(pending)
    assert reviewed["synthesis_seal"]["key_id"] == "second"
    with pytest.raises(ValueError, match="freshness verification failed"):
        report_view(pending, investigation_id=CASE)
    monkeypatch.delenv("SOC_ADAPTIVE_CHECKPOINT_VERIFY_KEYS")
    assert report_view(reviewed, investigation_id=CASE)["analysis_status"] == "human_approved"
    monkeypatch.setenv("SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_KEY", "78" * 32)
    with pytest.raises(ValueError, match="Invalid checkpoint freshness configuration"):
        report_view(reviewed, investigation_id=CASE)


def test_competing_writers_can_only_advance_the_same_generation_once(fresh_authority):
    pending = pending_report()

    def attempt(decision):
        try:
            return reviewed_report(pending, decision=decision)
        except ValueError as failure:
            assert str(failure) == "Checkpoint freshness transition rejected"
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        successors = [state for state in pool.map(attempt, ("approve", "reject")) if state is not None]
    successor, = successors
    assert successor["synthesis_seal"]["generation"] == 2
    assert report_view(successor, investigation_id=CASE)["analysis_status"] in {"human_approved", "human_rejected"}
    with pytest.raises(ValueError, match="freshness verification failed"):
        report_view(pending, investigation_id=CASE)


def test_generation_without_checkpoint_write_fails_closed_until_exact_recovery(fresh_authority):
    persisted = pending_report()
    advanced = reviewed_report(persisted, publish=False)
    with pytest.raises(ValueError, match="freshness verification failed"):
        report_view(persisted, investigation_id=CASE)
    forged_recovery = deepcopy(advanced)
    forged_recovery["synthesis_review"]["decision"] = "reject"
    with pytest.raises(ValueError, match="seal verification failed"):
        report_view(forged_recovery, investigation_id=CASE)
    with pytest.raises(ValueError, match="freshness verification failed"):
        report_view(advanced, investigation_id=CASE)
    publish_fixture_review(advanced)
    assert report_view(advanced, investigation_id=CASE)["analysis_status"] == "human_approved"


def test_authority_cannot_share_checkpoint_database(fresh_authority):
    saver = create_checkpointer(fresh_authority)
    try:
        with pytest.raises(ValueError, match="databases must be distinct"):
            build_adaptive_graph(checkpointer=saver)
    finally:
        saver.conn.close()


@pytest.fixture
def owned_fresh_report(fresh_authority, tmp_path, monkeypatch):
    from main import app

    jwt_key = "freshness-workflow-fixture-jwt-key"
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
        asyncio.run(adaptive_runtime.start_authorized_adaptive_run(
            graph, actor=actor, thread_id=case_id, incident_family=IncidentFamily.IDENTITY,
            start=now - timedelta(minutes=5), end=now, reasoning_policy="selective"))
        generation_one = graph.get_state(config).values["synthesis_seal"]
        assert generation_one["generation"] == 1
    finally:
        saver.conn.close()

    token = jwt.encode({"sub": actor.user_id, "role": actor.role, "iss": JWT_ISSUER, "aud": JWT_AUDIENCE,
                        "iat": now, "nbf": now, "exp": now + timedelta(minutes=5)}, jwt_key, algorithm=JWT_ALGORITHM)
    headers = {"Authorization": f"Bearer {token}"}
    url = f"/alerts/agent/investigations/{case_id}/adaptive/report"
    def snapshot_values(update=None):
        reopened = create_checkpointer(database)
        try:
            graph = build_adaptive_graph(checkpointer=reopened)
            snapshot = graph.get_state(config)
            if update is not None:
                graph.update_state(snapshot.config, update, as_node="finalize")
            return snapshot.values
        finally:
            reopened.conn.close()

    return app, headers, url, snapshot_values, generation_one


def test_report_and_review_routes_reject_old_generation_after_reopen(owned_fresh_report):
    app, headers, url, snapshot_values, generation_one = owned_fresh_report
    with TestClient(app) as client:
        pending = client.get(url, headers=headers)
        request = {"report_sha256": pending.json()["report_sha256"], "decision": "approve"}
        approved = client.post(url + "/review", headers=headers, json=request)
        assert approved.status_code == 200
        assert approved.json()["analysis_status"] == "human_approved"

    current = snapshot_values({"synthesis_review": None, "synthesis_seal": generation_one})
    assert current["synthesis_seal"]["generation"] == 2
    with TestClient(app) as client:
        for response in (client.get(url, headers=headers), client.post(url + "/review", headers=headers, json=request)):
            assert response.status_code == 503
            assert response.json() == {"detail": "Adaptive report unavailable"}
    snapshot_values({"synthesis_review": current["synthesis_review"], "synthesis_seal": current["synthesis_seal"]})
    with TestClient(app) as client:
        restored = client.get(url, headers=headers)
        assert restored.json() == approved.json()
        assert "generation" not in restored.json() and current["synthesis_seal"]["tag"] not in restored.text
    event_log = audit_log.AUDIT_LOG_PATH.read_text(encoding="utf-8")
    assert event_log.count('"event_type": "adaptive_report_review_requested"') == 1
    assert event_log.count('"event_type": "adaptive_report_review_approved"') == 1


@pytest.mark.parametrize("failure", ["terminal_audit", "publication"])
def test_failed_review_publication_stays_closed_on_reopen_and_recovery(owned_fresh_report, monkeypatch, failure):
    import adaptive_checkpoint_integrity

    app, headers, url, snapshot_values, generation_one = owned_fresh_report
    if failure == "terminal_audit":
        write = audit_log.write_audit_event

        def unavailable(event, *args, **kwargs):
            if event == "adaptive_report_review_approved":
                raise RuntimeError("Fixture terminal audit unavailable")
            return write(event, *args, **kwargs)

        monkeypatch.setattr(audit_log, "write_audit_event", unavailable)
    else:
        def unavailable(_state):
            raise ValueError("Fixture publication unavailable")

        monkeypatch.setattr(adaptive_checkpoint_integrity, "publish_checkpoint_review", unavailable)

    with TestClient(app) as client:
        pending = client.get(url, headers=headers)
        assert pending.status_code == 200
        request = {"report_sha256": pending.json()["report_sha256"], "decision": "approve"}
        failed = client.post(url + "/review", headers=headers, json=request)
        assert failed.status_code == 503
        assert failed.json() == {"detail": "Adaptive report unavailable"}

    reserved = snapshot_values({"synthesis_review": None, "synthesis_seal": generation_one})
    assert reserved["synthesis_seal"]["generation"] == 2
    assert reserved["synthesis_review"]["decision"] == "approve"
    with TestClient(app) as client:
        assert client.get(url, headers=headers).status_code == 503  # valid older generation
        # A forged same-generation recovery cannot change the authenticated review.
        forged = {**reserved["synthesis_review"], "decision": "reject"}
        snapshot_values({"synthesis_review": forged, "synthesis_seal": reserved["synthesis_seal"]})
        assert client.get(url, headers=headers).status_code == 503
        # Restoring the exact durable reserved snapshot still cannot publish it.
        snapshot_values({"synthesis_review": reserved["synthesis_review"], "synthesis_seal": reserved["synthesis_seal"]})
        assert client.get(url, headers=headers).status_code == 503
        assert client.post(url + "/review", headers=headers, json=request).status_code == 503

    events = [json.loads(line)["event_type"] for line in audit_log.AUDIT_LOG_PATH.read_text(encoding="utf-8").splitlines()]
    assert events.count("adaptive_report_review_requested") == 1
    assert events.count("adaptive_report_review_approved") == int(failure == "publication")
