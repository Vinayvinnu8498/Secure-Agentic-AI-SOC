"""Standalone lab-only service tests; no network, LangGraph, or real accounts."""
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest

from lab_remediation import (
    LAB_CASE_ID, LAB_TARGET_ID, LabActor, LabConflict, LabRemediationService,
)


ANALYST = LabActor("analyst-a", "security_analyst")
MANAGER = LabActor("manager-b", "incident_manager")
WRONG = LabActor("visitor-x", "viewer")


@pytest.fixture
def env(tmp_path):
    now = [1000.0]
    path = tmp_path / "lab.sqlite3"
    svc = LabRemediationService(path, clock=lambda: now[0])
    return svc, path, now


def propose(svc, *, actor=ANALYST, request_id=None, **kwargs):
    return svc.create_proposal(
        case_id=kwargs.get("case_id", LAB_CASE_ID),
        thread_id=kwargs.get("thread_id", str(uuid4())),
        target_id=kwargs.get("target_id", LAB_TARGET_ID),
        request_id=request_id or str(uuid4()),
        actor=actor,
    )


def approved(svc):
    p = propose(svc)
    return svc.decision(p["proposal_id"], decision="approve", actor=MANAGER)


def test_full_action_and_rollback_with_durable_events(env):
    svc, _, _ = env
    p = approved(svc)
    assert svc.get_target() == {"target_id": LAB_TARGET_ID, "status": "active", "version": 0}
    r = svc.execute(p["proposal_id"], actor=ANALYST)
    assert r["verified_status"] == "disabled" and not r["already_executed"]
    assert svc.get_target()["version"] == 1
    rollback = svc.rollback(p["proposal_id"], actor=MANAGER)
    assert rollback["verified_status"] == "active"
    assert svc.get_target()["version"] == 2
    assert [e["event_type"] for e in svc.get_events(p["proposal_id"])] == [
        "proposed", "approved", "executed", "verified", "rolled_back", "rollback_verified"
    ]


def test_nonapproved_and_rejected_never_execute(env):
    svc, _, _ = env
    p = propose(svc)
    with pytest.raises(LabConflict):
        svc.execute(p["proposal_id"], actor=ANALYST)
    svc.decision(p["proposal_id"], decision="reject", actor=MANAGER)
    with pytest.raises(LabConflict):
        svc.execute(p["proposal_id"], actor=ANALYST)
    assert svc.get_target()["status"] == "active"


def test_self_approval_denied(env):
    svc, _, _ = env
    p = propose(svc, actor=MANAGER)
    with pytest.raises(PermissionError):
        svc.decision(p["proposal_id"], decision="approve", actor=MANAGER)


def test_unprivileged_roles_rejected(env):
    svc, _, _ = env
    with pytest.raises(PermissionError):
        propose(svc, actor=WRONG)
    p = propose(svc)
    with pytest.raises(PermissionError):
        svc.decision(p["proposal_id"], decision="approve", actor=WRONG)
    svc.decision(p["proposal_id"], decision="approve", actor=MANAGER)
    with pytest.raises(PermissionError):
        svc.execute(p["proposal_id"], actor=WRONG)
    with pytest.raises(PermissionError):
        svc.rollback(p["proposal_id"], actor=WRONG)


def test_replay_windows_case_and_arbitrary_target_denied(env):
    svc, _, _ = env
    with pytest.raises(PermissionError):
        propose(svc, case_id="SOC-LAB-001")
    with pytest.raises(PermissionError):
        propose(svc, target_id="real-account@company.com")


def test_expired_proposal_cannot_approve(env):
    svc, _, now = env
    p = propose(svc)
    now[0] += 901
    with pytest.raises(LabConflict):
        svc.decision(p["proposal_id"], decision="approve", actor=MANAGER)


def test_expired_approval_cannot_execute(env):
    svc, _, now = env
    p = approved(svc)
    now[0] += 901
    with pytest.raises(LabConflict):
        svc.execute(p["proposal_id"], actor=ANALYST)


def test_execute_idempotent_even_after_restart(env):
    svc, path, now = env
    p = approved(svc)
    svc.execute(p["proposal_id"], actor=ANALYST)
    after_restart = LabRemediationService(path, clock=lambda: now[0])
    second = after_restart.execute(p["proposal_id"], actor=ANALYST)
    assert second["already_executed"] is True
    assert after_restart.get_target()["version"] == 1
    assert [e["event_type"] for e in after_restart.get_events(p["proposal_id"])].count("executed") == 1


def test_idempotency_request_id_cannot_be_rebound(env):
    svc, _, _ = env
    request_id = str(uuid4())
    thread_id = str(uuid4())
    p1 = propose(svc, request_id=request_id, thread_id=thread_id)
    p2 = propose(svc, request_id=request_id, thread_id=thread_id)
    assert p1 == p2
    with pytest.raises(LabConflict):
        propose(svc, request_id=request_id, thread_id=str(uuid4()))


def test_second_proposal_cannot_execute_stale_precondition(env):
    svc, _, _ = env
    p1 = approved(svc)
    p2 = approved(svc)
    svc.execute(p1["proposal_id"], actor=ANALYST)
    with pytest.raises(LabConflict):
        svc.execute(p2["proposal_id"], actor=ANALYST)
    assert svc.get_target()["version"] == 1


def test_concurrent_execute_only_once(env):
    svc, _, _ = env
    p = approved(svc)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(
            lambda _: svc.execute(p["proposal_id"], actor=ANALYST), range(4)
        ))
    assert sum(not r["already_executed"] for r in results) == 1
    assert svc.get_target()["version"] == 1
    assert [e["event_type"] for e in svc.get_events(p["proposal_id"])].count("executed") == 1


def test_rollback_wrong_manager_denied(env):
    svc, _, _ = env
    p = approved(svc)
    svc.execute(p["proposal_id"], actor=ANALYST)
    with pytest.raises(PermissionError):
        svc.rollback(p["proposal_id"], actor=LabActor("manager-c", "incident_manager"))
    assert svc.get_target()["status"] == "disabled"


def test_rollback_is_idempotent(env):
    svc, _, _ = env
    p = approved(svc)
    svc.execute(p["proposal_id"], actor=ANALYST)
    svc.rollback(p["proposal_id"], actor=MANAGER)
    again = svc.rollback(p["proposal_id"], actor=MANAGER)
    assert again["already_rolled_back"] is True
    assert svc.get_target()["version"] == 2


def test_rollback_precondition_conflict(env):
    svc, _, _ = env
    p = approved(svc)
    svc.execute(p["proposal_id"], actor=ANALYST)
    with svc._transaction() as db:  # deliberate test-only mutation of target
        db.execute("UPDATE lab_targets SET version=version+1 WHERE target_id=?", (LAB_TARGET_ID,))
    with pytest.raises(LabConflict):
        svc.rollback(p["proposal_id"], actor=MANAGER)
    assert svc.get_target()["status"] == "disabled"


def test_reject_duplicate_decision_and_invalid_identifier(env):
    svc, _, _ = env
    p = propose(svc)
    svc.decision(p["proposal_id"], decision="reject", actor=MANAGER)
    with pytest.raises(LabConflict):
        svc.decision(p["proposal_id"], decision="approve", actor=MANAGER)
    with pytest.raises(ValueError):
        svc.execute("non-uuid", actor=ANALYST)


def test_pending_proposal_survives_restart_and_can_finish(env):
    svc, path, now = env
    p = propose(svc)
    resumed = LabRemediationService(path, clock=lambda: now[0])
    resumed.decision(p["proposal_id"], decision="approve", actor=MANAGER)
    r = resumed.execute(p["proposal_id"], actor=ANALYST)
    assert r["verified_status"] == "disabled"
    assert resumed.get_target()["version"] == 1


def test_other_analyst_cannot_execute_or_retry_approved_action(env):
    svc, _, _ = env
    p = approved(svc)
    other = LabActor("analyst-c", "security_analyst")
    with pytest.raises(PermissionError):
        svc.execute(p["proposal_id"], actor=other)
    svc.execute(p["proposal_id"], actor=ANALYST)
    with pytest.raises(PermissionError):
        svc.execute(p["proposal_id"], actor=other)


def test_other_manager_cannot_claim_completed_rollback(env):
    svc, _, _ = env
    p = approved(svc)
    svc.execute(p["proposal_id"], actor=ANALYST)
    svc.rollback(p["proposal_id"], actor=MANAGER)
    with pytest.raises(PermissionError):
        svc.rollback(p["proposal_id"], actor=LabActor("manager-c", "incident_manager"))


def test_disable_again_after_rollback_requires_fresh_target_version(env):
    svc, _, _ = env
    old = approved(svc)
    svc.execute(old["proposal_id"], actor=ANALYST)
    svc.rollback(old["proposal_id"], actor=MANAGER)
    fresh = approved(svc)
    assert fresh["expected_version"] == 2
    assert svc.execute(fresh["proposal_id"], actor=ANALYST)["verified_status"] == "disabled"
    assert svc.get_target()["version"] == 3
