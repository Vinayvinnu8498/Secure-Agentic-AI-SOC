"""P5 hardening part 2: cross-process leases, mid-run rollback detection, resume, clock skew."""

import asyncio
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
import json
import os
from contextlib import closing
import sqlite3
import time
from unittest.mock import patch

import pytest

import adaptive_progress_authority as progress
import run_lease
from microsoft_connectors import ClockSkewError, ConnectorError, check_provider_clock


ACCOUNT = "vlab-run@example.test"


def network_case(case_id, **extra):
    return {"id": case_id, "family": "network", "native_process_links": True,
            "authorized_capabilities": ["identity_signins", "endpoint_processes", "network_activity"],
            "events": [{"id": "s1", "kind": "signin", "minute": 120, "account": ACCOUNT},
                       {"id": "p1", "kind": "process", "minute": 125, "instance": "k1"},
                       {"id": "n1", "kind": "network", "minute": 130, "instance": "k1", "account": ACCOUNT}],
            **extra}


# ---------------------------------------------------------------------------
# Cross-process run leases
# ---------------------------------------------------------------------------

def test_lease_excludes_other_holders_until_expiry(tmp_path):
    path = tmp_path / "leases.sqlite3"
    assert run_lease.claim("case-1", holder="proc-a", path=path, now=1000, ttl=60)
    assert not run_lease.claim("case-1", holder="proc-b", path=path, now=1030, ttl=60)
    assert run_lease.claim("case-1", holder="proc-a", path=path, now=1030, ttl=60)      # renew own
    run_lease.release("case-1", holder="proc-b", path=path)                              # not b's to release
    assert not run_lease.claim("case-1", holder="proc-b", path=path, now=1080, ttl=60)
    assert run_lease.claim("case-1", holder="proc-b", path=path, now=1091, ttl=60)      # expired: takeover
    run_lease.release("case-1", holder="proc-b", path=path)
    assert run_lease.claim("case-1", holder="proc-c", path=path, now=1092, ttl=60)
    assert run_lease.claim("case-2", holder="proc-a", path=path, now=1092, ttl=60)      # independent case


@pytest.mark.parametrize("value", ["59", "86401", "abc", "-5", ""])
def test_invalid_lease_configuration_is_rejected(monkeypatch, value):
    monkeypatch.setenv("SOC_RUN_LEASE_SECONDS", value)
    with pytest.raises(ValueError):
        run_lease.lease_seconds()


def test_acquisition_fails_closed_when_lease_store_errors():
    import main

    def broken(*_args, **_kwargs):
        raise sqlite3.OperationalError("disk I/O error")

    with patch.object(run_lease, "claim", broken):
        assert main.claim_acquisition("lease-error-case") is False
    assert "lease-error-case" not in main._ACQUISITION_ACTIVE_THREADS
    assert main.claim_acquisition("lease-error-case") is True
    main.release_acquisition("lease-error-case")


def test_other_process_lease_blocks_api_run_without_provider_calls(tmp_path):
    result = _api(tmp_path, network_case("lease-api"), _start_blocked)
    status, requests = result
    assert status == 409 and requests == []


async def _start_blocked(client, endpoint, headers, lab, body):
    assert run_lease.claim(lab["thread_id"], holder="other-api-process")
    response = await client.post(endpoint + "/adaptive", headers=headers, json=body)
    run_lease.release(lab["thread_id"], holder="other-api-process")
    return response.status_code, list(lab["provider"].requests)


# ---------------------------------------------------------------------------
# Progress authority (unit level)
# ---------------------------------------------------------------------------

@pytest.fixture
def authority_env(tmp_path, monkeypatch):
    from hashlib import sha256

    monkeypatch.setenv("SOC_ADAPTIVE_CHECKPOINT_INTEGRITY_KEY", sha256(b"unit-integrity").hexdigest())
    monkeypatch.setenv("SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_KEY", sha256(b"unit-freshness").hexdigest())
    monkeypatch.setenv("SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_PATH", str(tmp_path / "freshness.sqlite3"))
    monkeypatch.setenv("SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_NAMESPACE", "unit")
    monkeypatch.setenv("SOC_ADAPTIVE_CHECKPOINT_KEY_ID", "unit-key")
    return tmp_path


def _state(count, *, marker=True, tamper=None):
    observations = [{"capability": f"c{i}", "evidence_ids": [f"E{i}"]} for i in range(count)]
    state = {"observations": observations, "decisions": [{"capability": f"c{i}"} for i in range(count)],
             "qualified_evidence_batches": [{"batch": i} for i in range(count)]}
    if tamper is not None:
        state["observations"][tamper] = {"capability": "edited", "evidence_ids": ["E-forged"]}
    if marker is not None:
        state["progress_authority"] = marker
    return state


def test_progress_head_trails_and_advances_by_exact_extension(authority_env):
    case = "case-progress"
    progress.check_progress(_state(0), investigation_id=case, advance=True)
    assert progress.configured_authority().head(case)[0] == 0
    progress.check_progress(_state(1), investigation_id=case, advance=False)     # one ahead: allowed
    assert progress.configured_authority().head(case)[0] == 0                    # read-only did not move
    progress.check_progress(_state(1), investigation_id=case, advance=True)
    progress.check_progress(_state(2), investigation_id=case, advance=True)
    progress.check_progress(_state(2), investigation_id=case, advance=True)      # idempotent
    assert progress.configured_authority().head(case)[0] == 2


@pytest.mark.parametrize("candidate", [
    _state(1),                 # restored older checkpoint
    _state(0),                 # restored initial checkpoint
    _state(4),                 # skipped ahead without recorded predecessor
    _state(3, tamper=0),       # edited history with a valid-looking extension
    _state(2, tamper=1),       # same length, different content
])
def test_rollback_skip_and_divergence_are_refused(authority_env, candidate):
    case = "case-rollback"
    for count in range(3):
        progress.check_progress(_state(count), investigation_id=case, advance=True)
    with pytest.raises(progress.ProgressRollbackError):
        progress.check_progress(candidate, investigation_id=case, advance=True)


def test_forged_authority_row_and_missing_configuration_fail_closed(authority_env, monkeypatch):
    case = "case-forged"
    progress.check_progress(_state(0), investigation_id=case, advance=True)
    progress.check_progress(_state(1), investigation_id=case, advance=True)
    path = progress.configured_authority().path
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("UPDATE progress_heads_v1 SET retrieval_count = 0")
    with pytest.raises(ValueError, match="authentication"):
        progress.check_progress(_state(1), investigation_id=case, advance=True)
    monkeypatch.delenv("SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_PATH")
    for name in ("SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_KEY", "SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_NAMESPACE",
                 "SOC_ADAPTIVE_CHECKPOINT_KEY_ID"):
        monkeypatch.delenv(name)
    with pytest.raises(ValueError, match="required"):
        progress.check_progress(_state(1), investigation_id="other", advance=True)


def test_runs_without_marker_are_unaffected_and_false_marker_is_rejected(authority_env):
    progress.check_progress(_state(5, marker=None), investigation_id="legacy", advance=True)
    with pytest.raises(ValueError, match="marker"):
        progress.check_progress(_state(1, marker=False), investigation_id="legacy", advance=True)


# ---------------------------------------------------------------------------
# Production graph: crash, resume and rollback
# ---------------------------------------------------------------------------

def _api(tmp_path, case, scenario):
    import httpx
    import httpx2
    import jwt
    import adaptive_graph
    import main
    from auth import JWT_ALGORITHM, JWT_AUDIENCE, JWT_ISSUER
    from evaluations.diagnostics.verification_investigation_lab import END, START, lab_environment
    from mcp_server import mcp

    def token(user):
        now = int(time.time())
        return {"Authorization": "Bearer " + jwt.encode(
            dict(sub=user, role="security_analyst", iss=JWT_ISSUER, aud=JWT_AUDIENCE, iat=now, nbf=now,
                 exp=now + 300), os.environ["SOC_JWT_SECRET"], algorithm=JWT_ALGORITHM)}

    async def run():
        app = mcp.streamable_http_app()
        async with mcp.session_manager.run():
            with lab_environment(case, tmp_path) as lab:
                acquisition = adaptive_graph.execute_adaptive_retrieval

                async def local(**kwargs):
                    return await acquisition(**kwargs, transport=httpx2.ASGITransport(app=app))

                lab["local_retrieval"] = local
                lab["token"] = token
                body = {"incident_family": case["family"], "start": START.isoformat(), "end": END.isoformat(),
                        "reasoning_policy": "verification_driven"}
                with patch.object(adaptive_graph, "execute_adaptive_retrieval", local):
                    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app),
                                                 base_url="http://testserver") as client:
                        return await scenario(client, f"/alerts/agent/investigations/{lab['thread_id']}",
                                              token(lab["actor"].user_id), lab, body)

    return asyncio.run(run())


async def _crash_after_retrievals(lab, retrievals):
    """Run the graph directly and stop it as a crash would, after N retrievals."""
    import adaptive_graph
    from adaptive_graph_state import initialize_adaptive_state
    from evaluations.diagnostics.verification_investigation_lab import END, START
    from investigation_capabilities import IncidentFamily, build_investigation_plan
    from microsoft_runtime import resolve_authorized_planning_scope
    from persistent_state import create_checkpointer, state_database_path

    database = state_database_path().with_name("adaptive_investigations.sqlite3")
    bindings = resolve_authorized_planning_scope(lab["actor"], lab["thread_id"], start=START, end=END)
    family = IncidentFamily.NETWORK
    state = initialize_adaptive_state(investigation_id=lab["thread_id"], incident_family=family,
                                      plan=build_investigation_plan(incident_family=family, bindings=bindings))
    state.update(reasoning_policy="verification_driven", temporal_policy_version="1.1", verification_plan=[],
                 progress_authority=True,
                 execution_scope={"owner_id": lab["actor"].user_id, "start": START.isoformat(),
                                  "end": END.isoformat()})
    context = {"actor": lab["actor"], "thread_id": lab["thread_id"], "start": START, "end": END}
    config = {"configurable": {"thread_id": lab["thread_id"], "checkpoint_ns": ""}}
    saver = create_checkpointer(database)
    try:
        graph = adaptive_graph.build_adaptive_graph(checkpointer=saver)
        payload = state
        for _ in range(retrievals):
            await graph.ainvoke(payload, config=config, context=context, interrupt_after=["retrieve"])
            payload = None
        snapshot = graph.get_state(config)
        assert snapshot.next == ("plan",)
        return database, len(snapshot.values["observations"])
    finally:
        saver.conn.close()


def _copy_database(source, target):
    reader, writer = sqlite3.connect(source), sqlite3.connect(target)
    try:
        reader.backup(writer)
    finally:
        reader.close()
        writer.close()


def test_owner_resumes_crashed_run_to_the_same_result(tmp_path):
    from test_verification_driven_investigation import execute

    reference = execute(network_case("resume-api", freshness=True), "verification_driven",
                        tmp_path / "reference")["state"]

    async def scenario(client, endpoint, owner, lab, body):
        await _crash_after_retrievals(lab, 1)
        foreign = await client.post(endpoint + "/adaptive/resume", headers=lab["token"]("someone-else"))
        resumed = await client.post(endpoint + "/adaptive/resume", headers=owner)
        again = await client.post(endpoint + "/adaptive/resume", headers=owner)
        report = await client.get(endpoint + "/adaptive/report", headers=owner)
        return foreign.status_code, resumed, again.status_code, report

    foreign, resumed, again, report = _api(tmp_path / "run", network_case("resume-api", freshness=True), scenario)
    assert foreign == 404
    assert resumed.status_code == 200, resumed.text
    body = resumed.json()
    assert body["resumed"] is True and body["stop_reason"] == reference["stop_reason"]
    assert body["action_executed"] is False and body["requires_human_review"] is True
    assert again == 409                                    # completed runs are not resumable
    assert report.status_code == 200
    decisions = [e["selected_capability"] for e in report.json()["report"]["verification_investigation"]
                 ["decision_history"] if e["selected_capability"]]
    assert decisions == [d["capability"] for d in reference["decisions"]]


def test_restored_older_checkpoint_is_refused_before_any_new_query(tmp_path):
    async def scenario(client, endpoint, owner, lab, body):
        from persistent_state import create_checkpointer

        database, count = await _crash_after_retrievals(lab, 1)
        assert count == 1
        older = tmp_path / "older.sqlite3"
        _copy_database(database, older)
        await _crash_after_retrievals_continue(lab, database, 2)
        requests_before = len(lab["provider"].requests)
        for suffix in ("-wal", "-shm"):
            if os.path.exists(str(database) + suffix):
                os.remove(str(database) + suffix)
        _copy_database(older, database)                     # attacker restores the older snapshot
        resumed = await client.post(endpoint + "/adaptive/resume", headers=owner)
        return resumed, len(lab["provider"].requests) - requests_before

    resumed, new_queries = _api(tmp_path / "run", network_case("rollback-api", freshness=True), scenario)
    assert resumed.status_code == 409
    assert "older than its recorded progress" in resumed.json()["detail"]
    assert new_queries == 0


async def _crash_after_retrievals_continue(lab, database, steps):
    import adaptive_graph
    from evaluations.diagnostics.verification_investigation_lab import END, START
    from persistent_state import create_checkpointer

    context = {"actor": lab["actor"], "thread_id": lab["thread_id"], "start": START, "end": END}
    config = {"configurable": {"thread_id": lab["thread_id"], "checkpoint_ns": ""}}
    saver = create_checkpointer(database)
    try:
        graph = adaptive_graph.build_adaptive_graph(checkpointer=saver)
        for _ in range(steps):
            await graph.ainvoke(None, config=config, context=context, interrupt_after=["retrieve"])
    finally:
        saver.conn.close()


def test_completed_run_restored_to_mid_run_snapshot_cannot_be_replayed(tmp_path):
    async def scenario(client, endpoint, owner, lab, body):
        database, _ = await _crash_after_retrievals(lab, 1)
        older = tmp_path / "older-terminal.sqlite3"
        _copy_database(database, older)
        finished = await client.post(endpoint + "/adaptive/resume", headers=owner)
        assert finished.status_code == 200, finished.text
        for suffix in ("-wal", "-shm"):
            if os.path.exists(str(database) + suffix):
                os.remove(str(database) + suffix)
        _copy_database(older, database)
        report = await client.get(endpoint + "/adaptive/report", headers=owner)
        resumed = await client.post(endpoint + "/adaptive/resume", headers=owner)
        return report.status_code, resumed.status_code, resumed.json()["detail"], list(lab["provider"].requests)

    report, resumed, detail, requests = _api(tmp_path / "run", network_case("rollback-report", freshness=True),
                                             scenario)
    # The restored snapshot is mid-run: no report is served, and re-running it is refused
    # specifically as a rollback (not as "not resumable"), with no repeated provider query.
    assert report == 409
    assert resumed == 409 and "older than its recorded progress" in detail
    assert len(requests) == len(set(requests))


# ---------------------------------------------------------------------------
# Clock skew
# ---------------------------------------------------------------------------

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)


@pytest.mark.parametrize("offset", [-110, -5, 0, 5, 110])
def test_small_clock_differences_are_tolerated(offset):
    assert check_provider_clock(format_datetime(NOW + timedelta(seconds=offset), usegmt=True), now=NOW) == offset


@pytest.mark.parametrize("offset", [-600, -121, 121, 3600])
def test_large_clock_skew_is_refused_by_name(offset):
    with pytest.raises(ClockSkewError):
        check_provider_clock(format_datetime(NOW + timedelta(seconds=offset), usegmt=True), now=NOW)


@pytest.mark.parametrize("header", [None, "", "not a date"])
def test_missing_or_unparseable_date_is_not_judged(header):
    assert check_provider_clock(header, now=NOW) is None


def test_invalid_skew_configuration_fails_closed(monkeypatch):
    monkeypatch.setenv("SOC_MAX_CLOCK_SKEW_SECONDS", "1")
    with pytest.raises(ConnectorError):
        check_provider_clock(format_datetime(NOW, usegmt=True), now=NOW)


def test_connector_refuses_evidence_from_skewed_provider():
    import httpx
    from microsoft_connectors import MicrosoftEvidenceConnector

    skewed = format_datetime(datetime.now(timezone.utc) + timedelta(minutes=30), usegmt=True)

    def handler(request):
        return httpx.Response(200, json={"value": []}, headers={"Date": skewed})

    async def token(_audience):
        return "vlab-token"

    connector = MicrosoftEvidenceConnector(token, transport=httpx.MockTransport(handler))
    start = datetime.now(timezone.utc) - timedelta(hours=1)
    with pytest.raises(ClockSkewError):
        asyncio.run(connector.retrieve("entra_signins", start=start, end=start + timedelta(minutes=30)))


def test_preflight_reports_clock_skew_by_name():
    from microsoft_cloud_preflight import _probe_capability

    class Gateway:
        async def retrieve(self, *_args, **_kwargs):
            raise ClockSkewError("Host clock skew exceeds tolerance")

    status = {}
    asyncio.run(_probe_capability(status, Gateway(), None, "case", "entra_signins", NOW, NOW))
    assert status == {"connectivity": "clock_skew", "telemetry": "rejected"}
