import asyncio
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import os
import sqlite3

from fastapi.testclient import TestClient
import httpx2
import jwt
import pytest

import adaptive_graph
import microsoft_runtime
from adaptive_runtime import start_authorized_adaptive_run
from audit_integrity import AuditIntegritySettings, verify_integrity
from auth import JWT_ALGORITHM, JWT_AUDIENCE, JWT_ISSUER
from investigation_capabilities import IncidentFamily
from microsoft_connector_config import MicrosoftConnectorConfig
from persistent_state import create_checkpointer
from secure_microsoft_node import validate_microsoft_response
from segmented_audit_integrity import initialize_segmented_integrity
from test_adaptive_checkpoint_freshness import fresh_authority
from test_mcp_tool_execution import execute_mcp_request, mcp
from test_microsoft_runtime import ACTOR, END, START, TENANT, create_microsoft_mcp_token, environment
from test_sentinel_audit_runtime import (
    GRAPH_TOKEN, LOG_TOKEN, RAW_ACTOR, RAW_EVENT, RAW_IP, RAW_SECRET, RAW_TARGET, audit_workspace,
)


@pytest.mark.parametrize("canary", ["native-id@example.test", "192.0.2.242"])
def test_opaque_live_identifier_is_rejected_before_mcp_release(environment, monkeypatch, canary):
    monkeypatch.setenv("SOC_CORRELATION_KEY", bytes(range(32)).hex())
    original_connector = microsoft_runtime.MicrosoftEvidenceConnector

    class FixtureConnector(original_connector):
        async def retrieve(self, *args, **kwargs):
            result = await super().retrieve(*args, **kwargs)
            result["records"][0]["id"] = canary
            return result

    monkeypatch.setattr(microsoft_runtime, "MicrosoftEvidenceConnector", FixtureConnector)
    token = create_microsoft_mcp_token(monkeypatch, ACTOR)
    result = asyncio.run(execute_mcp_request(token, "lookup_microsoft_evidence", {
        "thread_id": environment["thread_id"], "capability": "entra_signins",
        "start": START.isoformat(), "end": END.isoformat(), "limit": 5,
    }))
    assert environment["calls"] == ["token", "evidence"]
    assert result.is_error and canary not in str(result.content)
    assert canary not in json.dumps(environment["audits"])
    assert not any(event["outcome"] == "completed" for event in environment["audits"])


@pytest.mark.parametrize("canary", ["reply-id@example.test", "203.0.113.27"])
def test_mcp_response_cannot_insert_sensitive_native_identifier(environment, monkeypatch, canary):
    monkeypatch.setenv("SOC_CORRELATION_KEY", bytes(range(32)).hex())
    case = environment["thread_id"]
    capability = "entra_signins"
    gateway = microsoft_runtime.build_microsoft_gateway(ACTOR, case)
    payload = asyncio.run(gateway.retrieve(
        ACTOR, case_id=case, capability=capability, start=START, end=END, limit=5,
    ))
    context = {"thread_id": case, "capability": capability, "start": START, "end": END, "limit": 5}
    config = MicrosoftConnectorConfig(TENANT, None, frozenset({capability}))
    assert validate_microsoft_response(payload, context=context, config=config) == payload
    record, = payload["qualified_evidence"]["records"]
    assert record["source_event_id"] == "runtime-fixture-001"
    record["source_event_id"] = canary
    with pytest.raises(PermissionError, match="^Sensitive native evidence identity denied$"):
        validate_microsoft_response(payload, context=context, config=config)


def test_adaptive_snapshot_restore_response_and_segmented_audit_are_minimized(
    audit_workspace, fresh_authority, monkeypatch, tmp_path,
):
    from main import app

    case, _, _, mcp_token, requests, _, _ = audit_workspace
    owner_db = tmp_path / "investigations.sqlite3"
    adaptive_db = tmp_path / "adaptive_investigations.sqlite3"
    for key, value in {
        "PATH": str(tmp_path / "audit-ledger.sqlite3"),
        "HEAD_PATH": str(tmp_path / "audit-head.sqlite3"),
        "STREAM": "privacy-snapshot-fixture",
        "KEY": "b2" * 32,
        "HEAD_KEY": "c3" * 32,
    }.items():
        monkeypatch.setenv("SOC_AUDIT_INTEGRITY_" + key, value)
    settings = AuditIntegritySettings.from_environment()
    initialize_segmented_integrity(settings)

    transport = httpx2.ASGITransport(app=mcp.streamable_http_app())
    retrieve = adaptive_graph.execute_adaptive_retrieval

    async def retrieve_locally(**kwargs):
        return await retrieve(**kwargs, transport=transport)

    monkeypatch.setattr(adaptive_graph, "execute_adaptive_retrieval", retrieve_locally)

    async def investigate(graph):
        async with mcp.session_manager.run():
            return await start_authorized_adaptive_run(
                graph, actor=ACTOR, thread_id=case, incident_family=IncidentFamily.PRIVILEGE,
                start=START, end=END, reasoning_policy="evidence_guided",
            )

    saver = create_checkpointer(adaptive_db)
    with closing(saver.conn):
        graph = adaptive_graph.build_adaptive_graph(checkpointer=saver)
        assert asyncio.run(investigate(graph))["progress"]["record_count"] == 7

    def headers(subject):
        now = datetime.now(timezone.utc)
        return {"Authorization": "Bearer " + jwt.encode({
            "sub": subject, "role": ACTOR.role, "iss": JWT_ISSUER, "aud": JWT_AUDIENCE,
            "iat": now, "nbf": now, "exp": now + timedelta(minutes=5),
        }, os.environ["SOC_JWT_SECRET"], algorithm=JWT_ALGORITHM)}

    url = f"/alerts/agent/investigations/{case}/adaptive/report"
    owner, outsider = headers(ACTOR.user_id), headers("different-fixture-owner")
    with TestClient(app) as client:
        pending = client.get(url, headers=owner)
        assert pending.status_code == 200 and pending.json()["report_review_pending"]
        published = client.post(url + "/review", headers=owner, json={
            "report_sha256": pending.json()["report_sha256"], "decision": "approve",
        })
        assert published.status_code == 200 and published.json()["analysis_status"] == "human_approved"

    # Restore only the application databases. Retain the independent lab head
    # and the audit ledger at their current positions.
    restored = tmp_path / "restored"
    restored.mkdir()
    for database in (owner_db, adaptive_db):
        with closing(sqlite3.connect(database)) as source, closing(sqlite3.connect(restored / database.name)) as target:
            source.backup(target)
    monkeypatch.setenv("SOC_STATE_DB_PATH", str(restored / owner_db.name))
    provider_calls = tuple(requests)
    with TestClient(app) as client:
        denied = client.get(url, headers=outsider)
        report = client.get(url + "?include_temporal_advice=true", headers=owner)
    assert denied.status_code == 404 and denied.json() == {"detail": "Investigation unavailable"}
    assert report.status_code == 200 and report.json() == published.json()
    assert "no-store" in report.headers["Cache-Control"]
    assert "temporal_advice" not in report.json() and report.json()["action_executed"] is False
    assert tuple(requests) == provider_calls

    verified = verify_integrity(settings)
    assert verified["sequence"] > 0
    with closing(sqlite3.connect(settings.path)) as audit_db:
        events = [json.loads(item[0]) for item in audit_db.execute("SELECT event_json FROM audit_events_v2")]
    assert sum(event["event_type"] == "adaptive_report_review_approved" for event in events) == 1
    assert sum(event["event_type"] == "microsoft_evidence_completed" for event in events) == 2

    durable = [path.read_bytes() for path in tmp_path.rglob("*.sqlite3*") if path.is_file()]
    exported = [reply.content for reply in (pending, published, denied, report)]
    secrets = (RAW_TARGET, RAW_ACTOR, RAW_EVENT, RAW_IP, RAW_SECRET, LOG_TOKEN, GRAPH_TOKEN, mcp_token,
               owner["Authorization"].removeprefix("Bearer "), "b2" * 32, "c3" * 32,
               os.environ["SOC_JWT_SECRET"], os.environ["SOC_ADAPTIVE_CHECKPOINT_INTEGRITY_KEY"],
               os.environ["SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_KEY"])
    for marker in secrets:
        assert not any(marker.encode() in surface for surface in (*durable, *exported))


def test_acquisition_time_never_trips_the_privacy_filter(environment, monkeypatch):
    # GitHub CI run #19 (2026-12-22): an acquisition time like ...T00:20:06.984769 was read as a phone number,
    # so admission refused real evidence at random. Freeze "now" on such a value: retrieval must still succeed.
    import microsoft_evidence

    class FrozenClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 12, 22, 0, 20, 6, 984769, tzinfo=tz)

    monkeypatch.setattr(microsoft_evidence, "datetime", FrozenClock)
    monkeypatch.setenv("SOC_CORRELATION_KEY", bytes(range(32)).hex())
    case = environment["thread_id"]
    gateway = microsoft_runtime.build_microsoft_gateway(ACTOR, case)
    payload = asyncio.run(gateway.retrieve(
        ACTOR, case_id=case, capability="entra_signins", start=START, end=END, limit=5,
    ))
    record, = payload["qualified_evidence"]["records"]
    assert record["ingested_at"].startswith("2026-12-22T00:20:06")
    assert ".984769" not in json.dumps(payload)
