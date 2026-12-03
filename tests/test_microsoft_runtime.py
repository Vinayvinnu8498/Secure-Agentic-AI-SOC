
import asyncio
import json
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import httpx
import pytest

import microsoft_runtime
from microsoft_auth import MicrosoftTokenProvider
from microsoft_connectors import MicrosoftEvidenceConnector
from persistent_state import PersistentInvestigationOwners
from review_service import ReviewerContext


TENANT = "11111111-1111-4111-8111-111111111111"
CLIENT = "22222222-2222-4222-8222-222222222222"

START = datetime(2026, 11, 18, tzinfo=timezone.utc)
END = START + timedelta(hours=12)

ACTOR = ReviewerContext("analyst-001", "security_analyst")


@pytest.fixture
def environment(tmp_path, monkeypatch):
    thread_id = str(uuid4())
    database = tmp_path / "investigations.sqlite3"
    grant_path = tmp_path / "grants.json"

    monkeypatch.setenv("SOC_STATE_DB_PATH", str(database))
    monkeypatch.setenv("SOC_MICROSOFT_CONNECTORS_ENABLED", "true")
    monkeypatch.setenv("SOC_MICROSOFT_TENANT_ID", TENANT)
    monkeypatch.setenv("SOC_MICROSOFT_CLIENT_ID", CLIENT)
    monkeypatch.setenv("SOC_MICROSOFT_CLIENT_SECRET", "fixture-secret")
    monkeypatch.setenv("SOC_MICROSOFT_CAPABILITIES", "entra_signins")
    monkeypatch.setenv("SOC_MICROSOFT_GRANTS_FILE", str(grant_path))
    monkeypatch.delenv("SOC_SENTINEL_WORKSPACE_ID", raising=False)

    owners = PersistentInvestigationOwners()
    owners[thread_id] = ACTOR.user_id

    grants = {
        thread_id: {
            "owner_id": ACTOR.user_id,
            "tenant_id": TENANT,
            "workspace_id": None,
            "capabilities": ["entra_signins"],
            "start": START.isoformat(),
            "end": END.isoformat(),
            "expires_at": (
                datetime.now(timezone.utc) + timedelta(hours=1)
            ).isoformat(),
        }
    }

    grant_path.write_text(json.dumps(grants), encoding="utf-8")

    calls = []
    audits = []

    def token_handler(request):
        calls.append("token")

        assert request.url.host == "login.microsoftonline.com"
        assert request.url.path == (
            f"/{TENANT}/oauth2/v2.0/token"
        )

        return httpx.Response(200, json={
            "access_token": "fixture-token",
            "token_type": "Bearer",
            "expires_in": 3600,
        })

    def evidence_handler(request):
        calls.append("evidence")

        assert request.url.host == "graph.microsoft.com"
        assert request.url.path == "/v1.0/auditLogs/signIns"
        assert request.headers["Authorization"] == (
            "Bearer fixture-token"
        )

        return httpx.Response(200, json={
            "value": [{
                "id": "runtime-fixture-001",
                "createdDateTime": "2026-11-18T08:00:00Z",
                "status": {"errorCode": 0},
            }]
        })

    class FixtureTokenProvider(MicrosoftTokenProvider):
        @classmethod
        def from_environment(cls, config):
            return cls(
                tenant_id=config.tenant_id,
                client_id=CLIENT,
                client_secret="fixture-secret",
                transport=httpx.MockTransport(token_handler),
            )

    class FixtureConnector(MicrosoftEvidenceConnector):
        def __init__(self, token_provider, *, workspace_id=None):
            super().__init__(
                token_provider,
                workspace_id=workspace_id,
                transport=httpx.MockTransport(evidence_handler),
            )

    monkeypatch.setattr(
        microsoft_runtime,
        "MicrosoftTokenProvider",
        FixtureTokenProvider,
    )

    monkeypatch.setattr(
        microsoft_runtime,
        "MicrosoftEvidenceConnector",
        FixtureConnector,
    )

    monkeypatch.setattr(
        microsoft_runtime,
        "write_audit_event",
        lambda **event: audits.append(event),
    )

    return {
        "thread_id": thread_id,
        "calls": calls,
        "audits": audits,
        "grants": grants,
        "grant_path": grant_path,
    }


def retrieve(env):
    gateway = microsoft_runtime.build_microsoft_gateway(
        ACTOR, env["thread_id"]
    )

    return asyncio.run(gateway.retrieve(
        ACTOR,
        case_id=env["thread_id"],
        capability="entra_signins",
        start=START,
        end=END,
    ))


def test_integrated_runtime_retrieval(environment):
    env = environment

    result = retrieve(env)

    assert env["calls"] == ["token", "evidence"]
    assert result["record_count"] == 1
    assert result["action_executed"] is False

    batch = result["qualified_evidence"]
    assert batch["case_id"] == env["thread_id"]

    assert batch["records"][0]["source_event_id"] == (
        "runtime-fixture-001"
    )

    assert [event["outcome"] for event in env["audits"]] == [
        "requested", "authorized", "completed"
    ]

    assert all(
        event["thread_id"] == env["thread_id"]
        and event["actor_id"] == ACTOR.user_id
        for event in env["audits"]
    )


def test_cross_owner_denied(environment):
    env = environment

    with pytest.raises(PermissionError):
        microsoft_runtime.build_microsoft_gateway(
            ReviewerContext("other-analyst", "security_analyst"),
            env["thread_id"],
        )

    assert env["calls"] == []


def test_disabled_runtime(environment, monkeypatch):
    monkeypatch.setenv(
        "SOC_MICROSOFT_CONNECTORS_ENABLED", "false"
    )

    with pytest.raises(PermissionError):
        retrieve(environment)

    assert environment["calls"] == []


@pytest.mark.parametrize("field,value", [
    ("tenant_id", "33333333-3333-4333-8333-333333333333"),
    ("owner_id", "different-owner"),
    ("workspace_id", "unapproved-workspace"),
    ("capabilities", ["defender_alerts"]),
])
def test_tampered_grant_denied(environment, field, value):
    env = environment
    env["grants"][env["thread_id"]][field] = value

    env["grant_path"].write_text(
        json.dumps(env["grants"]), encoding="utf-8"
    )

    with pytest.raises(PermissionError):
        retrieve(env)

    assert env["calls"] == []
    assert env["audits"][-1]["outcome"] == "denied"


def test_audit_failure_blocks_provider(environment, monkeypatch):
    def failed_audit(**event):
        raise OSError("Fixture audit unavailable")

    monkeypatch.setattr(
        microsoft_runtime, "write_audit_event", failed_audit
    )

    with pytest.raises(OSError):
        retrieve(environment)

    assert environment["calls"] == []


def test_microsoft_mcp_authenticated_boundary(
    environment, monkeypatch
):
    from types import SimpleNamespace
    import mcp_server

    env = environment

    arguments = {
        "thread_id": env["thread_id"],
        "capability": "entra_signins",
        "start": START.isoformat(),
        "end": END.isoformat(),
        "limit": 50,
    }

    token = SimpleNamespace(
        subject=ACTOR.user_id,
        claims={"role": ACTOR.role},
        scopes=["alerts:read"],
    )

    monkeypatch.setattr(
        mcp_server,
        "get_access_token",
        lambda: token,
    )

    context = SimpleNamespace(
        request_context=SimpleNamespace(
            params={"arguments": arguments}
        )
    )

    result = asyncio.run(
        mcp_server.lookup_microsoft_evidence(
            **arguments,
            ctx=context,
        )
    )

    assert result["record_count"] == 1
    assert result["action_executed"] is False
    assert env["calls"] == ["token", "evidence"]
    assert result["qualified_evidence"]["case_id"] == (
        env["thread_id"]
    )


@pytest.mark.parametrize("scenario", [
    "missing_token",
    "missing_scope",
    "unauthorized_role",
    "cross_owner",
    "extra_argument",
    "argument_mismatch",
    "disabled_connector",
])
def test_microsoft_mcp_boundary_denial(
    environment, monkeypatch, scenario
):
    from types import SimpleNamespace
    import mcp_server
    from mcp.server.mcpserver.exceptions import ToolError

    env = environment

    arguments = {
        "thread_id": env["thread_id"],
        "capability": "entra_signins",
        "start": START.isoformat(),
        "end": END.isoformat(),
        "limit": 50,
    }

    original = dict(arguments)

    token = SimpleNamespace(
        subject=ACTOR.user_id,
        claims={"role": ACTOR.role},
        scopes=["alerts:read"],
    )

    if scenario == "missing_token":
        token = None
    elif scenario == "missing_scope":
        token.scopes = []
    elif scenario == "unauthorized_role":
        token.claims = {"role": "viewer"}
    elif scenario == "cross_owner":
        token.subject = "different-analyst"
    elif scenario == "extra_argument":
        original["tenant_id"] = TENANT
    elif scenario == "argument_mismatch":
        original["limit"] = 100
    elif scenario == "disabled_connector":
        monkeypatch.setenv(
            "SOC_MICROSOFT_CONNECTORS_ENABLED", "false"
        )

    monkeypatch.setattr(
        mcp_server,
        "get_access_token",
        lambda: token,
    )

    context = SimpleNamespace(
        request_context=SimpleNamespace(
            params={"arguments": original}
        )
    )

    with pytest.raises(ToolError):
        asyncio.run(
            mcp_server.lookup_microsoft_evidence(
                **arguments,
                ctx=context,
            )
        )

    assert env["calls"] == []


def create_microsoft_mcp_token(monkeypatch, actor):
    import secrets
    import time
    import jwt
    from auth import JWT_ISSUER, JWT_MCP_AUDIENCE

    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)

    now = int(time.time())

    return jwt.encode(
        {
            "sub": actor.user_id,
            "role": actor.role,
            "iss": JWT_ISSUER,
            "aud": JWT_MCP_AUDIENCE,
            "iat": now,
            "nbf": now,
            "exp": now + 300,
        },
        secret,
        algorithm="HS256",
    )


def microsoft_mcp_arguments(env):
    return {
        "thread_id": env["thread_id"],
        "capability": "entra_signins",
        "start": START.isoformat(),
        "end": END.isoformat(),
        "limit": 50,
    }


def test_microsoft_authenticated_http_and_durable_audit(
    environment, monkeypatch, tmp_path
):
    import audit_log
    from test_mcp_tool_execution import (
        execute_mcp_request,
        read_audit_events,
    )

    env = environment
    log_path = tmp_path / "microsoft_http_audit.jsonl"

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        log_path,
    )

    # Restore the real audit writer instead of the fixture mock.
    monkeypatch.setattr(
        microsoft_runtime,
        "write_audit_event",
        audit_log.write_audit_event,
    )

    token = create_microsoft_mcp_token(monkeypatch, ACTOR)

    result = asyncio.run(
        execute_mcp_request(
            token,
            "lookup_microsoft_evidence",
            microsoft_mcp_arguments(env),
        )
    )

    assert not result.is_error

    assert env["calls"] == ["token", "evidence"]

    payload = json.loads(result.content[0].text)

    assert payload["record_count"] == 1
    assert payload["action_executed"] is False

    assert payload["qualified_evidence"]["case_id"] == (
        env["thread_id"]
    )

    assert (
        payload["qualified_evidence"]["records"][0]
        ["source_event_id"]
        == "runtime-fixture-001"
    )

    events = read_audit_events(log_path)

    relevant = [
        event for event in events
        if event.get("tool_name") == "lookup_microsoft_evidence"
    ]

    assert [event["outcome"] for event in relevant] == [
        "requested",
        "authorized",
        "completed",
    ]

    assert all(
        event.get("thread_id") == env["thread_id"]
        and event.get("actor_id") == ACTOR.user_id
        for event in relevant
    )

    raw_audit = log_path.read_text(encoding="utf-8")

    for forbidden in (
        "fixture-secret",
        "fixture-token",
        token,
        "runtime-fixture-001",
    ):
        assert forbidden not in raw_audit


@pytest.mark.parametrize("scenario", [
    "cross_owner",
    "extra_argument",
    "unsupported_capability",
    "outside_window",
    "disabled_connector",
])
def test_microsoft_authenticated_http_denial(
    environment, monkeypatch, scenario
):
    from test_mcp_tool_execution import execute_mcp_request

    env = environment
    actor = ACTOR
    arguments = microsoft_mcp_arguments(env)

    if scenario == "cross_owner":
        actor = ReviewerContext(
            "different-analyst",
            "security_analyst",
        )

    elif scenario == "extra_argument":
        arguments["tenant_id"] = TENANT

    elif scenario == "unsupported_capability":
        arguments["capability"] = "arbitrary_query"

    elif scenario == "outside_window":
        arguments["start"] = (
            START - timedelta(hours=1)
        ).isoformat()

    elif scenario == "disabled_connector":
        monkeypatch.setenv(
            "SOC_MICROSOFT_CONNECTORS_ENABLED",
            "false",
        )

    token = create_microsoft_mcp_token(monkeypatch, actor)

    result = asyncio.run(
        execute_mcp_request(
            token,
            "lookup_microsoft_evidence",
            arguments,
        )
    )

    assert result.is_error
    assert env["calls"] == []

    serialized = str(result)

    assert "fixture-secret" not in serialized
    assert "fixture-token" not in serialized
    assert "runtime-fixture-001" not in serialized
