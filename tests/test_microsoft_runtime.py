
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


@pytest.mark.parametrize("scenario", [
    "authorized",
    "cross_owner",
    "disabled",
    "outside_window",
    "forged_response",
])
def test_microsoft_graph_persistence(
    environment, monkeypatch, tmp_path, scenario
):
    import httpx2
    import audit_log
    import secure_microsoft_node as node
    from mcp_server import mcp
    from persistent_state import create_checkpointer
    from microsoft_acquisition_graph import (
        build_microsoft_acquisition_graph,
    )

    env = environment
    actor = ACTOR

    context = {
        "actor": actor,
        "thread_id": env["thread_id"],
        "capability": "entra_signins",
        "start": START,
        "end": END,
        "limit": 50,
    }

    if scenario == "cross_owner":
        context["actor"] = ReviewerContext(
            "different-analyst",
            "security_analyst",
        )

    elif scenario == "disabled":
        monkeypatch.setenv(
            "SOC_MICROSOFT_CONNECTORS_ENABLED", "false"
        )

    elif scenario == "outside_window":
        context["start"] = START - timedelta(hours=1)

    create_microsoft_mcp_token(monkeypatch, actor)

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        tmp_path / "graph_audit.jsonl",
    )

    monkeypatch.setattr(
        microsoft_runtime,
        "write_audit_event",
        audit_log.write_audit_event,
    )

    original_retrieve = node.retrieve_microsoft_via_mcp

    async def retrieve_with_transport(
        context, *, config, mcp_token
    ):
        app = mcp.streamable_http_app()

        async with mcp.session_manager.run():
            result = await original_retrieve(
                context,
                config=config,
                mcp_token=mcp_token,
                transport=httpx2.ASGITransport(app=app),
            )

        if scenario == "forged_response":
            result["qualified_evidence"]["records"][0][
                "provenance"
            ]["source_namespace"] = "ms.forged"

            return node.validate_microsoft_response(
                result,
                context=context,
                config=config,
            )

        return result

    monkeypatch.setattr(
        node,
        "retrieve_microsoft_via_mcp",
        retrieve_with_transport,
    )

    database = tmp_path / "graph.sqlite3"
    saver = create_checkpointer(database)

    graph_config = {
        "configurable": {
            "thread_id": env["thread_id"]
        }
    }

    try:
        graph = build_microsoft_acquisition_graph(
            checkpointer=saver
        )

        result = asyncio.run(
            graph.ainvoke(
                {},
                config=graph_config,
                context=context,
            )
        )

        assert result["requires_human_review"] is True
        assert result["action_executed"] is False

        if scenario == "authorized":
            assert result["acquisition_status"] == "retrieved"
            assert result["acquisition_record_count"] == 1
            assert env["calls"] == ["token", "evidence"]
            assert result["qualified_evidence"] is not None

        else:
            assert result["acquisition_status"] == "rejected"
            assert result["qualified_evidence"] is None
            assert result["acquisition_record_count"] == 0

            if scenario != "forged_response":
                assert env["calls"] == []

    finally:
        saver.conn.close()

    # Reopen the actual database independently.
    reopened = create_checkpointer(database)

    try:
        checkpoint = reopened.get_tuple(graph_config)
        assert checkpoint is not None

        values = checkpoint.checkpoint["channel_values"]

        assert values["acquisition_status"] == (
            result["acquisition_status"]
        )

        assert values["qualified_evidence"] == (
            result["qualified_evidence"]
        )

        history = list(reopened.list(graph_config))
        assert history

        for item in history:
            channels = item.checkpoint["channel_values"]
            serialized = json.dumps(channels, default=str)

            for forbidden in (
                "fixture-secret",
                "fixture-token",
                "ms.forged",
            ):
                assert forbidden not in serialized

            if scenario != "authorized":
                assert channels.get("qualified_evidence") is None
                assert "runtime-fixture-001" not in serialized

    finally:
        reopened.conn.close()


@pytest.mark.parametrize("scenario", [
    "authorized",
    "cross_owner",
    "invalid_role",
    "unknown_investigation",
    "disabled_connector",
    "invalid_window",
])
def test_owner_bound_graph_entry(
    environment, monkeypatch, scenario
):
    from uuid import uuid4
    from microsoft_acquisition_graph import (
        run_authorized_acquisition,
    )

    env = environment
    calls = []

    class RecordingGraph:
        async def ainvoke(self, state, *, config, context):
            calls.append((state, config, context))
            return {"acquisition_status": "retrieved"}

    actor = ACTOR
    thread_id = env["thread_id"]
    start = START
    end = END

    if scenario == "cross_owner":
        actor = ReviewerContext(
            "different-owner", "security_analyst"
        )

    elif scenario == "invalid_role":
        actor = ReviewerContext(ACTOR.user_id, "viewer")

    elif scenario == "unknown_investigation":
        thread_id = str(uuid4())

    elif scenario == "disabled_connector":
        monkeypatch.setenv(
            "SOC_MICROSOFT_CONNECTORS_ENABLED", "false"
        )

    elif scenario == "invalid_window":
        start, end = END, START

    def execute():
        return asyncio.run(
            run_authorized_acquisition(
                RecordingGraph(),
                actor=actor,
                thread_id=thread_id,
                capability="entra_signins",
                start=start,
                end=end,
                limit=50,
            )
        )

    if scenario == "authorized":
        result = execute()

        assert result["acquisition_status"] == "retrieved"
        assert len(calls) == 1

        state, config, context = calls[0]

        assert state == {}
        assert config["configurable"]["thread_id"] == thread_id
        assert context["thread_id"] == thread_id
        assert context["actor"] == ACTOR

    else:
        with pytest.raises((PermissionError, ValueError)):
            execute()

        assert calls == []

    assert env["calls"] == []


@pytest.mark.parametrize("scenario,expected_status", [
    ("authorized", 200),
    ("missing_token", 401),
    ("cross_owner", 404),
    ("disabled", 503),
    ("invalid_window", 422),
    ("invalid_limit", 422),
    ("extra_field", 422),
    ("outside_grant", 403),
])
def test_microsoft_acquisition_api(
    environment, monkeypatch, tmp_path,
    scenario, expected_status,
):
    import time
    import secrets
    import jwt
    import httpx2
    import audit_log
    import main
    import secure_microsoft_node as node

    from fastapi.testclient import TestClient
    from auth import JWT_ISSUER
    from mcp_server import mcp
    from persistent_state import PersistentInvestigationOwners

    env = environment

    monkeypatch.setattr(
        main,
        "INVESTIGATION_OWNERS",
        PersistentInvestigationOwners(),
    )

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        tmp_path / "api_audit.jsonl",
    )

    monkeypatch.setattr(
        microsoft_runtime,
        "write_audit_event",
        audit_log.write_audit_event,
    )

    secret = secrets.token_urlsafe(48)

    monkeypatch.setenv("SOC_JWT_SECRET", secret)

    actor_id = ACTOR.user_id

    if scenario == "cross_owner":
        actor_id = "different-owner"

    now = int(time.time())

    claims = {
        "sub": actor_id,
        "role": "security_analyst",
        "iss": JWT_ISSUER,
        "iat": now,
        "nbf": now,
        "exp": now + 300,
    }

    # Use the existing application JWT audience.
    import auth

    audience = getattr(auth, "JWT_AUDIENCE", None)

    if audience is None:
        audience = getattr(auth, "JWT_API_AUDIENCE", None)

    if audience is None:
        raise AssertionError(
            "Existing API JWT audience must be identified"
        )

    claims["aud"] = audience

    token = jwt.encode(
        claims, secret, algorithm="HS256"
    )

    headers = {
        "Authorization": f"Bearer {token}"
    }

    body = {
        "capability": "entra_signins",
        "start": START.isoformat(),
        "end": END.isoformat(),
        "limit": 50,
    }

    if scenario == "missing_token":
        headers = {}

    elif scenario == "disabled":
        monkeypatch.setenv(
            "SOC_MICROSOFT_CONNECTORS_ENABLED", "false"
        )

    elif scenario == "invalid_window":
        body["start"] = END.isoformat()

    elif scenario == "invalid_limit":
        body["limit"] = 101

    elif scenario == "extra_field":
        body["tenant_id"] = "untrusted-tenant"

    elif scenario == "outside_grant":
        body["start"] = (
            START - timedelta(hours=1)
        ).isoformat()

    original = node.retrieve_microsoft_via_mcp

    async def retrieve_with_transport(
        context, *, config, mcp_token
    ):
        app = mcp.streamable_http_app()

        async with mcp.session_manager.run():
            return await original(
                context,
                config=config,
                mcp_token=mcp_token,
                transport=httpx2.ASGITransport(app=app),
            )

    monkeypatch.setattr(
        node,
        "retrieve_microsoft_via_mcp",
        retrieve_with_transport,
    )

    url = (
        "/alerts/agent/investigations/"
        + env["thread_id"]
        + "/acquire"
    )

    with TestClient(main.app) as client:
        response = client.post(
            url,
            json=body,
            headers=headers,
        )

    assert response.status_code == expected_status, (
        scenario,
        response.status_code,
        response.text,
    )

    if scenario == "authorized":
        result = response.json()

        assert result["acquisition_status"] == "retrieved"
        assert result["record_count"] == 1
        assert result["action_executed"] is False
        assert result["requires_human_review"] is True
        assert result["truncated"] is False
        assert "qualified_evidence" not in result
        assert response.headers["cache-control"] == "no-store"
        assert env["calls"] == ["token", "evidence"]

        from persistent_state import (
            state_database_path,
            create_checkpointer,
        )

        database = state_database_path().with_name(
            "microsoft_acquisitions.sqlite3"
        )

        assert database.exists()

        saver = create_checkpointer(database)

        try:
            checkpoint = saver.get_tuple({
                "configurable": {
                    "thread_id": env["thread_id"]
                }
            })

            assert checkpoint is not None

            values = checkpoint.checkpoint["channel_values"]

            assert values["qualified_evidence"] is not None
            assert values["acquisition_record_count"] == 1
            assert values["action_executed"] is False

        finally:
            saver.conn.close()

    else:
        assert env["calls"] == []

    for forbidden in (
        "fixture-secret",
        "fixture-token",
        "runtime-fixture-001",
    ):
        assert forbidden not in response.text

def test_runtime_audit_metadata_forwarding(environment):
    env = environment

    gateway = microsoft_runtime.build_microsoft_gateway(
        ACTOR, env["thread_id"]
    )

    result = asyncio.run(
        gateway.retrieve(
            actor=ACTOR,
            case_id=env["thread_id"],
            capability="entra_signins",
            start=START,
            end=END,
            limit=50,
        )
    )

    assert result["record_count"] == 1

    events = env["audits"]
    assert len(events) == 3

    metadata = [
        event["microsoft_metadata"] for event in events
    ]

    assert len({
        item["request_id"] for item in metadata
    }) == 1

    assert all(
        item["capability"] == "entra_signins"
        for item in metadata
    )

    assert metadata[-1]["record_count"] == 1

@pytest.mark.parametrize("scenario", [
    "authorized",
    "invalid_model_choice",
    "planner_failure",
    "record_budget",
    "expired_grant",
])
def test_adaptive_investigation_execution(
    environment, monkeypatch, tmp_path, scenario
):
    import httpx2
    import audit_log
    import adaptive_engine as engine

    from mcp_server import mcp
    from investigation_capabilities import IncidentFamily
    from adaptive_investigation import InvestigationBudget

    env = environment
    planner_calls = []

    create_microsoft_mcp_token(monkeypatch, ACTOR)

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        tmp_path / "adaptive_audit.jsonl",
    )

    monkeypatch.setattr(
        microsoft_runtime,
        "write_audit_event",
        audit_log.write_audit_event,
    )

    def planner(objectives, assessments, choices):
        planner_calls.append({
            "objectives": objectives,
            "assessments": assessments,
            "choices": choices,
        })

        if scenario == "invalid_model_choice":
            return 999

        if scenario == "planner_failure":
            raise RuntimeError("Controlled planner failure")

        assert choices
        assert all(
            item["operation"] == "entra_signins"
            for item in choices
        )

        return 0

    monkeypatch.setattr(
        engine,
        "select_adaptive_decision_with_ollama",
        planner,
    )

    budget = InvestigationBudget()

    if scenario == "record_budget":
        budget = InvestigationBudget(max_records=1)

    if scenario == "expired_grant":
        env["grants"][env["thread_id"]]["expires_at"] = (
            START - timedelta(days=1)
        ).isoformat()

        env["grant_path"].write_text(
            json.dumps(env["grants"]),
            encoding="utf-8",
        )

    async def execute():
        app = mcp.streamable_http_app()

        async with mcp.session_manager.run():
            return await engine.run_adaptive_investigation(
                actor=ACTOR,
                thread_id=env["thread_id"],
                incident_family=IncidentFamily.IDENTITY,
                start=START,
                end=END,
                budget=budget,
                transport=httpx2.ASGITransport(app=app),
            )

    if scenario == "expired_grant":
        with pytest.raises(
            PermissionError,
            match="Evidence grant expired",
        ):
            asyncio.run(
                engine.run_adaptive_investigation(
                    actor=ACTOR,
                    thread_id=env["thread_id"],
                    incident_family=IncidentFamily.IDENTITY,
                    start=START,
                    end=END,
                    budget=budget,
                )
            )

        assert planner_calls == []
        assert env["calls"] == []
        return

    result = asyncio.run(execute())

    assert result["action_executed"] is False
    assert result["requires_human_review"] is True
    assert result["conclusion_established"] is False

    if scenario in {"authorized", "record_budget"}:
        assert result["progress"]["retrieval_count"] == 1
        assert result["progress"]["record_count"] == 1
        assert result["progress"]["planner_decisions"] == 1

        assert len(result["qualified_evidence_batches"]) == 1
        assert len(result["observations"]) == 1
        assert env["calls"] == ["token", "evidence"]

        expected = (
            "budget_exhausted"
            if scenario == "record_budget"
            else "capabilities_exhausted"
        )

        assert result["stop_reason"] == expected

        assert any(
            assessment["unavailable_capabilities"]
            for assessment in result["objective_assessments"]
        )

    else:
        assert result["stop_reason"] == "planner_failure"
        assert result["progress"]["retrieval_count"] == 0
        assert result["progress"]["planner_decisions"] == 1
        assert result["qualified_evidence_batches"] == []
        assert env["calls"] == []

    assert len(planner_calls) == 1

    model_input = json.dumps(planner_calls)

    for forbidden in (
        "fixture-secret",
        "fixture-token",
        "runtime-fixture-001",
        env["thread_id"],
    ):
        assert forbidden not in model_input

def test_actual_ollama_multisource_investigation(
    environment, monkeypatch, tmp_path
):
    import os
    import time
    import httpx
    import httpx2
    import audit_log
    import adaptive_engine as engine
    import llm_client

    from mcp_server import mcp
    from microsoft_connectors import MicrosoftEvidenceConnector
    from investigation_capabilities import IncidentFamily
    from adaptive_investigation import InvestigationBudget

    if os.environ.get("SOC_RUN_LIVE_OLLAMA_TEST") != "1":
        pytest.skip("Explicit local Ollama acceptance required")

    env = environment
    provider_calls = []
    model_decisions = []

    monkeypatch.setenv(
        "SOC_MICROSOFT_CAPABILITIES",
        "entra_signins,defender_alerts",
    )

    env["grants"][env["thread_id"]]["capabilities"] = [
        "entra_signins",
        "defender_alerts",
    ]

    env["grant_path"].write_text(
        json.dumps(env["grants"]),
        encoding="utf-8",
    )

    create_microsoft_mcp_token(monkeypatch, ACTOR)

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        tmp_path / "multisource_audit.jsonl",
    )

    monkeypatch.setattr(
        microsoft_runtime,
        "write_audit_event",
        audit_log.write_audit_event,
    )

    def provider_handler(request):
        path = request.url.path

        if path.endswith("/auditLogs/signIns"):
            provider_calls.append("entra_signins")

            return httpx.Response(
                200,
                json={
                    "value": [{
                        "id": "adaptive-identity-001",
                        "createdDateTime": (
                            START + timedelta(hours=2)
                        ).isoformat(),
                        "status": {"errorCode": 0},
                    }]
                },
            )

        if path.endswith("/security/alerts_v2"):
            provider_calls.append("defender_alerts")

            return httpx.Response(
                200,
                json={
                    "value": [{
                        "id": "adaptive-endpoint-001",
                        "createdDateTime": (
                            START + timedelta(hours=3)
                        ).isoformat(),
                        "title": "Suspicious process activity",
                        "severity": "medium",
                        "status": "new",
                        "category": "Execution",
                    }]
                },
            )

        raise AssertionError("Unexpected provider request")

    class MultisourceConnector(MicrosoftEvidenceConnector):

        def __init__(self, token_provider, *, workspace_id=None):
            super().__init__(
                token_provider,
                workspace_id=workspace_id,
                transport=httpx.MockTransport(provider_handler),
            )

    monkeypatch.setattr(
        microsoft_runtime,
        "MicrosoftEvidenceConnector",
        MultisourceConnector,
    )

    actual_planner = (
        llm_client.select_adaptive_decision_with_ollama
    )

    def observed_planner(objectives, assessments, choices):

        started = time.perf_counter()

        selected = actual_planner(
            objectives, assessments, choices
        )

        model_decisions.append({
            "selected": choices[selected],
            "assessments": assessments,
            "duration_seconds": round(
                time.perf_counter() - started, 2
            ),
        })

        return selected

    monkeypatch.setattr(
        engine,
        "select_adaptive_decision_with_ollama",
        observed_planner,
    )

    async def execute():
        app = mcp.streamable_http_app()

        async with mcp.session_manager.run():
            return await engine.run_adaptive_investigation(
                actor=ACTOR,
                thread_id=env["thread_id"],
                incident_family=IncidentFamily.IDENTITY,
                start=START,
                end=END,
                budget=InvestigationBudget(
                    max_retrievals=2,
                    max_records=100,
                    max_planner_decisions=3,
                ),
                transport=httpx2.ASGITransport(app=app),
            )

    result = asyncio.run(execute())

    print("\n=== ACTUAL MODEL DECISIONS ===")
    print(json.dumps(model_decisions, indent=2))

    print("\n=== INVESTIGATION PROGRESS ===")
    print(json.dumps(result["progress"], indent=2))

    print("Provider calls:", provider_calls)
    print("Stop reason:", result["stop_reason"])

    assert len(model_decisions) == 2

    assert set(provider_calls) == {
        "entra_signins",
        "defender_alerts",
    }

    assert len(provider_calls) == 2

    assert result["progress"]["retrieval_count"] == 2
    assert result["progress"]["record_count"] == 2
    assert result["progress"]["planner_decisions"] == 2

    assert len(result["qualified_evidence_batches"]) == 2
    assert len(result["observations"]) == 2

    first_capability = model_decisions[0]["selected"]["capability"]

    assert any(
        first_capability in assessment["observed_capabilities"]
        for assessment in model_decisions[1]["assessments"]
    )

    assert result["stop_reason"] == "budget_exhausted"

    assert result["action_executed"] is False
    assert result["requires_human_review"] is True
    assert result["conclusion_established"] is False

    print("\nActual Ollama multi-source execution: PASS")
    print("Evidence feedback into next decision: PASS")
    print("Authenticated retrieval boundaries: PASS")
    print("Investigation budget enforcement: PASS")

@pytest.mark.parametrize("scenario", [
    "multisource",
    "invalid_decision",
    "grant_revoked",
    "correlated_incident",
])
def test_persistent_adaptive_graph(
    environment, monkeypatch, tmp_path, scenario
):
    import httpx
    import httpx2
    import audit_log
    import adaptive_graph as adaptive

    from mcp_server import mcp
    from persistent_state import create_checkpointer

    from adaptive_graph_state import (
        initialize_adaptive_state,
        validate_adaptive_checkpoint,
    )

    from adaptive_investigation import InvestigationBudget

    from investigation_capabilities import (
        IncidentFamily,
        build_investigation_plan,
    )

    from microsoft_connectors import MicrosoftEvidenceConnector

    env = environment

    provider_calls = []
    planner_calls = []

    monkeypatch.setenv(
        "SOC_MICROSOFT_CAPABILITIES",
        "entra_signins,defender_alerts",
    )

    env["grants"][env["thread_id"]]["capabilities"] = [
        "entra_signins",
        "defender_alerts",
    ]

    env["grant_path"].write_text(
        json.dumps(env["grants"]),
        encoding="utf-8",
    )

    create_microsoft_mcp_token(monkeypatch, ACTOR)

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        tmp_path / "adaptive_graph_audit.jsonl",
    )

    monkeypatch.setattr(
        microsoft_runtime,
        "write_audit_event",
        audit_log.write_audit_event,
    )

    def correlated_provider_handler(request):

        if request.url.path.endswith("/auditLogs/signIns"):

            provider_calls.append("entra_signins")

            records = []

            for index in range(5):

                records.append({
                    "id": f"correlated-failure-{index}",
                    "createdDateTime": (
                        START + timedelta(
                            hours=2,
                            minutes=index,
                        )
                    ).isoformat(),
                    "userPrincipalName":
                        "analyst@example.test",
                    "ipAddress": "192.0.2.45",
                    "status": {"errorCode": 50126},
                })

            records.append({
                "id": "correlated-success-001",
                "createdDateTime": (
                    START + timedelta(
                        hours=2,
                        minutes=8,
                    )
                ).isoformat(),
                "userPrincipalName":
                    "analyst@example.test",
                "ipAddress": "192.0.2.45",
                "status": {"errorCode": 0},
            })

            return httpx.Response(
                200,
                json={"value": records},
            )

        if request.url.path.endswith("/security/alerts_v2"):

            provider_calls.append("defender_alerts")

            return httpx.Response(
                200,
                json={
                    "value": [{
                        "id": "correlated-alert-001",
                        "createdDateTime": (
                            START + timedelta(
                                hours=2,
                                minutes=12,
                            )
                        ).isoformat(),
                        "title": "Suspicious activity",
                        "severity": "high",
                        "status": "new",
                        "category": "Execution",
                        "evidence": [{
                            "@odata.type":
                                "#microsoft.graph.security.userEvidence",
                            "userAccount": {
                                "userPrincipalName":
                                    "ANALYST@example.test",
                            },
                        }],
                    }]
                },
            )

        raise AssertionError("Unexpected provider request")


    def provider_handler(request):

        if scenario == "correlated_incident":
            return correlated_provider_handler(request)


        if request.url.path.endswith("/auditLogs/signIns"):
            provider_calls.append("entra_signins")

            return httpx.Response(
                200,
                json={
                    "value": [{
                        "id": "graph-identity-001",
                        "createdDateTime": (
                            START + timedelta(hours=2)
                        ).isoformat(),
                        "status": {"errorCode": 0},
                    }]
                },
            )

        if request.url.path.endswith("/security/alerts_v2"):
            provider_calls.append("defender_alerts")

            return httpx.Response(
                200,
                json={
                    "value": [{
                        "id": "graph-endpoint-001",
                        "createdDateTime": (
                            START + timedelta(hours=3)
                        ).isoformat(),
                        "title": "Suspicious process activity",
                        "severity": "medium",
                        "status": "new",
                        "category": "Execution",
                    }]
                },
            )

        raise AssertionError("Unexpected provider request")

    class GraphConnector(MicrosoftEvidenceConnector):

        def __init__(self, token_provider, *, workspace_id=None):
            super().__init__(
                token_provider,
                workspace_id=workspace_id,
                transport=httpx.MockTransport(provider_handler),
            )

    monkeypatch.setattr(
        microsoft_runtime,
        "MicrosoftEvidenceConnector",
        GraphConnector,
    )

    def planner(objectives, assessments, choices):

        planner_calls.append({
            "objectives": objectives,
            "assessments": assessments,
            "choices": choices,
        })

        if scenario == "invalid_decision":
            return 999

        if scenario == "grant_revoked":
            env["grants"][env["thread_id"]]["expires_at"] = (
                START - timedelta(days=1)
            ).isoformat()

            env["grant_path"].write_text(
                json.dumps(env["grants"]),
                encoding="utf-8",
            )

        return 0

    import os

    if (
        scenario == "multisource"
        and os.environ.get(
            "SOC_RUN_PERSISTENT_OLLAMA_TEST"
        ) == "1"
    ):

        actual_planner = (
            adaptive.select_adaptive_decision_with_ollama
        )

        def observed_actual_planner(
            objectives, assessments, choices
        ):
            import time

            planner_calls.append({
                "objectives": objectives,
                "assessments": assessments,
                "choices": choices,
            })

            started = time.perf_counter()

            selected = actual_planner(
                objectives,
                assessments,
                choices,
            )

            print(
                "Actual Ollama decision:",
                choices[selected]["capability"],
                "latency:",
                round(time.perf_counter() - started, 2),
                "seconds",
                flush=True,
            )

            return selected

        monkeypatch.setattr(
            adaptive,
            "select_adaptive_decision_with_ollama",
            observed_actual_planner,
        )

    else:
        monkeypatch.setattr(
            adaptive,
            "select_adaptive_decision_with_ollama",
            planner,
        )

    app = mcp.streamable_http_app()

    original_retrieve = adaptive.execute_adaptive_retrieval

    async def retrieve_with_transport(**kwargs):

        return await original_retrieve(
            **kwargs,
            transport=httpx2.ASGITransport(
                app=app
            ),
        )

    monkeypatch.setattr(
        adaptive,
        "execute_adaptive_retrieval",
        retrieve_with_transport,
    )

    bindings = microsoft_runtime.resolve_authorized_planning_scope(
        ACTOR,
        env["thread_id"],
        start=START,
        end=END,
    )

    plan = build_investigation_plan(
        incident_family=IncidentFamily.IDENTITY,
        bindings=bindings,
        budget=InvestigationBudget(
            max_retrievals=2,
            max_records=100,
            max_planner_decisions=3,
        ),
    )

    initial = initialize_adaptive_state(
        investigation_id=env["thread_id"],
        incident_family=IncidentFamily.IDENTITY,
        plan=plan,
    )

    if scenario == "correlated_incident":
        initial["execution_scope"] = {"owner_id": ACTOR.user_id, "start": START.isoformat(), "end": END.isoformat()}

    database = tmp_path / ("adaptive_investigations.sqlite3" if scenario == "correlated_incident" else "adaptive_graph.sqlite3")

    saver = create_checkpointer(database)

    graph_config = {
        "configurable": {
            "thread_id": env["thread_id"]
        }
    }

    context = {
        "actor": ACTOR,
        "thread_id": env["thread_id"],
        "start": START,
        "end": END,
    }

    async def execute(graph):

        async with mcp.session_manager.run():

            return await graph.ainvoke(
                initial,
                config=graph_config,
                context=context,
            )

    try:

        graph = adaptive.build_adaptive_graph(
            checkpointer=saver
        )

        result = asyncio.run(execute(graph))

        validate_adaptive_checkpoint(
            result,
            investigation_id=env["thread_id"],
        )

        assert result["action_executed"] is False
        assert result["requires_human_review"] is True
        assert result["conclusion_established"] is False

        if scenario == "correlated_incident":

            assert provider_calls == [
                "entra_signins",
                "defender_alerts",
            ]


            first_summary = planner_calls[0]["assessments"][0][
                "correlation_signals"
            ]

            assert first_summary[
                "failed_signins_followed_by_success"
            ] is False

            second_summary = planner_calls[1]["assessments"][0][
                "correlation_signals"
            ]

            assert second_summary[
                "failed_signins_followed_by_success"
            ] is True

            assert second_summary[
                "same_ip_authentication_sequence"
            ] is True

            assert second_summary[
                "related_defender_alert"
            ] is False

            assert second_summary[
                "compromise_established"
            ] is False

            serialized_planner = json.dumps(planner_calls)

            for forbidden in (
                "ENT1-account-",
                "ENT1-ip_address-",
                "analyst@example.test",
                "192.0.2.45",
                "correlated-failure-0",
                "correlated-success-001",
            ):
                assert forbidden not in serialized_planner

            print("Correlation-aware planner feedback: PASS")
            print("Planner entity privacy: PASS")

            assert result["progress"]["record_count"] == 7
            assert result["progress"]["retrieval_count"] == 2

            correlation = result["correlation"]

            authentication = correlation[
                "authentication"
            ]["findings"]

            relationships = correlation[
                "cross_source_relationships"
            ]

            assert len(authentication) == 1
            assert authentication[0]["failure_count"] == 5
            assert authentication[0]["window_seconds"] == 480

            assert len(relationships) == 1

            relationship = relationships[0]

            assert relationship["elapsed_seconds"] == 240
            assert relationship["alert_severity"] == "high"

            assert len(
                relationship["authentication_evidence_ids"]
            ) == 6

            assert relationship["compromise_established"] is False
            assert relationship["causation_established"] is False
            assert relationship["requires_human_review"] is True

            assert result["action_executed"] is False

            validate_adaptive_checkpoint(
                result,
                investigation_id=env["thread_id"],
            )

            # Verify the actual durable SQLite checkpoint.

            checkpoint = saver.get_tuple(graph_config)

            assert checkpoint is not None

            values = checkpoint.checkpoint["channel_values"]

            assert values["correlation"] == correlation

            assert len(
                values["qualified_evidence_batches"]
            ) == 2

            serialized = json.dumps(values)

            for forbidden in (
                "analyst@example.test",
                "ANALYST@example.test",
                "192.0.2.45",
                "fixture-secret",
                "fixture-token",
            ):
                assert forbidden not in serialized

            # Reject fabricated correlation conclusions.

            import copy

            altered = copy.deepcopy(values)

            altered["correlation"][
                "cross_source_relationships"
            ][0]["compromise_established"] = True

            with pytest.raises(
                ValueError,
                match="correlation reconciliation failed",
            ):
                validate_adaptive_checkpoint(
                    altered,
                    investigation_id=env["thread_id"],
                )


            # P5.4 final: real authenticated read of this durable checkpoint.
            import secrets
            import time
            import jwt
            from fastapi.testclient import TestClient
            from auth import JWT_ISSUER, JWT_AUDIENCE, JWT_ALGORITHM
            import main
            import persistent_state

            secret = secrets.token_hex(32)
            monkeypatch.setenv("SOC_JWT_SECRET", secret)
            now = int(time.time())

            def review_headers(user, role="security_analyst"):
                token = jwt.encode({"sub": user, "role": role,
                    "iss": JWT_ISSUER, "aud": JWT_AUDIENCE,
                    "iat": now, "nbf": now, "exp": now + 300},
                    secret, algorithm=JWT_ALGORITHM)
                return {"Authorization": "Bearer " + token}

            url = f"/alerts/agent/investigations/{env['thread_id']}/correlation"
            client = TestClient(main.app)
            owner_headers = review_headers(ACTOR.user_id)

            # Unauthorized users must never open the checkpoint database.
            def forbidden_open(*args, **kwargs):
                pytest.fail("Unauthorized access reached checkpoint database")

            with monkeypatch.context() as blocked:
                blocked.setattr(persistent_state, "create_checkpointer", forbidden_open)
                assert client.get(url).status_code in (401, 403)
                assert client.get(url, headers=review_headers("other-analyst")).status_code == 404
                assert client.get(url, headers=review_headers(ACTOR.user_id, "soc_viewer")).status_code == 403
                assert client.get(url.replace(env["thread_id"], "bad-id"), headers=owner_headers).status_code == 404

            response = client.get(url, headers=owner_headers)
            assert response.status_code == 200, response.text
            assert "no-store" in response.headers["Cache-Control"]
            body = response.json()
            assert body["evidence_record_count"] == 7
            assert body["correlation"] == correlation
            assert body["analysis_status"] == "unverified"
            assert body["requires_human_review"] is True
            assert body["action_executed"] is False
            assert "qualified_evidence_batches" not in body
            for forbidden in ("analyst@example.test", "192.0.2.45", "fixture-secret", "fixture-token"):
                assert forbidden not in response.text

            # Exercise endpoint rejection of inconsistent and unfinished states.
            from types import SimpleNamespace
            import adaptive_graph as adaptive_module
            with monkeypatch.context() as bad:
                bad.setattr(adaptive_module, "build_adaptive_graph", lambda **kw: SimpleNamespace(
                    get_state=lambda config: SimpleNamespace(values=altered, next=())))
                assert client.get(url, headers=owner_headers).status_code == 503
                bad.setattr(adaptive_module, "build_adaptive_graph", lambda **kw: SimpleNamespace(
                    get_state=lambda config: SimpleNamespace(values=values, next=("retrieve",))))
                assert client.get(url, headers=owner_headers).status_code == 409

            # P5.5: review the actual synthesized report from the persistent graph.
            report_url = url.replace("/correlation", "/adaptive/report")
            with monkeypatch.context() as blocked:
                blocked.setattr(persistent_state, "create_checkpointer", forbidden_open)
                assert client.get(report_url).status_code in (401, 403)
                assert client.get(report_url, headers=review_headers("other-analyst")).status_code == 404
                assert client.get(report_url, headers=review_headers(ACTOR.user_id, "soc_viewer")).status_code == 403
            synthesized = client.get(report_url, headers=owner_headers)
            assert synthesized.status_code == 200, synthesized.text
            body = synthesized.json()
            report = body["report"]
            assert report["assessment"] == "possible_security_incident"
            assert report["synthesis_outcome"] in ("model_agreed", "model_overridden")
            assert report["selected_focus"] == "review_alert_association"
            assert report["focus_decision"]["source"] == "deterministic_policy"
            assert report["focus_decision"]["model_proposed_focus"] is not None
            assert len(report["observed_facts"]) == 7
            assert report["compromise_established"] is False
            assert report["causation_established"] is False
            assert body["analysis_status"] == "unverified"
            assert "no-store" in synthesized.headers["Cache-Control"]
            assert client.post(report_url + "/review", headers=owner_headers,
                json={"decision": "approve", "report_sha256": "0"*64}).status_code == 409
            approved = client.post(report_url + "/review", headers=owner_headers,
                json={"decision": "approve", "report_sha256": body["report_sha256"]})
            assert approved.status_code == 200, approved.text
            assert approved.json()["analysis_status"] == "human_approved"
            assert approved.json()["action_executed"] is False
            assert client.get(report_url, headers=owner_headers).json()["analysis_status"] == "human_approved"
            assert client.get(report_url, headers=owner_headers).json()["review"]["report_sha256"] == body["report_sha256"]
            # Read through a newly opened saver after review, not an in-memory result.
            persisted_report = client.get(report_url, headers=owner_headers)
            assert persisted_report.status_code == 200
            assert persisted_report.json()["analysis_status"] == "human_approved"
            assert client.post(report_url + "/review", headers=owner_headers,
                json={"decision": "reject", "report_sha256": body["report_sha256"]}).status_code == 409

            # Stored results remain readable with acquisition disabled; no provider call.
            monkeypatch.setenv("SOC_MICROSOFT_CONNECTORS_ENABLED", "false")
            assert client.get(url, headers=owner_headers).status_code == 200
            assert provider_calls == ["entra_signins", "defender_alerts"]
            client.close()
            print("Protected correlation API, durable read, privacy and fail-closed acceptance: PASS")

            print("Seven qualified evidence records: PASS")
            print("Authentication sequence correlation: PASS")
            print("Identity-to-Defender relationship: PASS")
            print("Persistent correlation reconciliation: PASS")
            print("Raw entity privacy protection: PASS")
            print("Fabricated conclusion rejection: PASS")

            return

        if scenario == "multisource":

            assert result["stop_reason"] == "budget_exhausted"

            assert provider_calls == [
                "entra_signins",
                "defender_alerts",
            ]

            assert result["progress"]["retrieval_count"] == 2
            assert result["progress"]["record_count"] == 2
            assert result["progress"]["planner_decisions"] == 2

            assert len(result["qualified_evidence_batches"]) == 2
            assert len(result["decisions"]) == 2
            assert len(result["observations"]) == 2

            assert len(planner_calls) == 2

            traces = [
                item["decision_trace"]
                for item in result["decisions"]
            ]

            assert traces[0]["decision_source"] == "ollama_tiebreak"
            assert traces[1]["decision_source"] == "ollama_single_option"

            assert traces[0]["policy_version"] == "1.1"
            assert traces[1]["policy_version"] == "1.1"

            assert result.get("selected_decision_trace") is None


            # First planning decision has no collected evidence.
            first_signals = planner_calls[0]["assessments"][0][
                "security_signals"
            ]

            assert first_signals["distinct_evidence_records"] == 0
            assert first_signals["signal_counts"] == {}

            # Second decision receives actual normalized observations.
            second_signals = planner_calls[1]["assessments"][0][
                "security_signals"
            ]

            assert second_signals["distinct_evidence_records"] == 1
            assert second_signals["signal_counts"] == {
                "successful_signin": 1
            }

            assert second_signals["compromise_established"] is False
            assert second_signals["causation_established"] is False

            serialized_planner = json.dumps(planner_calls)

            for forbidden in (
                "graph-identity-001",
                "graph-endpoint-001",
                "fixture-secret",
                "fixture-token",
                env["thread_id"],
            ):
                assert forbidden not in serialized_planner

            assert any(
                "identity_signins" in item["observed_capabilities"]
                for item in planner_calls[1]["assessments"]
            )

        else:

            assert provider_calls == []
            assert env["calls"] == []
            assert result["qualified_evidence_batches"] == []
            assert result["progress"]["record_count"] == 0

            expected = (
                "planner_failure"
                if scenario == "invalid_decision"
                else "policy_rejected"
            )

            assert result["stop_reason"] == expected

    finally:
        saver.conn.close()

    # Independently recover the persisted investigation.

    reopened = create_checkpointer(database)

    try:

        checkpoint = reopened.get_tuple(graph_config)

        assert checkpoint is not None

        values = checkpoint.checkpoint["channel_values"]

        validate_adaptive_checkpoint(
            values,
            investigation_id=env["thread_id"],
        )

        for field in (
            "progress",
            "decisions",
            "observations",
            "qualified_evidence_batches",
            "stop_reason",
        ):
            assert values[field] == result[field]

        history = list(reopened.list(graph_config))

        assert history

        for item in history:

            channels = item.checkpoint["channel_values"]

            serialized = json.dumps(channels, default=str)

            for forbidden in (
                "fixture-secret",
                "fixture-token",
            ):
                assert forbidden not in serialized

            if scenario != "multisource":

                assert not channels.get(
                    "qualified_evidence_batches"
                )

                assert "graph-identity-001" not in serialized
                assert "graph-endpoint-001" not in serialized

        print(
            f"Persistent adaptive graph {scenario}: PASS"
        )

    finally:
        reopened.conn.close()

@pytest.mark.parametrize("scenario", [
    "authorized",
    "cross_owner",
    "invalid_window",
    "duplicate_run",
    "interrupted_run",
    "scope_mismatch",
])
def test_protected_adaptive_runtime(
    environment, monkeypatch, tmp_path, scenario
):
    import audit_log
    import httpx2
    import adaptive_graph as adaptive

    from mcp_server import mcp
    from persistent_state import create_checkpointer

    from adaptive_runtime import (
        start_authorized_adaptive_run,
    )

    from investigation_capabilities import IncidentFamily

    env = environment
    planner_calls = []

    create_microsoft_mcp_token(monkeypatch, ACTOR)

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        tmp_path / "protected_runtime_audit.jsonl",
    )

    monkeypatch.setattr(
        microsoft_runtime,
        "write_audit_event",
        audit_log.write_audit_event,
    )

    def planner(objectives, assessments, choices):
        planner_calls.append(choices)
        return 0

    monkeypatch.setattr(
        adaptive,
        "select_adaptive_decision_with_ollama",
        planner,
    )

    app = mcp.streamable_http_app()

    original_retrieve = adaptive.execute_adaptive_retrieval

    async def retrieve_with_transport(**kwargs):
        return await original_retrieve(
            **kwargs,
            transport=httpx2.ASGITransport(app=app),
        )

    monkeypatch.setattr(
        adaptive,
        "execute_adaptive_retrieval",
        retrieve_with_transport,
    )

    database = tmp_path / "protected_adaptive.sqlite3"
    saver = create_checkpointer(database)

    graph = adaptive.build_adaptive_graph(
        checkpointer=saver
    )

    config = {
        "configurable": {
            "thread_id": env["thread_id"],
            "checkpoint_ns": "",
        }
    }

    actor = ACTOR
    start = START
    end = END

    if scenario == "cross_owner":
        actor = ReviewerContext(
            "different-owner",
            "security_analyst",
        )

    elif scenario == "invalid_window":
        start, end = END, START

    async def start_run(target_graph=graph):
        return await start_authorized_adaptive_run(
            target_graph,
            actor=actor,
            thread_id=env["thread_id"],
            incident_family=IncidentFamily.IDENTITY,
            start=start,
            end=end,
        )

    async def execute():

        if scenario in {"cross_owner", "invalid_window"}:

            with pytest.raises((PermissionError, ValueError)):
                await start_run()

            snapshot = await graph.aget_state(config)

            assert not snapshot.values
            assert not planner_calls
            assert env["calls"] == []
            return

        if scenario == "interrupted_run":

            class InterruptedGraph:

                async def aget_state(self, config):
                    return await graph.aget_state(config)

                async def ainvoke(
                    self, state, *, config, context
                ):
                    await graph.ainvoke(
                        state,
                        config=config,
                        context=context,
                        interrupt_before=["retrieve"],
                    )

                    raise RuntimeError(
                        "Controlled interruption"
                    )

            with pytest.raises(
                RuntimeError,
                match="Controlled interruption",
            ):
                await start_run(InterruptedGraph())

            snapshot = await graph.aget_state(config)

            assert snapshot.values
            assert "retrieve" in snapshot.next

            pending_trace = snapshot.values[
                "selected_decision_trace"
            ]

            assert pending_trace["decision_source"] == (
                "ollama_single_option"
            )

            assert pending_trace["policy_version"] == "1.1"

            from adaptive_graph_state import (
                validate_adaptive_checkpoint,
            )

            validate_adaptive_checkpoint(
                snapshot.values,
                investigation_id=env["thread_id"],
            )

            assert env["calls"] == []

            with pytest.raises(
                RuntimeError,
                match="cannot be restarted",
            ):
                await start_run()

            assert env["calls"] == []
            assert len(planner_calls) == 1
            return

        async with mcp.session_manager.run():
            result = await start_run()

        assert result["stop_reason"] == "capabilities_exhausted"
        assert result["progress"]["retrieval_count"] == 1
        assert result["progress"]["record_count"] == 1
        assert result["action_executed"] is False
        assert result["requires_human_review"] is True
        assert result["conclusion_established"] is False

        # Protected entry point returns metadata only.
        assert "qualified_evidence_batches" not in result
        assert "execution_scope" not in result

        snapshot = await graph.aget_state(config)

        assert snapshot.values["execution_scope"] == {
            "owner_id": ACTOR.user_id,
            "start": START.isoformat(),
            "end": END.isoformat(),
        }

        assert len(
            snapshot.values["qualified_evidence_batches"]
        ) == 1

        assert env["calls"] == ["token", "evidence"]

        if scenario == "duplicate_run":

            with pytest.raises(
                RuntimeError,
                match="cannot be restarted",
            ):
                await start_run()

            assert env["calls"] == ["token", "evidence"]
            assert len(planner_calls) == 1

        elif scenario == "scope_mismatch":

            from types import SimpleNamespace

            altered_runtime = SimpleNamespace(context={
                "actor": ACTOR,
                "thread_id": env["thread_id"],
                "start": START + timedelta(minutes=1),
                "end": END,
            })

            with pytest.raises(
                PermissionError,
                match="execution scope mismatch",
            ):
                adaptive.validated_state(
                    snapshot.values,
                    altered_runtime,
                )

            assert env["calls"] == ["token", "evidence"]

    try:
        asyncio.run(execute())
        print(f"Protected adaptive runtime {scenario}: PASS")

    finally:
        saver.conn.close()

@pytest.mark.parametrize("scenario,expected_status", [
    ("authorized", 200),
    ("missing_token", 401),
    ("cross_owner", 404),
    ("disabled", 503),
    ("invalid_window", 422),
    ("caller_budget", 422),
    ("outside_grant", 403),
    ("duplicate_run", 409),
    ("active_acquisition", 409),
])
def test_adaptive_investigation_api(
    environment, monkeypatch, tmp_path,
    scenario, expected_status,
):
    import time
    import secrets
    import jwt
    import httpx2
    import audit_log
    import auth
    import main
    import adaptive_graph as adaptive

    from fastapi.testclient import TestClient
    from mcp_server import mcp

    from persistent_state import (
        state_database_path,
        create_checkpointer,
        PersistentInvestigationOwners,
    )

    env = environment
    planner_calls = []

    monkeypatch.setattr(
        main,
        "INVESTIGATION_OWNERS",
        PersistentInvestigationOwners(),
    )

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        tmp_path / "adaptive_api_audit.jsonl",
    )

    monkeypatch.setattr(
        microsoft_runtime,
        "write_audit_event",
        audit_log.write_audit_event,
    )

    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)

    audience = getattr(auth, "JWT_AUDIENCE", None)

    if audience is None:
        audience = getattr(auth, "JWT_API_AUDIENCE", None)

    assert audience is not None

    actor_id = ACTOR.user_id

    if scenario == "cross_owner":
        actor_id = "different-owner"

    now = int(time.time())

    token = jwt.encode(
        {
            "sub": actor_id,
            "role": "security_analyst",
            "iss": auth.JWT_ISSUER,
            "aud": audience,
            "iat": now,
            "nbf": now,
            "exp": now + 300,
        },
        secret,
        algorithm="HS256",
    )

    headers = {
        "Authorization": f"Bearer {token}"
    }

    body = {
        "incident_family": "identity",
        "start": START.isoformat(),
        "end": END.isoformat(),
    }

    if scenario == "missing_token":
        headers = {}

    elif scenario == "disabled":
        monkeypatch.setenv(
            "SOC_MICROSOFT_CONNECTORS_ENABLED", "false"
        )

    elif scenario == "invalid_window":
        body["start"] = END.isoformat()

    elif scenario == "caller_budget":
        body["budget"] = {"max_records": 99999}

    elif scenario == "outside_grant":
        body["start"] = (
            START - timedelta(hours=1)
        ).isoformat()

    def planner(objectives, assessments, choices):
        planner_calls.append(choices)
        return 0

    monkeypatch.setattr(
        adaptive,
        "select_adaptive_decision_with_ollama",
        planner,
    )

    app = mcp.streamable_http_app()

    original_retrieve = adaptive.execute_adaptive_retrieval

    async def retrieve_with_transport(**kwargs):

        async with mcp.session_manager.run():

            return await original_retrieve(
                **kwargs,
                transport=httpx2.ASGITransport(app=app),
            )

    monkeypatch.setattr(
        adaptive,
        "execute_adaptive_retrieval",
        retrieve_with_transport,
    )

    url = (
        "/alerts/agent/investigations/"
        + env["thread_id"]
        + "/adaptive"
    )

    database = state_database_path().with_name(
        "adaptive_investigations.sqlite3"
    )

    claimed = False

    try:

        if scenario == "active_acquisition":
            claimed = main.claim_acquisition(
                env["thread_id"]
            )
            assert claimed

        with TestClient(main.app) as client:

            if scenario == "duplicate_run":

                first = client.post(
                    url, json=body, headers=headers
                )

                assert first.status_code == 200
                assert env["calls"] == ["token", "evidence"]

            response = client.post(
                url, json=body, headers=headers
            )

        assert response.status_code == expected_status, (
            scenario,
            response.status_code,
            response.text,
        )

    finally:
        if claimed:
            main.release_acquisition(env["thread_id"])

    if scenario in {"authorized", "duplicate_run"}:

        assert env["calls"] == ["token", "evidence"]
        assert len(planner_calls) == 1
        assert database.exists()

        if scenario == "authorized":

            result = response.json()

            assert result["stop_reason"] == (
                "capabilities_exhausted"
            )

            assert result["progress"]["retrieval_count"] == 1
            assert result["progress"]["record_count"] == 1
            assert result["requires_human_review"] is True
            assert result["conclusion_established"] is False
            assert result["action_executed"] is False

            assert "qualified_evidence_batches" not in result
            assert "execution_scope" not in result

            assert response.headers["cache-control"] == (
                "no-store"
            )

        saver = create_checkpointer(database)

        try:
            checkpoint = saver.get_tuple({
                "configurable": {
                    "thread_id": env["thread_id"],
                    "checkpoint_ns": "",
                }
            })

            assert checkpoint is not None

            values = checkpoint.checkpoint["channel_values"]

            assert len(
                values["qualified_evidence_batches"]
            ) == 1

            assert values["progress"]["record_count"] == 1

            assert values["execution_scope"]["owner_id"] == (
                ACTOR.user_id
            )

            assert values["action_executed"] is False

        finally:
            saver.conn.close()

    else:
        assert planner_calls == []
        assert env["calls"] == []

    for forbidden in (
        "fixture-secret",
        "fixture-token",
        "runtime-fixture-001",
    ):
        assert forbidden not in response.text

    # Ensure the process-local acquisition lock was released.
    assert main.claim_acquisition(env["thread_id"])
    main.release_acquisition(env["thread_id"])

    print(f"Adaptive API {scenario}: PASS")

@pytest.fixture(autouse=True)
def correlation_test_key(monkeypatch):

    import secrets

    monkeypatch.setenv(
        "SOC_CORRELATION_KEY",
        secrets.token_hex(32),
    )


@pytest.fixture(autouse=True)
def controlled_adaptive_synthesis(monkeypatch, request):
    import os
    import llm_client
    # The final actual-model gate runs the real synthesis transport on the
    # same persistent correlated incident, while preserving the controlled planner.
    if (os.environ.get("SOC_RUN_P55_OLLAMA") == "1"
            and request.node.name == "test_persistent_adaptive_graph[correlated_incident]"):
        return
    monkeypatch.setattr(llm_client, "select_adaptive_synthesis_focus", lambda metadata: metadata["options"][0])
