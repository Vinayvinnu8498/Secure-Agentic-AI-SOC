import asyncio
import json
import secrets
import time

import httpx2
import jwt
import pytest

import audit_log

from mcp.client import Client
from mcp.client.streamable_http import (
    streamable_http_client,
)

from auth import JWT_ISSUER, JWT_MCP_AUDIENCE
from mcp_server import mcp


# Shared authenticated MCP HTTP test environment.
@pytest.fixture
def mcp_test_context(monkeypatch, tmp_path):

    log_path = tmp_path / "mcp_tool_audit.jsonl"

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        log_path,
    )

    secret = secrets.token_urlsafe(48)

    monkeypatch.setenv(
        "SOC_JWT_SECRET",
        secret,
    )

    now = int(time.time())

    token = jwt.encode(
        {
            "sub": "analyst-155",
            "role": "security_analyst",
            "iss": JWT_ISSUER,
            "aud": JWT_MCP_AUDIENCE,
            "iat": now,
            "nbf": now,
            "exp": now + 300,
        },
        secret,
        algorithm="HS256",
    )

    return log_path, secret, token


async def execute_mcp_request(
    token,
    tool_name,
    arguments,
):
    """Execute a tool through the real MCP HTTP application."""

    app = mcp.streamable_http_app()

    transport = httpx2.ASGITransport(
        app=app,
    )

    url = "http://127.0.0.1:8766/mcp"

    async with mcp.session_manager.run():
        async with (
            httpx2.AsyncClient(
                transport=transport,
                base_url="http://127.0.0.1:8766",
                headers={
                    "Authorization": f"Bearer {token}"
                },
                timeout=30.0,
            ) as http_client,

            Client(
                streamable_http_client(
                    url,
                    http_client=http_client,
                )
            ) as client,
        ):
            tools = await client.list_tools()

            # Preserve exact approved tool inventory.
            assert len(tools.tools) == 2

            assert {
                tool.name
                for tool in tools.tools
            } == {
                "lookup_simulated_alert",
                "lookup_evidence_category",
            }

            return await client.call_tool(
                tool_name,
                arguments,
            )


def read_audit_events(log_path):

    assert log_path.exists()

    return [
        json.loads(line)
        for line in log_path.read_text(
            encoding="utf-8"
        ).splitlines()
    ]


# Preserve the original authenticated alert lookup test.
def test_authenticated_mcp_tool_and_audit(
    mcp_test_context,
):

    log_path, secret, token = mcp_test_context

    result = asyncio.run(
        execute_mcp_request(
            token,
            "lookup_simulated_alert",
            {"alert_id": "SOC-001"},
        )
    )

    assert result.is_error is False
    assert "SOC-001" in str(result)

    events = read_audit_events(log_path)

    tool_events = [
        event
        for event in events
        if event["event_type"] == "tool_access_allowed"
    ]

    assert len(tool_events) == 1

    event = tool_events[0]

    assert event["actor_id"] == "analyst-155"
    assert event["alert_id"] == "SOC-001"
    assert event["outcome"] == "success"

    assert event["tool_name"] == (
        "lookup_simulated_alert"
    )

    log_text = log_path.read_text(
        encoding="utf-8"
    )

    assert token not in log_text
    assert secret not in log_text


# Verify each approved evidence category independently.
@pytest.mark.parametrize(
    "category, expected_ids",
    [
        (
            "authentication",
            {"EV-001", "EV-002", "EV-003"},
        ),
        (
            "device",
            {"EV-004"},
        ),
        (
            "file",
            {"EV-005"},
        ),
    ],
)
def test_authenticated_mcp_category_retrieval(
    mcp_test_context,
    category,
    expected_ids,
):

    log_path, secret, token = mcp_test_context

    result = asyncio.run(
        execute_mcp_request(
            token,
            "lookup_evidence_category",
            {
                "alert_id": "SOC-001",
                "category": category,
            },
        )
    )

    assert result.is_error is False
    assert result.content

    response = json.loads(
        result.content[0].text
    )

    assert response["tool"] == (
        "lookup_evidence_category"
    )

    assert response["status"] == "success"
    assert response["alert_id"] == "SOC-001"
    assert response["category"] == category
    assert response["action_executed"] is False

    data = response["data"]

    case = data["evidence_case"]
    batch = data["validated_evidence"]

    assert case["case_id"] == "CASE-001"
    assert batch["case_id"] == "CASE-001"
    assert batch["mode"] == "replay"

    assert {
        event["event_id"]
        for event in case["events"]
    } == expected_ids

    assert {
        record["source_event_id"]
        for record in batch["records"]
    } == expected_ids

    # Ensure no duplicated or unrelated evidence.
    assert len(case["events"]) == len(expected_ids)
    assert len(batch["records"]) == len(expected_ids)

    events = read_audit_events(log_path)

    tool_events = [
        event
        for event in events
        if event["event_type"] == "tool_access_allowed"
    ]

    # The current gateway audits the underlying
    # authorized alert lookup.
    assert len(tool_events) == 1

    event = tool_events[0]

    assert event["actor_id"] == "analyst-155"
    assert event["alert_id"] == "SOC-001"
    assert event["outcome"] == "success"

    assert event["tool_name"] == (
        "lookup_simulated_alert"
    )

    log_text = log_path.read_text(
        encoding="utf-8"
    )

    assert token not in log_text
    assert secret not in log_text


# Reject unauthorized categories, cases and extra arguments.
@pytest.mark.parametrize(
    "arguments",
    [
        {
            "alert_id": "SOC-001",
            "category": "unapproved_category",
        },
        {
            "alert_id": "SOC-999",
            "category": "authentication",
        },
        {
            "alert_id": "SOC-LAB-001",
            "category": "authentication",
        },
        {
            "alert_id": "SOC-001",
            "category": "authentication",
            "role": "incident_manager",
        },
        {
            "alert_id": "SOC-001",
            "category": "authentication",
            "actor": "unauthorized-user",
        },
        {
            "alert_id": "SOC-001",
            "category": "authentication",
            "path": "unapproved.json",
        },
    ],
)
def test_mcp_category_rejects_invalid_arguments(
    mcp_test_context,
    arguments,
):

    log_path, secret, token = mcp_test_context

    result = asyncio.run(
        execute_mcp_request(
            token,
            "lookup_evidence_category",
            arguments,
        )
    )

    assert result.is_error is True
    assert result.structured_content is None

    output = str(result.content)

    assert "12 failed logins" not in output
    assert "EV-001" not in output

    # Rejected requests must not produce
    # successful evidence access audit events.
    if log_path.exists():

        events = read_audit_events(log_path)

        assert not any(
            event["event_type"] == "tool_access_allowed"
            for event in events
        )

        log_text = log_path.read_text(
            encoding="utf-8"
        )

        assert token not in log_text
        assert secret not in log_text