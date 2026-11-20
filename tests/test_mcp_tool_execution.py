
import asyncio
import json
import secrets
import time

import httpx2
import jwt

import audit_log

from mcp.client import Client
from mcp.client.streamable_http import (
    streamable_http_client,
)

from auth import JWT_ISSUER, JWT_MCP_AUDIENCE
from mcp_server import mcp


def test_authenticated_mcp_tool_and_audit(
    monkeypatch,
    tmp_path,
):
    # Isolate audit records from normal logs.
    log_path = tmp_path / "mcp_tool_audit.jsonl"

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        log_path,
    )

    # Temporary local development secret.
    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)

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

    async def run_mcp_test():
        # Use the real HTTP application in memory.
        app = mcp.streamable_http_app()

        transport = httpx2.ASGITransport(
            app=app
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
                # Discover the approved tool.
                tools = await client.list_tools()

                assert [
                    tool.name
                    for tool in tools.tools
                ] == ["lookup_simulated_alert"]

                # Execute the real MCP tool.
                return await client.call_tool(
                    "lookup_simulated_alert",
                    {"alert_id": "SOC-001"},
                )

    result = asyncio.run(run_mcp_test())

    # Tool should return synthetic alert data.
    assert result.is_error is False
    assert "SOC-001" in str(result)

    # The gateway must create an audit record.
    assert log_path.exists()

    events = [
        json.loads(line)
        for line in log_path.read_text(
            encoding="utf-8"
        ).splitlines()
    ]

    tool_events = [
        event
        for event in events
        if event["event_type"] == "tool_access_allowed"
    ]

    assert len(tool_events) == 1

    event = tool_events[0]

    # Identity came from the verified JWT.
    assert event["actor_id"] == "analyst-155"
    assert event["alert_id"] == "SOC-001"
    assert event["outcome"] == "success"

    assert event["tool_name"] == (
        "lookup_simulated_alert"
    )

    # Sensitive credentials must not be logged.
    log_text = log_path.read_text(
        encoding="utf-8"
    )

    assert token not in log_text
    assert secret not in log_text
