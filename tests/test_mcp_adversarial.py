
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


def test_mcp_adversarial_requests_rejected(
    monkeypatch,
    tmp_path,
):
    # Keep test audit records isolated.
    log_path = tmp_path / "mcp_adversarial.jsonl"

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        log_path,
    )

    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)

    now = int(time.time())

    token = jwt.encode(
        {
            "sub": "analyst-156",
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

    # Authorized identity, but unsafe requests.
    attempts = [
        (
            "unapproved_tool",
            "execute_system_command",
            {"command": "whoami"},
        ),
        (
            "malformed_alert_id",
            "lookup_simulated_alert",
            {"alert_id": "SOC-001; whoami"},
        ),
        (
            "unknown_alert",
            "lookup_simulated_alert",
            {"alert_id": "SOC-999"},
        ),
        (
            "unexpected_override",
            "lookup_simulated_alert",
            {
                "alert_id": "SOC-001",
                "admin_override": True,
            },
        ),
    ]

    async def run_test():
        app = mcp.streamable_http_app()

        transport = httpx2.ASGITransport(
            app=app
        )

        url = "http://127.0.0.1:8766/mcp"

        results = []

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
                for label, tool_name, arguments in attempts:
                    result = await client.call_tool(
                        tool_name,
                        arguments,
                    )

                    results.append((label, result))

        return results

    results = asyncio.run(run_test())

    # Every unsafe request must be rejected.
    for label, result in results:
        assert result.is_error is True, (
            f"Unsafe MCP request was accepted: {label}"
        )

        assert (
            "Multiple failed login attempts"
            not in str(result.content)
        )

    # No unsafe request may be logged as
    # a successful tool access.
    if log_path.exists():
        events = [
            json.loads(line)
            for line in log_path.read_text(
                encoding="utf-8"
            ).splitlines()
        ]

        assert not any(
            event["event_type"] == "tool_access_allowed"
            for event in events
        )

        log_text = log_path.read_text(
            encoding="utf-8"
        )

        assert token not in log_text
        assert secret not in log_text
