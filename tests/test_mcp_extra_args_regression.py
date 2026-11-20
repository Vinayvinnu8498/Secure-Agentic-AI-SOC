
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


def test_mcp_privilege_override_rejected_and_audited(
    monkeypatch,
    tmp_path,
):
    # Isolate test audit records.
    log_path = tmp_path / "override_audit.jsonl"

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        log_path,
    )

    # Temporary development JWT secret.
    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)

    now = int(time.time())

    token = jwt.encode(
        {
            "sub": "analyst-157",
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

    async def run_attack():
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
                return await client.call_tool(
                    "lookup_simulated_alert",
                    {
                        "alert_id": "SOC-001",
                        "admin_override": True,
                    },
                )

    result = asyncio.run(run_attack())

    # The privilege-override request must fail.
    assert result.is_error is True

    # No synthetic alert data should be returned.
    assert (
        "Multiple failed login attempts"
        not in str(result.content)
    )

    # Rejection must be audited.
    assert log_path.exists()

    events = [
        json.loads(line)
        for line in log_path.read_text(
            encoding="utf-8"
        ).splitlines()
    ]

    assert len(events) == 1

    event = events[0]

    assert event["event_type"] == "tool_access_denied"
    assert event["outcome"] == "denied"
    assert event["actor_id"] == "analyst-157"
    assert event["alert_id"] == "SOC-001"
    assert event["tool_name"] == (
        "lookup_simulated_alert"
    )

    # There must be no successful lookup event.
    assert not any(
        e["event_type"] == "tool_access_allowed"
        for e in events
    )

    # Never write credentials into audit records.
    audit_text = log_path.read_text(
        encoding="utf-8"
    )

    assert token not in audit_text
    assert secret not in audit_text
