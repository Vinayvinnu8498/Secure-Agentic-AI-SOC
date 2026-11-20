
import asyncio
import json
import secrets
import time

import httpx2
import jwt
import pytest

from pydantic import ValidationError

import audit_log

from auth import JWT_ISSUER, JWT_MCP_AUDIENCE
from mcp_server import mcp
from mcp_client_adapter import lookup_alert_via_mcp


@pytest.fixture
def test_credentials(monkeypatch, tmp_path):
    # Use temporary credentials and audit storage.
    secret = secrets.token_urlsafe(48)

    monkeypatch.setenv("SOC_JWT_SECRET", secret)

    log_path = tmp_path / "adapter_audit.jsonl"

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        log_path,
    )

    now = int(time.time())

    token = jwt.encode(
        {
            "sub": "analyst-160",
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

    return token, secret, log_path


# TEST 1: Authorized MCP lookup succeeds.
def test_authenticated_adapter_lookup(test_credentials):
    token, secret, log_path = test_credentials

    async def run_lookup():
        app = mcp.streamable_http_app()

        transport = httpx2.ASGITransport(
            app=app
        )

        async with mcp.session_manager.run():
            return await lookup_alert_via_mcp(
                "SOC-001",
                mcp_token=token,
                transport=transport,
            )

    result = asyncio.run(run_lookup())

    # Validate the structured tool response.
    assert result["status"] == "success"
    assert result["tool"] == "lookup_simulated_alert"
    assert result["data"]["alert_id"] == "SOC-001"
    assert result["data"]["source"] == "identity-sim"
    assert result["action_executed"] is False

    # Confirm tool activity was audited.
    assert log_path.exists()

    events = [
        json.loads(line)
        for line in log_path.read_text(
            encoding="utf-8"
        ).splitlines()
    ]

    assert len(events) == 1

    event = events[0]

    assert event["event_type"] == "tool_access_allowed"
    assert event["actor_id"] == "analyst-160"
    assert event["tool_name"] == "lookup_simulated_alert"
    assert event["alert_id"] == "SOC-001"

    # No credentials in the audit file.
    log_text = log_path.read_text(
        encoding="utf-8"
    )

    assert token not in log_text
    assert secret not in log_text


# TEST 2: Reject invalid alert IDs locally.
def test_adapter_rejects_invalid_alert_id():

    async def run_lookup():
        return await lookup_alert_via_mcp(
            "SOC-001; whoami",
            mcp_token="test-placeholder",
        )

    with pytest.raises(ValidationError):
        asyncio.run(run_lookup())


# TEST 3: Reject missing credentials locally.
def test_adapter_requires_trusted_token():

    async def run_lookup():
        return await lookup_alert_via_mcp(
            "SOC-001",
            mcp_token="",
        )

    with pytest.raises(PermissionError):
        asyncio.run(run_lookup())
