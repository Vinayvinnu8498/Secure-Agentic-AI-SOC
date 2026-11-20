
import secrets
import time

import jwt
import pytest

from fastapi.testclient import TestClient

from auth import (
    JWT_ISSUER,
    JWT_AUDIENCE,
    JWT_MCP_AUDIENCE,
)
from mcp_server import mcp


REQUEST_BODY = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "ping",
    "params": {},
}

REQUEST_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


@pytest.fixture
def http_client():
    # Exercise the real MCP HTTP authentication
    # middleware without opening a network port.
    app = mcp.streamable_http_app()

    with TestClient(
        app,
        base_url="http://127.0.0.1:8766",
    ) as client:
        yield client


@pytest.fixture
def issue_token(monkeypatch):
    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)

    def create_token(
        role="security_analyst",
        audience=JWT_MCP_AUDIENCE,
    ):
        now = int(time.time())

        return jwt.encode(
            {
                "sub": "analyst-152",
                "role": role,
                "iss": JWT_ISSUER,
                "aud": audience,
                "iat": now,
                "nbf": now,
                "exp": now + 300,
            },
            secret,
            algorithm="HS256",
        )

    return create_token


def send_request(http_client, token=None):
    headers = dict(REQUEST_HEADERS)

    if token is not None:
        headers["Authorization"] = f"Bearer {token}"

    return http_client.post(
        "/mcp",
        headers=headers,
        json=REQUEST_BODY,
    )


# TEST 1: Requests without credentials are denied.
def test_missing_token_http_401(http_client):
    response = send_request(http_client)

    assert response.status_code == 401
    assert "bearer" in response.headers.get(
        "www-authenticate", ""
    ).lower()



# TEST 2: Invalid bearer tokens are denied.
def test_invalid_token_http_401(
    http_client,
    issue_token
):
    response = send_request(
        http_client,
        token="invalid-test-token",
    )

    assert response.status_code == 401



# TEST 3: REST API tokens cannot access MCP.
def test_wrong_audience_http_401(
    http_client,
    issue_token,
):
    token = issue_token(audience=JWT_AUDIENCE)

    response = send_request(http_client, token)

    assert response.status_code == 401


# TEST 4: Valid SOC viewer lacks required scope.
def test_viewer_http_403(
    http_client,
    issue_token,
):
    token = issue_token(role="soc_viewer")

    response = send_request(http_client, token)

    assert response.status_code == 403
    assert (
        "Multiple failed login attempts"
        not in response.text
    )

# TEST 5: Authorized users can initialize MCP.
@pytest.mark.parametrize(
    "role",
    [
        "security_analyst",
        "incident_manager",
    ]
)
def test_authorized_mcp_http_initialize(
    http_client,
    issue_token,
    role,
):
    token = issue_token(role=role)

    initialize_request = {
        "jsonrpc": "2.0",
        "id": 153,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {
                "name": "soc-security-test",
                "version": "1.0"
            }
        }
    }

    headers = dict(REQUEST_HEADERS)
    headers["Authorization"] = f"Bearer {token}"

    response = http_client.post(
        "/mcp",
        headers=headers,
        json=initialize_request,
    )

    assert response.status_code == 200

    # A successful MCP initialization
    # returns server information.
    assert "serverInfo" in response.text
