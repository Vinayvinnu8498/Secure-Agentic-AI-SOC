
import asyncio
import secrets
import time

import jwt
import pytest

from auth import (
    JWT_AUDIENCE,
    JWT_ISSUER,
    JWT_MCP_AUDIENCE,
)
from mcp_auth import SOCMCPTokenVerifier


@pytest.fixture
def issue_token(monkeypatch):
    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)

    def create_token(
        role="security_analyst",
        audience=JWT_MCP_AUDIENCE,
        expired=False,
        wrong_signature=False,
    ):
        now = int(time.time())

        issued_at = now - 120 if expired else now
        expires_at = now - 60 if expired else now + 300

        claims = {
            "sub": "analyst-150",
            "role": role,
            "iss": JWT_ISSUER,
            "aud": audience,
            "iat": issued_at,
            "nbf": issued_at,
            "exp": expires_at,
        }

        signing_secret = (
            secrets.token_urlsafe(48)
            if wrong_signature
            else secret
        )

        return jwt.encode(
            claims,
            signing_secret,
            algorithm="HS256",
        )

    return create_token


def verify(token):
    verifier = SOCMCPTokenVerifier()
    return asyncio.run(verifier.verify_token(token))


# TEST 1: Security analyst receives read permission.
def test_security_analyst_scope(issue_token):
    result = verify(issue_token())

    assert result is not None
    assert result.subject == "analyst-150"
    assert result.scopes == ["alerts:read"]
    assert result.claims["role"] == "security_analyst"


# TEST 2: Incident manager receives read permission.
def test_incident_manager_scope(issue_token):
    token = issue_token(role="incident_manager")

    result = verify(token)

    assert result is not None
    assert result.scopes == ["alerts:read"]


# TEST 3: SOC viewer receives no tool permission.
def test_soc_viewer_has_no_tool_scope(issue_token):
    token = issue_token(role="soc_viewer")

    result = verify(token)

    assert result is not None
    assert result.scopes == []


# TEST 4: REST API token rejected by MCP verifier.
def test_rest_api_token_rejected(issue_token):
    token = issue_token(audience=JWT_AUDIENCE)

    result = verify(token)

    assert result is None


# TEST 5: Expired MCP token rejected.
def test_expired_token_rejected(issue_token):
    token = issue_token(expired=True)

    result = verify(token)

    assert result is None


# TEST 6: Incorrect signature rejected.
def test_invalid_signature_rejected(issue_token):
    token = issue_token(wrong_signature=True)

    result = verify(token)

    assert result is None
