
import secrets
import time

import jwt
import pytest

from fastapi import HTTPException

from auth import (
    JWT_ISSUER,
    JWT_AUDIENCE,
    JWT_MCP_AUDIENCE,
    verify_soc_jwt,
)


@pytest.fixture
def issue_token(monkeypatch):
    # Temporary signing secret for testing.
    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)

    def create_token(
        audience,
        *,
        expired=False,
        signing_secret=None
    ):
        now = int(time.time())

        issued_at = now - 120 if expired else now
        expires_at = now - 60 if expired else now + 300

        claims = {
            "sub": "analyst-148",
            "role": "security_analyst",
            "iss": JWT_ISSUER,
            "aud": audience,
            "iat": issued_at,
            "nbf": issued_at,
            "exp": expires_at,
        }

        return jwt.encode(
            claims,
            signing_secret or secret,
            algorithm="HS256"
        )

    return create_token


# TEST 1: A correctly scoped MCP token is valid.
def test_valid_mcp_token_accepted(issue_token):
    token = issue_token(JWT_MCP_AUDIENCE)

    actor = verify_soc_jwt(
        token,
        expected_audience=JWT_MCP_AUDIENCE
    )

    assert actor.user_id == "analyst-148"
    assert actor.role == "security_analyst"


# TEST 2: An API token cannot authenticate to MCP.
def test_api_token_rejected_by_mcp(issue_token):
    token = issue_token(JWT_AUDIENCE)

    with pytest.raises(HTTPException) as exc:
        verify_soc_jwt(
            token,
            expected_audience=JWT_MCP_AUDIENCE
        )

    assert exc.value.status_code == 401


# TEST 3: An MCP token cannot authenticate to the API.
def test_mcp_token_rejected_by_api(issue_token):
    token = issue_token(JWT_MCP_AUDIENCE)

    with pytest.raises(HTTPException) as exc:
        verify_soc_jwt(
            token,
            expected_audience=JWT_AUDIENCE
        )

    assert exc.value.status_code == 401


# TEST 4: An incorrectly signed MCP token is rejected.
def test_invalid_mcp_signature_rejected(issue_token):
    token = issue_token(
        JWT_MCP_AUDIENCE,
        signing_secret=secrets.token_urlsafe(48)
    )

    with pytest.raises(HTTPException) as exc:
        verify_soc_jwt(
            token,
            expected_audience=JWT_MCP_AUDIENCE
        )

    assert exc.value.status_code == 401


# TEST 5: Expired MCP tokens are rejected.
def test_expired_mcp_token_rejected(issue_token):
    token = issue_token(
        JWT_MCP_AUDIENCE,
        expired=True
    )

    with pytest.raises(HTTPException) as exc:
        verify_soc_jwt(
            token,
            expected_audience=JWT_MCP_AUDIENCE
        )

    assert exc.value.status_code == 401
