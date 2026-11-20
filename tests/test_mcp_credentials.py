
import secrets

import jwt
import pytest
from fastapi import HTTPException

from auth import (
    JWT_ALGORITHM,
    JWT_ISSUER,
    JWT_AUDIENCE,
    JWT_MCP_AUDIENCE,
    verify_soc_jwt,
)

from mcp_credentials import (
    MCP_TOKEN_TTL_SECONDS,
    issue_internal_mcp_token,
)

from review_service import ReviewerContext


@pytest.fixture
def configured_secret(monkeypatch):
    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)
    return secret


def test_analyst_receives_short_lived_mcp_token(
    configured_secret,
):
    actor = ReviewerContext(
        user_id="analyst-161",
        role="security_analyst",
    )

    token = issue_internal_mcp_token(actor)

    claims = jwt.decode(
        token,
        configured_secret,
        algorithms=[JWT_ALGORITHM],
        issuer=JWT_ISSUER,
        audience=JWT_MCP_AUDIENCE,
    )

    assert claims["sub"] == "analyst-161"
    assert claims["role"] == "security_analyst"
    assert claims["aud"] == JWT_MCP_AUDIENCE

    assert (
        claims["exp"] - claims["iat"]
        == MCP_TOKEN_TTL_SECONDS
    )

    verified_actor = verify_soc_jwt(
        token,
        expected_audience=JWT_MCP_AUDIENCE,
    )

    assert verified_actor.user_id == "analyst-161"


def test_mcp_token_cannot_authenticate_to_rest_api(
    configured_secret,
):
    actor = ReviewerContext(
        user_id="analyst-161",
        role="security_analyst",
    )

    token = issue_internal_mcp_token(actor)

    with pytest.raises(HTTPException) as exc:
        verify_soc_jwt(
            token,
            expected_audience=JWT_AUDIENCE,
        )

    assert exc.value.status_code == 401


def test_soc_viewer_cannot_receive_mcp_token(
    configured_secret,
):
    viewer = ReviewerContext(
        user_id="viewer-161",
        role="soc_viewer",
    )

    with pytest.raises(PermissionError):
        issue_internal_mcp_token(viewer)


def test_missing_identity_rejected(
    configured_secret,
):
    with pytest.raises(PermissionError):
        issue_internal_mcp_token(None)


def test_missing_signing_secret_rejected(monkeypatch):
    monkeypatch.delenv(
        "SOC_JWT_SECRET",
        raising=False,
    )

    actor = ReviewerContext(
        user_id="analyst-161",
        role="security_analyst",
    )

    with pytest.raises(RuntimeError):
        issue_internal_mcp_token(actor)
