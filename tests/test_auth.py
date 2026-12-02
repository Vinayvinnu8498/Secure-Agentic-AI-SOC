
import secrets
import time

import jwt
import pytest

from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials

from auth import (
    get_authenticated_reviewer,
    JWT_ISSUER,
    JWT_AUDIENCE
)


def create_test_token(monkeypatch, **overrides):
    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)

    now = int(time.time())

    claims = {
        "sub": "analyst-001",
        "role": "security_analyst",
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "iat": now,
        "nbf": now,
        "exp": now + 300
    }

    claims.update(overrides)

    token = jwt.encode(
        claims,
        secret,
        algorithm="HS256"
    )

    return HTTPAuthorizationCredentials(
        scheme="Bearer",
        credentials=token
    )


# TEST 1: Missing authentication token
def test_missing_token_rejected():
    with pytest.raises(HTTPException) as error:
        get_authenticated_reviewer(None)

    assert error.value.status_code == 401


# TEST 2: Valid signed token
def test_valid_token_accepted(monkeypatch):
    credentials = create_test_token(monkeypatch)

    reviewer = get_authenticated_reviewer(credentials)

    assert reviewer.user_id == "analyst-001"
    assert reviewer.role == "security_analyst"


# TEST 3: Expired token
def test_expired_token_rejected(monkeypatch):
    credentials = create_test_token(
        monkeypatch,
        exp=int(time.time()) - 60
    )

    with pytest.raises(HTTPException) as error:
        get_authenticated_reviewer(credentials)

    assert error.value.status_code == 401


# TEST 4: Invalid token signature
def test_invalid_signature_rejected(monkeypatch):
    credentials = create_test_token(monkeypatch)

    # Change the trusted secret after signing.
    monkeypatch.setenv(
        "SOC_JWT_SECRET",
        secrets.token_urlsafe(48)
    )

    with pytest.raises(HTTPException) as error:
        get_authenticated_reviewer(credentials)

    assert error.value.status_code == 401


# TEST 5: Wrong token audience
def test_wrong_audience_rejected(monkeypatch):
    credentials = create_test_token(
        monkeypatch,
        aud="unauthorized-service"
    )

    with pytest.raises(HTTPException) as error:
        get_authenticated_reviewer(credentials)

    assert error.value.status_code == 401


@pytest.mark.parametrize("subject", ["synthetic@example.invalid", "Bearer synthetic", "x" * 129])
def test_malformed_audit_subject_rejected(monkeypatch, subject):
    credentials = create_test_token(monkeypatch, sub=subject)
    with pytest.raises(HTTPException) as error:
        get_authenticated_reviewer(credentials)
    assert error.value.status_code == 401
