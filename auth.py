
import os
import re

import jwt
from jwt.exceptions import InvalidTokenError

from fastapi import Depends, HTTPException, status
from fastapi.security import (
    HTTPAuthorizationCredentials,
    HTTPBearer,
)

from review_service import ReviewerContext


# ---------------------------------------------
# Local Development JWT Configuration
# ---------------------------------------------

JWT_ALGORITHM = "HS256"
JWT_ISSUER = "secure-agentic-ai-soc-local"

# Existing FastAPI audience.
JWT_AUDIENCE = "soc-review-api"

# Reserved for the future protected MCP interface.
# MCP authentication is not active yet.
JWT_MCP_AUDIENCE = "soc-mcp-api"

bearer_scheme = HTTPBearer(auto_error=False)


# ---------------------------------------------
# Authentication Error
# ---------------------------------------------

def authentication_error():
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing authentication token",
        headers={"WWW-Authenticate": "Bearer"},
    )


# ---------------------------------------------
# Reusable JWT Verification
# ---------------------------------------------

def verify_soc_jwt(
    token: str,
    *,
    expected_audience: str,
) -> ReviewerContext:

    # Validate basic token and audience inputs.
    if (
        not isinstance(token, str)
        or not token.strip()
        or not isinstance(expected_audience, str)
        or expected_audience not in {
            JWT_AUDIENCE,
            JWT_MCP_AUDIENCE,
        }
    ):
        raise authentication_error()

    # Never hardcode signing secrets.
    secret = os.getenv("SOC_JWT_SECRET")

    if not secret or len(secret.encode("utf-8")) < 32:
        raise RuntimeError(
            "SOC_JWT_SECRET must be a strong configured secret"
        )

    try:
        claims = jwt.decode(
            token,
            secret,
            algorithms=[JWT_ALGORITHM],
            issuer=JWT_ISSUER,
            audience=expected_audience,
            options={
                "require": [
                    "sub",
                    "role",
                    "iss",
                    "aud",
                    "exp",
                    "iat",
                    "nbf",
                ]
            },
        )

    except InvalidTokenError:
        raise authentication_error()

    # Identity and role must come from
    # verified token claims.
    user_id = claims.get("sub")
    role = claims.get("role")

    if (
        not isinstance(user_id, str)
        or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", user_id)
        or not isinstance(role, str)
        or not role.strip()
    ):
        raise authentication_error()

    return ReviewerContext(
        user_id=user_id,
        role=role,
    )


# ---------------------------------------------
# Existing FastAPI Authentication Dependency
# ---------------------------------------------

def get_authenticated_reviewer(
    credentials: HTTPAuthorizationCredentials | None = Depends(
        bearer_scheme
    ),
) -> ReviewerContext:

    if credentials is None:
        raise authentication_error()

    return verify_soc_jwt(
        credentials.credentials,
        expected_audience=JWT_AUDIENCE,
    )
