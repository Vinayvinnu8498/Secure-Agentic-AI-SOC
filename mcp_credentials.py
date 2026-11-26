
import os
import time

import jwt

from auth import (
    JWT_ALGORITHM,
    JWT_ISSUER,
    JWT_MCP_AUDIENCE,
)

from review_service import ReviewerContext
from tool_gateway import ALLOWED_TOOL_ROLES


# Short-lived, local development MCP credentials.
MCP_TOKEN_TTL_SECONDS = 60


def issue_internal_mcp_token(
    actor: ReviewerContext,
) -> str:

    # This function must only be called by trusted
    # backend code after JWT authentication.
    # Never expose it as a public API endpoint.

    if (
        not isinstance(actor, ReviewerContext)
        or not isinstance(actor.user_id, str)
        or not actor.user_id.strip()
        or actor.role not in ALLOWED_TOOL_ROLES
    ):
        raise PermissionError(
            "Authorized investigator identity required"
        )

    # Reuse the local development signing secret.
    secret = os.getenv("SOC_JWT_SECRET")

    if (
        not secret
        or len(secret.encode("utf-8")) < 32
    ):
        raise RuntimeError(
            "Strong SOC_JWT_SECRET is required"
        )

    now = int(time.time())

    claims = {
        "sub": actor.user_id,
        "role": actor.role,
        "iss": JWT_ISSUER,
        "aud": JWT_MCP_AUDIENCE,
        "iat": now,
        "nbf": now,
        "exp": now + MCP_TOKEN_TTL_SECONDS,
    }

    # Never print or log the generated token.
    return jwt.encode(
        claims,
        secret,
        algorithm=JWT_ALGORITHM,
    )
