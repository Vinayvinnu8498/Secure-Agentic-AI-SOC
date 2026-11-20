
from fastapi import HTTPException

from mcp.server.auth.provider import (
    AccessToken,
    TokenVerifier,
)

from auth import (
    JWT_MCP_AUDIENCE,
    verify_soc_jwt,
)

from tool_gateway import ALLOWED_TOOL_ROLES


# --------------------------------------------------
# Local MCP JWT Verification
# --------------------------------------------------

class SOCMCPTokenVerifier(TokenVerifier):

    async def verify_token(
        self,
        token: str
    ) -> AccessToken | None:

        # Validate JWT signature, issuer,
        # audience, expiration, and identity.
        try:
            actor = verify_soc_jwt(
                token,
                expected_audience=JWT_MCP_AUDIENCE,
            )

        except HTTPException:
            # Invalid authentication.
            return None

        # Derive permissions from verified identity,
        # never from MCP tool arguments.
        scopes = (
            ["alerts:read"]
            if actor.role in ALLOWED_TOOL_ROLES
            else []
        )

        return AccessToken(
            token=token,
            client_id="local-soc-lab",
            subject=actor.user_id,
            scopes=scopes,
            claims={
                "role": actor.role
            },
        )
