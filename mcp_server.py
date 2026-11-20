
from collections.abc import Mapping

from pydantic import AnyHttpUrl

from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.auth.settings import AuthSettings
from mcp.server.auth.middleware.auth_context import (
    get_access_token,
)

from mcp_auth import SOCMCPTokenVerifier
from review_service import ReviewerContext
from tool_gateway import (
    ALLOWED_TOOL_ROLES,
    execute_agent_tool,
)


# --------------------------------------------------
# Local Secure MCP Server
# --------------------------------------------------

mcp = MCPServer(
    "secure-agentic-ai-soc",
    token_verifier=SOCMCPTokenVerifier(),
    auth=AuthSettings(
        issuer_url=AnyHttpUrl(
            "https://local-soc-lab.invalid"
        ),
        resource_server_url=None,
        required_scopes=["alerts:read"],
        validate_token_resource=False,
    ),
)


# --------------------------------------------------
# Authenticated MCP Tool
# --------------------------------------------------

@mcp.tool(
    description=(
        "Read-only lookup of synthetic SOC alerts. "
        "Requires authenticated security analyst "
        "or incident manager permissions."
    )
)
def lookup_simulated_alert(
    alert_id: str,
    ctx: Context,
) -> dict:

    # 1. Require verified MCP HTTP authentication.
    access_token = get_access_token()

    if access_token is None:
        raise ToolError(
            "Authenticated MCP HTTP context required"
        )

    # 2. Enforce the required permission.
    if "alerts:read" not in access_token.scopes:
        raise ToolError(
            "MCP alerts:read permission required"
        )

    # 3. Obtain identity from the verified token.
    user_id = access_token.subject
    claims = access_token.claims or {}
    role = claims.get("role")

    if (
        not isinstance(user_id, str)
        or not user_id.strip()
        or role not in ALLOWED_TOOL_ROLES
    ):
        raise ToolError(
            "MCP actor is not authorized"
        )

    actor = ReviewerContext(
        user_id=user_id,
        role=role,
    )

    # 4. Retrieve ORIGINAL MCP request arguments.
    # The SDK may silently discard unknown fields
    # when validating the function signature.
    raw_params = ctx.request_context.params

    if not isinstance(raw_params, Mapping):
        raise ToolError(
            "Invalid MCP request parameters"
        )

    raw_arguments = raw_params.get("arguments")

    if not isinstance(raw_arguments, Mapping):
        raise ToolError(
            "Missing or invalid MCP tool arguments"
        )

    # Preserve all original fields, including
    # unexpected or malicious extra fields.
    original_arguments = dict(raw_arguments)

    # Verify that SDK-processed and raw values agree.
    if original_arguments.get("alert_id") != alert_id:
        raise ToolError(
            "MCP tool argument mismatch"
        )

    # 5. Pass ORIGINAL arguments to the gateway.
    # Pydantic extra="forbid" rejects unknown fields.
    try:
        return execute_agent_tool(
            tool_name="lookup_simulated_alert",
            arguments=original_arguments,
            actor=actor,
        )

    except (
        PermissionError,
        ValueError,
        LookupError,
    ) as exc:
        # The gateway records relevant audit events.
        # Return a controlled MCP tool error.
        raise ToolError(
            "Tool request rejected by security gateway"
        ) from exc


if __name__ == "__main__":
    # Stdio has no verified HTTP identity,
    # so protected tool execution remains denied.
    mcp.run(transport="stdio")
