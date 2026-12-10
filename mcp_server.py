import secret_store

secret_store.load_into_environment()  # OS credential store; set variables win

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
    EVIDENCE_CATEGORY_EVENT_TYPES,
    execute_agent_tool,
    get_authorized_evidence_category,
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
# Authenticated MCP Alert Lookup Tool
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


# --------------------------------------------------
# P2: Authenticated MCP Evidence Category Tool
# --------------------------------------------------

@mcp.tool(
    description=(
        "Read-only retrieval of an approved SOC-001 "
        "evidence category: authentication, device, or file. "
        "Requires authenticated security analyst "
        "or incident manager permissions."
    )
)
def lookup_evidence_category(
    alert_id: str,
    category: str,
    ctx: Context,
) -> dict:
    """Retrieve approved evidence using verified MCP identity."""

    # 1. Require verified MCP HTTP authentication.
    access_token = get_access_token()

    if access_token is None:
        raise ToolError(
            "Authenticated MCP HTTP context required"
        )

    # 2. Enforce the required read-only permission.
    if "alerts:read" not in access_token.scopes:
        raise ToolError(
            "MCP alerts:read permission required"
        )

    # 3. Derive actor identity from the verified token.
    # Never accept identity or role from tool arguments.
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

    # 4. Inspect original MCP request arguments.
    # Do not rely solely on SDK-processed arguments.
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

    # Reject unexpected or missing arguments.
    if set(raw_arguments) != {"alert_id", "category"}:
        raise ToolError(
            "Unexpected MCP tool arguments"
        )

    # Ensure strict types and agreement between the
    # original request and SDK-processed arguments.
    if (
        type(raw_arguments["alert_id"]) is not str
        or type(raw_arguments["category"]) is not str
        or raw_arguments["alert_id"] != alert_id
        or raw_arguments["category"] != category
    ):
        raise ToolError(
            "MCP tool argument mismatch"
        )

    # 5. Restrict category retrieval to the approved
    # synthetic case. Historical replay is outside P2.
    if alert_id != "SOC-001":
        raise ToolError(
            "Alert is not approved for category retrieval"
        )

    # The model cannot select arbitrary evidence sources.
    if category not in EVIDENCE_CATEGORY_EVENT_TYPES:
        raise ToolError(
            "Evidence category is not authorized"
        )

    actor = ReviewerContext(
        user_id=user_id,
        role=role,
    )

    # 6. Reuse the existing authorized evidence gateway.
    # RBAC, approved file mapping, evidence validation,
    # and record consistency remain enforced there.
    try:
        result = get_authorized_evidence_category(
            alert_id=alert_id,
            actor=actor,
            category=category,
        )

    except (
        PermissionError,
        ValueError,
        LookupError,
    ) as exc:
        raise ToolError(
            "Evidence request rejected by security gateway"
        ) from exc

    # 7. Return evidence with explicit request identity.
    # Downstream client and graph validation are mandatory.
    # This tool never executes remediation actions.
    return {
        "tool": "lookup_evidence_category",
        "status": "success",
        "alert_id": alert_id,
        "category": category,
        "data": result,
        "action_executed": False,
    }




# P5.2: Authenticated Microsoft evidence acquisition.
@mcp.tool(
    description=(
        "Read-only Microsoft evidence retrieval for an "
        "explicitly authorized investigation and time window."
    )
)
async def lookup_microsoft_evidence(
    thread_id: str,
    capability: str,
    start: str,
    end: str,
    limit: int,
    ctx: Context,
) -> dict:
    from datetime import datetime
    from microsoft_runtime import build_microsoft_gateway

    access_token = get_access_token()

    if access_token is None or "alerts:read" not in access_token.scopes:
        raise ToolError("Authenticated read permission required")

    user_id = access_token.subject
    role = (access_token.claims or {}).get("role")

    if (
        not isinstance(user_id, str)
        or not user_id.strip()
        or role not in ALLOWED_TOOL_ROLES
    ):
        raise ToolError("Unauthorized Microsoft evidence actor")

    params = ctx.request_context.params

    if not isinstance(params, Mapping):
        raise ToolError("Invalid request parameters")

    arguments = params.get("arguments")

    expected = {
        "thread_id": thread_id,
        "capability": capability,
        "start": start,
        "end": end,
        "limit": limit,
    }

    if (
        not isinstance(arguments, Mapping)
        or set(arguments) != set(expected)
        or any(
            type(arguments[key]) is not type(value)
            or arguments[key] != value
            for key, value in expected.items()
        )
    ):
        raise ToolError("Invalid Microsoft evidence arguments")

    if capability not in {
        "entra_signins",
        "sentinel_signins",
        "sentinel_role_changes",
        "defender_alerts",
        "entra_role_changes",
        "defender_email_events",
        "defender_process_events",
        "defender_file_events",
        "defender_network_events",
    }:
        raise ToolError("Unsupported evidence capability")

    if not 1 <= limit <= 100:
        raise ToolError("Invalid evidence limit")

    actor = ReviewerContext(user_id=user_id, role=role)

    try:
        start_time = datetime.fromisoformat(start)
        end_time = datetime.fromisoformat(end)

        gateway = build_microsoft_gateway(actor, thread_id)

        return await gateway.retrieve(
            actor,
            case_id=thread_id,
            capability=capability,
            start=start_time,
            end=end_time,
            limit=limit,
        )

    except Exception:
        # Do not expose provider responses, credentials or raw evidence.
        raise ToolError(
            "Microsoft evidence retrieval rejected"
        ) from None

if __name__ == "__main__":
    # Stdio has no verified HTTP identity,
    # so protected tool execution remains denied.
    mcp.run(transport="stdio")
