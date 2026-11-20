
from typing import TypedDict

from langgraph.runtime import Runtime

from review_service import ReviewerContext
from tool_gateway import ALLOWED_TOOL_ROLES

from mcp_credentials import issue_internal_mcp_token
from mcp_client_adapter import (
    MCPAlertRequest,
    lookup_alert_via_mcp,
)


# ---------------------------------------------
# Trusted LangGraph Runtime Context
# ---------------------------------------------

class SecureMCPContext(TypedDict):
    actor: ReviewerContext


# ---------------------------------------------
# Secure MCP Lookup Node
# ---------------------------------------------

async def secure_mcp_lookup_node(
    state: dict,
    runtime: Runtime[SecureMCPContext],
) -> dict:

    # 1. Require runtime identity context.
    context = runtime.context

    if not isinstance(context, dict):
        raise PermissionError(
            "Trusted runtime context required"
        )

    actor = context.get("actor")

    # 2. Enforce investigator permissions.
    if (
        not isinstance(actor, ReviewerContext)
        or not isinstance(actor.user_id, str)
        or not actor.user_id.strip()
        or actor.role not in ALLOWED_TOOL_ROLES
    ):
        raise PermissionError(
            "Authorized investigator required"
        )

    # 3. Validate investigation state.
    alert = state.get("alert")

    if not isinstance(alert, dict):
        raise ValueError(
            "Valid SOC alert required"
        )

    request = MCPAlertRequest.model_validate(
        {"alert_id": alert.get("alert_id")}
    )

    # 4. Generate a short-lived MCP credential.
    # Keep it outside LangGraph state.
    mcp_token = issue_internal_mcp_token(actor)

    # 5. Execute the fixed, approved MCP lookup.
    result = await lookup_alert_via_mcp(
        request.alert_id,
        mcp_token=mcp_token,
    )

    # 6. Return validated tool data only.
    # Never return or store the credential.
    return {
        "tool_lookup": result
    }
