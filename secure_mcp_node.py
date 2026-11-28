from typing import TypedDict

from langgraph.runtime import Runtime

from review_service import ReviewerContext
from tool_gateway import ALLOWED_TOOL_ROLES

from mcp_credentials import issue_internal_mcp_token
from mcp_client_adapter import (
    MCPAlertRequest,
    MCPEvidenceCategoryRequest,
    lookup_alert_via_mcp,
    lookup_evidence_category_via_mcp,
)


# --------------------------------------------------
# Trusted LangGraph Runtime Context
# --------------------------------------------------

class SecureMCPContext(TypedDict):
    actor: ReviewerContext


# --------------------------------------------------
# Shared Runtime Authorization
# --------------------------------------------------

def require_mcp_actor(
    runtime: Runtime[SecureMCPContext],
) -> ReviewerContext:

    context = runtime.context

    if not isinstance(context, dict):
        raise PermissionError(
            "Trusted runtime context required"
        )

    actor = context.get("actor")

    if (
        not isinstance(actor, ReviewerContext)
        or not isinstance(actor.user_id, str)
        or not actor.user_id.strip()
        or actor.role not in ALLOWED_TOOL_ROLES
    ):
        raise PermissionError(
            "Authorized investigator required"
        )

    return actor


# --------------------------------------------------
# Existing Secure MCP Alert Lookup Node
# --------------------------------------------------

async def secure_mcp_lookup_node(
    state: dict,
    runtime: Runtime[SecureMCPContext],
) -> dict:

    actor = require_mcp_actor(runtime)

    alert = state.get("alert")

    if not isinstance(alert, dict):
        raise ValueError(
            "Valid SOC alert required"
        )

    request = MCPAlertRequest.model_validate(
        {"alert_id": alert.get("alert_id")}
    )

    # Credentials remain outside graph state.
    mcp_token = issue_internal_mcp_token(actor)

    result = await lookup_alert_via_mcp(
        request.alert_id,
        mcp_token=mcp_token,
    )

    return {
        "tool_lookup": result
    }


# --------------------------------------------------
# P2: Secure MCP Evidence Category Retrieval
# --------------------------------------------------

async def secure_mcp_category_lookup(
    state: dict,
    runtime: Runtime[SecureMCPContext],
    *,
    category: str,
) -> dict:
    """
    Retrieve an approved evidence category through
    authenticated MCP using trusted runtime identity.

    The caller must enforce planner policy and route
    returned evidence through the existing security gates.
    """

    actor = require_mcp_actor(runtime)

    alert = state.get("alert")

    if not isinstance(alert, dict):
        raise ValueError(
            "Valid SOC alert required"
        )

    # Validate the alert and category before issuing
    # credentials or making a network request.
    request = MCPEvidenceCategoryRequest.model_validate(
        {
            "alert_id": alert.get("alert_id"),
            "category": category,
        }
    )

    # Issue a short-lived credential for this request.
    # Never expose it to Ollama or persist it in state.
    mcp_token = issue_internal_mcp_token(actor)

    result = await lookup_evidence_category_via_mcp(
        request.alert_id,
        category=request.category,
        mcp_token=mcp_token,
    )

    # Return only client-validated evidence.
    # Errors propagate to the planner's quarantine path.
    return result