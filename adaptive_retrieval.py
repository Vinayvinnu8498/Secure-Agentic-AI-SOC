
from adaptive_investigation import authorize_retrieval

from investigation_capabilities import resolve_capability

from microsoft_runtime import resolve_authorized_planning_scope

from microsoft_connector_config import MicrosoftConnectorConfig

from mcp_credentials import issue_internal_mcp_token

from secure_microsoft_node import retrieve_microsoft_via_mcp


async def execute_adaptive_retrieval(
    *,
    actor,
    thread_id,
    start,
    end,
    plan,
    progress,
    decision,
    binding,
    transport=None,
):
    # Reevaluate the active authorization grant for every retrieval.
    bindings = resolve_authorized_planning_scope(
        actor,
        thread_id,
        start=start,
        end=end,
    )

    current_capabilities = frozenset(
        item.capability for item in bindings
    )

    if not plan.authorized_capabilities <= current_capabilities:
        raise PermissionError("Investigation authorization changed")

    decision = authorize_retrieval(
        plan, progress, decision
    )

    eligible_bindings = resolve_capability(
        decision.capability,
        bindings,
    )

    if binding not in eligible_bindings:
        raise PermissionError("Evidence source not authorized")

    if binding.provider != "microsoft":
        raise PermissionError("Unsupported evidence provider")

    config = MicrosoftConnectorConfig.from_environment()

    if config is None:
        raise PermissionError("Evidence acquisition disabled")

    context = {
        "actor": actor,
        "thread_id": thread_id,
        "capability": binding.operation,
        "start": start,
        "end": end,
        "limit": decision.record_limit,
    }

    token = issue_internal_mcp_token(actor)

    # No direct provider fallback.
    result = await retrieve_microsoft_via_mcp(
        context,
        config=config,
        mcp_token=token,
        transport=transport,
    )

    return result
