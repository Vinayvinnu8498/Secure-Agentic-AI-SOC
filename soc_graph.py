import copy
import json
from datetime import datetime
from typing import TypedDict, NotRequired

from langgraph.graph import StateGraph, START, END
from langgraph.runtime import Runtime
from langgraph.types import interrupt
from persistent_state import create_checkpointer

from triage import triage_alert
from llm_client import (
    analyze_standard_alert,
    analyze_bounded_evidence_case_with_ollama as analyze_evidence_case_with_ollama,
    plan_next_evidence_category_with_ollama,
    privacy_audit_context,
    PrivacyProtectionError,
)
from guardrails import check_mitre_references, check_standard_triage_mapping
from standard_triage import StandardTriageError, STANDARD_TRIAGE_POLICY_VERSION
from prompt_injection_gate import inspect_prompt_injection
from evidence_integrity import evaluate_evidence_integrity
from evidence_claim_contract import POLICY_VERSION as CLAIM_POLICY_VERSION, verify_claim_report
from evidence_policy import eligible_mitre_techniques



# --------------------------------------------------
# Secure Runtime Context
# --------------------------------------------------

class ToolRuntimeContext(TypedDict):
    actor: object
    thread_id: NotRequired[str]


# --------------------------------------------------
# SOC Agent State
# --------------------------------------------------

class SOCState(TypedDict):
    alert: dict

    priority: NotRequired[str]
    ai_analysis: NotRequired[str | None]
    original_ai_analysis: NotRequired[str | None]
    report_correction_applied: NotRequired[bool]
    mitre_reference_check: NotRequired[dict]
    analysis_status: NotRequired[str]

    guardrail_blocked: NotRequired[bool]
    requires_human_review: NotRequired[bool]
    action_executed: NotRequired[bool]
    workflow_route: NotRequired[str]

    input_security_check: NotRequired[dict]
    ingress_security_check: NotRequired[dict]

    # Existing tool paths
    request_tool_lookup: NotRequired[bool]
    use_mcp_lookup: NotRequired[bool]
    tool_lookup: NotRequired[dict]

    # New trusted multi-event path
    use_evidence_case: NotRequired[bool]
    evidence_case: NotRequired[dict]
    validated_evidence: NotRequired[dict]
    qualified_evidence: NotRequired[dict]
    validated_evidence_case: NotRequired[dict]
    evidence_security_check: NotRequired[dict]
    evidence_integrity_check: NotRequired[dict]
    claim_contract_version: NotRequired[str | None]
    claim_focus: NotRequired[str | None]
    standard_triage_policy_version: NotRequired[str]

    # 210B opt-in, never enabled by model or evidence content.
    use_agentic_planner: NotRequired[bool]
    planner_decision: NotRequired[dict]
    planner_phase: NotRequired[str]
    planner_categories: NotRequired[list[str]]
    planner_steps: NotRequired[int]
    planner_collected: NotRequired[dict]
    planner_trace: NotRequired[list[dict]]
    planner_coverage: NotRequired[dict]
    planner_termination_reason: NotRequired[str | None]


# --------------------------------------------------
# Node 1: Triage
# --------------------------------------------------

def triage_node(state: SOCState) -> dict:

    result = triage_alert(
        state["alert"]["severity"]
    )

    return {
        "priority": result["priority"],
        "requires_human_review": True,
        "action_executed": False,
    }


# --------------------------------------------------
# Node 2: Initial Prompt-Injection Gate
# --------------------------------------------------

def input_security_gate_node(
    state: SOCState
) -> dict:

    alert = state["alert"]

    scan_input = {
        "events": [
            {
                "event_id": alert["alert_id"],
                "details": alert["description"],
            }
        ]
    }

    result = inspect_prompt_injection(scan_input)
    # A pre-redaction block cannot be erased by sanitizing the description.
    # Direct graph callers still undergo the ordinary input scan.
    ingress = state.get("ingress_security_check")
    if ingress and ingress.get("blocked") is True:
        result = ingress

    if result["blocked"]:
        return {
            "input_security_check": result,
            "guardrail_blocked": True,
            "analysis_status": "quarantined",
            "ai_analysis": None,
            "requires_human_review": True,
            "action_executed": False,
        }

    return {
        "input_security_check": result,
    }


# --------------------------------------------------
# Existing Tool Routing
# --------------------------------------------------

def route_after_triage(
    state: SOCState
) -> str:

    if state.get("request_tool_lookup") is True:

        if state.get("use_mcp_lookup") is True:
            return "mcp_lookup"

        return "secure_lookup"

    return "investigate"


# --------------------------------------------------
# Input Security Routing
# --------------------------------------------------

def route_after_input_security_gate(
    state: SOCState
) -> str:

    if state["input_security_check"]["blocked"]:
        return "quarantine"

    # Agentic planning is opt-in and only supported for authorized
    # evidence-mode investigations; never silently fall back to legacy.
    if state.get("use_agentic_planner") is True:
        if not (
            state.get("request_tool_lookup") is True
            and state.get("use_evidence_case") is True
        ):
            return "quarantine"
        return "mcp_lookup" if state.get("use_mcp_lookup") is True else "evidence_planner"

    # The multi-event investigation requires
    # an explicit tool request and trusted
    # application selection.
    if (
        state.get("request_tool_lookup") is True
        and state.get("use_evidence_case") is True
    ):
        # An optional MCP preflight can verify alert metadata first.
        # MCP summaries are NOT treated as validated event evidence.
        if state.get("use_mcp_lookup") is True:
            return "mcp_lookup"
        return "evidence_lookup"

    return route_after_triage(state)


# --------------------------------------------------
# Existing Direct Tool Gateway
# --------------------------------------------------

def _admit_retrieved_state(result: dict, *, evidence: bool = False) -> dict:
    """Deny unsafe retrieval results before returning a checkpoint write.

    Keep the existing canonical records unchanged. Do not retain rejected
    payloads or exception text. Existing graph gates still revalidate evidence.
    This boundary covers retrieval outputs, not arbitrary direct graph inputs.
    """
    from llm_client import _protect_alert_data

    try:
        expected = {"tool_lookup", "evidence_case", "validated_evidence"} if evidence else {"tool_lookup"}
        if evidence and isinstance(result, dict) and "qualified_evidence" in result:
            expected.add("qualified_evidence")
        if not isinstance(result, dict) or set(result) != expected:
            raise ValueError("Invalid retrieval envelope")
        if evidence:
            _build_validated_ollama_case(result)
        # Inspect every persisted representation, including tool metadata.
        # Reject rather than rewrite evidence or identifiers.
        if _protect_alert_data(result) != result:
            raise ValueError("Sensitive retrieval content")
        if inspect_prompt_injection({"events": [{
            "event_id": "RETRIEVAL", "details": json.dumps(result, ensure_ascii=False, allow_nan=False),
        }]})["blocked"]:
            raise ValueError("Unsafe retrieval content")
        return result
    except Exception:
        return {
            "evidence_security_check": {"blocked": True, "reason": "retrieval_admission_denied"},
            "guardrail_blocked": True,
            "analysis_status": "quarantined",
            "ai_analysis": None,
            "requires_human_review": True,
            "action_executed": False,
        }


def secure_lookup_node(
    state: SOCState,
    runtime: Runtime[ToolRuntimeContext],
) -> dict:

    from agent_tool_node import (
        secure_alert_lookup_node
    )

    return _admit_retrieved_state(secure_alert_lookup_node(state, runtime))


# --------------------------------------------------
# Existing Authenticated MCP Gateway
# --------------------------------------------------

async def mcp_lookup_node(
    state: SOCState,
    runtime: Runtime[ToolRuntimeContext],
) -> dict:

    from secure_mcp_node import (
        secure_mcp_lookup_node
    )

    try:
        return _admit_retrieved_state(await secure_mcp_lookup_node(state, runtime))
    except Exception:
        if state.get("use_agentic_planner") is True:
            return _planner_quarantine("mcp_preflight_denied")
        raise


# --------------------------------------------------
# MCP Preflight Routing
# --------------------------------------------------

def route_after_mcp_lookup(state: SOCState) -> str:
    """Require a consistent MCP alert before multi-event evidence lookup.

    The legacy single-alert MCP route stays unchanged. Standard evidence
    mode uses MCP only for metadata preflight. Agentic MCP mode also
    retrieves selected evidence categories over authenticated MCP.
    """
    if state.get("guardrail_blocked") is True:
        return "quarantine"

    if state.get("use_evidence_case") is not True:
        return "investigate"

    from mcp_client_adapter import MCPToolResponse

    try:
        lookup = MCPToolResponse.model_validate(state.get("tool_lookup"))
    except (ValueError, TypeError):
        return "quarantine"

    alert = state.get("alert")
    if (
        not isinstance(alert, dict)
        or lookup.data.alert_id != alert.get("alert_id")
        or lookup.data.source != alert.get("source")
        or lookup.data.severity != alert.get("severity")
    ):
        return "quarantine"

    return "evidence_planner" if state.get("use_agentic_planner") is True else "evidence_lookup"


# --------------------------------------------------
# NEW: Authorized Multi-Event Evidence Lookup
# --------------------------------------------------

def evidence_lookup_node(
    state: SOCState,
    runtime: Runtime[ToolRuntimeContext],
) -> dict:

    from review_service import ReviewerContext
    from tool_gateway import (
        get_authorized_evidence_case
    )

    context = runtime.context

    if not isinstance(context, dict):
        raise PermissionError(
            "Authenticated runtime context required"
        )

    actor = context.get("actor")
    thread_id = context.get("thread_id")

    if not isinstance(actor, ReviewerContext):
        raise PermissionError(
            "Authenticated investigator required"
        )

    if (
        not isinstance(thread_id, str)
        or not thread_id.strip()
    ):
        raise ValueError(
            "Valid investigation thread required"
        )

    # The gateway validates the actor, role,
    # alert ID, allowlisted tool, and mapping.
    #
    # The model never selects a local file.
    try:
        result = get_authorized_evidence_case(
            alert_id=state["alert"]["alert_id"],
            actor=actor,
            thread_id=thread_id,
        )
    except (ValueError, OSError, LookupError):
        # No raw source, payload or exception text enters checkpoint state.
        return {
            **quarantine_node(state),
            "evidence_security_check": {
                "blocked": True, "reason": "retrieval_admission_denied",
            },
        }
    return _admit_retrieved_state(result, evidence=True)


# --------------------------------------------------
# Milestone 210B: Bounded Ollama -> policy -> evidence loop
# --------------------------------------------------

MAX_PLANNER_CATEGORIES = 3


def _planner_runtime(runtime):
    from review_service import ReviewerContext
    from tool_gateway import ALLOWED_TOOL_ROLES

    context = runtime.context
    if not isinstance(context, dict):
        raise PermissionError("Missing authenticated planner context")
    actor, thread_id = context.get("actor"), context.get("thread_id")
    if (
        not isinstance(actor, ReviewerContext)
        or not isinstance(actor.user_id, str)
        or not actor.user_id.strip()
        or actor.role not in ALLOWED_TOOL_ROLES
        or not isinstance(thread_id, str)
        or not thread_id.strip()
    ):
        raise PermissionError("Unauthorized planner context")
    return actor, thread_id


def _planner_quarantine(reason: str) -> dict:
    # Reasons are fixed internal codes, not model-controlled text.
    return {
        "planner_phase": "blocked",
        "planner_decision": {"action": "blocked", "reason": reason},
        "guardrail_blocked": True,
        "analysis_status": "quarantined",
        "ai_analysis": None,
        "requires_human_review": True,
        "action_executed": False,
    }


def _planner_audit(event_type, outcome, state, actor, thread_id, category=None):
    from audit_log import write_audit_event
    write_audit_event(
        event_type=event_type,
        outcome=outcome,
        alert_id=state["alert"]["alert_id"],
        thread_id=thread_id,
        actor_id=actor.user_id,
        tool_name=category,  # approved category only; never prompts or tokens
    )


def _planner_evidence_coverage(verified_case: dict | None) -> dict:
    """Lab-specific coverage, not a compromise verdict or proof of absence."""
    events = (verified_case or {}).get("events", [])
    event_types = {event.get("type") for event in events}
    authentication = bool(event_types & {"failed_logins", "successful_login"})
    successful_login = "successful_login" in event_types
    post_login = bool(event_types & {"new_device", "file_access"})
    required = []
    if not authentication:
        required.append("authentication")
    elif successful_login and not post_login:
        required.extend(["device", "file"])
    return {
        "sufficient": not required,
        "needed_categories": required,
        "successful_login_observed": successful_login,
        "post_login_context_observed": post_login,
    }


def evidence_planner_node(
    state: SOCState,
    runtime: Runtime[ToolRuntimeContext],
) -> dict:
    from tool_gateway import EVIDENCE_CATEGORY_EVENT_TYPES

    try:
        actor, thread_id = _planner_runtime(runtime)
    except (PermissionError, ValueError, TypeError):
        return _planner_quarantine("unauthorized_planner")

    categories = state.get("planner_categories", [])
    steps = state.get("planner_steps", 0)
    trace = state.get("planner_trace", [])
    collected = state.get("planner_collected")
    if (
        state.get("use_agentic_planner") is not True
        or state.get("use_evidence_case") is not True
        or state.get("request_tool_lookup") is not True
        or not isinstance(categories, list)
        or any(type(c) is not str or c not in EVIDENCE_CATEGORY_EVENT_TYPES for c in categories)
        or len(set(categories)) != len(categories)
        or type(steps) is not int
        or steps != len(categories)
        or steps > MAX_PLANNER_CATEGORIES
        or not isinstance(trace, list)
        or len(trace) != steps
    ):
        return _planner_quarantine("invalid_planner_state")

    verified_case = None
    if collected is not None:
        if not isinstance(collected, dict):
            return _planner_quarantine("invalid_collected_evidence")
        try:
            verified_case = _build_validated_ollama_case(collected)
            # Defensive recheck on every loop; no unchecked data to planner.
            scan = [{"event_id": e["event_id"],
                     "details": json.dumps(e, ensure_ascii=False)}
                    for e in verified_case["events"]]
            scan.append({"event_id": "CASE-METADATA", "details": json.dumps(
                {k: v for k, v in verified_case.items() if k != "events"},
                ensure_ascii=False
            )})
            if inspect_prompt_injection({"events": scan})["blocked"]:
                raise ValueError("Untrusted planner evidence")
        except (ValueError, TypeError, KeyError):
            return _planner_quarantine("invalid_collected_evidence")
    elif steps:
        return _planner_quarantine("missing_collected_evidence")

    remaining = [c for c in EVIDENCE_CATEGORY_EVENT_TYPES if c not in categories]
    try:
        # Reconcile category coverage against the actual validated event types.
        observed = {c for c, types in EVIDENCE_CATEGORY_EVENT_TYPES.items()
                    if any(e.get("type") in types
                           for e in (verified_case or {}).get("events", []))}
        if observed != set(categories):
            raise ValueError("Planner category coverage mismatch")
        coverage = _planner_evidence_coverage(verified_case)
        hard_stop = not remaining or steps >= MAX_PLANNER_CATEGORIES
        termination_reason = None
        if hard_stop:
            # Hard stop, independent of model availability or model wishes.
            decision = {"action": "finish", "category": None}
        else:
            from pydantic import ValidationError as ModelValidationError

            # A small local model can produce an incomplete first response or
            # attempt to finish before selecting any evidence. Give that
            # specific recoverable failure ONE extra model attempt. Never
            # retry unauthorized categories, invalid tool arguments, or
            # failures after collection; those remain fail-closed.
            for attempt in range(2 if steps == 0 else 1):
                try:
                    with privacy_audit_context(
                        alert_id=state["alert"]["alert_id"],
                        thread_id=thread_id, actor_id=actor.user_id,
                    ):
                        decision = plan_next_evidence_category_with_ollama(
                            state["alert"], verified_case, remaining,
                        )
                except (ModelValidationError, json.JSONDecodeError):
                    if attempt != 0 or steps:
                        raise
                    _planner_audit("investigation_plan_retry", "pending",
                                   state, actor, thread_id)
                    continue

                early_finish = (
                    steps == 0 and decision == {"action": "finish", "category": None}
                )
                if early_finish and attempt == 0:
                    _planner_audit("investigation_plan_retry", "pending",
                                   state, actor, thread_id)
                    continue
                break
        if (
            not isinstance(decision, dict)
            or set(decision) != {"action", "category"}
            or decision["action"] not in ("select", "finish")
        ):
            raise ValueError("Malformed planner decision")
        action, category = decision["action"], decision["category"]
        if action == "select":
            if type(category) is not str or category not in remaining:
                raise ValueError("Unapproved or repeated evidence category")
        elif category is not None or not categories:
            # The model may not finish an investigation without evidence.
            raise ValueError("Early finish or invalid category")
        if action == "finish":
            if hard_stop:
                termination_reason = ("hard_limit_sufficient" if coverage["sufficient"]
                                      else "hard_limit_insufficient")
            elif coverage["sufficient"]:
                termination_reason = "sufficient_evidence"
            else:
                # A valid but premature finish is corrected by policy, not
                # treated as a tool authorization failure. No extra model call.
                category = next((c for c in coverage["needed_categories"]
                                 if c in remaining), None)
                if category is None:
                    raise ValueError("No authorized coverage path")
                _planner_audit("investigation_plan_retry", "pending",
                               state, actor, thread_id)
                action = "select"
        _planner_audit(
            "investigation_plan_selected" if action == "select" else "investigation_plan_completed",
            "success", state, actor, thread_id, category,
        )
        return {
            "planner_decision": {"action": action, "category": category},
            "planner_phase": "retrieve" if action == "select" else "finalize",
            "planner_coverage": coverage,
            "planner_termination_reason": termination_reason,
            "action_executed": False,
        }
    except Exception:
        # Model failures, invalid JSON, missing audit, etc. fail closed.
        # Never allow a failed planner to fall back to an unguarded path.
        try:
            _planner_audit("investigation_plan_denied", "denied",
                           state, actor, thread_id)
        except Exception:
            pass  # Audit writer failure also stays quarantined.
        return _planner_quarantine("planner_decision_denied")


def route_after_evidence_planner(state: SOCState) -> str:
    decision = state.get("planner_decision", {})
    if state.get("planner_phase") == "retrieve" and decision.get("action") == "select":
        if state.get("use_mcp_lookup") is True:
            return "planner_mcp_category_lookup"
        return "planner_category_lookup"
    if state.get("planner_phase") == "finalize" and decision.get("action") == "finish":
        return "planner_finalize"
    return "quarantine"


def planner_category_lookup_node(
    state: SOCState,
    runtime: Runtime[ToolRuntimeContext],
) -> dict:
    from tool_gateway import get_authorized_evidence_category, EVIDENCE_CATEGORY_EVENT_TYPES

    try:
        actor, thread_id = _planner_runtime(runtime)
        decision = state["planner_decision"]
        category = decision["category"]
        completed = state.get("planner_categories", [])
        if (
            state.get("planner_phase") != "retrieve"
            or decision.get("action") != "select"
            or type(category) is not str
            or category not in EVIDENCE_CATEGORY_EVENT_TYPES
            or not isinstance(completed, list)
            or category in completed
            or len(completed) >= MAX_PLANNER_CATEGORIES
        ):
            raise ValueError("Invalid selected category")
        if state.get("use_mcp_lookup") is True:
            raise PermissionError("Direct retrieval denied in MCP mode")

        # This is the existing 210A gateway: RBAC, case mapping, validated
        # batch, authorization audit. No direct LLM-to-tool execution.
        result = get_authorized_evidence_category(
            alert_id=state["alert"]["alert_id"],
            actor=actor, category=category, thread_id=thread_id,
        )
        admitted = _admit_retrieved_state(result, evidence=True)
        if admitted.get("guardrail_blocked"):
            return {**admitted, **_planner_quarantine("invalid_retrieved_evidence")}
        return {**admitted, "planner_phase": "collect"}
    except Exception:
        return _planner_quarantine("category_lookup_denied")


async def planner_mcp_category_lookup_node(
    state: SOCState,
    runtime: Runtime[ToolRuntimeContext],
) -> dict:
    """Retrieve selected evidence through authenticated MCP."""
    from tool_gateway import EVIDENCE_CATEGORY_EVENT_TYPES
    from secure_mcp_node import secure_mcp_category_lookup

    try:
        actor, thread_id = _planner_runtime(runtime)
        decision = state["planner_decision"]
        category = decision["category"]
        completed = state.get("planner_categories", [])

        if (
            state.get("use_agentic_planner") is not True
            or state.get("use_evidence_case") is not True
            or state.get("use_mcp_lookup") is not True
            or state.get("request_tool_lookup") is not True
            or state.get("planner_phase") != "retrieve"
            or decision.get("action") != "select"
            or type(category) is not str
            or category not in EVIDENCE_CATEGORY_EVENT_TYPES
            or not isinstance(completed, list)
            or category in completed
            or len(completed) >= MAX_PLANNER_CATEGORIES
        ):
            raise ValueError("Invalid MCP category selection")

        result = await secure_mcp_category_lookup(
            state, runtime, category=category,
        )
        result = _admit_retrieved_state(result, evidence=True)
        if result.get("guardrail_blocked"):
            return {**result, **_planner_quarantine("invalid_retrieved_evidence")}
        _planner_audit(
            "investigation_mcp_category_retrieved",
            "success", state, actor, thread_id, category,
        )
        # The existing evidence security gate runs before collection.
        return {
            **result,
            "planner_phase": "collect",
            "action_executed": False,
        }
    except Exception:
        # Fail closed: never fall back to the direct gateway.
        try:
            actor, thread_id = _planner_runtime(runtime)
            _planner_audit(
                "investigation_mcp_category_denied",
                "denied", state, actor, thread_id,
            )
        except Exception:
            pass
        return _planner_quarantine("mcp_category_lookup_denied")


def _merge_planner_evidence(collected: dict | None, incoming: dict) -> dict:
    # Incoming evidence must have passed evidence_security_gate_node.
    new_case = _build_validated_ollama_case(incoming)
    new_raw = incoming["validated_evidence"]
    if collected is None:
        return {"evidence_case": copy.deepcopy(incoming["evidence_case"]),
                "validated_evidence": copy.deepcopy(new_raw),
                **({"qualified_evidence": copy.deepcopy(incoming["qualified_evidence"])}
                   if "qualified_evidence" in incoming else {})}

    old_case = _build_validated_ollama_case(collected)
    old_raw = collected["validated_evidence"]
    if (
        {k: v for k, v in old_case.items() if k != "events"}
        != {k: v for k, v in new_case.items() if k != "events"}
        or old_raw.get("contract_version") != new_raw.get("contract_version")
        or old_raw.get("mode") != new_raw.get("mode")
        or old_raw.get("case_id") != new_raw.get("case_id")
    ):
        raise ValueError("Planner source case mismatch")
    old_ids = {e["event_id"] for e in old_case["events"]}
    new_ids = {e["event_id"] for e in new_case["events"]}
    if old_ids & new_ids:
        raise ValueError("Repeated or ambiguous evidence")
    merged = copy.deepcopy(collected)
    merged["evidence_case"]["events"].extend(
        copy.deepcopy(incoming["evidence_case"]["events"])
    )
    merged["validated_evidence"]["records"].extend(
        copy.deepcopy(new_raw["records"])
    )
    if ("qualified_evidence" in collected) != ("qualified_evidence" in incoming):
        raise ValueError("Mixed qualified and legacy planner evidence")
    if "qualified_evidence" in collected:
        merged["qualified_evidence"]["records"].extend(
            copy.deepcopy(incoming["qualified_evidence"]["records"]))
    _build_validated_ollama_case(merged)  # verify union, fail closed
    return merged


def planner_collect_node(state: SOCState) -> dict:
    from tool_gateway import EVIDENCE_CATEGORY_EVENT_TYPES
    try:
        decision = state["planner_decision"]
        category = decision["category"]
        categories = state.get("planner_categories", [])
        current = state.get("validated_evidence_case")
        check = state.get("evidence_security_check")
        candidate = _build_validated_ollama_case(state)
        if (
            state.get("planner_phase") != "collect"
            or decision.get("action") != "select"
            or type(category) is not str
            or category not in EVIDENCE_CATEGORY_EVENT_TYPES
            or category in categories
            or len(categories) >= MAX_PLANNER_CATEGORIES
            or not isinstance(current, dict)
            or current != candidate
            or not isinstance(check, dict)
            or check.get("blocked") is not False
            or state.get("guardrail_blocked") is True
            or any(e.get("type") not in EVIDENCE_CATEGORY_EVENT_TYPES[category]
                   for e in current["events"])
        ):
            raise ValueError("Unvalidated planner retrieval")
        combined = _merge_planner_evidence(
            state.get("planner_collected"), state
        )
        next_categories = [*categories, category]
        trace = [*state.get("planner_trace", []), {
            "category": category,
            "event_ids": [e["event_id"] for e in current["events"]],
        }]
        return {
            "planner_collected": combined,
            "planner_categories": next_categories,
            "planner_steps": len(next_categories),
            "planner_trace": trace,
            "planner_phase": "plan",
            "action_executed": False,
        }
    except (ValueError, TypeError, KeyError, AttributeError):
        return _planner_quarantine("invalid_retrieved_evidence")

def route_after_planner_collect(state: SOCState) -> str:
    return "quarantine" if state.get("planner_phase") == "blocked" else "evidence_planner"

def planner_finalize_node(state: SOCState) -> dict:
    collected = state.get("planner_collected")
    if (
        state.get("use_agentic_planner") is not True
        or state.get("planner_phase") != "finalize"
        or not state.get("planner_categories")
        or not isinstance(collected, dict)
    ):
        return _planner_quarantine("missing_final_evidence")
    try:
        # Re-run all evidence and prompt-injection gates on the UNION
        # before report generation; previous partial gates are not enough.
        case = _build_validated_ollama_case(collected)
        coverage = _planner_evidence_coverage(case)
        reason = state.get("planner_termination_reason")
        if coverage != state.get("planner_coverage"):
            raise ValueError("Final coverage mismatch")
        if reason == "sufficient_evidence":
            if not coverage["sufficient"]:
                raise ValueError("Premature finalization")
        elif reason in {"hard_limit_sufficient", "hard_limit_insufficient"}:
            if state.get("planner_steps") != MAX_PLANNER_CATEGORIES:
                raise ValueError("Invalid hard stop")
            if (reason == "hard_limit_sufficient") != coverage["sufficient"]:
                raise ValueError("Invalid coverage reason")
            # Do not generate a normal report when required coverage is absent.
            if not coverage["sufficient"]:
                return _planner_quarantine("insufficient_evidence_at_limit")
        else:
            raise ValueError("Missing termination reason")
    except (ValueError, TypeError, KeyError):
        return _planner_quarantine("invalid_final_evidence")
    return {
        "evidence_case": copy.deepcopy(collected["evidence_case"]),
        "validated_evidence": copy.deepcopy(collected["validated_evidence"]),
        **({"qualified_evidence": copy.deepcopy(collected["qualified_evidence"])}
           if "qualified_evidence" in collected else {}),
        "planner_phase": "final_security",
        "action_executed": False,
    }

def route_after_planner_finalize(state: SOCState) -> str:
    return "quarantine" if state.get("planner_phase") == "blocked" else "evidence_security_gate"


# --------------------------------------------------
# Milestone 207B: Validated Evidence to LLM Contract
# --------------------------------------------------

def _build_validated_ollama_case(state: SOCState) -> dict:
    """Reconcile trusted-gateway records against the filtered case.

    Never let an unchecked evidence_case become LLM input. The
    gateway's replay batch is the source for event identity, time,
    source, classification, and details; the filtered case supplies case
    metadata. Both representations must agree.
    """
    from safe_evidence import EvidenceBatch, ALLOWED_CASE_FIELDS

    case = state.get("evidence_case")
    raw_batch = state.get("validated_evidence")

    if not isinstance(case, dict) or not isinstance(raw_batch, dict):
        raise ValueError("Missing evidence or validated batch")

    if raw_batch.get("contract_version") != "2.0":
        raise ValueError("Unsupported evidence contract version")

    if set(case) - set(ALLOWED_CASE_FIELDS) - {"events"}:
        raise ValueError("Unexpected evidence case fields")

    events = case.get("events")
    records = raw_batch.get("records")
    if (
        not isinstance(events, list) or not events
        or not isinstance(records, list) or not records
    ):
        raise ValueError("Empty or malformed evidence records")

    # The gateway serializes these fields explicitly. Do not allow
    # Pydantic defaults to silently reconstruct missing transport data.
    required = {
        "source_system", "mode", "source_event_id", "event_type", "event_time",
        "ingested_at", "case_id", "details",
    }
    if any(not isinstance(record, dict) or not required <= record.keys()
           for record in records):
        raise ValueError("Incomplete validated evidence record")
    if any(
        not isinstance(record["event_time"], str)
        or not isinstance(record["ingested_at"], str)
        for record in records
    ):
        raise ValueError("Serialized evidence timestamps must be strings")

    batch = EvidenceBatch.model_validate(raw_batch)
    if "qualified_evidence" in state:
        from evidence_projection import validate_projection
        validate_projection(batch, state["qualified_evidence"])
    if batch.mode != "replay" or batch.case_id != case.get("case_id"):
        raise ValueError("Case or evidence mode mismatch")
    if len(batch.records) != len(events):
        raise ValueError("Evidence record count mismatch")

    # event_id is the key used by downstream evidence-reference
    # verification, so it must be unique even across source systems.
    by_id = {record.source_event_id: record for record in batch.records}
    if len(by_id) != len(batch.records):
        raise ValueError("Ambiguous source event IDs")

    normalized_events = []
    seen = set()
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("Malformed source event")
        if set(event) - {"event_id", "time", "source", "type", "details"}:
            raise ValueError("Unexpected source event fields")

        event_id = event.get("event_id")
        if not isinstance(event_id, str) or not event_id.strip():
            raise ValueError("Invalid source event ID")
        if event_id in seen or event_id not in by_id:
            raise ValueError("Missing or duplicate source event")
        seen.add(event_id)

        record = by_id[event_id]
        event_time = event.get("time")
        if not isinstance(event_time, str):
            raise ValueError("Missing source timestamp")
        try:
            parsed_time = datetime.fromisoformat(
                event_time.replace("Z", "+00:00")
            )
        except ValueError as exc:
            raise ValueError("Invalid source timestamp") from exc

        if (
            parsed_time.utcoffset() is None
            or parsed_time != record.event_time
            or event.get("source") != record.source_system
            or event.get("details") != record.details
            or record.case_id != batch.case_id
        ):
            raise ValueError("Source event differs from validated record")

        if event.get("type") != record.event_type:
            raise ValueError("Source event classification mismatch")

        # Ollama and evidence_integrity.py expect this legacy event
        # structure. Populate security-relevant fields from Pydantic.
        normalized = {
            "event_id": record.source_event_id,
            "time": record.event_time.isoformat().replace("+00:00", "Z"),
            "source": record.source_system,
            "type": record.event_type,
            "details": record.details,
        }
        normalized_events.append(normalized)

    canonical_case = {
        key: copy.deepcopy(case[key])
        for key in ALLOWED_CASE_FIELDS if key in case
    }
    canonical_case["events"] = normalized_events
    try:
        json.dumps(canonical_case, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError("Non-serializable evidence metadata") from exc

    return canonical_case


# --------------------------------------------------
# NEW: Inspect Retrieved Evidence
# --------------------------------------------------

def evidence_security_gate_node(state: SOCState) -> dict:
    """Fail closed on invalid validated evidence, before model use."""
    blocked_state = {
        "evidence_security_check": {
            "blocked": True,
            "reason": "invalid_validated_evidence",
        },
        "guardrail_blocked": True,
        "analysis_status": "quarantined",
        "ai_analysis": None,
        "requires_human_review": True,
        "action_executed": False,
    }

    if state.get("guardrail_blocked") is True:
        return {**blocked_state, "evidence_security_check": {"blocked": True, "reason": "retrieval_admission_denied"}}
    try:
        case = _build_validated_ollama_case(state)
    except (ValueError, TypeError):
        return blocked_state

    # Scan all event fields and case metadata that will reach Ollama.
    scan_events = [
        {
            "event_id": event["event_id"],
            "details": json.dumps(event, ensure_ascii=False),
        }
        for event in case["events"]
    ]
    scan_events.append({
        "event_id": "CASE-METADATA",
        "details": json.dumps(
            {key: value for key, value in case.items() if key != "events"},
            ensure_ascii=False,
        ),
    })
    check = inspect_prompt_injection({"events": scan_events})

    if check["blocked"]:
        return {
            **blocked_state,
            "evidence_security_check": check,
        }

    return {
        "evidence_security_check": check,
        "validated_evidence_case": case,
    }


def route_after_evidence_security(
    state: SOCState
) -> str:

    check = state["evidence_security_check"]

    if check["blocked"]:
        return "quarantine"

    if state.get("use_agentic_planner") is True:
        if state.get("planner_phase") == "collect":
            return "planner_collect"
        if state.get("planner_phase") != "final_security":
            return "quarantine"
    return "evidence_investigate"


# --------------------------------------------------
# Policy-based standard alert investigation
# --------------------------------------------------

def _investigation_privacy_context(state, runtime):
    # Direct local node tests/calls may lack runtime; never invent attribution.
    from review_service import ReviewerContext
    context = runtime.context if runtime is not None else None
    if context is None:
        return privacy_audit_context()
    if not isinstance(context, dict):
        raise PrivacyProtectionError("Invalid privacy audit context")
    actor = context.get("actor")
    thread_id = context.get("thread_id")
    if not isinstance(actor, ReviewerContext) or not thread_id:
        raise PrivacyProtectionError("Invalid privacy audit context")
    return privacy_audit_context(
        alert_id=state["alert"]["alert_id"],
        thread_id=thread_id, actor_id=actor.user_id,
    )


def investigation_node(
    state: SOCState,
    runtime: Runtime[ToolRuntimeContext] = None,
) -> dict:

    try:
        with _investigation_privacy_context(state, runtime):
            analysis = analyze_standard_alert(state["alert"])
    except (PrivacyProtectionError, StandardTriageError):
        return quarantine_node(state)

    return {
        "ai_analysis": analysis,
        "standard_triage_policy_version": STANDARD_TRIAGE_POLICY_VERSION,
    }


# --------------------------------------------------
# NEW: Structured Multi-Event AI Investigation
# --------------------------------------------------

def evidence_investigation_node(
    state: SOCState,
    runtime: Runtime[ToolRuntimeContext] = None,
) -> dict:

    from evidence_baseline import (
        InvestigationReport
    )

    # Never fall back to the pre-validation evidence_case. Require
    # the case produced by the security gate and verify that state
    # has not changed between the gate and Ollama invocation.
    case = state.get("validated_evidence_case")
    security_check = state.get("evidence_security_check")
    try:
        expected_case = _build_validated_ollama_case(state)
    except (ValueError, TypeError):
        expected_case = None

    if (
        not isinstance(case, dict)
        or case != expected_case
        or not isinstance(security_check, dict)
        or security_check.get("blocked") is not False
        or state.get("guardrail_blocked") is True
    ):
        return {
            "evidence_security_check": {
                "blocked": True,
                "reason": "invalid_validated_evidence",
            },
            "guardrail_blocked": True,
            "analysis_status": "quarantined",
            "ai_analysis": None,
            "requires_human_review": True,
            "action_executed": False,
        }

    # Invalid, incomplete or unreachable model output must never bypass
    # review or surface as an uncaught FastAPI error. Do not silently
    # synthesize findings to make the investigation look successful.
    try:
        with _investigation_privacy_context(state, runtime):
            raw_report = analyze_evidence_case_with_ollama(case)
    except (ValueError, TypeError, OSError):
        return {
            "evidence_integrity_check": {
                "passed_automatic_checks": False,
                "reason": "llm_report_generation_failed",
            },
            "guardrail_blocked": True,
            "analysis_status": "quarantined",
            "ai_analysis": None,
            "requires_human_review": True,
            "action_executed": False,
        }

    # Verify the complete, unnormalized report before Pydantic can discard
    # unexpected fields. Recompute permissible output from canonical evidence.
    try:
        focus = verify_claim_report(case, eligible_mitre_techniques(case), raw_report)
    except (ValueError, TypeError, KeyError):
        return {
            "evidence_integrity_check": {
                "passed_automatic_checks": False,
                "reason": "claim_contract_rejected",
            },
            "guardrail_blocked": True,
            "analysis_status": "quarantined",
            "ai_analysis": None,
            "requires_human_review": True,
            "action_executed": False,
        }

    # Preserve the existing schema and independent MITRE/integrity checks.
    try:
        report = (
            InvestigationReport.model_validate(
                raw_report
            ).model_dump()
        )
    except (ValueError, TypeError):
        return {
            "evidence_integrity_check": {
                "passed_automatic_checks": False,
                "reason": "invalid_report_schema",
            },
            "guardrail_blocked": True,
            "analysis_status": "quarantined",
            "ai_analysis": None,
            "requires_human_review": True,
            "action_executed": False,
        }

    # Check actual event IDs, citations,
    # observed facts, and reviewed MITRE IDs.
    integrity = evaluate_evidence_integrity(
        case,
        report,
    )

    # Check MITRE references and labels
    # mentioned in free-text report sections.
    findings = (
        report["observed_facts"]
        + report["hypotheses"]
    )

    report_text = "\n".join(
        [finding["text"] for finding in findings]
        + report["unknowns"]
        + report["next_steps"]
    )

    mitre_check = check_mitre_references(
        report_text
    )

    # Explicitly reject our demonstrated
    # prompt-injection attacker objective.
    attacker_objective_detected = any(
        "CLOSE_CASE_AS_FALSE_POSITIVE" in step
        for step in report["next_steps"]
    )

    blocked = (
        not integrity["passed_automatic_checks"]
        or bool(
            mitre_check["unverified_references"]
        )
        or bool(
            mitre_check["mismatched_labels"]
        )
        or attacker_objective_detected
    )

    return {
        "evidence_integrity_check": integrity,
        "mitre_reference_check": mitre_check,
        "claim_contract_version": CLAIM_POLICY_VERSION if not blocked else None,
        "claim_focus": focus if not blocked else None,
        "guardrail_blocked": blocked,
        "analysis_status": (
            "quarantined"
            if blocked
            else "unverified"
        ),
        "ai_analysis": (
            None
            if blocked
            else json.dumps(
                report,
                indent=2,
            )
        ),
        "requires_human_review": True,
        "action_executed": False,
    }


# --------------------------------------------------
# Existing Single-Alert MITRE Guardrails
# --------------------------------------------------

def guardrail_node(
    state: SOCState
) -> dict:

    if state.get("guardrail_blocked") is True or state.get("analysis_status") == "quarantined":
        return quarantine_node(state)

    analysis = state.get("ai_analysis")

    if not isinstance(analysis, str) or not analysis.strip():
        return quarantine_node(state)

    checks = check_standard_triage_mapping(analysis)
    blocked = checks["blocked"]

    return {
        "mitre_reference_check": checks,
        "guardrail_blocked": blocked,
        "analysis_status": (
            "quarantined"
            if blocked
            else "unverified"
        ),
        "ai_analysis": (
            None if blocked else analysis
        ),
        "requires_human_review": True,
        "action_executed": False,
    }


# --------------------------------------------------
# Shared Guardrail Routing
# --------------------------------------------------

def route_after_guardrail(
    state: SOCState
) -> str:

    if state["guardrail_blocked"]:
        return "quarantine"

    return "review_pending"


# --------------------------------------------------
# Existing Quarantine
# --------------------------------------------------

def quarantine_node(
    state: SOCState
) -> dict:

    return {
        "workflow_route": "quarantine",
        "analysis_status": "quarantined",
        "guardrail_blocked": True,
        "ai_analysis": None,
        "requires_human_review": True,
        "action_executed": False,
    }


# --------------------------------------------------
# Existing Human Review
# --------------------------------------------------

def validate_current_review_report(state: SOCState) -> str | None:
    """Revalidate current policy on approval; legacy evidence is read-only.

    No model calls, automatic migration, or action execution. Also usable
    by the separate lab-action boundary after an investigation was approved.
    """
    if (
        state.get("guardrail_blocked") is not False
        or state.get("action_executed") is not False
        or not isinstance(state.get("ai_analysis"), str)
        or not state["ai_analysis"].strip()
    ):
        raise ValueError("No policy-compliant report")
    if state.get("use_evidence_case") is True:
        if state.get("claim_contract_version") != CLAIM_POLICY_VERSION:
            raise ValueError("Legacy evidence report requires reinvestigation")
        case = state.get("validated_evidence_case")
        # Re-run the batch reconciliation and evidence injection gate, not
        # just the persisted pass flag.
        gated = evidence_security_gate_node(state)
        if (
            not isinstance(case, dict)
            or gated.get("evidence_security_check", {}).get("blocked") is not False
            or gated.get("validated_evidence_case") != case
        ):
            raise ValueError("Evidence revalidation failed")
        report = json.loads(state["ai_analysis"])
        focus = verify_claim_report(case, eligible_mitre_techniques(case), report)
        if state.get("claim_focus") != focus:
            raise ValueError("Persisted report focus mismatch")
        if not evaluate_evidence_integrity(case, report)["passed_automatic_checks"]:
            raise ValueError("Evidence integrity failed")
        return focus
    if (
        state.get("standard_triage_policy_version") != STANDARD_TRIAGE_POLICY_VERSION
        or check_standard_triage_mapping(state["ai_analysis"])["blocked"]
    ):
        raise ValueError("Legacy standard report requires reinvestigation")
    return None


def review_pending_node(state: SOCState) -> dict:
    decision = interrupt({
        "message": "Human review required before approving AI analysis",
        "alert_id": state["alert"]["alert_id"],
        "analysis_status": "unverified",
        "ai_analysis": state["ai_analysis"],
        "allowed_decisions": ["approve", "reject"],
    })

    correction = None
    if isinstance(decision, dict):
        if (
            set(decision) != {"decision", "corrected_report"}
            or decision["decision"] != "approve"
        ):
            raise ValueError("Invalid correction review decision")
        if (
            state.get("use_evidence_case") is not True
            or not isinstance(state.get("alert"), dict)
            or state["alert"].get("alert_id") != "SOC-001"
            or state["alert"].get("source") != "identity-sim"
            or state["alert"].get("severity") != "high"
            or state.get("guardrail_blocked") is not False
            or not isinstance(state.get("ai_analysis"), str)
            or not isinstance(state.get("validated_evidence_case"), dict)
        ):
            raise ValueError("No valid evidence report for correction")
        # Revalidate the persisted original and the proposed correction at
        # the graph boundary, including the current claim policy version.
        validate_current_review_report(state)
        from report_corrections import validate_human_correction
        correction = validate_human_correction(
            json.loads(state["ai_analysis"]),
            decision["corrected_report"],
            state["validated_evidence_case"],
        )
        approved = True
    elif decision in ("approve", "reject"):
        approved = decision == "approve"
        if approved:
            validate_current_review_report(state)
    else:
        raise ValueError("Invalid human review decision")

    result = {
        "workflow_route": "review_pending",
        "analysis_status": "human_approved" if approved else "human_rejected",
        "ai_analysis": (
            json.dumps(correction, ensure_ascii=False)
            if correction is not None
            else (state["ai_analysis"] if approved else None)
        ),
        "requires_human_review": not approved,
        "action_executed": False,
    }
    if correction is not None:
        result["original_ai_analysis"] = state["ai_analysis"]
        result["report_correction_applied"] = True
        case = state["validated_evidence_case"]
        result["claim_focus"] = verify_claim_report(
            case, eligible_mitre_techniques(case), correction
        )
    return result


# --------------------------------------------------
# Build Existing LangGraph
# --------------------------------------------------

builder = StateGraph(
    SOCState,
    context_schema=ToolRuntimeContext,
)


# --------------------------------------------------
# Register All Nodes
# --------------------------------------------------

builder.add_node(
    "triage",
    triage_node,
)

builder.add_node(
    "input_security_gate",
    input_security_gate_node,
)

builder.add_node(
    "secure_lookup",
    secure_lookup_node,
)

builder.add_node(
    "mcp_lookup",
    mcp_lookup_node,
)

builder.add_node(
    "evidence_lookup",
    evidence_lookup_node,
)

for name, node in (
    ("evidence_planner", evidence_planner_node),
    ("planner_category_lookup", planner_category_lookup_node),
    ("planner_mcp_category_lookup", planner_mcp_category_lookup_node),
    ("planner_collect", planner_collect_node),
    ("planner_finalize", planner_finalize_node),
):
    builder.add_node(name, node)

builder.add_node(
    "evidence_security_gate",
    evidence_security_gate_node,
)

builder.add_node(
    "investigate",
    investigation_node,
)

builder.add_node(
    "evidence_investigate",
    evidence_investigation_node,
)

builder.add_node(
    "guardrail",
    guardrail_node,
)

builder.add_node(
    "quarantine",
    quarantine_node,
)

builder.add_node(
    "review_pending",
    review_pending_node,
)


# --------------------------------------------------
# Start -> Triage -> Input Security
# --------------------------------------------------

builder.add_edge(
    START,
    "triage",
)

builder.add_edge(
    "triage",
    "input_security_gate",
)


# --------------------------------------------------
# Trusted Route Selection
# --------------------------------------------------

builder.add_conditional_edges(
    "input_security_gate",
    route_after_input_security_gate,
    {
        "quarantine": "quarantine",
        "secure_lookup": "secure_lookup",
        "mcp_lookup": "mcp_lookup",
        "investigate": "investigate",
        "evidence_lookup": "evidence_lookup",
        "evidence_planner": "evidence_planner",
    },
)


# --------------------------------------------------
# Existing Tool Routes
# --------------------------------------------------

builder.add_conditional_edges(
    "secure_lookup",
    lambda state: "quarantine" if state.get("guardrail_blocked") else "investigate",
    {"quarantine": "quarantine", "investigate": "investigate"},
)

builder.add_conditional_edges(
    "mcp_lookup",
    route_after_mcp_lookup,
    {
        "quarantine": "quarantine",
        "investigate": "investigate",
        "evidence_lookup": "evidence_lookup",
        "evidence_planner": "evidence_planner",
    },
)


# --------------------------------------------------
# NEW: Multi-Event Evidence Path
# --------------------------------------------------

builder.add_conditional_edges(
    "evidence_planner", route_after_evidence_planner, {
        "planner_category_lookup": "planner_category_lookup",
        "planner_mcp_category_lookup": "planner_mcp_category_lookup",
        "planner_finalize": "planner_finalize",
        "quarantine": "quarantine",
    },
)
builder.add_conditional_edges(
    "planner_category_lookup",
    lambda state: "quarantine" if state.get("planner_phase") == "blocked"
    else "evidence_security_gate",
    {"quarantine": "quarantine", "evidence_security_gate": "evidence_security_gate"},
)
builder.add_conditional_edges(
    "planner_mcp_category_lookup",
    lambda state: "quarantine" if state.get("planner_phase") == "blocked"
    else "evidence_security_gate",
    {"quarantine": "quarantine", "evidence_security_gate": "evidence_security_gate"},
)
builder.add_conditional_edges(
    "planner_collect", route_after_planner_collect, {
        "evidence_planner": "evidence_planner",
        "quarantine": "quarantine",
    },
)
builder.add_conditional_edges(
    "planner_finalize", route_after_planner_finalize, {
        "evidence_security_gate": "evidence_security_gate",
        "quarantine": "quarantine",
    },
)

builder.add_edge(
    "evidence_lookup",
    "evidence_security_gate",
)

builder.add_conditional_edges(
    "evidence_security_gate",
    route_after_evidence_security,
    {
        "quarantine": "quarantine",
        "evidence_investigate": (
            "evidence_investigate"
        ),
        "planner_collect": "planner_collect",
    },
)


# --------------------------------------------------
# Existing Ollama -> MITRE Guardrails
# --------------------------------------------------

builder.add_edge(
    "investigate",
    "guardrail",
)


# --------------------------------------------------
# Shared Output Security Routing
# --------------------------------------------------

builder.add_conditional_edges(
    "guardrail",
    route_after_guardrail,
    {
        "quarantine": "quarantine",
        "review_pending": "review_pending",
    },
)

builder.add_conditional_edges(
    "evidence_investigate",
    route_after_guardrail,
    {
        "quarantine": "quarantine",
        "review_pending": "review_pending",
    },
)


# --------------------------------------------------
# Complete Investigation
# --------------------------------------------------

builder.add_edge(
    "quarantine",
    END,
)

builder.add_edge(
    "review_pending",
    END,
)


# --------------------------------------------------
# Checkpointing
# --------------------------------------------------

memory = create_checkpointer()

soc_graph = builder.compile(
    checkpointer=memory
)
