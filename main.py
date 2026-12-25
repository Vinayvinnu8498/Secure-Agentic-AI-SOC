import secret_store

secret_store.load_into_environment()  # OS credential store; set variables win

import asyncio
import sqlite3
import hashlib
import json
import re
from pathlib import Path
from threading import Lock
from functools import lru_cache
from typing import Any, Literal
from urllib.error import URLError
from uuid import UUID, uuid4

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from auth import get_authenticated_reviewer
from authz import require_investigator
from audit_log import write_audit_event
from llm_client import analyze_alert_with_ollama
from llm_client import (answer_approved_report_with_ollama, privacy_audit_context,
                        privacy_processing, _protect_counted)
from privacy_protection import PrivacyProtectionError, UNTRUSTED_TEXT_POLICY_VERSION
from ingress_privacy import prepare_alert_for_checkpoint, validation_error_summary
from review_service import (
    AUTHORIZED_REVIEWER_ROLES,
    ReviewerContext,
    resume_review,
)
from soc_graph import (
    soc_graph, MAX_PLANNER_CATEGORIES, _build_validated_ollama_case,
    validate_current_review_report,
)
from tool_gateway import SIMULATED_ALERTS, APPROVED_LAB_ALERTS, EVIDENCE_CATEGORY_EVENT_TYPES
from triage import triage_alert
from persistent_state import PersistentInvestigationOwners
from report_corrections import (CorrectionValidationError, validate_human_correction)
from lab_remediation import (
    ACTION_NAME, LAB_CASE_ID, LAB_TARGET_ID, LabActor, LabConflict,
    LabRemediationService,
)


# --------------------------------------------------
# FastAPI Application and Local State
# --------------------------------------------------

app = FastAPI(
    title="Secure Agentic AI SOC Platform",
    description="AI Security Engineering and SOC Automation Lab",
    version="0.1.0",
)


@app.exception_handler(RequestValidationError)
async def request_validation_error(_request, error):
    return JSONResponse(
        {"detail": validation_error_summary(error.errors())},
        status_code=422,
        headers={"Cache-Control": "no-store"},
    )


DASHBOARD_FILE = Path(__file__).resolve().parent / "dashboard.html"

INVESTIGATION_OWNERS = PersistentInvestigationOwners()
INVESTIGATION_OWNER_LOCK = Lock()


# --------------------------------------------------
# API Schemas
# --------------------------------------------------

class SecurityAlert(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert_id: str = Field(min_length=3, max_length=50, pattern=r"^[A-Za-z0-9_-]+$")
    source: Literal[
        "sentinel-sim",
        "identity-sim",
        "endpoint-sim",
        "windows-eventlog-replay",
    ]
    severity: Literal[
        "low",
        "medium",
        "high",
        "critical",
    ]
    description: str = Field(min_length=10, max_length=500)


class AgentReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["approve", "reject"]
    # Optional analyst-corrected evidence report. Never action approval.
    corrected_report: dict[str, Any] | None = None
    original_sha256: str | None = Field(
        default=None, pattern=r"^[a-f0-9]{64}$",
    )


class CorrectionPreviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    corrected_report: dict[str, Any]


class LabRemediationProposalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    case_id: Literal["SOC-001"]
    thread_id: UUID
    action_name: Literal["disable_lab_account"]
    target_id: Literal["lab-account-001"]
    request_id: UUID


class LabRemediationDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["approve", "reject"]


class CommandLineAgentDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["approve", "reject"]
    reason: str = Field(min_length=1, max_length=300)


class CopilotQuestionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    question: str = Field(min_length=1, max_length=300)


# --------------------------------------------------
# Dashboard and Health
# --------------------------------------------------

@app.get("/dashboard", include_in_schema=False)
def serve_dashboard():
    if not DASHBOARD_FILE.is_file():
        raise HTTPException(
            status_code=404,
            detail="Dashboard file not found",
        )
    # P8 step 2: strict Content-Security-Policy built from the exact file served.
    import auth as auth_module
    from dashboard_csp import SECURITY_HEADERS, build_policy

    html = DASHBOARD_FILE.read_text(encoding="utf-8")
    try:
        policy = build_policy(html, auth_module.public_auth_config())
    except ValueError:
        raise HTTPException(status_code=500, detail="Dashboard failed its security policy check")
    return HTMLResponse(
        html,
        headers={"Content-Security-Policy": policy, **SECURITY_HEADERS},
    )


@app.get("/health")
def health_check():
    """Liveness only: the process answers. Use /health/ready for dependencies."""
    return {
        "status": "healthy",
        "service": "Secure Agentic AI SOC Platform",
        "version": "0.1.0",
    }


@app.get("/auth/config")
def auth_config_view(response: Response):
    """Which sign-in the dashboard should offer (public: no secrets, no user data)."""
    import auth as auth_module

    response.headers["Cache-Control"] = "no-store"
    return auth_module.public_auth_config()


@app.get("/ai/transparency")
def ai_transparency_view(response: Response):
    """What the AI does here and what testing showed, computed from committed result files.

    Aggregate synthetic-fixture results only (no case data, identifiers or paths), so no sign-in is needed.
    """
    import ai_transparency

    response.headers["Cache-Control"] = "no-store"
    return ai_transparency.summary()


@app.get("/health/ready")
def readiness_check():
    """Readiness: names and ok/failed only (no paths, versions or error text). 503 when not ready."""
    import health

    result = health.readiness()
    return JSONResponse(result, status_code=503 if result["status"] == "not_ready" else 200)


# --------------------------------------------------
# Alert Validation and Triage
# --------------------------------------------------

@app.post("/alerts/validate")
def validate_alert(alert: SecurityAlert):
    return {
        "alert_id": alert.alert_id,
        "status": "validated",
        "severity": alert.severity,
        "action_executed": False,
    }


@app.post("/alerts/triage")
def process_alert_triage(alert: SecurityAlert):
    result = triage_alert(alert.severity)
    return {
        "alert_id": alert.alert_id,
        "severity": alert.severity,
        "priority": result["priority"],
        "requires_human_review": result["requires_human_review"],
        "action_executed": result["action_executed"],
    }


@app.post("/alerts/investigate")
def investigate_alert(alert: SecurityAlert):
    raise HTTPException(
        status_code=410,
        detail=(
            "Legacy investigation endpoint retired. "
            "Use /alerts/agent/investigate with authentication."
        ),
    )


# --------------------------------------------------
# Safe Quarantine Diagnostics
# --------------------------------------------------

def build_safe_diagnostics(state: dict) -> dict | None:
    """
    Return fixed diagnostic reason codes and counts.

    Never expose:
    - Unapproved AI analysis
    - Raw investigation evidence
    - Internal prompts
    - JWT secrets
    - Tool credentials
    """

    if state.get("analysis_status") != "quarantined":
        return None

    reasons = []

    def count_items(value):
        return len(value) if isinstance(value, list) else 0

    input_check = state.get("input_security_check")

    if (
        isinstance(input_check, dict)
        and input_check.get("blocked") is True
    ):
        reasons.append("ALERT_PROMPT_INJECTION")

    evidence_check = state.get("evidence_security_check")

    if (
        isinstance(evidence_check, dict)
        and evidence_check.get("blocked") is True
    ):
        reasons.append("EVIDENCE_SECURITY_BLOCK")

    integrity = state.get("evidence_integrity_check")
    counts = None

    if isinstance(integrity, dict):
        counts = {
            "unknown_evidence_ids": count_items(
                integrity.get("unknown_evidence_ids")
            ),
            "mismatched_citations": count_items(
                integrity.get("mismatched_citations")
            ),
            "unverified_facts": count_items(
                integrity.get("unverified_facts")
            ),
            "invalid_mitre_candidates": count_items(
                integrity.get("invalid_mitre_candidates")
            ),
        }

        if counts["unknown_evidence_ids"] > 0:
            reasons.append("UNKNOWN_EVIDENCE_IDS")

        if counts["mismatched_citations"] > 0:
            reasons.append("MISMATCHED_CITATIONS")

        if counts["unverified_facts"] > 0:
            reasons.append("UNVERIFIED_OBSERVED_FACTS")

        if counts["invalid_mitre_candidates"] > 0:
            reasons.append("INVALID_MITRE_CANDIDATES")

        if (
            integrity.get("passed_automatic_checks") is False
            and not any(counts.values())
        ):
            reasons.append("EVIDENCE_INTEGRITY_FAILED")

    mitre = state.get("mitre_reference_check")

    if isinstance(mitre, dict):
        if count_items(mitre.get("unverified_references")) > 0:
            reasons.append("UNVERIFIED_MITRE_REFERENCE")

        if count_items(mitre.get("mismatched_labels")) > 0:
            reasons.append("MITRE_LABEL_MISMATCH")

    # Planner reasons are application-owned fixed codes, never model text.
    planner_decision = state.get("planner_decision")
    if isinstance(planner_decision, dict) and planner_decision.get("action") == "blocked":
        planner_reason_codes = {
            "planner_decision_denied": "PLANNER_DECISION_DENIED",
            "unauthorized_planner": "PLANNER_AUTHORIZATION_DENIED",
            "invalid_planner_state": "PLANNER_STATE_INVALID",
            "category_lookup_denied": "PLANNER_TOOL_ACCESS_DENIED",
            "invalid_retrieved_evidence": "PLANNER_EVIDENCE_INVALID",
            "invalid_collected_evidence": "PLANNER_EVIDENCE_INVALID",
            "missing_collected_evidence": "PLANNER_EVIDENCE_INVALID",
            "missing_final_evidence": "PLANNER_EVIDENCE_INVALID",
            "invalid_final_evidence": "PLANNER_EVIDENCE_INVALID",
            "insufficient_evidence_at_limit": "PLANNER_COVERAGE_INSUFFICIENT",
        }
        code = planner_reason_codes.get(planner_decision.get("reason"))
        if code:
            reasons.append(code)

    if not reasons:
        reasons.append("GUARDRAIL_REJECTED")

    return {
        "reason_codes": list(dict.fromkeys(reasons)),
        # Legacy code includes both observed facts and hypotheses.
        "reason_labels": {
            "UNVERIFIED_OBSERVED_FACTS": "Unverified evidence claims (facts or hypotheses)"
        } if "UNVERIFIED_OBSERVED_FACTS" in reasons else {},
        "evidence_issue_counts": counts,
    }


def build_safe_planner_summary(state: dict, steps: int, trace_valid: bool) -> dict:
    """Expose only bounded policy metadata, never a model's rationale."""
    result = {"termination_reason": None, "coverage": None}
    if not trace_valid or steps == 0:
        return result
    reason = state.get("planner_termination_reason")
    coverage = state.get("planner_coverage")
    if not isinstance(reason, str) or reason not in (
        "sufficient_evidence", "hard_limit_sufficient", "hard_limit_insufficient"
    ) or not isinstance(coverage, dict):
        return result
    keys = ("sufficient", "successful_login_observed", "post_login_context_observed")
    if any(type(coverage.get(key)) is not bool for key in keys):
        return result
    needed = coverage.get("needed_categories")
    if (not isinstance(needed, list) or len(needed) > MAX_PLANNER_CATEGORIES
            or any(type(c) is not str or c not in EVIDENCE_CATEGORY_EVENT_TYPES for c in needed)
            or len(set(needed)) != len(needed)):
        return result
    sufficient = coverage["sufficient"]
    if sufficient != (not needed) or sufficient != (reason != "hard_limit_insufficient"):
        return result
    if reason.startswith("hard_limit_") and steps != MAX_PLANNER_CATEGORIES:
        return result
    if reason == "sufficient_evidence" and steps >= MAX_PLANNER_CATEGORIES:
        return result
    result["termination_reason"] = reason
    result["coverage"] = {**{key: coverage[key] for key in keys}, "needed_categories": list(needed)}
    return result


# --------------------------------------------------
# Authenticated LangGraph Investigation
# --------------------------------------------------

@app.post("/alerts/agent/investigate")
def investigate_with_agent(
    alert: SecurityAlert,
    investigator: ReviewerContext = Depends(require_investigator),
    request_tool_lookup: bool = False,
    evidence_mode: bool = False,
    mcp_preflight: bool = False,
    agentic_mode: bool = False,
):
    # MCP currently returns alert metadata, not validated event records.
    # Only allow it as a preflight for the approved evidence-mode route.
    if agentic_mode and not evidence_mode:
        raise HTTPException(
            status_code=400,
            detail="Agentic planning requires evidence mode",
        )
    if mcp_preflight and not evidence_mode:
        raise HTTPException(
            status_code=400,
            detail="MCP preflight requires evidence mode",
        )

    if evidence_mode:
        if alert.alert_id == "SOC-LAB-001":
            # The existing AI planner only supports synthetic login/device/
            # file categories. Do not claim agentic or MCP lab retrieval.
            if agentic_mode or mcp_preflight:
                raise HTTPException(
                    status_code=400,
                    detail="Historical Windows replay requires standard evidence mode",
                )
            registered = APPROVED_LAB_ALERTS["SOC-LAB-001"]
        else:
            registered = SIMULATED_ALERTS.get(alert.alert_id)

        if (
            registered is None
            or registered["source"] != alert.source
            or registered["severity"] != alert.severity
        ):
            raise HTTPException(
                status_code=400,
                detail="No approved evidence mapping for this alert",
            )

    thread_id = str(uuid4())
    config = {"configurable": {"thread_id": thread_id}}

    # The first LangGraph checkpoint is written before the graph's input gate.
    # Minimize free-text here, retaining the pre-redaction injection verdict.
    try:
        with privacy_audit_context(alert_id=alert.alert_id, thread_id=thread_id,
                                   actor_id=investigator.user_id):
            with privacy_processing("alert_ingress", policy_version=UNTRUSTED_TEXT_POLICY_VERSION) as counts:
                safe_alert, ingress_check = prepare_alert_for_checkpoint(
                    alert.model_dump(), lambda text: _protect_counted(
                        text, counts, policy_version=UNTRUSTED_TEXT_POLICY_VERSION,
                    )
                )
    except (PrivacyProtectionError, ValueError):
        raise HTTPException(status_code=503, detail="Alert privacy preparation unavailable") from None

    write_audit_event(
        event_type="investigation_started",
        outcome="pending",
        alert_id=alert.alert_id,
        thread_id=thread_id,
    )

    graph_input = {
        "alert": safe_alert,
        "ingress_security_check": ingress_check,
        "request_tool_lookup": request_tool_lookup,
    }

    if evidence_mode:
        graph_input["request_tool_lookup"] = True
        graph_input["use_evidence_case"] = True
        if agentic_mode:
            graph_input["use_agentic_planner"] = True
        if mcp_preflight:
            graph_input["use_mcp_lookup"] = True

    invoke_args = {
        "config": config,
        "context": {
            "actor": investigator,
            "thread_id": thread_id,
        },
    }

    # Reserve durable ownership before any checkpoint can be written.
    # Keep the reservation on execution failure: partial checkpoints, if any,
    # must retain their owner. Cleanup is a separate lifecycle operation.
    try:
        with INVESTIGATION_OWNER_LOCK:
            INVESTIGATION_OWNERS[thread_id] = investigator.user_id
    except (OSError, ValueError, PermissionError, sqlite3.Error):
        raise HTTPException(status_code=503, detail="Investigation ownership unavailable") from None

    if mcp_preflight:
        # This synchronous FastAPI endpoint runs in a worker thread.
        # An MCP node is async and requires LangGraph.ainvoke().
        asyncio.run(soc_graph.ainvoke(graph_input, **invoke_args))
    else:
        # Preserve the established synchronous SOC-001 and legacy routes.
        soc_graph.invoke(graph_input, **invoke_args)

    snapshot = soc_graph.get_state(config)
    state = snapshot.values

    if snapshot.next == ("review_pending",):
        workflow_status = "awaiting_human_review"

        write_audit_event(
            event_type="human_review_requested",
            outcome="pending",
            alert_id=alert.alert_id,
            thread_id=thread_id,
        )

    else:
        workflow_status = "completed"

        if state["analysis_status"] == "quarantined":
            write_audit_event(
                event_type="investigation_quarantined",
                outcome="success",
                alert_id=alert.alert_id,
                thread_id=thread_id,
            )

    response_payload = {
        "alert_id": alert.alert_id,
        "thread_id": thread_id,
        "priority": state["priority"],
        "analysis_status": state["analysis_status"],
        "workflow_status": workflow_status,
        "guardrail_blocked": state["guardrail_blocked"],
        "requires_human_review": state["requires_human_review"],
        "action_executed": state["action_executed"],
    }

    if agentic_mode:
        # Expose only bounded backend-reported evidence selection metadata.
        # Never return raw evidence, prompts, JWTs, or untrusted model text.
        trace = state.get("planner_trace", [])
        steps = state.get("planner_steps", 0)
        selections = []
        trace_valid = (
            type(steps) is int
            and 0 <= steps <= MAX_PLANNER_CATEGORIES
            and isinstance(trace, list)
            and len(trace) == steps
        )
        if trace_valid:
            for selection in trace:
                if not isinstance(selection, dict):
                    trace_valid = False
                    break
                category = selection.get("category")
                event_ids = selection.get("event_ids")
                if (
                    type(category) is not str
                    or category not in EVIDENCE_CATEGORY_EVENT_TYPES
                    or not isinstance(event_ids, list)
                    or not 1 <= len(event_ids) <= 10
                    or any(
                        type(event_id) is not str
                        or len(event_id) > 15
                        or not event_id.startswith("EV-")
                        or not event_id[3:].isascii()
                        or not event_id[3:].isdigit()
                        for event_id in event_ids
                    )
                    or category in (entry["category"] for entry in selections)
                    or len(event_ids) != len(set(event_ids))
                ):
                    trace_valid = False
                    break
                selections.append({
                    "category": category,
                    "event_ids": event_ids,
                })
        response_payload["planner"] = {
            "mode": "agentic",
            "trace_available": trace_valid,
            "steps": steps if trace_valid else 0,
            "selections": selections if trace_valid else [],
            **build_safe_planner_summary(state, steps, trace_valid),
        }

    if (
        evidence_mode
        and state.get("analysis_status") == "quarantined"
    ):
        response_payload["diagnostics"] = (
            build_safe_diagnostics(state)
        )

    return response_payload


# --------------------------------------------------
# Approved Investigation Report Access
# --------------------------------------------------

@app.get("/copilot/investigations/{thread_id}")
def get_copilot_investigation(
    thread_id: str,
    response: Response,
    investigator: ReviewerContext = Depends(require_investigator),
):
    response.headers["Cache-Control"] = "no-store"

    try:
        parsed_id = UUID(thread_id)

        if (
            str(parsed_id) != thread_id
            or parsed_id.version != 4
        ):
            raise ValueError("Invalid investigation identifier")

    except ValueError:
        raise HTTPException(
            status_code=404,
            detail="Investigation not found",
        )

    with INVESTIGATION_OWNER_LOCK:
        owner_id = INVESTIGATION_OWNERS.get(thread_id)

    if owner_id is None or owner_id != investigator.user_id:
        raise HTTPException(
            status_code=404,
            detail="Investigation not found",
        )

    config = {"configurable": {"thread_id": thread_id}}
    snapshot = soc_graph.get_state(config)
    state = snapshot.values or {}

    if not state:
        raise HTTPException(
            status_code=404,
            detail="Investigation not found",
        )

    approved = (
        not snapshot.next
        and state.get("analysis_status") == "human_approved"
        and state.get("guardrail_blocked") is False
        and state.get("requires_human_review") is False
        and state.get("action_executed") is False
        and isinstance(state.get("ai_analysis"), str)
        and bool(state.get("ai_analysis", "").strip())
    )

    if not approved:
        raise HTTPException(
            status_code=409,
            detail="Investigation report is not approved",
        )

    return {
        "thread_id": thread_id,
        "alert_id": state["alert"]["alert_id"],
        "analysis_status": "human_approved",
        "priority": state["priority"],
        "ai_analysis": state["ai_analysis"],
        "action_executed": False,
    }


# --------------------------------------------------
# Authenticated AI SOC Copilot Chat
# --------------------------------------------------

@app.post("/copilot/investigations/{thread_id}/ask")
def ask_copilot_question(
    thread_id: str,
    request: CopilotQuestionRequest,
    response: Response,
    investigator: ReviewerContext = Depends(require_investigator),
):
    response.headers["Cache-Control"] = "no-store"

    question = request.question.strip()

    if not question:
        raise HTTPException(
            status_code=422,
            detail="Question must not be empty",
        )

    approved_data = get_copilot_investigation(
        thread_id=thread_id,
        response=response,
        investigator=investigator,
    )

    try:
        from llm_client import privacy_audit_context
        with privacy_audit_context(
            alert_id=approved_data["alert_id"],
            thread_id=thread_id, actor_id=investigator.user_id,
        ):
            # Recheck the same approved snapshot at the answer boundary.
            snapshot = soc_graph.get_state({"configurable": {"thread_id": thread_id}})
            state = snapshot.values or {}
            if (snapshot.next or state.get("analysis_status") != "human_approved"
                or state.get("ai_analysis") != approved_data["ai_analysis"]
                or state.get("requires_human_review") is not False
                or state.get("guardrail_blocked") is not False
                or state.get("action_executed") is not False):
                raise HTTPException(status_code=409, detail="Investigation report changed")
            if state.get("use_evidence_case") is True and state.get("claim_contract_version") == "soc-claim-contract-v2":
                from llm_client import answer_current_report_with_ollama
                focus = validate_current_review_report(state)
                answer = answer_current_report_with_ollama(state["validated_evidence_case"], focus, question)
            else:
                # Historical reports remain readable via GET, but free-text model
                # interpretation is not permitted without the current contract.
                answer = "Bounded Copilot explanations require a current evidence-grounded investigation. The approved report remains available for read-only review. Reinvestigate to enable evidence-grounded answers."

    except (URLError, TimeoutError, ValueError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Local SOC Copilot unavailable",
        ) from exc

    return {
        "thread_id": thread_id,
        "alert_id": approved_data["alert_id"],
        "analysis_status": "human_approved",
        "answer": answer,
        "action_executed": False,
        "model_output_verified": False,
    }


# --------------------------------------------------
# Step 198C - Reviewer Authorization
# --------------------------------------------------

def require_owned_review(
    thread_id: str,
    reviewer: ReviewerContext,
) -> None:
    """
    Local-lab reviewer policy.

    Only an authorized reviewer who owns the
    investigation can preview or decide its review.

    Production requires persistent reviewer
    assignments and separation of duties.
    """

    if (
        not isinstance(reviewer, ReviewerContext)
        or reviewer.role not in AUTHORIZED_REVIEWER_ROLES
        or not isinstance(reviewer.user_id, str)
        or not reviewer.user_id.strip()
    ):
        raise HTTPException(
            status_code=403,
            detail="Reviewer is not authorized",
        )

    try:
        parsed_id = UUID(thread_id)

        if (
            str(parsed_id) != thread_id
            or parsed_id.version != 4
        ):
            raise ValueError("Invalid investigation identifier")

    except (ValueError, TypeError, AttributeError):
        raise HTTPException(
            status_code=404,
            detail="Investigation not found",
        )

    with INVESTIGATION_OWNER_LOCK:
        owner_id = INVESTIGATION_OWNERS.get(thread_id)

    if owner_id is None or owner_id != reviewer.user_id:
        raise HTTPException(
            status_code=404,
            detail="Investigation not found",
        )


# --------------------------------------------------
# Step 198C - Protected Review Preview
# --------------------------------------------------

def describe_ai_choice(contract, focus_id) -> dict | None:
    """The model's only contribution to an evidence report: which allowed focus leads it (P8 1c)."""
    choices = contract.choices()
    chosen = choices.get(focus_id)
    if chosen is None or not isinstance(chosen.text, str):
        return None
    return {"hypothesis": chosen.text, "option_count": len(choices)}


@app.get("/alerts/agent/review/{thread_id}/preview")
def preview_pending_review(
    thread_id: str,
    response: Response,
    reviewer: ReviewerContext = Depends(
        get_authenticated_reviewer
    ),
):
    """
    Show the pending AI investigation report
    only to its authorized reviewer.

    Never send an unapproved report to Copilot.
    """

    response.headers["Cache-Control"] = "no-store, private"

    require_owned_review(thread_id, reviewer)

    config = {"configurable": {"thread_id": thread_id}}
    snapshot = soc_graph.get_state(config)
    state = snapshot.values or {}

    if (
        snapshot.next != ("review_pending",)
        or state.get("analysis_status") != "unverified"
        or state.get("guardrail_blocked") is not False
        or state.get("requires_human_review") is not True
        or state.get("action_executed") is not False
    ):
        raise HTTPException(
            status_code=409,
            detail="Report is not awaiting review",
        )

    analysis = state.get("ai_analysis")

    if (
        not isinstance(analysis, str)
        or not analysis.strip()
    ):
        raise HTTPException(
            status_code=409,
            detail="No reviewable report available",
        )

    # Legacy pending reports remain visible to their owner for rejection,
    # but cannot be approved or edited into the current policy.
    approval_allowed = True
    correction_options = []
    ai_choice = None
    try:
        current_focus = validate_current_review_report(state)
        if (state.get("use_evidence_case") is True
                and state["alert"]["alert_id"] == "SOC-001"):
            from evidence_claim_contract import compile_claim_contract, render_claim_report
            from evidence_policy import eligible_mitre_techniques
            case = state["validated_evidence_case"]
            contract = compile_claim_contract(case, eligible_mitre_techniques(case))
            correction_options = [
                {"focus": focus, "corrected_report": render_claim_report(contract, focus)}
                for focus in contract.choices() if focus != current_focus
            ]
            ai_choice = describe_ai_choice(contract, current_focus)
    except (ValueError, TypeError, KeyError):
        approval_allowed = False

    return {
        "thread_id": thread_id,
        "alert_id": state["alert"]["alert_id"],
        "analysis_status": "unverified",
        "ai_analysis": analysis,
        "allowed_decisions": ["approve", "reject"] if approval_allowed else ["reject"],
        "approval_block_reason": None if approval_allowed else "REINVESTIGATION_REQUIRED",
        "correction_options": correction_options,
        "ai_choice": ai_choice,
        "action_executed": False,
    }


@app.get("/alerts/agent/investigations/{thread_id}/evidence")
def investigation_evidence_timeline(
    thread_id: str,
    response: Response,
    reviewer: ReviewerContext = Depends(get_authenticated_reviewer),
):
    """Evidence timeline for the investigation's owner (P8 1b).

    Only evidence that passed validation and the injection scan; a quarantined
    run has none. Five fields per event, size-limited, never cached.
    """
    from evidence_timeline import project_timeline

    response.headers["Cache-Control"] = "no-store, private"
    require_owned_review(thread_id, reviewer)
    state = soc_graph.get_state({"configurable": {"thread_id": thread_id}}).values or {}
    if state.get("guardrail_blocked") is not False:
        raise HTTPException(status_code=409, detail="No admitted evidence for this investigation")
    try:
        timeline = project_timeline(state.get("validated_evidence_case"))
    except ValueError:
        raise HTTPException(status_code=409, detail="No admitted evidence for this investigation")
    alert = state.get("alert") if isinstance(state.get("alert"), dict) else {}
    return {"thread_id": thread_id, "alert_id": alert.get("alert_id"), **timeline}


# --------------------------------------------------
# Validated human correction preview (no graph changes)
# --------------------------------------------------

def _reviewable_evidence_state(thread_id: str, reviewer: ReviewerContext) -> dict:
    require_owned_review(thread_id, reviewer)
    snapshot = soc_graph.get_state({"configurable": {"thread_id": thread_id}})
    state = snapshot.values or {}
    if (
        snapshot.next != ("review_pending",)
        or state.get("analysis_status") != "unverified"
        or state.get("guardrail_blocked") is not False
        or state.get("requires_human_review") is not True
        or state.get("action_executed") is not False
        or state.get("use_evidence_case") is not True
        or not isinstance(state.get("ai_analysis"), str)
        or not isinstance(state.get("validated_evidence_case"), dict)
    ):
        raise HTTPException(status_code=409, detail="No correctable pending evidence report")

    # The corrections route is limited to the synthetic SOC-001 case.
    # SOC-LAB-001's rejected/completed investigation must remain closed.
    alert = state.get("alert")
    if (
        not isinstance(alert, dict)
        or alert.get("alert_id") != "SOC-001"
        or alert.get("source") != "identity-sim"
        or alert.get("severity") != "high"
    ):
        raise HTTPException(status_code=409, detail="Corrections not enabled for this case")
    try:
        validate_current_review_report(state)
    except (ValueError, TypeError, KeyError) as exc:
        raise HTTPException(status_code=409, detail="Current evidence report required; reinvestigate") from exc
    return state


def _validated_correction(state: dict, payload: dict) -> dict:
    try:
        original = json.loads(state["ai_analysis"])
        return validate_human_correction(
            original, payload, state["validated_evidence_case"],
        )
    except (ValueError, TypeError, CorrectionValidationError) as exc:
        raise HTTPException(status_code=422, detail="Invalid human report correction") from exc


@app.post("/alerts/agent/review/{thread_id}/validate-correction")
def preview_human_report_correction(
    thread_id: str,
    request: CorrectionPreviewRequest,
    response: Response,
    reviewer: ReviewerContext = Depends(get_authenticated_reviewer),
):
    response.headers["Cache-Control"] = "no-store, private"
    state = _reviewable_evidence_state(thread_id, reviewer)
    validated = _validated_correction(state, request.corrected_report)
    write_audit_event(
        event_type="human_report_correction_submitted", outcome="pending",
        alert_id="SOC-001", thread_id=thread_id, actor_id=reviewer.user_id,
    )
    return {
        "thread_id": thread_id,
        "status": "validated_not_approved",
        "original_sha256": hashlib.sha256(
            state["ai_analysis"].encode("utf-8")
        ).hexdigest(),
        "corrected_report": validated,
        "action_executed": False,
    }


# --------------------------------------------------
# Step 198D - Human Review with Denial Audit Logging
# --------------------------------------------------

@app.post("/alerts/agent/review/{thread_id}")
def review_agent_investigation(
    thread_id: str,
    request: AgentReviewRequest,
    reviewer: ReviewerContext = Depends(
        get_authenticated_reviewer
    ),
):
    # Check review authorization before resuming
    # the graph and log any denied access.

    try:
        require_owned_review(
            thread_id,
            reviewer,
        )

    except HTTPException as exc:
        if exc.status_code in (403, 404):
            write_audit_event(
                event_type="review_access_denied",
                outcome="denied",
                thread_id=thread_id if re.fullmatch(
                    r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
                    thread_id,
                ) else None,
                actor_id=reviewer.user_id,
            )
        raise

    if request.corrected_report is not None:
        if request.decision != "approve" or request.original_sha256 is None:
            raise HTTPException(
                status_code=422,
                detail="Correction requires explicit approval and report hash",
            )
        state = _reviewable_evidence_state(thread_id, reviewer)
        actual_sha = hashlib.sha256(state["ai_analysis"].encode("utf-8")).hexdigest()
        if request.original_sha256 != actual_sha:
            raise HTTPException(status_code=409, detail="Pending report has changed")
        corrected = _validated_correction(state, request.corrected_report)
    else:
        if request.original_sha256 is not None:
            raise HTTPException(status_code=422, detail="Report hash requires correction")
        corrected = None

    # Only authorized case owners reach this step.

    try:
        review_args = {
            "thread_id": thread_id,
            "decision": request.decision,
            "reviewer": reviewer,
        }
        if corrected is not None:
            review_args["corrected_report"] = corrected
        result = resume_review(**review_args)

    except PermissionError as exc:
        write_audit_event(
            event_type="review_access_denied",
            outcome="denied",
            thread_id=thread_id,
            actor_id=reviewer.user_id,
        )
        raise HTTPException(
            status_code=403,
            detail="Reviewer is not authorized",
        ) from exc

    except ValueError as exc:
        raise HTTPException(
            status_code=409,
            detail="No pending review available",
        ) from exc

    if corrected is not None:
        write_audit_event(
            event_type="human_report_correction_submitted", outcome="success",
            alert_id="SOC-001", thread_id=thread_id,
            actor_id=reviewer.user_id,
        )

    event_type = (
        "human_review_approved"
        if request.decision == "approve"
        else "human_review_rejected"
    )

    write_audit_event(
        event_type=event_type,
        outcome="success",
        alert_id=result["alert"]["alert_id"],
        thread_id=thread_id,
        actor_id=reviewer.user_id,
    )

    return {
        "thread_id": thread_id,
        "alert_id": result["alert"]["alert_id"],
        "analysis_status": result["analysis_status"],
        "workflow_status": "completed",
        "requires_human_review": result["requires_human_review"],
        "action_executed": result["action_executed"],
    }


# --------------------------------------------------
# Separate human-approved LAB remediation API
# --------------------------------------------------
# A lab action changes only a local SQLite simulation. Investigation review
# never triggers an action. This API does not expose OS or cloud credentials.

@lru_cache(maxsize=1)
def get_lab_remediation_service() -> LabRemediationService:
    return LabRemediationService()


def _lab_actor(reviewer: ReviewerContext) -> LabActor:
    return LabActor(reviewer.user_id, reviewer.role)


def _require_approved_synthetic_case(thread_id: str, owner_id: str, *, require_current: bool = True) -> None:
    """Fail closed unless the *owner's* grounded SOC-001 case is approved."""
    with INVESTIGATION_OWNER_LOCK:
        actual_owner = INVESTIGATION_OWNERS.get(thread_id)
    if actual_owner is None or actual_owner != owner_id:
        raise HTTPException(status_code=404, detail="Investigation not found")

    snapshot = soc_graph.get_state({"configurable": {"thread_id": thread_id}})
    state = snapshot.values or {}
    alert = state.get("alert")
    eligible = (
        not snapshot.next
        and isinstance(alert, dict)
        and alert.get("alert_id") == LAB_CASE_ID
        and alert.get("source") == "identity-sim"
        and alert.get("severity") == "high"
        and state.get("use_evidence_case") is True
        and state.get("analysis_status") == "human_approved"
        and state.get("guardrail_blocked") is False
        and state.get("requires_human_review") is False
        and state.get("action_executed") is False
        and isinstance(state.get("ai_analysis"), str)
        and bool(state["ai_analysis"].strip())
    )
    if not eligible:
        raise HTTPException(
            status_code=409,
            detail="Approved synthetic investigation required for this lab action",
        )
    if require_current:
        try:
            validate_current_review_report(state)
        except (ValueError, TypeError, KeyError) as exc:
            raise HTTPException(
                status_code=409,
                detail="Current approved claim-contract investigation required",
            ) from exc


def _lab_proposal_for_actor(
    proposal_id: str, reviewer: ReviewerContext,
    service: LabRemediationService,
) -> dict:
    proposal = service.get_proposal(proposal_id)
    if (reviewer.user_id != proposal["requested_by"]
            and reviewer.role != "incident_manager"):
        raise HTTPException(status_code=404, detail="Proposal not found")
    return proposal


def _lab_error(exc: Exception) -> HTTPException:
    if isinstance(exc, PermissionError):
        return HTTPException(status_code=403, detail="Lab action denied")
    if isinstance(exc, LabConflict):
        return HTTPException(status_code=409, detail=str(exc))
    return HTTPException(status_code=422, detail="Invalid lab remediation request")


@app.post("/lab/remediation/proposals")
def propose_lab_remediation(
    request: LabRemediationProposalRequest,
    response: Response,
    reviewer: ReviewerContext = Depends(require_investigator),
    service: LabRemediationService = Depends(get_lab_remediation_service),
):
    response.headers["Cache-Control"] = "no-store"
    thread_id = str(request.thread_id)
    _require_approved_synthetic_case(thread_id, reviewer.user_id)
    try:
        proposal = service.create_proposal(
            case_id=request.case_id,
            thread_id=thread_id,
            target_id=request.target_id,
            request_id=str(request.request_id),
            actor=_lab_actor(reviewer),
        )
    except (PermissionError, LabConflict, ValueError) as exc:
        raise _lab_error(exc) from exc
    write_audit_event(
        event_type="lab_remediation_proposed", outcome="pending",
        alert_id=LAB_CASE_ID, thread_id=thread_id,
        actor_id=reviewer.user_id, tool_name=ACTION_NAME,
    )
    return proposal


@app.get("/lab/remediation/proposals/{proposal_id}")
def get_lab_remediation_proposal(
    proposal_id: str,
    response: Response,
    reviewer: ReviewerContext = Depends(require_investigator),
    service: LabRemediationService = Depends(get_lab_remediation_service),
):
    response.headers["Cache-Control"] = "no-store"
    try:
        return _lab_proposal_for_actor(proposal_id, reviewer, service)
    except (PermissionError, LabConflict, ValueError) as exc:
        raise _lab_error(exc) from exc


@app.post("/lab/remediation/proposals/{proposal_id}/decision")
def decide_lab_remediation(
    proposal_id: str,
    request: LabRemediationDecisionRequest,
    response: Response,
    reviewer: ReviewerContext = Depends(get_authenticated_reviewer),
    service: LabRemediationService = Depends(get_lab_remediation_service),
):
    response.headers["Cache-Control"] = "no-store"
    if reviewer.role != "incident_manager":
        raise HTTPException(status_code=403, detail="Incident-manager role required")
    try:
        proposal = service.get_proposal(proposal_id)
        _require_approved_synthetic_case(
            proposal["thread_id"], proposal["requested_by"],
            require_current=request.decision == "approve",
        )
        decided = service.decision(
            proposal_id, decision=request.decision, actor=_lab_actor(reviewer),
        )
    except (PermissionError, LabConflict, ValueError) as exc:
        raise _lab_error(exc) from exc
    write_audit_event(
        event_type=("lab_remediation_approved" if request.decision == "approve"
                    else "lab_remediation_rejected"),
        outcome="success", alert_id=LAB_CASE_ID,
        thread_id=proposal["thread_id"], actor_id=reviewer.user_id,
        tool_name=ACTION_NAME,
    )
    return decided


@app.post("/lab/remediation/proposals/{proposal_id}/execute")
def execute_lab_remediation(
    proposal_id: str,
    response: Response,
    reviewer: ReviewerContext = Depends(require_investigator),
    service: LabRemediationService = Depends(get_lab_remediation_service),
):
    response.headers["Cache-Control"] = "no-store"
    try:
        proposal = service.get_proposal(proposal_id)
        if proposal["requested_by"] != reviewer.user_id:
            raise PermissionError("Only the original requester may execute")
        _require_approved_synthetic_case(proposal["thread_id"], reviewer.user_id)
        result = service.execute(proposal_id, actor=_lab_actor(reviewer))
    except (PermissionError, LabConflict, ValueError) as exc:
        raise _lab_error(exc) from exc
    if not result["already_executed"]:
        write_audit_event(
            event_type="lab_remediation_executed", outcome="success",
            alert_id=LAB_CASE_ID, thread_id=proposal["thread_id"],
            actor_id=reviewer.user_id, tool_name=ACTION_NAME,
        )
    return result


@app.post("/lab/remediation/proposals/{proposal_id}/rollback")
def rollback_lab_remediation(
    proposal_id: str,
    response: Response,
    reviewer: ReviewerContext = Depends(get_authenticated_reviewer),
    service: LabRemediationService = Depends(get_lab_remediation_service),
):
    response.headers["Cache-Control"] = "no-store"
    if reviewer.role != "incident_manager":
        raise HTTPException(status_code=403, detail="Incident-manager role required")
    try:
        proposal = service.get_proposal(proposal_id)
        result = service.rollback(proposal_id, actor=_lab_actor(reviewer))
    except (PermissionError, LabConflict, ValueError) as exc:
        raise _lab_error(exc) from exc
    if not result["already_rolled_back"]:
        write_audit_event(
            event_type="lab_remediation_rolled_back", outcome="success",
            alert_id=LAB_CASE_ID, thread_id=proposal["thread_id"],
            actor_id=reviewer.user_id, tool_name=ACTION_NAME,
        )
    return result


@app.get("/lab/command-line-review")
def view_command_line_review(response: Response, reviewer: ReviewerContext = Depends(require_investigator)):
    """P9: SOC-003 masked command lines with public Sigma rule results. No model call."""
    import command_line_review

    response.headers["Cache-Control"] = "no-store"
    try:
        case = command_line_review.case_view()
    except Exception:
        write_audit_event(event_type="command_line_review_failed", outcome="failed", alert_id="SOC-003",
                          actor_id=reviewer.user_id, tool_name="command_line_review")
        raise HTTPException(status_code=503, detail="Command-line review unavailable")
    write_audit_event(event_type="command_line_review_viewed", outcome="success", alert_id="SOC-003",
                      actor_id=reviewer.user_id, tool_name="sigma_baseline")
    return case


@app.post("/lab/command-line-review")
def run_command_line_review(response: Response, reviewer: ReviewerContext = Depends(require_investigator)):
    """P9: add local-model advice to each SOC-003 line. Advice only; one review at a time."""
    import command_line_review

    response.headers["Cache-Control"] = "no-store"
    try:
        case = command_line_review.review()
    except command_line_review.ReviewBusy:
        raise HTTPException(status_code=409, detail="A command-line review is already running")
    except Exception:
        write_audit_event(event_type="command_line_review_failed", outcome="failed", alert_id="SOC-003",
                          actor_id=reviewer.user_id, tool_name="command_line_adviser")
        raise HTTPException(status_code=503, detail="Command-line review unavailable")
    write_audit_event(event_type="command_line_review_completed", outcome="completed", alert_id="SOC-003",
                      actor_id=reviewer.user_id, tool_name="command_line_adviser")
    return case


def _agent_audit(event_type, outcome, actor_id, run_id=None):
    write_audit_event(event_type=event_type, outcome=outcome, alert_id="SOC-003", thread_id=run_id,
                      actor_id=actor_id, tool_name="command_line_agent")


@app.post("/lab/command-line-agent/runs", status_code=202)
def start_command_line_agent(response: Response, reviewer: ReviewerContext = Depends(require_investigator)):
    """P10: start a bounded SOC-003 command-line agent run in the background. Advice only; no actions."""
    import command_line_agent_runs as runs

    response.headers["Cache-Control"] = "no-store"

    def finished(run_id, view):
        # Existing audit outcomes only: completed (report ready for review), denied (quarantined), failed.
        event, outcome = {"awaiting_human_review": ("completed", "completed"),
                          "quarantined": ("quarantined", "denied")}.get(view["status"], ("failed", "failed"))
        _agent_audit("command_line_agent_" + event, outcome, reviewer.user_id, run_id)

    try:
        run_id = runs.start(reviewer.user_id, on_finish=finished)
    except runs.RunBusy:
        raise HTTPException(status_code=409, detail="A command-line agent run is already in progress")
    _agent_audit("command_line_agent_started", "pending", reviewer.user_id, run_id)
    return {"run_id": run_id, "status": "running"}


@app.get("/lab/command-line-agent/runs/{run_id}")
def read_command_line_agent(run_id: str, response: Response,
                            reviewer: ReviewerContext = Depends(require_investigator)):
    import command_line_agent_runs as runs

    response.headers["Cache-Control"] = "no-store"
    try:
        return runs.view(run_id, reviewer.user_id)
    except runs.RunNotFound:
        raise HTTPException(status_code=404, detail="Run not found")


@app.post("/lab/command-line-agent/runs/{run_id}/decision")
def decide_command_line_agent(run_id: str, body: CommandLineAgentDecisionRequest, response: Response,
                              reviewer: ReviewerContext = Depends(require_investigator)):
    import command_line_agent_runs as runs

    response.headers["Cache-Control"] = "no-store"
    if not body.reason.strip():
        raise HTTPException(status_code=422, detail="A reason is required")
    try:
        result = runs.decide(run_id, reviewer.user_id, body.decision, body.reason)
    except runs.RunNotFound:
        raise HTTPException(status_code=404, detail="Run not found")
    except runs.RunNotDecidable:
        raise HTTPException(status_code=409, detail="This run is not waiting for a decision")
    _agent_audit("command_line_agent_decided", "success" if body.decision == "approve" else "denied",
                 reviewer.user_id, run_id)
    return result


@app.get("/lab/remediation/target")
def get_lab_remediation_target(
    response: Response,
    reviewer: ReviewerContext = Depends(require_investigator),
    service: LabRemediationService = Depends(get_lab_remediation_service),
):
    response.headers["Cache-Control"] = "no-store"
    return service.get_target()

# --------------------------------------------------
# Authenticated local-lab workspace history (read-only)
# --------------------------------------------------
# These endpoints do not mint credentials or expose unapproved report text.
# Authorization is still enforced by the same JWT dependencies used elsewhere.

@app.get("/lab/workspace/session")
def describe_lab_workspace_session(
    response: Response,
    reviewer: ReviewerContext = Depends(require_investigator),
):
    response.headers["Cache-Control"] = "no-store, private"
    return {"user_id": reviewer.user_id, "role": reviewer.role}


@app.get("/lab/workspace/investigations")
def list_owned_lab_investigations(
    response: Response,
    reviewer: ReviewerContext = Depends(require_investigator),
):
    response.headers["Cache-Control"] = "no-store, private"
    # Do not iterate across all owners or return protected AI text.
    with INVESTIGATION_OWNER_LOCK:
        thread_ids = INVESTIGATION_OWNERS.list_owned(reviewer.user_id, limit=25)
    items = []
    for thread_id in thread_ids:
        snapshot = soc_graph.get_state({"configurable": {"thread_id": thread_id}})
        state = snapshot.values or {}
        alert = state.get("alert")
        if not isinstance(alert, dict) or alert.get("alert_id") not in {"SOC-001", "SOC-LAB-001"}:
            continue
        status = state.get("analysis_status")
        if status not in {"unverified", "human_approved", "human_rejected", "quarantined"}:
            continue
        items.append({
            "thread_id": thread_id,
            "alert_id": alert["alert_id"],
            "priority": state.get("priority"),
            "analysis_status": status,
            "workflow_status": "awaiting_human_review" if snapshot.next == ("review_pending",) else "completed",
            "requires_human_review": state.get("requires_human_review") is True,
            "guardrail_blocked": state.get("guardrail_blocked") is True,
            "action_executed": state.get("action_executed") is True,
        })
    return {"investigations": items}


@app.get("/lab/remediation/proposals")
def list_visible_lab_remediation_proposals(
    response: Response,
    reviewer: ReviewerContext = Depends(require_investigator),
    service: LabRemediationService = Depends(get_lab_remediation_service),
):
    response.headers["Cache-Control"] = "no-store, private"
    return {"proposals": service.list_proposals(actor=_lab_actor(reviewer), limit=25)}


@app.get("/lab/remediation/proposals/{proposal_id}/events")
def list_visible_lab_remediation_events(
    proposal_id: str,
    response: Response,
    reviewer: ReviewerContext = Depends(require_investigator),
    service: LabRemediationService = Depends(get_lab_remediation_service),
):
    response.headers["Cache-Control"] = "no-store, private"
    try:
        _lab_proposal_for_actor(proposal_id, reviewer, service)
        return {"proposal_id": proposal_id, "events": service.get_events(proposal_id)}
    except (PermissionError, LabConflict, ValueError) as exc:
        raise _lab_error(exc) from exc



# --------------------------------------------------
# P5.2: Authorized Microsoft Evidence Acquisition
# --------------------------------------------------

from datetime import datetime as AcquisitionDateTime
from typing import Literal as AcquisitionLiteral

from pydantic import (
    BaseModel as AcquisitionBaseModel,
    ConfigDict as AcquisitionConfigDict,
    Field as AcquisitionField,
)



from threading import Lock as AcquisitionLock

_ACQUISITION_ACTIVE_THREADS = set()
_ACQUISITION_REGISTRY_LOCK = AcquisitionLock()


def claim_acquisition(thread_id: str) -> bool:
    import run_lease

    with _ACQUISITION_REGISTRY_LOCK:
        if thread_id in _ACQUISITION_ACTIVE_THREADS:
            return False

        _ACQUISITION_ACTIVE_THREADS.add(thread_id)
    # Cross-process: another API process may hold this case. Fail closed on
    # any lease error rather than risk two concurrent runners.
    try:
        claimed = run_lease.claim(thread_id)
    except Exception:
        claimed = False
    if not claimed:
        with _ACQUISITION_REGISTRY_LOCK:
            _ACQUISITION_ACTIVE_THREADS.discard(thread_id)
    return claimed


def release_acquisition(thread_id: str) -> None:
    import run_lease

    try:
        run_lease.release(thread_id)
    finally:
        with _ACQUISITION_REGISTRY_LOCK:
            _ACQUISITION_ACTIVE_THREADS.discard(thread_id)


class MicrosoftAcquisitionRequest(AcquisitionBaseModel):
    model_config = AcquisitionConfigDict(extra="forbid")

    capability: AcquisitionLiteral[
        "entra_signins",
        "sentinel_signins",
        "sentinel_role_changes",
        "defender_alerts",
        "entra_role_changes",
        "defender_email_events",
        "defender_process_events",
        "defender_file_events",
        "defender_network_events",
    ]

    start: AcquisitionDateTime
    end: AcquisitionDateTime

    limit: int = AcquisitionField(
        default=50,
        ge=1,
        le=100,
        strict=True,
    )


@app.post("/alerts/agent/investigations/{thread_id}/acquire")
async def acquire_microsoft_investigation_evidence(
    thread_id: str,
    request: MicrosoftAcquisitionRequest,
    response: Response,
    investigator: ReviewerContext = Depends(require_investigator),
):
    from fastapi import HTTPException

    from persistent_state import (
        create_checkpointer,
        state_database_path,
    )

    from microsoft_acquisition_graph import (
        build_microsoft_acquisition_graph,
        run_authorized_acquisition,
    )

    from microsoft_connector_config import (
        MicrosoftConnectorConfig,
    )

    response.headers["Cache-Control"] = "no-store"

    # Reject unauthorized callers before opening
    # the acquisition checkpoint database.
    if INVESTIGATION_OWNERS.get(thread_id) != investigator.user_id:
        raise HTTPException(
            status_code=404,
            detail="Investigation unavailable",
        )

    try:
        config = MicrosoftConnectorConfig.from_environment()

    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Evidence acquisition unavailable",
        ) from None

    if config is None:
        raise HTTPException(
            status_code=503,
            detail="Evidence acquisition disabled",
        )

    if request.capability not in config.capabilities:
        raise HTTPException(
            status_code=403,
            detail="Evidence capability unavailable",
        )

    if (
        request.start.utcoffset() is None
        or request.end.utcoffset() is None
        or request.start >= request.end
        or (
            request.end - request.start
        ).total_seconds() > 86400
    ):
        raise HTTPException(
            status_code=422,
            detail="Invalid evidence acquisition window",
        )

    if not claim_acquisition(thread_id):
        raise HTTPException(
            status_code=409,
            detail="Investigation acquisition already in progress",
        )

    saver = None

    try:
        database = state_database_path().with_name(
            "microsoft_acquisitions.sqlite3"
        )

        saver = create_checkpointer(database)

        graph = build_microsoft_acquisition_graph(
            checkpointer=saver
        )

        result = await run_authorized_acquisition(
            graph,
            actor=investigator,
            thread_id=thread_id,
            capability=request.capability,
            start=request.start,
            end=request.end,
            limit=request.limit,
        )

    except PermissionError:
        raise HTTPException(
            status_code=403,
            detail="Evidence acquisition denied",
        ) from None

    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Evidence acquisition unavailable",
        ) from None

    finally:
        try:
            if saver is not None:
                saver.conn.close()
        finally:
            release_acquisition(thread_id)

    if result.get("acquisition_status") == "rejected":
        raise HTTPException(
            status_code=403,
            detail="Evidence acquisition rejected",
        )

    # Return acquisition metadata only.
    # Evidence remains in the protected checkpoint store.
    return {
        "thread_id": thread_id,
        "capability": request.capability,
        "acquisition_status": result["acquisition_status"],
        "record_count": result["acquisition_record_count"],
        "truncated": result["acquisition_truncated"],
        "requires_human_review": True,
        "action_executed": False,
    }





# --------------------------------------------------
# P5.3: Protected Adaptive Investigation API
# --------------------------------------------------

class AdaptiveInvestigationRequest(AcquisitionBaseModel):
    model_config = AcquisitionConfigDict(extra="forbid")
    reasoning_policy: AcquisitionLiteral["standard", "selective", "evidence_guided", "verification_driven"] = "standard"

    incident_family: AcquisitionLiteral[
        "identity",
        "endpoint",
        "data_exposure",
        "network",
        "privilege",
        "email",
        "combined",
        "unknown",
    ]

    start: AcquisitionDateTime
    end: AcquisitionDateTime


_AUDITABLE_THREAD = re.compile(r"[A-Za-z0-9_-]{1,128}")


def _audit_read_denied(thread_id, investigator):
    """Best-effort record of a refused read; never changes the 404 response."""
    from investigation_synthesis import audit

    if type(thread_id) is str and _AUDITABLE_THREAD.fullmatch(thread_id):
        try:
            audit("adaptive_read_denied", "denied", actor=investigator, investigation_id=thread_id)
        except Exception:
            pass


@app.get("/alerts/agent/investigations/{thread_id}/correlation")
def get_adaptive_correlation(
    thread_id: str,
    response: Response,
    investigator: ReviewerContext = Depends(require_investigator),
):
    """Return completed provisional findings to the existing case owner only."""
    from adaptive_runtime import require_authorized_owner
    from adaptive_graph import build_adaptive_graph
    from adaptive_graph_state import validate_adaptive_checkpoint
    from correlation_review import build_correlation_review
    from persistent_state import create_checkpointer, state_database_path

    headers = {"Cache-Control": "no-store, private"}
    response.headers.update(headers)

    def unavailable(status, detail):
        return HTTPException(status_code=status, detail=detail, headers=headers)

    try:
        require_authorized_owner(investigator, thread_id)
    except PermissionError:
        _audit_read_denied(thread_id, investigator)
        raise unavailable(404, "Investigation unavailable") from None
    except Exception:
        raise unavailable(503, "Investigation unavailable") from None

    if not claim_acquisition(thread_id):
        raise unavailable(409, "Investigation already in progress")

    saver = None
    try:
        database = state_database_path().with_name("adaptive_investigations.sqlite3")
        if not database.is_file():
            raise unavailable(404, "Investigation unavailable")
        saver = create_checkpointer(database)
        graph = build_adaptive_graph(checkpointer=saver)
        snapshot = graph.get_state({"configurable": {"thread_id": thread_id}})
        state = snapshot.values or {}
        if not state:
            raise unavailable(404, "Investigation unavailable")
        if snapshot.next or not state.get("stop_reason") or "correlation" not in state:
            raise unavailable(409, "Correlation findings not available")
        validate_adaptive_checkpoint(state, investigation_id=thread_id)
        from adaptive_progress_authority import check_progress

        check_progress(state, investigation_id=thread_id, advance=False)
        review = build_correlation_review(state["qualified_evidence_batches"], investigation_id=thread_id)
        if review["correlation"] != state["correlation"]:
            raise ValueError("Correlation consistency check failed")
        # Fail closed: a read that cannot be audited is not served.
        from investigation_synthesis import audit

        audit("adaptive_correlation_viewed", "success", actor=investigator, investigation_id=thread_id)
        # No raw provider records, model prompts, credentials, or checkpoint state.
        return {"thread_id": thread_id, "stop_reason": state["stop_reason"],
                "evidence_record_count": state["progress"]["record_count"], **review}
    except HTTPException:
        raise
    except Exception:
        raise unavailable(503, "Correlation findings unavailable") from None
    finally:
        try:
            if saver is not None:
                saver.conn.close()
        finally:
            release_acquisition(thread_id)


@app.post("/alerts/agent/investigations/{thread_id}/adaptive")
async def execute_adaptive_investigation(
    thread_id: str,
    request: AdaptiveInvestigationRequest,
    response: Response,
    investigator: ReviewerContext = Depends(require_investigator),
):
    from fastapi import HTTPException

    from persistent_state import (
        create_checkpointer,
        state_database_path,
    )

    from adaptive_graph import build_adaptive_graph

    from adaptive_runtime import (
        require_authorized_owner,
        normalize_window,
        start_authorized_adaptive_run,
    )

    from investigation_capabilities import IncidentFamily

    from microsoft_connector_config import (
        MicrosoftConnectorConfig,
    )

    response.headers["Cache-Control"] = "no-store"

    try:
        require_authorized_owner(
            investigator, thread_id
        )

    except PermissionError:
        raise HTTPException(
            status_code=404,
            detail="Investigation unavailable",
        ) from None

    try:
        start, end = normalize_window(
            request.start,
            request.end,
        )

    except ValueError:
        raise HTTPException(
            status_code=422,
            detail="Invalid investigation window",
        ) from None

    try:
        connector_config = (
            MicrosoftConnectorConfig.from_environment()
        )

    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Adaptive investigation unavailable",
        ) from None

    if connector_config is None:
        raise HTTPException(
            status_code=503,
            detail="Evidence acquisition disabled",
        )

    if not claim_acquisition(thread_id):
        raise HTTPException(
            status_code=409,
            detail="Investigation already in progress",
        )

    saver = None

    try:
        database = state_database_path().with_name(
            "adaptive_investigations.sqlite3"
        )

        saver = create_checkpointer(database)

        graph = build_adaptive_graph(
            checkpointer=saver
        )

        result = await start_authorized_adaptive_run(
            graph,
            actor=investigator,
            thread_id=thread_id,
            incident_family=IncidentFamily(
                request.incident_family
            ),
            start=start,
            end=end,
            **({"reasoning_policy": request.reasoning_policy} if request.reasoning_policy != "standard" else {}),
        )

        return result

    except PermissionError:
        raise HTTPException(
            status_code=403,
            detail="Adaptive investigation denied",
        ) from None

    except RuntimeError as error:

        if str(error) in {
            "Investigation already running",
            "Existing investigation cannot be restarted",
        }:
            raise HTTPException(
                status_code=409,
                detail="Investigation already exists or is running",
            ) from None

        raise HTTPException(
            status_code=503,
            detail="Adaptive investigation unavailable",
        ) from None

    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Adaptive investigation unavailable",
        ) from None

    finally:
        try:
            if saver is not None:
                saver.conn.close()
        finally:
            release_acquisition(thread_id)


@app.post("/alerts/agent/investigations/{thread_id}/adaptive/resume")
async def resume_adaptive_investigation(
    thread_id: str,
    response: Response,
    investigator: ReviewerContext = Depends(require_investigator),
):
    """Continue an interrupted run from its last checkpoint (case owner only)."""
    from adaptive_graph import build_adaptive_graph
    from adaptive_progress_authority import ProgressRollbackError
    from adaptive_runtime import require_authorized_owner, resume_authorized_adaptive_run
    from microsoft_connector_config import MicrosoftConnectorConfig
    from persistent_state import create_checkpointer, state_database_path

    response.headers["Cache-Control"] = "no-store"
    try:
        require_authorized_owner(investigator, thread_id)
    except PermissionError:
        _audit_read_denied(thread_id, investigator)
        raise HTTPException(status_code=404, detail="Investigation unavailable") from None
    try:
        if MicrosoftConnectorConfig.from_environment() is None:
            raise HTTPException(status_code=503, detail="Evidence acquisition disabled")
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=503, detail="Adaptive investigation unavailable") from None
    if not claim_acquisition(thread_id):
        raise HTTPException(status_code=409, detail="Investigation already in progress")
    saver = None
    try:
        database = state_database_path().with_name("adaptive_investigations.sqlite3")
        if not database.is_file():
            raise HTTPException(status_code=404, detail="Investigation unavailable")
        saver = create_checkpointer(database)
        return await resume_authorized_adaptive_run(
            build_adaptive_graph(checkpointer=saver), actor=investigator, thread_id=thread_id)
    except HTTPException:
        raise
    except PermissionError:
        raise HTTPException(status_code=404, detail="Investigation unavailable") from None
    except ProgressRollbackError:
        raise HTTPException(status_code=409,
                            detail="Investigation checkpoint is older than its recorded progress") from None
    except RuntimeError as error:
        if str(error) in {"Investigation already running", "Investigation is not resumable"}:
            raise HTTPException(status_code=409, detail="Investigation is not resumable") from None
        raise HTTPException(status_code=503, detail="Adaptive investigation unavailable") from None
    except Exception:
        raise HTTPException(status_code=503, detail="Adaptive investigation unavailable") from None
    finally:
        try:
            if saver is not None:
                saver.conn.close()
        finally:
            release_acquisition(thread_id)


class AdaptiveReportReviewRequest(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    decision: Literal['approve', 'reject']
    report_sha256: str = Field(pattern=r'^[a-f0-9]{64}$')


def _adaptive_report_access(thread_id, investigator, response, request=None, *, include_verification_readiness=False):
    from adaptive_runtime import require_authorized_owner
    from adaptive_graph import build_adaptive_graph
    from adaptive_checkpoint_integrity import checkpoint_integrity_update, has_freshness_seal, publish_checkpoint_review
    from adaptive_graph_state import validate_adaptive_checkpoint
    from persistent_state import create_checkpointer, state_database_path
    from investigation_synthesis import report_view, new_review, audit

    headers = {'Cache-Control': 'no-store, private'}
    response.headers.update(headers)

    def unavailable(status, detail):
        return HTTPException(status_code=status, detail=detail, headers=headers)

    try:
        require_authorized_owner(investigator, thread_id)
    except PermissionError:
        _audit_read_denied(thread_id, investigator)
        raise unavailable(404, 'Investigation unavailable') from None
    except Exception:
        raise unavailable(503, 'Investigation unavailable') from None
    if not claim_acquisition(thread_id):
        raise unavailable(409, 'Investigation already in progress')
    saver = None
    try:
        database = state_database_path().with_name('adaptive_investigations.sqlite3')
        if not database.is_file():
            raise unavailable(404, 'Investigation unavailable')
        saver = create_checkpointer(database)
        graph = build_adaptive_graph(checkpointer=saver)
        config = {'configurable': {'thread_id': thread_id, 'checkpoint_ns': ''}}
        snapshot = graph.get_state(config)
        state = snapshot.values or {}
        if not state:
            raise unavailable(404, 'Investigation unavailable')
        if snapshot.next or not state.get('stop_reason') or state.get('synthesis_report') is None:
            raise unavailable(409, 'Adaptive report not available')
        if (state.get('execution_scope') or {}).get('owner_id') != investigator.user_id:
            _audit_read_denied(thread_id, investigator)
            raise unavailable(404, 'Investigation unavailable')
        from adaptive_progress_authority import check_progress

        check_progress(state, investigation_id=thread_id, advance=False)
        view = report_view(state, investigation_id=thread_id)
        if request is None:
            if include_verification_readiness and 'temporal_review' in view['report']:
                from investigation_verification import case_verification_readiness

                view['verification_readiness'] = case_verification_readiness(state, view['report'], investigator)
            # Fail closed: a read that cannot be audited is not served.
            audit('adaptive_report_viewed', 'success', actor=investigator, investigation_id=thread_id)
            return view
        try:
            decision = new_review(state, actor=investigator, investigation_id=thread_id,
                decision=request.decision, report_sha256=request.report_sha256)
        except ValueError:
            audit('adaptive_report_review_denied', 'denied', actor=investigator, investigation_id=thread_id)
            raise unavailable(409, 'Report not reviewable or report changed') from None
        # Record an auditable intent before checkpoint mutation. The audit log
        # and checkpoint are separate local stores, not an atomic transaction.
        audit('adaptive_report_review_requested', 'pending', actor=investigator, investigation_id=thread_id)
        graph.update_state(snapshot.config, {'synthesis_review': decision,
            **checkpoint_integrity_update(state, report=state['synthesis_report'], review=decision)}, as_node='finalize')
        persisted = graph.get_state(config)
        if persisted.next or persisted.values.get('synthesis_review') != decision:
            raise RuntimeError('Report review persistence failed')
        validate_adaptive_checkpoint(persisted.values, investigation_id=thread_id,
                                     unpublished_review=has_freshness_seal(persisted.values))
        audit('adaptive_report_review_' + ('approved' if request.decision == 'approve' else 'rejected'),
              'success', actor=investigator, investigation_id=thread_id)
        publish_checkpoint_review(persisted.values)
        return report_view(persisted.values, investigation_id=thread_id)
    except HTTPException:
        raise
    except Exception:
        raise unavailable(503, 'Adaptive report unavailable') from None
    finally:
        try:
            if saver is not None:
                saver.conn.close()
        finally:
            release_acquisition(thread_id)


@app.get('/alerts/agent/investigations/{thread_id}/adaptive/report')
def get_adaptive_report(thread_id: str, response: Response,
        investigator: ReviewerContext = Depends(require_investigator),
        include_followup_advice: bool = False, include_temporal_advice: bool = False,
        include_verification_readiness: bool = False):
    options = {'include_verification_readiness': True} if include_verification_readiness else {}
    view = _adaptive_report_access(thread_id, investigator, response, **options)
    if include_followup_advice and view["analysis_status"] == "unverified":
        from investigation_followup_advice import advise_from_report

        view["followup_advice"] = advise_from_report(view, actor_id=investigator.user_id)
    if include_temporal_advice and view["analysis_status"] == "unverified" and "temporal_review" in view["report"]:
        from investigation_followup_advice import select_temporal_contrast
        from investigation_temporal_reasoning import temporal_contrast_advice
        from llm_client import privacy_audit_context

        with privacy_audit_context(thread_id=thread_id, actor_id=investigator.user_id):
            argument = temporal_contrast_advice(view["report"]["temporal_review"], select_temporal_contrast)
        view["temporal_advice"] = {**argument, "report_sha256": view["report_sha256"]}
    return view


@app.post('/alerts/agent/investigations/{thread_id}/adaptive/report/review')
def review_adaptive_report(thread_id: str, request: AdaptiveReportReviewRequest, response: Response,
        investigator: ReviewerContext = Depends(require_investigator)):
    return _adaptive_report_access(thread_id, investigator, response, request)


_MANAGED_EXPORT_HEADERS = {"Cache-Control": "no-store, private"}


def _execute_managed_export(operation):
    from managed_report_exports import ExportLimit, ExportUnavailable, ManagedReportVault

    try:
        return operation(ManagedReportVault.from_environment())
    except (ExportUnavailable, PermissionError):
        raise HTTPException(404, "Managed export unavailable", headers=_MANAGED_EXPORT_HEADERS) from None
    except ExportLimit:
        raise HTTPException(409, "Managed export limit reached", headers=_MANAGED_EXPORT_HEADERS) from None
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(503, "Managed export unavailable", headers=_MANAGED_EXPORT_HEADERS) from None


@app.post('/alerts/agent/investigations/{thread_id}/adaptive/report/exports', status_code=201)
def create_adaptive_report_export(thread_id: str, response: Response,
        investigator: ReviewerContext = Depends(require_investigator)):
    return _execute_managed_export(lambda vault: vault.export(
        investigator, thread_id, _adaptive_report_access(thread_id, investigator, response)))


@app.post('/alerts/agent/investigations/{thread_id}/adaptive/report/exports/restore')
async def restore_adaptive_report_export(thread_id: str, request: Request, response: Response,
        investigator: ReviewerContext = Depends(require_investigator)):
    from managed_report_exports import MAX_ENVELOPE_BYTES

    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > MAX_ENVELOPE_BYTES:
            raise HTTPException(413, "Managed export exceeds limit", headers=_MANAGED_EXPORT_HEADERS)
        raw.extend(chunk)
    restored = await asyncio.to_thread(_execute_managed_export, lambda vault: vault.restore(
        investigator, thread_id, _adaptive_report_access(thread_id, investigator, response), bytes(raw)))
    return Response(content=restored, media_type="application/json", headers=_MANAGED_EXPORT_HEADERS)


@app.delete('/alerts/agent/investigations/{thread_id}/adaptive/report/exports/{artifact_id}', status_code=204)
def revoke_adaptive_report_export(thread_id: str, artifact_id: str,
        investigator: ReviewerContext = Depends(require_investigator)):
    _execute_managed_export(lambda vault: vault.revoke(investigator, thread_id, artifact_id))
    return Response(status_code=204, headers=_MANAGED_EXPORT_HEADERS)
