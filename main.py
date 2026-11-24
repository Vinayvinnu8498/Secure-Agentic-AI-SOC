
import asyncio
from pathlib import Path
from threading import Lock
from typing import Literal
from urllib.error import URLError
from uuid import UUID, uuid4

from fastapi import Depends, FastAPI, HTTPException, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field

from auth import get_authenticated_reviewer
from authz import require_investigator
from audit_log import write_audit_event
from llm_client import analyze_alert_with_ollama
from llm_client import answer_approved_report_with_ollama
from review_service import (
    AUTHORIZED_REVIEWER_ROLES,
    ReviewerContext,
    resume_review,
)
from soc_graph import soc_graph, MAX_PLANNER_CATEGORIES
from tool_gateway import SIMULATED_ALERTS, APPROVED_LAB_ALERTS, EVIDENCE_CATEGORY_EVENT_TYPES
from triage import triage_alert
from persistent_state import PersistentInvestigationOwners


# --------------------------------------------------
# FastAPI Application and Local State
# --------------------------------------------------

app = FastAPI(
    title="Secure Agentic AI SOC Platform",
    description="AI Security Engineering and SOC Automation Lab",
    version="0.1.0",
)

DASHBOARD_FILE = Path(__file__).resolve().parent / "dashboard.html"

INVESTIGATION_OWNERS = PersistentInvestigationOwners()
INVESTIGATION_OWNER_LOCK = Lock()


# --------------------------------------------------
# API Schemas
# --------------------------------------------------

class SecurityAlert(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert_id: str = Field(min_length=3, max_length=50)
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
    return FileResponse(
        DASHBOARD_FILE,
        media_type="text/html",
    )


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "Secure Agentic AI SOC Platform",
        "version": "0.1.0",
    }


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
        }
        code = planner_reason_codes.get(planner_decision.get("reason"))
        if code:
            reasons.append(code)

    if not reasons:
        reasons.append("GUARDRAIL_REJECTED")

    return {
        "reason_codes": list(dict.fromkeys(reasons)),
        "evidence_issue_counts": counts,
    }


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

    write_audit_event(
        event_type="investigation_started",
        outcome="pending",
        alert_id=alert.alert_id,
        thread_id=thread_id,
    )

    graph_input = {
        "alert": alert.model_dump(),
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

    if mcp_preflight:
        # This synchronous FastAPI endpoint runs in a worker thread.
        # An MCP node is async and requires LangGraph.ainvoke().
        asyncio.run(soc_graph.ainvoke(graph_input, **invoke_args))
    else:
        # Preserve the established synchronous SOC-001 and legacy routes.
        soc_graph.invoke(graph_input, **invoke_args)

    with INVESTIGATION_OWNER_LOCK:
        INVESTIGATION_OWNERS[thread_id] = investigator.user_id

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
        answer = answer_approved_report_with_ollama(
            approved_report=approved_data["ai_analysis"],
            question=question,
        )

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

    return {
        "thread_id": thread_id,
        "alert_id": state["alert"]["alert_id"],
        "analysis_status": "unverified",
        "ai_analysis": analysis,
        "allowed_decisions": ["approve", "reject"],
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
                thread_id=thread_id,
                actor_id=reviewer.user_id,
            )
        raise

    # Only authorized case owners reach this step.

    try:
        result = resume_review(
            thread_id=thread_id,
            decision=request.decision,
            reviewer=reviewer,
        )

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
