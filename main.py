
from typing import Literal

from fastapi import FastAPI
from pydantic import BaseModel, ConfigDict, Field
from triage import triage_alert
from llm_client import analyze_alert_with_ollama
from guardrails import check_mitre_references


app = FastAPI(
    title="Secure Agentic AI SOC Platform",
    description="AI Security Engineering and SOC Automation Lab",
    version="0.1.0"
)


class SecurityAlert(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert_id: str = Field(min_length=3, max_length=50)
    source: Literal[
        "sentinel-sim",
        "identity-sim",
        "endpoint-sim"
    ]
    severity: Literal["low", "medium", "high", "critical"]
    description: str = Field(min_length=10, max_length=500)


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "Secure Agentic AI SOC Platform",
        "version": "0.1.0"
    }


@app.post("/alerts/validate")
def validate_alert(alert: SecurityAlert):
    return {
        "alert_id": alert.alert_id,
        "status": "validated",
        "severity": alert.severity,
        "action_executed": False
    }


@app.post("/alerts/triage")
def process_alert_triage(alert: SecurityAlert):
    result = triage_alert(alert.severity)

    return {
        "alert_id": alert.alert_id,
        "severity": alert.severity,
        "priority": result["priority"],
        "requires_human_review": result["requires_human_review"],
        "action_executed": result["action_executed"]
    }


@app.post("/alerts/investigate")
def investigate_alert(alert: SecurityAlert):
    triage_result = triage_alert(alert.severity)

    ai_analysis = analyze_alert_with_ollama(
        alert.model_dump()
    )

    guardrail_result = check_mitre_references(ai_analysis)

    # Step 74: Quarantine AI output when unreviewed
    # ATT&CK IDs exist or no reviewed IDs were found.
    quarantine_output = (
        bool(guardrail_result["unverified_references"])
        or not bool(guardrail_result["candidate_references"])
    )

    return {
        "alert_id": alert.alert_id,
        "severity": alert.severity,
        "priority": triage_result["priority"],
        "analysis_status": (
            "quarantined" if quarantine_output else "unverified"
        ),
        "requires_human_review": True,
        "guardrail_blocked": quarantine_output,
        "ai_analysis": (
            None if quarantine_output else ai_analysis
        ),
        "mitre_reference_check": guardrail_result,
        "action_executed": False
    }
