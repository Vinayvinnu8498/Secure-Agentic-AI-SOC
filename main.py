
from typing import Literal

from fastapi import FastAPI
from pydantic import BaseModel, ConfigDict, Field


app = FastAPI(
    title="Secure Agentic AI SOC Platform",
    description="AI Security Engineering and SOC Automation Lab",
    version="0.1.0"
)


class SecurityAlert(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert_id: str = Field(min_length=3, max_length=50)
    source: Literal["sentinel-sim", "identity-sim", "endpoint-sim"]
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
