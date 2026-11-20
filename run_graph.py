
import json

from soc_graph import soc_graph


# Synthetic SOC alert
alert = {
    "alert_id": "SOC-010",
    "source": "identity-sim",
    "severity": "high",
    "description": (
        "Multiple failed login attempts detected "
        "for a simulated user account."
    )
}

print("Starting LangGraph SOC investigation...")

result = soc_graph.invoke({
    "alert": alert
})

# Display a safe summary without printing raw AI analysis.
summary = {
    "alert_id": alert["alert_id"],
    "priority": result["priority"],
    "analysis_status": result["analysis_status"],
    "guardrail_blocked": result["guardrail_blocked"],
    "requires_human_review": result["requires_human_review"],
    "mitre_reference_check": result["mitre_reference_check"],
    "action_executed": result["action_executed"]
}

print("\nLangGraph Investigation Results:")
print(json.dumps(summary, indent=2))
