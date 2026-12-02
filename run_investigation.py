
from llm_client import analyze_standard_alert

# Synthetic security alert for local testing
alert = {
    "alert_id": "SOC-004",
    "source": "identity-sim",
    "severity": "high",
    "description": "Multiple failed login attempts detected for a simulated user account."
}

print("Starting local standard SOC triage...\n")

analysis = analyze_standard_alert(alert)

print("Policy-based Triage Results:\n")
print(analysis)
