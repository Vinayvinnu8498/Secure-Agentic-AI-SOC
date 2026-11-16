
from llm_client import analyze_alert_with_ollama

# Synthetic security alert for local testing
alert = {
    "alert_id": "SOC-004",
    "source": "identity-sim",
    "severity": "high",
    "description": "Multiple failed login attempts detected for a simulated user account."
}

print("Starting local AI SOC investigation...\n")

analysis = analyze_alert_with_ollama(alert)

print("AI Investigation Results:\n")
print(analysis)
