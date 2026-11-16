
# Initial SOC alert prioritization rules

PRIORITY_MAP = {
    "critical": "P1",
    "high": "P2",
    "medium": "P3",
    "low": "P4"
}


def triage_alert(severity: str) -> dict:
    if severity not in PRIORITY_MAP:
        raise ValueError("Unsupported alert severity")

    return {
        "priority": PRIORITY_MAP[severity],
        "requires_human_review": severity in ["high", "critical"],
        "action_executed": False
    }
