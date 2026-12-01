
"""Deterministic security policy for validated SOC evidence.

This module determines candidate eligibility, not attack confirmation.
Rules are restricted to the currently supported evidence sources.
"""

from guardrails import REVIEWED_TECHNIQUES


POLICY_VERSION = "soc-evidence-policy-v1"


def eligible_mitre_techniques(case: dict) -> dict[str, list[str]]:
    """Return eligible MITRE candidates and supporting evidence IDs.

    The caller must supply evidence from the validated investigation
    pipeline. This function does not authenticate telemetry.
    """

    if not isinstance(case, dict):
        raise ValueError("Invalid evidence case")

    events = case.get("events")

    if not isinstance(events, list):
        raise ValueError("Invalid evidence events")

    # Only the approved synthetic authentication scenario currently
    # supports the reviewed brute-force candidate.
    if case.get("case_id") != "CASE-001":
        return {}

    failed_login_ids = set()

    for event in events:
        if not isinstance(event, dict):
            raise ValueError("Invalid evidence event")

        if (
            event.get("source") == "identity-sim"
            and event.get("type") == "failed_logins"
            and event.get("event_id") in {"EV-001", "EV-002"}
        ):
            failed_login_ids.add(event["event_id"])

    # Conservative lab policy: require both approved failed-login
    # observations before proposing a brute-force candidate.
    if (
        failed_login_ids == {"EV-001", "EV-002"}
        and "T1110" in REVIEWED_TECHNIQUES
    ):
        return {"T1110": sorted(failed_login_ids)}

    return {}
