import pytest
from soc_graph import guardrail_node, route_after_guardrail


@pytest.mark.parametrize("analysis, prior, expected", [
    ("Observed: change.\nNo supported MITRE mapping", {}, "review_pending"),
    ("Observed: failures.\nT1110: Brute Force", {}, "review_pending"),
    ("Observed: change.\nNo supported MITRE mapping\nT1211", {}, "quarantine"),
    ("Observed: change.\nNo supported MITRE mapping\nT1110: Data Exfiltration", {}, "quarantine"),
    ("Observed: change.", {}, "quarantine"),
    ("Observed: change.\nNo supported MITRE mapping", {"guardrail_blocked": True, "analysis_status": "quarantined"}, "quarantine"),
    ("Observed: change.\nNo supported MITRE mapping", {"guardrail_blocked": True}, "quarantine"),
    (None, {}, "quarantine"),
])
def test_standard_mitre_routing(analysis, prior, expected):
    result = guardrail_node({"ai_analysis": analysis, **prior})
    assert route_after_guardrail(result) == expected
    assert result["requires_human_review"] is True
    assert result["action_executed"] is False
    assert result["analysis_status"] == ("quarantined" if expected == "quarantine" else "unverified")
    assert result["ai_analysis"] == (None if expected == "quarantine" else analysis)
