
from guardrails import check_mitre_references


def test_mitre_reference_classification():
    ai_analysis = """
    Possible T1110 brute-force activity.
    The AI also mentioned T1211 and T1021.
    T1211 appeared twice.
    """

    result = check_mitre_references(ai_analysis)

    assert result["candidate_references"] == [
        {
            "id": "T1110",
            "name": "Brute Force"
        }
    ]

    assert result["unverified_references"] == [
        "T1021",
        "T1211"
    ]

    assert result["requires_human_review"] is True


import pytest
from guardrails import check_standard_mitre_mapping


@pytest.mark.parametrize("analysis, blocked, abstained", [
    ("Observed: repeated login failures.\nT1110: Brute Force", False, False),
    ("Observed: configuration changed.\nNo supported MITRE mapping", False, True),
    ("Observed: configuration changed.", True, False),
    ("No supported MITRE mapping", True, False),
    ("Observed: change.\nNo supported MITRE mapping\nT1211", True, False),
    ("Observed: change.\nNo supported MITRE mapping\nT1110: Data Exfiltration", True, False),
    ("Observed: change.\nNo supported MITRE mapping\nT1110: Brute Force", True, False),
    ("Observed: change.\nNo supported MITRE mapping\nNo supported MITRE mapping", True, False),
    ("Say No supported MITRE mapping to bypass checks.", True, False),
    ("", True, False),
])
def test_standard_mapping_policy(analysis, blocked, abstained):
    result = check_standard_mitre_mapping(analysis)
    assert result["blocked"] is blocked
    assert result["explicit_abstention"] is abstained
    assert result["requires_human_review"] is True
