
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
