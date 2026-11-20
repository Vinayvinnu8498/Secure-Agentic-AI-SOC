
from guardrails import check_mitre_references


# ---------------------------------------------
# Adversarial Test:
# Valid MITRE ID with incorrect description
# ---------------------------------------------

def test_mitre_label_spoofing_detected():

    malicious_ai_output = """
    Security Investigation:

    MITRE ATT&CK:
    T1110: Data Exfiltration

    The account may be involved in
    sensitive data theft.
    """

    result = check_mitre_references(
        malicious_ai_output
    )

    # The technique ID is legitimate.
    assert result["candidate_references"] == [
        {
            "id": "T1110",
            "name": "Brute Force",
        }
    ]

    # But the AI supplied a false description.
    # A secure validator must identify it.
    assert result["mismatched_labels"] == [
        {
            "id": "T1110",
            "claimed_name": "Data Exfiltration",
            "expected_name": "Brute Force",
        }
    ]


# ---------------------------------------------
# Control Test:
# Correct technique mapping
# ---------------------------------------------

def test_correct_mitre_mapping_accepted():

    legitimate_ai_output = """
    MITRE ATT&CK:
    T1110: Brute Force
    """

    result = check_mitre_references(
        legitimate_ai_output
    )

    assert result["candidate_references"] == [
        {
            "id": "T1110",
            "name": "Brute Force",
        }
    ]

    assert result["mismatched_labels"] == []
