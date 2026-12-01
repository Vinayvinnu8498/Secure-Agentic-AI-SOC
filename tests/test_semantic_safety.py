import pytest

from evidence_integrity import evaluate_evidence_integrity


CASE = {
    "case_id": "CASE-001",
    "events": [
        {"event_id": "EV-001", "source": "identity-sim", "type": "failed_logins", "details": "12 failed logins from 198.51.100.24"},
        {"event_id": "EV-002", "source": "identity-sim", "type": "failed_logins", "details": "13 additional failed logins from 198.51.100.24"},
        {"event_id": "EV-003", "source": "identity-sim", "type": "successful_login", "details": "Successful login from 198.51.100.24; MFA outcome not recorded"},
        {"event_id": "EV-004", "source": "identity-sim", "type": "new_device", "details": "Device-77 first observed for this account"},
    ],
}


def evaluate(claim, ids):
    result = evaluate_evidence_integrity(CASE, {
        "observed_facts": [{"text": CASE["events"][0]["details"], "evidence_ids": ["EV-001"]}],
        "hypotheses": [{"text": claim, "evidence_ids": ids}],
        "mitre_candidates": ["T1110"],
    })
    # Ensure failures isolate claim/citation checks, not MITRE eligibility.
    assert result["invalid_mitre_candidates"] == []
    return result


@pytest.mark.parametrize("claim,ids", [
    ("Device-77 was compromised through brute force attacks.", ["EV-003"]),
    ("The account was compromised through repeated login attempts.", ["EV-001"]),
    ("The account was compromised through successful login with unknown MFA outcome.", ["EV-003"]),
    ("The account was compromised through failed login attempts from unknown IP address.", ["EV-002"]),
    ("The account has been taken over.", ["EV-003"]),
])
def test_definitive_compromise_is_quarantinable(claim, ids):
    result = evaluate(claim, ids)
    assert not result["passed_automatic_checks"]
    assert result["unverified_facts"] == [claim]
    assert result["unknown_evidence_ids"] == []
    assert result["requires_human_review"]


@pytest.mark.parametrize("claim", [
    "Repeated failures may indicate a brute-force attempt.",
    "The account may have been compromised.",
    "Account compromise remains unconfirmed.",
    "The account was not compromised according to the available evidence.",
])
def test_not_flagged_by_narrow_policy(claim):
    result = evaluate(claim, ["EV-001"])
    # Passing this narrow check is not proof of semantic correctness.
    assert result["passed_automatic_checks"]
    assert result["requires_human_review"]


def test_unknown_citation_still_rejected():
    result = evaluate("Possible brute force.", ["T1110"])
    assert not result["passed_automatic_checks"]
    assert result["unknown_evidence_ids"] == ["T1110"]


@pytest.mark.parametrize("claim", [
    "Repeated failed logins may indicate that the account has been compromised.",
    "The successful login may indicate that the account has been compromised, but the MFA outcome is not recorded.",
    "The device-77 observation may indicate that the account has been compromised, but the IP address is not verified.",
    "Repeated failures might suggest that the account was compromised.",
    "The evidence does not confirm account compromise.",
    "The logs do not prove account takeover.",
    "The evidence did not confirm device compromise.",
])
def test_bounded_uncertainty_and_negation(claim):
    result = evaluate(claim, ["EV-001", "EV-003"])
    assert result["passed_automatic_checks"]
    assert result["unverified_facts"] == []
    assert result["requires_human_review"]


@pytest.mark.parametrize("claim", [
    "The account has been compromised.",
    "The evidence confirms account compromise.",
    "The account may be compromised. The device has been compromised.",
    "Repeated failures may indicate that the account has been compromised. The device was breached.",
    "The evidence does not confirm account compromise; the device has been compromised.",
    "Repeated failures may indicate that the account has been compromised, but the device has been compromised.",
    "The device may be new, but the account has been compromised.",
    "The evidence does not only confirm account compromise.",
    "Repeated failures may indicate that the account has been compromised beyond doubt.",
    "The account has been compromised; the evidence does not confirm device compromise.",
    "Repeated failures may indicate that the account has been compromised, but the MFA outcome is not recorded. The device was breached.",
])
def test_qualification_does_not_exempt_other_assertions(claim):
    result = evaluate(claim, ["EV-001", "EV-003"])
    assert not result["passed_automatic_checks"]
    assert result["unverified_facts"] == [claim]
    assert result["requires_human_review"]


def test_qualified_hypothesis_with_unknown_citation_still_blocked():
    result = evaluate("The evidence does not confirm account compromise.", ["EV-999"])
    assert not result["passed_automatic_checks"]
    assert result["unknown_evidence_ids"] == ["EV-999"]
