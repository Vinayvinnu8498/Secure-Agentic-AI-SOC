import pytest

from evidence_integrity import evaluate_evidence_integrity


CASE = {
    "case_id": "CASE-001",
    "events": [
        {"event_id": "EV-001", "details": "12 failed logins from 198.51.100.24"},
        {"event_id": "EV-002", "details": "13 additional failed logins from 198.51.100.24"},
        {"event_id": "EV-003", "details": "Successful login from 198.51.100.24; MFA outcome not recorded"},
        {"event_id": "EV-004", "details": "Device-77 first observed for this account"},
    ],
}


def evaluate(claim, ids):
    return evaluate_evidence_integrity(CASE, {
        "observed_facts": [{"text": CASE["events"][0]["details"], "evidence_ids": ["EV-001"]}],
        "hypotheses": [{"text": claim, "evidence_ids": ids}],
        "mitre_candidates": ["T1110"],
    })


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
