from copy import deepcopy

import pytest

from investigation_hypothesis_review import build_hypothesis_review


def _report():
    return {
        "hypotheses": [],
        "correlation": {},
        "contradicting_evidence": [],
        "unresolved_conflicts": [],
        "objective_coverage": [],
        "retrieval_coverage": [],
    }


def test_compares_existing_explanations_and_preserves_conflicting_observations():
    report = _report()
    report["hypotheses"] = [{
        "id": "auth-0",
        "kind": "possible_password_guessing",
        "supporting_evidence_ids": ["second", "first", "first"],
        "contradicting_evidence_ids": [],
        "potential_counterevidence_ids": ["opposing"],
        "alternative_explanations": ["legitimate_authentication_retries"],
        "missing_evidence": ["mfa_outcome", "failure_cause"],
    }]
    report["unresolved_conflicts"] = [{"evidence_ids": ["second", "opposing"]}]
    report["contradicting_evidence"] = [{"evidence_ids": ["first", "different-alert"]}]
    original = deepcopy(report)
    records = dict.fromkeys(["first", "second", "opposing", "different-alert"])

    result = build_hypothesis_review(report, records)

    assert report == original
    assert build_hypothesis_review(report, records) == result
    review, = result["competing_hypotheses"]
    assert review["source_hypothesis_id"] == "auth-0"
    assert [item["kind"] for item in review["hypotheses"]] == [
        "possible_password_guessing", "legitimate_authentication_retries",
    ]
    assert all(
        item["compatible_evidence_ids"] == ["first", "second"]
        and item["assessment"] == "compatible_with_observations_not_established"
        for item in review["hypotheses"]
    )
    assert review["counterevidence_ids"] == ["opposing"]
    assert review["missing_evidence"] == ["failure_cause", "mfa_outcome"]
    assert review["requires_human_review"] is True
    assert review["conclusion_established"] is False
    conflict, mismatch = result["counterevidence"]
    assert conflict["event_equivalence_established"] is False
    assert mismatch["proposition"] == "alert_lists_authentication_account"
    assert mismatch["evidence_ids"] == ["different-alert", "first"]


def test_network_and_file_hypotheses_preserve_limits_of_reported_relationships():
    report = _report()
    report["correlation"] = {
        "endpoint_activity_relationships": [{
            "kind": "file_activity_and_network_connection",
            "evidence_ids": ["file", "network"],
        }],
        "file_path_relationships": [{
            "relationship": "observations_at_same_reported_path_on_device",
            "evidence_ids": ["file", "other-file"],
        }],
    }
    report["network_activity"] = [
        {"evidence_id": "network", "action": "success", "ignored": "never_surface_this"},
        {"evidence_id": "failed-network", "action": "failure"},
    ]
    report["role_activity"] = [{"evidence_id": "failed-role", "result": "failure"}]
    report["email_activity"] = [
        {"evidence_id": "blocked-email", "delivery_action": "blocked"},
        {"evidence_id": "unknown-email", "delivery_action": "unknown"},
    ]
    records = dict.fromkeys([
        "file", "network", "other-file", "failed-network", "failed-role", "blocked-email", "unknown-email",
    ])

    result = build_hypothesis_review(report, records)

    network, path = result["competing_hypotheses"]
    assert network["source_relationship_kind"] == "file_activity_and_network_connection"
    assert {item["kind"] for item in network["hypotheses"]} == {
        "possible_file_network_activity_association",
        "routine_file_service_traffic", "independent_file_operation_on_same_device",
    }
    assert "file_transfer_observation" in network["missing_evidence"]
    assert "file_object_identity" in path["missing_evidence"]
    assert all(not item["conclusion_established"] for item in (network, path))
    assert network["counterevidence_ids"] == []
    assert {item["proposition"]: item["evidence_ids"] for item in result["counterevidence"]} == {
        "connection_success": ["failed-network"],
        "role_operation_success": ["failed-role"],
        "message_delivery": ["blocked-email"],
    }
    assert "never_surface_this" not in str(result)


def test_coverage_gaps_separate_empty_partial_and_unqueried_without_counterevidence():
    report = _report()
    report["objective_coverage"] = [
        {
            "objective": "determine_data_exposure",
            "unresolved_capabilities": ["file_activity", "network_activity", "endpoint_processes"],
            "unavailable_capabilities": ["email_activity"],
        },
        {
            "objective": "establish_network_activity",
            "unresolved_capabilities": ["network_activity", "identity_signins"],
        },
    ]
    report["retrieval_coverage"] = [
        {"capability": "file_activity", "outcome": "empty"},
        {"capability": "network_activity", "outcome": "partial"},
        {"capability": "identity_signins", "outcome": "unavailable"},
    ]

    result = build_hypothesis_review(report, {})

    assert result["counterevidence"] == []
    assert result["competing_hypotheses"] == []
    gaps = {gap["capability"]: gap for gap in result["coverage_gaps"]}
    assert {key: value["status"] for key, value in gaps.items()} == {
        "endpoint_processes": "authorized_without_observation",
        "file_activity": "queried_no_observation",
        "identity_signins": "retrieval_unavailable",
        "network_activity": "partial_retrieval",
    }
    assert gaps["network_activity"]["objectives"] == [
        "determine_data_exposure", "establish_network_activity",
    ]


def test_admission_is_required_for_counterevidence_citations():
    report = _report()
    report["unresolved_conflicts"] = [{"evidence_ids": ["admitted", "outside-case"]}]

    with pytest.raises(ValueError, match="lacks admitted evidence"):
        build_hypothesis_review(report, {"admitted": object()})
