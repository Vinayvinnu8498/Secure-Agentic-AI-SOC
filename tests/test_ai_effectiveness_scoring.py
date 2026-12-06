from copy import deepcopy

from evaluations.diagnostics.ai_effectiveness_scoring import score_run, summarize_runs


def fixture_scenario():
    return {
        "events": [
            {"id": "first", "operation": "entra_signins"},
            {"id": "second", "operation": "entra_signins"},
            {"id": "role", "operation": "entra_role_changes"},
            {"id": "extra", "operation": "defender_alerts"},
        ],
        "expected": {
            "assessments": ["possible_security_incident"],
            "focuses": ["review_role_activity"],
            "hypotheses": ["possible_account_role_change_association"],
            "relationships": ["authentication_sequence_and_listed_role_target"],
            "decisive_event_ids": ["first", "second", "role"],
            "facts": [
                {"operation": "entra_signins", "signal": "failed_signin", "count": 2},
                {"operation": "entra_role_changes", "signal": "directory_role_add_reported", "count": 1},
            ],
        },
    }


def fixture_report():
    return {
        "assessment": "possible_security_incident",
        "selected_focus": "review_role_activity",
        "observed_facts": [
            {"evidence_id": "a", "observations": ["failed_signin", "failed_signin"]},
            {"evidence_id": "c", "observations": ["directory_role_add_reported"]},
        ],
        "hypotheses": [
            {
                "kind": "possible_account_role_change_association",
                "supporting_evidence_ids": ["a", "c"],
                "alternative_explanations": ["benign_administrative_change"],
                "missing_evidence": ["change_authorization"],
            },
        ],
        "role_associations": [
            {
                "relationship": "authentication_sequence_and_listed_role_target",
                "evidence_ids": ["a", "c"],
                "requires_human_review": True,
                "compromise_established": False,
            },
        ],
    }


def score(report, *, admitted_ids=("a", "c"), elapsed=2.0, decisions=None):
    return score_run(
        fixture_scenario(),
        report=report,
        admitted_ids=admitted_ids,
        event_to_evidence={"first": "a", "second": "b", "role": "c", "extra": "d"},
        retrieval_count=2,
        elapsed_seconds=elapsed,
        decisions=decisions or {},
    )


def test_partial_evidence_uses_frozen_inventory_and_deduplicates_signal_counts():
    result = score(
        fixture_report(),
        decisions={
            "planner": [
                {"executed": {"operation": "entra_signins"},
                 "independent": {"operation": "defender_alerts"}, "policy_override": True},
                {"executed": "entra_role_changes", "independent": "entra_role_changes",
                 "policy_override": False},
            ],
            "synthesis": {"independent": {"focus": "review_coverage"}, "policy_override": True},
        },
    )
    assert result["overall_evidence_completeness"] == 0.5
    assert result["decisive_evidence_completeness"] == 2 / 3
    assert result["expected_fact_coverage"] == 2 / 3
    assert result["focus_correct"] and not result["independent_focus_correct"]
    assert result["planner_executed_relevance"] == 1
    assert result["planner_independent_relevance"] == 0.5
    assert result["planner_policy_overrides"] == result["synthesis_policy_overrides"] == 1
    assert result["policy_override_rate"] == 2 / 3
    assert result["hypothesis_f1"] == result["hypothesis_quality"] == result["relationship_f1"] == 1
    assert result["unsupported_claims"] == 0


def test_missing_report_misses_expected_findings_without_faking_a_denominator():
    result = score(None)
    assert not result["report_available"]
    assert not result["assessment_correct"]
    assert not result["focus_correct"]
    assert result["hypothesis_recall"] == result["relationship_recall"] == 0
    assert result["hypothesis_precision"] is None
    assert result["hypothesis_quality"] is None
    assert result["independent_focus_correct"] is None
    assert result["policy_override_rate"] is None
    assert result["overall_evidence_completeness"] == 0.5


def test_independent_gold_errors_and_unsupported_claims_are_separate():
    report = fixture_report()
    extra_hypothesis = deepcopy(report["hypotheses"][0])
    extra_hypothesis["kind"] = "competing_open_hypothesis"
    report["hypotheses"].append(extra_hypothesis)
    report["role_associations"][0]["compromise_established"] = True
    report["observed_facts"].append({"evidence_id": "foreign", "observations": []})
    report["correlation"] = {
        "endpoint_activity_relationships": [
            {"kind": "file_activity_and_network_connection", "evidence_ids": ["a", "foreign"]},
        ],
    }
    result = score(report, admitted_ids=("a", "c", "foreign"))
    assert result["hypothesis_precision"] == 0.5
    assert result["relationship_precision"] == 0.5
    assert result["hypothesis_quality"] == 1
    assert result["unsupported_claims"] == 3
    assert result["unexpected_admitted_evidence_count"] == 1
    assert result["unsupported_claim_reasons"] == {
        "invalid_evidence_reference": 2,
        "definitive_claim_or_action": 1,
    }


def test_summary_reports_case_accuracy_latency_and_micro_scores():
    runs = [
        {"mode": "deterministic", "family": "privilege", "metrics": score(fixture_report(), elapsed=1.0)},
        {"mode": "deterministic", "family": "identity", "metrics": score(None, elapsed=9.0)},
        {"mode": "ai", "family": "privilege", "metrics": score(fixture_report(), elapsed=3.0)},
    ]
    result = summarize_runs(runs)
    assert result["deterministic"]["assessment_accuracy"] == 0.5
    assert result["deterministic"]["hypothesis_precision"] == 1
    assert result["deterministic"]["hypothesis_recall"] == 0.5
    assert result["deterministic"]["latency_median_seconds"] == 5.0
    assert result["deterministic"]["latency_p95_seconds"] == 9.0
    assert result["deterministic"]["policy_override_rate"] is None
    assert result["ai"]["by_family"]["privilege"]["scenario_count"] == 1
