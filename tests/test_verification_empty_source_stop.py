"""Verification plan 1.2: an empty source does not end an investigation (found 2026-12-11).

Before 1.2, an unknown-family run read one source, got 0 records and stopped as
sufficient_evidence without reading the authorized process and network sources.
"""

from unittest.mock import patch

from adaptive_graph_state import validate_adaptive_checkpoint
import investigation_discrimination as discrimination
from test_verification_driven_investigation import execute

ALL = ["identity_signins", "endpoint_alerts", "endpoint_processes", "network_activity", "file_activity"]


def unknown_case(case_id, events):
    return {"id": case_id, "family": "unknown", "native_process_links": True,
            "authorized_capabilities": list(ALL), "events": events}


ENDPOINT_ONLY = [  # holdout hold-07 shape: no sign-in, no alert, endpoint activity present
    {"id": "p1", "kind": "process", "minute": 156, "instance": "k1"},
    {"id": "n1", "kind": "network", "minute": 160, "instance": "k1"},
]


def _verification(state):
    return state["synthesis_report"]["verification_investigation"]


def test_empty_first_source_does_not_stop_the_investigation(tmp_path):
    run = execute(unknown_case("empty-first", ENDPOINT_ONLY), "verification_driven", tmp_path)
    state = run["state"]
    assert run["requests"] == ["entra_signins", "defender_alerts", "defender_process_events",
                               "defender_network_events"]
    assert state["synthesis_report"]["evidence_record_count"] == 2
    # The network event is now examined, and the provider link to its process is used.
    assert [q["resolution"] for q in _verification(state)["hypothesis_ledger"]] == ["discriminated_by_provider_report"]
    assert state["stop_reason"] == "budget_exhausted"
    assert _verification(state)["plan_version"] == "1.2"


def test_nothing_found_anywhere_is_never_labelled_sufficient(tmp_path):
    # Under 1.2 a run with zero records reaches a mandatory limit first (every relevant source
    # tried); no_evidence_found is the planner's guard if it ever stops on its own.
    run = execute(unknown_case("nothing", []), "verification_driven", tmp_path)
    state = run["state"]
    assert state["synthesis_report"]["evidence_record_count"] == 0
    assert len(run["requests"]) >= 4  # it kept looking instead of stopping after one empty source
    assert state["stop_reason"] in {"no_evidence_found", "capabilities_exhausted", "budget_exhausted"}
    assert state["stop_reason"] != "sufficient_evidence"
    explanation = _verification(state)["stop_explanation"]
    if state["stop_reason"] == "no_evidence_found":
        assert explanation["basis"] == "every_relevant_authorized_source_returned_no_records"
        assert explanation["planner_initiated"] is True


def test_policy_never_reports_sufficient_evidence_with_zero_records(tmp_path):
    # Identity family with only identity sources authorized. The mandatory
    # "all sources tried" limit ends this run; the label must still not be "sufficient".
    case = {"id": "identity-empty", "family": "identity", "native_process_links": False,
            "authorized_capabilities": ["identity_signins"], "events": []}
    state = execute(case, "verification_driven", tmp_path)["state"]
    assert state["synthesis_report"]["evidence_record_count"] == 0
    assert state["stop_reason"] == "capabilities_exhausted"


def test_runs_started_under_plan_1_1_keep_their_old_behaviour_and_still_validate(tmp_path):
    with patch.object(discrimination, "PLAN_VERSION", "1.1"):
        run = execute(unknown_case("old-version", ENDPOINT_ONLY), "verification_driven", tmp_path)
    state = run["state"]
    assert _verification(state)["plan_version"] == "1.1"
    assert run["requests"] == ["entra_signins"] and state["stop_reason"] == "sufficient_evidence"
    # The stored 1.1 snapshots recompute exactly under the current code.
    validate_adaptive_checkpoint(state, investigation_id=run["thread_id"])


def test_no_evidence_found_is_a_recognised_policy_stop():
    assert "no_evidence_found" in discrimination.POLICY_STOPS
    assert "1.2" in discrimination.SUPPORTED_PLAN_VERSIONS and discrimination.PLAN_VERSION == "1.2"


def test_planner_guard_labels_a_zero_record_stop_no_evidence_found(tmp_path):
    # Run the guard itself: the planner is asked to decide with no source left to try
    # after only empty retrievals. Plan 1.2 says no_evidence_found; plan 1.1 said sufficient_evidence.
    state = execute(unknown_case("guard", []), "verification_driven", tmp_path)["state"]
    for count in (1, 2, 3):
        prefix = {**state, "observations": state["observations"][:count]}
        assert discrimination.plan_step(prefix, [], native_enabled=True, version="1.2")["stop_reason"] == \
            "no_evidence_found"
        assert discrimination.plan_step(prefix, [], native_enabled=True, version="1.1")["stop_reason"] == \
            "sufficient_evidence"
