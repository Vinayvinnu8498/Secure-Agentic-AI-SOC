"""Verification plan 1.1: cross-source clock tolerance in the hypothesis ledger."""

from copy import deepcopy
from unittest.mock import patch

import pytest

from adaptive_graph_state import validate_adaptive_checkpoint
from evaluations.diagnostics.verification_investigation_lab import evidence_index
import investigation_discrimination as discrimination
from test_verification_driven_investigation import execute


ACCOUNT = "vlab-clock@example.test"


def identity_case(case_id, alert_minute, signin_minute=120.0):
    return {"id": case_id, "family": "identity", "native_process_links": False,
            "authorized_capabilities": ["identity_signins", "endpoint_alerts"],
            "events": [{"id": "s1", "kind": "signin", "minute": signin_minute, "account": ACCOUNT},
                       {"id": "a1", "kind": "alert", "minute": alert_minute, "account": ACCOUNT}]}


def _ledger(state):
    return state["synthesis_report"]["verification_investigation"]


def test_alert_stamped_before_its_signin_within_tolerance_is_kept_as_open_question(tmp_path):
    case = identity_case("clock-before", alert_minute=119.5)        # alert 30 s *before* the sign-in
    state = execute(case, "verification_driven", tmp_path)["state"]
    ids = evidence_index(case, state)
    vi = _ledger(state)
    assert vi["plan_version"] == "1.1"
    question = next(q for q in vi["hypothesis_ledger"] if q["origin"] == "clock_tolerance")
    assert question["question_id"] == f"clock_tolerance:account_auth_alert:{ids['a1']}"
    assert question["resolution"] == "order_not_established_within_clock_tolerance" and question["decisive"]
    assert {h["evidence_id"]: h["status"] for h in question["hypotheses"]} == {
        ids["s1"]: "order_not_established", None: "viable"}
    assert question["causation_established"] is False
    # Strict ordering alone formed no comparison for this pair.
    assert not any(q["question_id"] == f"account_auth_alert:{ids['a1']}" for q in vi["hypothesis_ledger"])
    assert state["stop_reason"] in {"discrimination_exhausted", "capabilities_exhausted"}
    assert "cross_source_clock_tolerance_prevents_ordering" in vi["preserved_uncertainty"]


def test_alert_shortly_after_signin_keeps_link_but_marks_order_uncertain(tmp_path):
    case = identity_case("clock-after", alert_minute=121.0)         # 60 s after: inside tolerance
    state = execute(case, "verification_driven", tmp_path)["state"]
    ids = evidence_index(case, state)
    vi = _ledger(state)
    group = next(q for q in vi["hypothesis_ledger"] if q["question_id"] == f"account_auth_alert:{ids['a1']}")
    assert group["clock_tolerance_evidence_ids"] == [ids["s1"]]
    assert "cross_source_order_within_clock_tolerance" in vi["preserved_uncertainty"]
    assert not any(q["origin"] == "clock_tolerance" for q in vi["hypothesis_ledger"])


def test_well_separated_events_carry_no_clock_uncertainty(tmp_path):
    case = identity_case("clock-far", alert_minute=130.0)           # 10 minutes after
    state = execute(case, "verification_driven", tmp_path)["state"]
    vi = _ledger(state)
    assert all(q.get("clock_tolerance_evidence_ids") == [] for q in vi["hypothesis_ledger"]
               if q["origin"] == "admitted_comparison")
    assert "cross_source_order_within_clock_tolerance" not in vi["preserved_uncertainty"]
    assert not any(q["origin"] == "clock_tolerance" for q in vi["hypothesis_ledger"])


def test_same_source_events_share_a_clock_and_are_not_flagged(tmp_path):
    case = {"id": "clock-same-source", "family": "endpoint", "native_process_links": True,
            "authorized_capabilities": ["endpoint_processes", "network_activity"],
            "events": [{"id": "p1", "kind": "process", "minute": 125.0, "instance": "k1"},
                       {"id": "n1", "kind": "network", "minute": 125.25, "instance": "k1",
                        "account": ACCOUNT}]}
    vi = _ledger(execute(case, "verification_driven", tmp_path)["state"])
    assert not any(q["origin"] == "clock_tolerance" or q.get("clock_tolerance_evidence_ids")
                   for q in vi["hypothesis_ledger"])


def test_runs_started_on_plan_1_0_still_validate_unchanged(tmp_path):
    case = identity_case("clock-legacy", alert_minute=119.5)
    with patch.object(discrimination, "PLAN_VERSION", "1.0"):
        run = execute(case, "verification_driven", tmp_path)
    state = run["state"]
    assert {entry["version"] for entry in state["verification_plan"]} == {"1.0"}
    validate_adaptive_checkpoint(deepcopy(state), investigation_id=run["thread_id"])   # current code
    vi = _ledger(state)
    assert vi["plan_version"] == "1.0"
    assert not any("clock_tolerance_evidence_ids" in q or q["origin"] == "clock_tolerance"
                   for q in vi["hypothesis_ledger"])


def test_mixed_or_unknown_plan_versions_are_rejected(tmp_path):
    case = identity_case("clock-mixed", alert_minute=121.0)
    run = execute(case, "verification_driven", tmp_path)
    for mutation in (lambda s: s["verification_plan"][0].update(version="1.0"),
                     lambda s: [e.update(version="9.9") for e in s["verification_plan"]],
                     lambda s: [q.update(clock_tolerance_evidence_ids=["E-forged"])
                                for q in _ledger(s)["hypothesis_ledger"]]):
        forged = deepcopy(run["state"])
        mutation(forged)
        with pytest.raises((ValueError, PermissionError)):
            validate_adaptive_checkpoint(forged, investigation_id=run["thread_id"])
