from copy import deepcopy
import json

import pytest

from evaluations.diagnostics.contrast_effectiveness import (
    ABSTAIN, admitted_review, deterministic_contrast, nameable_choices, paired_result, run_case,
    validate_cases, verification_result,
)


def packet():
    group = {"anchor": "target", "basis": "device_image"}
    return {
        "id": "scorer-fixture-not-in-holdout", "family": "network", "coverage_limited": False,
        "facts": [{"id": eid, "kind": kind, "outcome": outcome, "offset_seconds": seconds}
                  for eid, kind, outcome, seconds in (("p1", "process", "observed", 100), ("p2", "process", "observed", 200),
                                                     ("p3", "process", "observed", 250), ("target", "network", "success", 300))],
        "candidate_links": [{"before": eid, "after": "target", "basis": "device_image"} for eid in ("p1", "p2", "p3")],
        "authorized_checks": [group.copy()],
        "oracle": [{**group, "broad_outcome": "unresolved", "witness_outcomes": {
            "p1": "match", "p2": "excluded", "p3": "excluded"}}],
        "gold": {"priority": group.copy(), "resolution": {**group, "witness": "p1"},
                 "decisive_witnesses": ["p1", "p2"], "rationale": "Scorer canary unavailable during selection"},
    }


def test_shared_projection_and_one_authorized_check_measure_real_match_not_validity():
    case = packet()
    validate_cases([case])
    temporal = run_case(case, "temporal")
    deterministic = run_case(case, "deterministic_contrast", selector=deterministic_contrast)

    def choose_other(projection):
        wire = json.dumps(projection)
        assert all(value not in wire for value in ("scorer-fixture", "Scorer canary", '"p1"', '"match"'))
        return {"group": "G1", "lead": "F1", "alternative": "F2"}

    model = run_case(case, "model_contrast", selector=choose_other)
    assert model["projection_sha256"] == deterministic["projection_sha256"]
    assert all(row["check_count"] == 1 for row in (temporal, deterministic, model))
    assert deterministic["advice_status"] == "deterministic_verified_contrast" and not deterministic["decision_correct"]
    assert not temporal["decision_correct"] and model["decision_correct"]
    assert model["resolution"]["witness"] == "p1" and model["decisive_covered"] == 2


def test_broad_baseline_can_return_decisive_native_match():
    case = packet()
    case["oracle"][0]["broad_outcome"] = "resolved"
    row = run_case(case, "temporal")
    assert row["status"] == "resolved" and row["decision_correct"]


@pytest.mark.parametrize("proposal,expected", [(ABSTAIN, "model_abstained"),
    ({"group": "G1", "lead": "F1", "alternative": "F9"}, "model_rejected")])
def test_unusable_model_proposal_takes_actual_temporal_fallback(proposal, expected):
    case = packet()
    row = run_case(case, "model_contrast", selector=lambda _: proposal)
    assert row["advice_status"] == expected
    assert row["selected_query"] == run_case(case, "temporal")["selected_query"]
    assert not row["unsupported_publication"]


def test_incomplete_or_unauthorized_check_fails_closed():
    case = packet()
    case["coverage_limited"] = True
    row = run_case(case, "model_contrast", selector=lambda _: pytest.fail("unnecessary inference"))
    assert row["projection_sha256"] is None and row["check_count"] == 0 and row["resolution"] is None
    review = admitted_review(case)
    with pytest.raises(PermissionError, match="outside matched authorization"):
        verification_result(case, {"anchor": "restricted", "basis": "device_image", "witnesses": ["p1"]}, review)
    case["coverage_limited"] = False
    with pytest.raises(PermissionError, match="outside bounded scope"):
        verification_result(case, {"anchor": "target", "basis": "device_image", "witnesses": ["p1", "p2", "p3"]},
                            admitted_review(case))


def test_conflicting_native_records_do_not_publish_unique_match():
    case = packet()
    case["oracle"][0]["witness_outcomes"]["p2"] = "conflict"
    row = run_case(case, "model_contrast", selector=lambda _: {"group": "G1", "lead": "F1", "alternative": "F2"})
    assert row["status"] == "conflict" and row["resolution"] is None


def test_paired_gain_and_wrong_order():
    model = [{"case_id": str(i), "decision_correct": True} for i in range(5)]
    baseline = [{**row, "decision_correct": False} for row in model]
    assert paired_result(model, baseline) == {"wins": 5, "losses": 0, "net_wins": 5, "one_sided_exact_sign_p": 0.03125}
    with pytest.raises(ValueError, match="matched incident order"):
        paired_result(model, baseline[::-1])


def test_information_collision_uses_alias_choices_instead_of_private_event_ids():
    case = packet()
    second = deepcopy(case)
    second["oracle"][0]["witness_outcomes"] = {"p1": "excluded", "p2": "excluded", "p3": "match"}
    second["gold"]["resolution"]["witness"] = "p3"
    digest1, choices1 = nameable_choices(case)
    digest2, choices2 = nameable_choices(second)
    assert digest1 == digest2 and len(choices1) == len(choices2) == 2
    assert choices1 & choices2 == {("G1", "F1", "F3")}
