import json
from copy import deepcopy
import pytest
from investigation_evidence_reasoning import advise, reason_review
from investigation_reasoning_candidate import build_candidate, model_projection, verify_shadow_proposal
from investigation_adviser_boundary import validate_verified_projection


def packet():
    review = reason_review("network", [{"id": "private-fixture", "signal": "process_network_link"}],
                           ["process_instance", "remote_session"])
    capture = []
    advise(review, lambda projection: capture.append(projection))
    return capture[0]


def test_valid_legacy_projection():
    validate_verified_projection(packet())


@pytest.mark.parametrize("field", ["raw", "description", "reason", "signal", "duplicate", "family"])
def test_closed_projection_rejects_invalid_input(field):
    value = deepcopy(packet())
    if field == "raw": value["raw"] = "private data"
    elif field == "description": value["candidates"][0]["description"] = "private data"
    elif field == "reason": value["candidates"][0]["reason"] = "file_network_link"
    elif field == "signal": value["observations"][0]["signal"] = "private data"
    elif field == "duplicate": value["candidates"].append(value["candidates"][0])
    else: value["family"] = "identity"
    with pytest.raises(ValueError, match="Invalid closed adviser projection"):
        validate_verified_projection(value)


def test_runtime_selector_rejects_before_model_or_privacy_import():
    from investigation_followup_advice import select_verified_question
    value = packet()
    value["candidates"][0]["description"] = "unexpected private text"
    with pytest.raises(ValueError, match="Invalid closed adviser projection"):
        select_verified_question(value)


def test_shadow_context_and_candidate_inventory_do_not_change_execution():
    observations = [{"id": "private-file", "signal": "file_activity"},
                    {"id": "private-process", "signal": "process_network_link"}]
    available = ["process_instance", "remote_session", "object_equivalence"]
    candidate = build_candidate("network", observations, available)
    baseline = reason_review("network", observations, available)
    assert candidate["baseline"] == baseline
    assert candidate["selected_question"] == baseline["policy_question"]
    assert candidate["action_executed"] is False
    assert {item["scope"] for item in candidate["admitted_context"]} == {"family", "context_only"}
    projection = json.dumps(model_projection(candidate))
    assert "private-file" not in projection and "private-process" not in projection
    assert verify_shadow_proposal(candidate, {"question": "object_equivalence", "reason": "file_activity"})
    assert not verify_shadow_proposal(candidate, {"question": "object_equivalence", "reason": "process_network_link"})
    assert not verify_shadow_proposal(candidate, {"question": "file_operation", "reason": "file_activity"})


def test_context_does_not_turn_unrelated_activity_into_association():
    candidate = build_candidate("email", [{"id": "E1", "signal": "successful_signin"}],
                                ["verified_account_owner"])
    assert candidate["baseline"]["assessment"] == "insufficient_evidence"
    assert candidate["selected_question"] is None
    assert candidate["admitted_context"][0]["scope"] == "context_only"
