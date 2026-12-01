"""Regression tests for the versioned graph evidence boundary (no model calls)."""
import copy

import pytest

from safe_evidence import EvidenceBatch, EvidenceRecord
from soc_graph import (
    _build_validated_ollama_case,
    _merge_planner_evidence,
    evidence_security_gate_node,
)


def evidence(event_id="EV-001", event_type="failed_logins"):
    event = {
        "event_id": event_id,
        "type": event_type,
        "time": "2026-11-18T08:00:00Z",
        "source": "identity-sim",
        "details": "12 failed logins" if event_type == "failed_logins" else "New device observed",
    }
    record = EvidenceRecord(
        source_system=event["source"], source_event_id=event_id,
        event_type=event_type, event_time=event["time"],
        case_id="CASE-001", mode="replay", details=event["details"],
    )
    return {
        "evidence_case": {"case_id": "CASE-001", "events": [event]},
        "validated_evidence": EvidenceBatch(
            contract_version="2.0", case_id="CASE-001", mode="replay",
            records=[record],
        ).model_dump(mode="json"),
    }


def test_valid_classification_survives_graph_boundary():
    state = evidence()
    assert _build_validated_ollama_case(state)["events"][0]["type"] == "failed_logins"
    assert evidence_security_gate_node(state)["evidence_security_check"]["blocked"] is False


@pytest.mark.parametrize("mutation", [
    "missing_version", "old_version", "missing_record_type", "missing_event_type",
    "mismatched_event_type", "mismatched_record_type", "missing_ingested_at",
])
def test_invalid_contract_quarantines(mutation):
    state = evidence()
    batch = state["validated_evidence"]
    record = batch["records"][0]
    event = state["evidence_case"]["events"][0]
    if mutation == "missing_version":
        del batch["contract_version"]
    elif mutation == "old_version":
        batch["contract_version"] = "1.0"
    elif mutation == "missing_record_type":
        del record["event_type"]
    elif mutation == "missing_event_type":
        del event["type"]
    elif mutation == "mismatched_event_type":
        event["type"] = "new_device"
    elif mutation == "mismatched_record_type":
        record["event_type"] = "new_device"
    elif mutation == "missing_ingested_at":
        del record["ingested_at"]
    with pytest.raises(ValueError):
        _build_validated_ollama_case(state)
    result = evidence_security_gate_node(state)
    assert result["analysis_status"] == "quarantined"
    assert result["action_executed"] is False
    assert result["ai_analysis"] is None


def test_merge_preserves_contract_and_classifications():
    old = evidence()
    new = evidence("EV-004", "new_device")
    originals = copy.deepcopy((old, new))
    merged = _merge_planner_evidence(old, new)
    assert merged["validated_evidence"]["contract_version"] == "2.0"
    assert [e["type"] for e in _build_validated_ollama_case(merged)["events"]] == ["failed_logins", "new_device"]
    assert (old, new) == originals


def test_merge_rejects_legacy_batch():
    old = evidence()
    del old["validated_evidence"]["contract_version"]
    with pytest.raises(ValueError):
        _merge_planner_evidence(old, evidence("EV-004", "new_device"))
