"""Test actual replay producer, provenance validation, merge and checkpoint."""
import copy
from uuid import uuid4
import pytest
import tool_gateway as gateway
from review_service import ReviewerContext
from evidence_projection import validate_projection
from safe_evidence import QualifiedEvidenceBatch


@pytest.fixture
def retrieved(monkeypatch):
    monkeypatch.setattr(gateway, "write_audit_event", lambda **kwargs: None)
    actor = ReviewerContext("analyst-p51-test", "security_analyst")
    return [gateway.get_authorized_evidence_category("SOC-001", actor, category=c)
            for c in ("authentication", "device")]


def test_category_projection(retrieved):
    auth, device = retrieved
    for envelope, count in ((auth, 3), (device, 1)):
        batch = validate_projection(envelope["validated_evidence"], envelope["qualified_evidence"])
        assert len(batch.records) == count
        assert len({r.evidence_id for r in batch.records}) == count


@pytest.mark.parametrize("field,value", [("source_namespace", "lab.fake"), ("snapshot_sha256", "0"*64), ("adapter_id", "fake.adapter")])
def test_reject_forged_provenance(retrieved, field, value):
    envelope = copy.deepcopy(retrieved[0])
    envelope["qualified_evidence"]["records"][0]["provenance"][field] = value
    with pytest.raises(ValueError):
        validate_projection(envelope["validated_evidence"], envelope["qualified_evidence"])


def test_merge_and_admission(retrieved):
    from soc_graph import _merge_planner_evidence, _admit_retrieved_state
    auth, device = retrieved
    for envelope in retrieved:
        admitted = _admit_retrieved_state(envelope, evidence=True)
        assert admitted == envelope
    collected = _merge_planner_evidence(None, auth)
    merged = _merge_planner_evidence(collected, device)
    batch = validate_projection(merged["validated_evidence"], merged["qualified_evidence"])
    assert len(batch.records) == 4
    assert merged["qualified_evidence"]["records"] == auth["qualified_evidence"]["records"] + device["qualified_evidence"]["records"]
    legacy = copy.deepcopy(device)
    del legacy["qualified_evidence"]
    with pytest.raises(ValueError):
        _merge_planner_evidence(collected, legacy)


def test_mcp_response(retrieved):
    from mcp_client_adapter import MCPEvidenceCategoryRequest, validate_category_response
    envelope = {"tool": "lookup_evidence_category", "status": "success", "alert_id": "SOC-001",
                "category": "authentication", "data": retrieved[0], "action_executed": False}
    request = MCPEvidenceCategoryRequest(alert_id="SOC-001", category="authentication")
    result = validate_category_response(envelope, request)
    assert result["qualified_evidence"] == retrieved[0]["qualified_evidence"]
    envelope = copy.deepcopy(envelope)
    envelope["data"]["qualified_evidence"]["records"].pop()
    with pytest.raises(ValueError):
        validate_category_response(envelope, request)


def test_sqlite_roundtrip(retrieved, tmp_path):
    from langgraph.graph import StateGraph, START, END
    from soc_graph import SOCState, _admit_retrieved_state
    from persistent_state import create_checkpointer
    path = tmp_path / "qualified.sqlite3"
    builder = StateGraph(SOCState)
    builder.add_node("admit", lambda state: _admit_retrieved_state(retrieved[0], evidence=True))
    builder.add_edge(START, "admit")
    builder.add_edge("admit", END)
    config = {"configurable": {"thread_id": str(uuid4())}}
    saver = create_checkpointer(path)
    try:
        result = builder.compile(checkpointer=saver).invoke({"alert": {"alert_id": "SOC-001"}}, config)
        assert result["qualified_evidence"] == retrieved[0]["qualified_evidence"]
    finally:
        saver.conn.close()
    saver = create_checkpointer(path)
    try:
        recovered = builder.compile(checkpointer=saver).get_state(config).values
        assert recovered["qualified_evidence"] == retrieved[0]["qualified_evidence"]
        assert len(QualifiedEvidenceBatch.model_validate(recovered["qualified_evidence"]).records) == 3
    finally:
        saver.conn.close()
