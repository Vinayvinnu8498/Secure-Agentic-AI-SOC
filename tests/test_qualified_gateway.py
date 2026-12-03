"""Qualified acquisition is mandatory before the legacy gateway releases evidence."""
from pathlib import Path
from types import SimpleNamespace

import pytest
import tool_gateway as gateway
from review_service import ReviewerContext
from safe_evidence import EvidenceBatch

ACTOR = ReviewerContext("analyst-p51-test", "security_analyst")


@pytest.fixture
def authorized(monkeypatch):
    # Isolate audit storage, not source policy or acquisition logic.
    monkeypatch.setattr(gateway, "write_audit_event", lambda **kwargs: None)


def test_actual_gateway_and_category(authorized):
    result = gateway.get_authorized_evidence_case("SOC-001", ACTOR)
    assert set(result) == {"tool_lookup", "evidence_case", "validated_evidence", "qualified_evidence"}
    batch = EvidenceBatch.model_validate(result["validated_evidence"])
    assert batch.contract_version == "2.0"
    assert [r.source_event_id for r in batch.records] == [f"EV-{i:03}" for i in range(1, 6)]
    assert len(result["evidence_case"]["known_gaps"]) == 4
    category = gateway.get_authorized_evidence_category("SOC-001", ACTOR, category="authentication")
    assert [r["source_event_id"] for r in category["validated_evidence"]["records"]] == ["EV-001", "EV-002", "EV-003"]


def test_modified_snapshot_denied(authorized, monkeypatch):
    read = Path.read_bytes
    def modified(path):
        raw = read(path)
        return raw + b" " if path.name == "synthetic_case_001.json" else raw
    monkeypatch.setattr(Path, "read_bytes", modified)
    with pytest.raises(ValueError, match="Approved snapshot mismatch"):
        gateway.get_authorized_evidence_case("SOC-001", ACTOR)


def test_modified_projection_denied(authorized):
    result = gateway.get_authorized_evidence_case("SOC-001", ACTOR)
    batch = EvidenceBatch.model_validate(result["validated_evidence"])
    batch.records[0].details = "Altered observation"
    raw = (Path(gateway.__file__).resolve().parent / "Data/synthetic_case_001.json").read_bytes()
    with pytest.raises(ValueError, match="Qualified replay projection mismatch"):
        gateway._verify_qualified_projection(raw, batch)


def test_role_denied_before_read(authorized, monkeypatch):
    def unexpected(path):
        raise AssertionError("Unauthorized source access")
    monkeypatch.setattr(Path, "read_bytes", unexpected)
    with pytest.raises(PermissionError):
        gateway.get_authorized_evidence_case("SOC-001", ReviewerContext("viewer", "viewer"))


def test_direct_graph_rejection(authorized, monkeypatch):
    from soc_graph import evidence_lookup_node
    def denied(*args, **kwargs):
        raise ValueError("Private rejection detail")
    monkeypatch.setattr(gateway, "get_authorized_evidence_case", denied)
    result = evidence_lookup_node({"alert": {"alert_id": "SOC-001"}},
                                  SimpleNamespace(context={"actor": ACTOR, "thread_id": "p51-test"}))
    assert result["guardrail_blocked"] is True
    assert result["action_executed"] is False
    assert result["evidence_security_check"]["reason"] == "retrieval_admission_denied"
    assert "Private rejection detail" not in str(result)
    assert "validated_evidence" not in result
