
import pytest

from review_service import ReviewerContext
from tool_gateway import get_authorized_evidence_case


def test_authorized_gateway_returns_validated_evidence(
    tmp_path,
    monkeypatch,
):
    import audit_log

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        tmp_path / "gateway_audit.jsonl",
    )

    analyst = ReviewerContext(
        user_id="analyst-207",
        role="security_analyst",
    )

    result = get_authorized_evidence_case(
        alert_id="SOC-001",
        actor=analyst,
        thread_id="milestone-207-test",
    )

    batch = result["validated_evidence"]
    original = result["evidence_case"]

    assert batch["case_id"] == "CASE-001"
    assert batch["mode"] == "replay"
    assert len(batch["records"]) == len(
        original["events"]
    )

    for record, event in zip(
        batch["records"],
        original["events"],
    ):
        assert record["source_event_id"] == event["event_id"]
        assert record["source_system"] == event["source"]
        assert record["details"] == event["details"]
        assert record["mode"] == "replay"


def test_unauthorized_actor_cannot_retrieve_evidence(
    tmp_path,
    monkeypatch,
):
    import audit_log

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        tmp_path / "denied_audit.jsonl",
    )

    viewer = ReviewerContext(
        user_id="viewer-207",
        role="soc_viewer",
    )

    with pytest.raises(PermissionError):
        get_authorized_evidence_case(
            alert_id="SOC-001",
            actor=viewer,
            thread_id="milestone-207-denied",
        )
