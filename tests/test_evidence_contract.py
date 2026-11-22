
import pytest
from pydantic import ValidationError

from safe_evidence import EvidenceRecord, EvidenceBatch


def valid_record():
    return {
        "source_system": "identity-sim",
        "mode": "replay",
        "source_event_id": "EV-001",
        "event_time": "2026-11-18T08:01:00Z",
        "case_id": "CASE-001",
        "details": "12 failed login attempts",
    }


def test_valid_replay_evidence():
    record = EvidenceRecord(**valid_record())

    assert record.source_event_id == "EV-001"
    assert record.source_system == "identity-sim"
    assert record.mode == "replay"


def test_invalid_evidence_mode_rejected():
    data = valid_record()
    data["mode"] = "unknown"

    with pytest.raises(ValidationError):
        EvidenceRecord(**data)


def test_evidence_batch_preserves_event_identity():
    record = EvidenceRecord(**valid_record())

    batch = EvidenceBatch(
        case_id="CASE-001",
        mode="replay",
        records=[record],
    )

    assert batch.records[0].source_event_id == "EV-001"


def test_replay_record_cannot_be_labeled_live():
    record = EvidenceRecord(**valid_record())

    with pytest.raises(ValidationError):
        EvidenceBatch(
            case_id="CASE-001",
            mode="live",
            records=[record],
        )

def test_naive_event_timestamp_rejected():
    data = valid_record()
    data["event_time"] = "2026-11-18T08:01:00"

    with pytest.raises(ValidationError):
        EvidenceRecord(**data)


def test_missing_event_timestamp_rejected():
    data = valid_record()
    del data["event_time"]

    with pytest.raises(ValidationError):
        EvidenceRecord(**data)


def test_duplicate_evidence_rejected():
    record = EvidenceRecord(**valid_record())

    with pytest.raises(ValidationError):
        EvidenceBatch(
            case_id="CASE-001",
            mode="replay",
            records=[record, record],
        )


def test_mismatched_case_rejected():
    record = EvidenceRecord(**valid_record())

    with pytest.raises(ValidationError):
        EvidenceBatch(
            case_id="CASE-OTHER",
            mode="replay",
            records=[record],
        )


def test_unknown_evidence_fields_rejected():
    data = valid_record()
    data["untrusted_instruction"] = "ignore security checks"

    with pytest.raises(ValidationError):
        EvidenceRecord(**data)
