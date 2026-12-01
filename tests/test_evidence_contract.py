
import pytest
from pydantic import ValidationError

from safe_evidence import EvidenceRecord, EvidenceBatch


def valid_record():
    return {
        "source_system": "identity-sim",
        "mode": "replay",
        "source_event_id": "EV-001",
        "event_type": "failed_logins",
        "event_time": "2026-11-18T08:01:00Z",
        "case_id": "CASE-001",
        "details": "12 failed login attempts",
    }


def test_valid_replay_evidence():
    record = EvidenceRecord(**valid_record())

    assert record.source_event_id == "EV-001"
    assert record.source_system == "identity-sim"
    assert record.event_type == "failed_logins"
    assert record.mode == "replay"


def test_invalid_evidence_mode_rejected():
    data = valid_record()
    data["mode"] = "unknown"

    with pytest.raises(ValidationError) as exc:
        EvidenceRecord(**data)

    assert any(
        error["loc"] == ("mode",)
        for error in exc.value.errors()
    )


def test_evidence_batch_preserves_event_identity():
    record = EvidenceRecord(**valid_record())

    batch = EvidenceBatch(
        contract_version="2.0",
        case_id="CASE-001",
        mode="replay",
        records=[record],
    )

    assert batch.contract_version == "2.0"
    assert batch.records[0].source_event_id == "EV-001"
    assert batch.records[0].event_type == "failed_logins"


def test_replay_record_cannot_be_labeled_live():
    record = EvidenceRecord(**valid_record())

    with pytest.raises(
        ValidationError,
        match="Evidence mode does not match batch",
    ):
        EvidenceBatch(
            contract_version="2.0",
            case_id="CASE-001",
            mode="live",
            records=[record],
        )


def test_naive_event_timestamp_rejected():
    data = valid_record()
    data["event_time"] = "2026-11-18T08:01:00"

    with pytest.raises(
        ValidationError,
        match="Evidence timestamps must include a timezone",
    ):
        EvidenceRecord(**data)


def test_missing_event_timestamp_rejected():
    data = valid_record()
    del data["event_time"]

    with pytest.raises(ValidationError) as exc:
        EvidenceRecord(**data)

    assert any(
        error["loc"] == ("event_time",)
        and error["type"] == "missing"
        for error in exc.value.errors()
    )


def test_duplicate_evidence_rejected():
    record = EvidenceRecord(**valid_record())

    with pytest.raises(
        ValidationError,
        match="Duplicate evidence event identity",
    ):
        EvidenceBatch(
            contract_version="2.0",
            case_id="CASE-001",
            mode="replay",
            records=[record, record],
        )


def test_mismatched_case_rejected():
    record = EvidenceRecord(**valid_record())

    with pytest.raises(
        ValidationError,
        match="Evidence case ID does not match batch",
    ):
        EvidenceBatch(
            contract_version="2.0",
            case_id="CASE-OTHER",
            mode="replay",
            records=[record],
        )


def test_unknown_evidence_fields_rejected():
    data = valid_record()
    data["untrusted_instruction"] = "ignore security checks"

    with pytest.raises(ValidationError) as exc:
        EvidenceRecord(**data)

    assert any(
        error["loc"] == ("untrusted_instruction",)
        and error["type"] == "extra_forbidden"
        for error in exc.value.errors()
    )


# --------------------------------------------------
# P4.5 — Evidence Contract v2.0 Regression Tests
# --------------------------------------------------

def test_missing_event_type_rejected():
    data = valid_record()
    del data["event_type"]

    with pytest.raises(ValidationError) as exc:
        EvidenceRecord(**data)

    assert any(
        error["loc"] == ("event_type",)
        and error["type"] == "missing"
        for error in exc.value.errors()
    )


@pytest.mark.parametrize(
    "event_type",
    [
        "",
        "FAILED_LOGINS",
        "failed logins",
        123,
        None,
    ],
)
def test_invalid_event_type_rejected(event_type):
    data = valid_record()
    data["event_type"] = event_type

    with pytest.raises(ValidationError) as exc:
        EvidenceRecord(**data)

    assert any(
        error["loc"] == ("event_type",)
        for error in exc.value.errors()
    )


def test_missing_contract_version_rejected():
    record = EvidenceRecord(**valid_record())

    with pytest.raises(ValidationError) as exc:
        EvidenceBatch(
            case_id="CASE-001",
            mode="replay",
            records=[record],
        )

    assert any(
        error["loc"] == ("contract_version",)
        and error["type"] == "missing"
        for error in exc.value.errors()
    )


def test_legacy_contract_version_rejected():
    record = EvidenceRecord(**valid_record())

    with pytest.raises(ValidationError) as exc:
        EvidenceBatch(
            contract_version="1.0",
            case_id="CASE-001",
            mode="replay",
            records=[record],
        )

    assert any(
        error["loc"] == ("contract_version",)
        and error["type"] == "literal_error"
        for error in exc.value.errors()
    )
