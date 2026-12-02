from datetime import datetime, timezone
import pytest
from pydantic import ValidationError
from safe_evidence import EvidenceBatch, QualifiedEvidenceRecord, QualifiedEvidenceBatch

NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)

def record(namespace="identity.lab", native="1001", **changes):
    data = dict(source_system="lab", source_event_id=native, mode="replay",
                event_type="failed_logins", event_time=NOW, ingested_at=NOW,
                case_id="CASE-TEST", details="Synthetic observation", provenance=dict(
                    source_namespace=namespace, adapter_id="fixture.v1",
                    acquisition_kind="synthetic_fixture", acquired_at=NOW,
                    snapshot_sha256="a" * 64))
    data.update(changes)
    return QualifiedEvidenceRecord.model_validate(data)

def batch(*records, **changes):
    data = dict(contract_version="3.0", case_id="CASE-TEST", mode="replay", records=records)
    data.update(changes)
    return QualifiedEvidenceBatch.model_validate(data)

def test_source_collision_and_roundtrip():
    a, b = record(), record("endpoint.lab")
    assert a.evidence_id != b.evidence_id
    assert a.evidence_id == record().evidence_id
    original = batch(a, b)
    restored = QualifiedEvidenceBatch.model_validate_json(original.model_dump_json())
    assert [r.evidence_id for r in restored.records] == [a.evidence_id, b.evidence_id]

def test_duplicate_rejected_even_with_changed_content():
    with pytest.raises(ValidationError):
        batch(record(), record(details="Changed observation"))

@pytest.mark.parametrize("changes", [dict(case_id="OTHER"), dict(mode="live"), dict(contract_version="2.0")])
def test_batch_boundary(changes):
    with pytest.raises(ValidationError):
        batch(record(), **changes)

@pytest.mark.parametrize("native", ["", " ", " 1001", "a\nb"])
def test_native_identity(native):
    with pytest.raises(ValidationError):
        record(native=native)

def test_replay_cannot_be_labeled_live():
    with pytest.raises(ValidationError):
        record(mode="live")

def test_provenance_required_and_digest_required():
    data = record().model_dump()
    del data["provenance"]
    with pytest.raises(ValidationError):
        QualifiedEvidenceRecord.model_validate(data)
    data = record().model_dump()
    data["provenance"]["snapshot_sha256"] = None
    with pytest.raises(ValidationError):
        QualifiedEvidenceRecord.model_validate(data)

def test_legacy_boundary():
    with pytest.raises(ValidationError):
        EvidenceBatch.model_validate(batch(record()).model_dump())
    legacy = record().model_dump(exclude={"provenance"})
    old = EvidenceBatch.model_validate(dict(contract_version="2.0", case_id="CASE-TEST", mode="replay", records=[legacy]))
    assert old.records[0].source_event_id == "1001"
    with pytest.raises(ValidationError):
        QualifiedEvidenceBatch.model_validate(old.model_dump())

def test_explicit_timestamp_and_chronology():
    data = record().model_dump()
    del data["ingested_at"]
    with pytest.raises(ValidationError):
        QualifiedEvidenceRecord.model_validate(data)
    with pytest.raises(ValidationError):
        record(event_time=NOW.replace(tzinfo=None))
    with pytest.raises(ValidationError):
        record(event_time=NOW.replace(year=2027))
