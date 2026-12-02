from datetime import datetime, timezone
from hashlib import sha256
import pytest
from safe_evidence import QualifiedEvidenceBatch, QualifiedEvidenceRecord
from evidence_sources import SourceRegistry

RAW = b'approved synthetic test bytes'
DIGEST = sha256(RAW).hexdigest()
NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)


def record(**changes):
    data = dict(source_system='identity-sim', source_event_id='EV-001',
                mode='replay', event_type='failed_logins', event_time=NOW,
                ingested_at=NOW, case_id='CASE-001', details='Synthetic test',
                provenance=dict(source_namespace='lab.synthetic.identity',
                                adapter_id='synthetic.fixture.v1',
                                acquisition_kind='synthetic_fixture',
                                acquired_at=NOW, snapshot_sha256=DIGEST))
    for key, value in changes.items():
        if key in data['provenance']:
            data['provenance'][key] = value
        else:
            data[key] = value
    return QualifiedEvidenceRecord.model_validate(data)


def batch(*records):
    return QualifiedEvidenceBatch(contract_version='3.0', case_id=records[0].case_id,
                                  mode=records[0].mode, records=records)


def test_registered_sources():
    registry = SourceRegistry(approved_fixture_sha256=DIGEST)
    registry.validate_replay(batch(record(), record(source_namespace='lab.synthetic.sentinel',
        source_system='sentinel-sim', source_event_id='EV-005', event_type='file_access')), snapshot=RAW)


@pytest.mark.parametrize('changes', [dict(source_namespace='unknown'), dict(adapter_id='untrusted'),
    dict(source_system='sentinel-sim'), dict(case_id='OTHER'), dict(event_type='file_access'),
    dict(source_event_id='EV-999'), dict(source_event_id='EV-003'),
    dict(acquisition_kind='historical_snapshot'), dict(snapshot_sha256='a'*64)])
def test_policy_denials(changes):
    with pytest.raises(ValueError):
        SourceRegistry(approved_fixture_sha256=DIGEST).validate_replay(batch(record(**changes)), snapshot=RAW)


def test_changed_bytes_and_unapproved_pin():
    registry = SourceRegistry(approved_fixture_sha256=DIGEST)
    with pytest.raises(ValueError):
        registry.validate_replay(batch(record()), snapshot=RAW+b'changed')
    with pytest.raises(ValueError):
        SourceRegistry(approved_fixture_sha256='b'*64).validate_replay(batch(record()), snapshot=RAW)


def test_live_denied():
    with pytest.raises(ValueError):
        SourceRegistry(approved_fixture_sha256=DIGEST).validate_replay(batch(record(mode='live', acquisition_kind='live_query', snapshot_sha256=None)), snapshot=RAW)


def test_windows_cannot_use_fixture_pin():
    r = record(source_namespace='lab.windows.defender', source_system='Microsoft-Windows-Windows Defender/Operational', adapter_id='windows.snapshot.v1', acquisition_kind='historical_snapshot', case_id='SOC-LAB-001', source_event_id='8977', event_type='defender_config_hash_changed')
    with pytest.raises(ValueError, match='snapshot mismatch'):
        SourceRegistry(approved_fixture_sha256=DIGEST).validate_replay(batch(r), snapshot=RAW)
