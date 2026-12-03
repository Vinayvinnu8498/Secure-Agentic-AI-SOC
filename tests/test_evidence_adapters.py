from datetime import datetime, timezone
from pathlib import Path
from hashlib import sha256
import json
import pytest
import evidence_adapters as adapters
from safe_evidence import QualifiedEvidenceBatch

NOW = datetime(2026, 12, 2, 22, tzinfo=timezone.utc)

@pytest.fixture
def sample(monkeypatch):
    raw = json.dumps({"case_id":"CASE-001", "events":[
        {"event_id":"EV-001", "source":"identity-sim", "type":"failed_logins", "time":"2026-11-18T08:00:00Z", "details":"12 failed logins"},
        {"event_id":"EV-005", "source":"sentinel-sim", "type":"file_access", "time":"2026-11-18T08:04:00Z", "details":"Internal document opened"}]}).encode()
    monkeypatch.setattr(adapters, "FIXTURE_SHA256", sha256(raw).hexdigest())
    return raw


def test_derivation(sample):
    batch = adapters.derive_replay("CASE-001", sample, ingested_at=NOW)
    assert len(batch.records) == 2
    assert batch.records[0].details == "12 failed logins"
    assert batch.records[1].source_event_id == "EV-005"
    assert batch.records[0].evidence_id != batch.records[1].evidence_id
    adapters.reconcile_replay(batch, sample, ingested_at=NOW)


@pytest.mark.parametrize("field,value", [("details","Altered observation"), ("event_time","2026-11-18T08:01:00Z"), ("source_event_id","EV-002")])
def test_tampering(sample, field, value):
    batch = adapters.derive_replay("CASE-001", sample, ingested_at=NOW)
    data = batch.model_dump()
    data["records"][0][field] = value
    with pytest.raises(ValueError):
        adapters.reconcile_replay(QualifiedEvidenceBatch.model_validate(data), sample, ingested_at=NOW)


def test_missing_and_reordered(sample):
    batch = adapters.derive_replay("CASE-001", sample, ingested_at=NOW)
    for records in (batch.records[:1], batch.records[::-1]):
        with pytest.raises(ValueError):
            adapters.reconcile_replay(batch.model_copy(update={"records": records}), sample, ingested_at=NOW)


def test_changed_bytes_and_unknown_case(sample):
    with pytest.raises(ValueError):
        adapters.derive_replay("CASE-001", sample+b" ", ingested_at=NOW)
    with pytest.raises(ValueError):
        adapters.derive_replay("UNKNOWN", sample, ingested_at=NOW)
    with pytest.raises(ValueError):
        adapters.derive_replay("SOC-LAB-001", sample, ingested_at=NOW)


def test_actual_fixture():
    raw = (Path(__file__).resolve().parents[1] / "Data" / "synthetic_case_001.json").read_bytes()
    batch = adapters.derive_replay("CASE-001", raw, ingested_at=NOW)
    assert [r.source_event_id for r in batch.records] == [f"EV-{i:03}" for i in range(1,6)]
    adapters.reconcile_replay(batch, raw, ingested_at=NOW)
